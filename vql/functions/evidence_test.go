package functions

import (
	"context"
	"testing"
	"time"

	"github.com/Velocidex/ordereddict"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"www.velocidex.com/golang/vfilter"
)

func evidenceTestScope() vfilter.Scope {
	return vfilter.NewScope()
}

func dictString(t *testing.T, dict *ordereddict.Dict, key string) string {
	t.Helper()
	value, ok := dict.Get(key)
	require.True(t, ok, "missing key %q in %v", key, dict)
	if text, ok := value.(string); ok {
		return text
	}
	if nested, ok := value.(*ordereddict.Dict); ok {
		text, _ := nested.GetString(key)
		return text
	}
	t.Fatalf("key %q unexpected type %T", key, value)
	return ""
}

func TestEvidenceChainFunctionCollect(t *testing.T) {
	ctx := context.Background()
	scope := evidenceTestScope()
	args := ordereddict.NewDict().
		Set("name", "PsExecDetected").
		Set("rule", "Windows.Detection.ProcessCreation").
		Set("client_id", "C.1").
		Set("timestamp", "2026-12-05T01:02:03Z").
		Set("trigger", map[string]any{
			"Name":        "psexesvc.exe",
			"CommandLine": `psexesvc.exe -s`,
			"Pid":         4321,
		}).
		Set("path", []any{
			"ingest: event row",
			map[string]any{"stage": "match", "expression": "Name =~ 'psexesvc'", "result": "true"},
		}).
		Set("items", []any{
			map[string]any{"kind": "custom", "source": "file", "data": map[string]any{"path": "C:\\PSEXESVC.exe"}},
			"bare-evidence-value",
		}).
		Set("rule_version", "2.3.1").
		Set("rule_definition", "name: Windows.Detection.ProcessCreation\nquery: SELECT * FROM x\n")

	resultAny := (&EvidenceChainFunction{}).Call(ctx, scope, args)
	result, ok := resultAny.(*ordereddict.Dict)
	require.True(t, ok, "expected ordereddict result, got %T", resultAny)

	chainHash := dictString(t, result, "chain_sha256")
	assert.Len(t, chainHash, 64, "chain hash should be sha256 hex")
	assert.Equal(t, "complete", dictString(t, result, "status"))

	verification, ok := result.Get("verification")
	require.True(t, ok)
	report, ok := verification.(*ordereddict.Dict)
	require.True(t, ok, "verification should be a dict, got %T", verification)
	verdict, _ := report.GetString("verdict")
	assert.Equal(t, "verified", verdict, "chain should self-verify:\n%v", report)

	itemsValue, ok := result.Get("evidence_items")
	require.True(t, ok)
	items, ok := itemsValue.([]any)
	if !ok {
		// JSON round trip through ordereddict may yield []*ordereddict.Dict.
		if dictSlice, ok := itemsValue.([]*ordereddict.Dict); ok {
			items = make([]any, len(dictSlice))
			for i, d := range dictSlice {
				items[i] = d
			}
		}
	}
	// trigger + 2 path steps are collapsed into ONE decision_path item,
	// plus 2 supplied items => 4 evidence items total.
	assert.Len(t, items, 4)

	ruleValue, ok := result.Get("rule_version")
	require.True(t, ok)
	ruleDict, ok := ruleValue.(*ordereddict.Dict)
	require.True(t, ok)
	version, _ := ruleDict.GetString("version")
	assert.Equal(t, "2.3.1", version)
	ruleHash, _ := ruleDict.GetString("content_sha256")
	assert.Len(t, ruleHash, 64, "rule definition should be fingerprinted")

	// The timestamp argument was parsed.
	hitValue, _ := result.Get("hit")
	hitDict, ok := hitValue.(*ordereddict.Dict)
	require.True(t, ok)
	timestampValue, present := hitDict.Get("timestamp")
	require.True(t, present)
	switch ts := timestampValue.(type) {
	case string:
		assert.Contains(t, ts, "2026-12-05T01:02:03")
	case time.Time:
		assert.Equal(t, time.Date(2026, 12, 5, 1, 2, 3, 0, time.UTC), ts.UTC())
	default:
		t.Fatalf("unexpected timestamp type %T", timestampValue)
	}
}

func TestEvidenceChainFunctionExistingPassthrough(t *testing.T) {
	ctx := context.Background()
	scope := evidenceTestScope()
	args := ordereddict.NewDict().
		Set("name", "Existing").
		Set("trigger", map[string]any{"cmd": "id"}).
		Set("rule_definition", "name: Existing\n").
		Set("path", []any{map[string]any{"stage": "match", "result": "true"}})

	first := (&EvidenceChainFunction{}).Call(ctx, scope, args).(*ordereddict.Dict)
	firstHash := dictString(t, first, "chain_sha256")

	// Feed the returned chain back through the `existing` argument.
	secondArgs := ordereddict.NewDict().Set("name", "Existing").Set("existing", first)
	second := (&EvidenceChainFunction{}).Call(ctx, scope, secondArgs).(*ordereddict.Dict)
	secondHash := dictString(t, second, "chain_sha256")
	assert.Equal(t, firstHash, secondHash, "existing chain must be preserved")

	verification, _ := second.Get("verification")
	report := verification.(*ordereddict.Dict)
	verdict, _ := report.GetString("verdict")
	assert.Equal(t, "verified", verdict)
}

func TestEvidenceChainFunctionMissingName(t *testing.T) {
	scope := evidenceTestScope()
	result := (&EvidenceChainFunction{}).Call(context.Background(), scope,
		ordereddict.NewDict().Set("trigger", map[string]any{"a": 1}))
	// Required field failure logs and returns Null.
	_, isNull := result.(*vfilter.Null)
	assert.True(t, isNull, "missing required name should return Null, got %T", result)
}

func TestParseDecisionPathAndItems(t *testing.T) {
	path := parseDecisionPath([]byte(`["stage-one", {"stage":"two","result":"true"}]`))
	require.Len(t, path, 2)
	assert.Equal(t, "stage-one", path[0].Stage)
	assert.Equal(t, 1, path[0].Seq)
	assert.Equal(t, "two", path[1].Stage)
	assert.Equal(t, "true", path[1].Result)

	items := parseEvidenceItems([]byte(`[{"kind":"file","source":"fs","data":{"p":"/x"}}, "bare"]`))
	require.Len(t, items, 2)
	assert.Equal(t, "file", items[0].Kind)
	assert.NotNil(t, items[0].Data)
	assert.Equal(t, "manual", items[1].Kind)

	// Loose map with a content field is mapped to Data.
	loose := parseEvidenceItems([]byte(`[{"title":"t","content":"abc"}]`))
	require.Len(t, loose, 1)
	assert.Equal(t, "abc", loose[0].Data)
}

func TestParseHitTimestamp(t *testing.T) {
	scope := evidenceTestScope()
	ts := parseHitTimestamp(context.Background(), scope, "2026-12-05T01:02:03Z")
	assert.Equal(t, time.Date(2026, 12, 5, 1, 2, 3, 0, time.UTC), ts)

	parsed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("+08", 8*3600))
	ts = parseHitTimestamp(context.Background(), scope, parsed)
	assert.Equal(t, time.UTC, ts.Location())
	assert.Equal(t, parsed.UTC(), ts)
}
