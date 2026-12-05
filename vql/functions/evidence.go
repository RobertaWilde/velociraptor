package functions

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Velocidex/ordereddict"
	"www.velocidex.com/golang/velociraptor/evidence"
	vjson "www.velocidex.com/golang/velociraptor/json"
	"www.velocidex.com/golang/velociraptor/services"
	vql_subsystem "www.velocidex.com/golang/velociraptor/vql"
	"www.velocidex.com/golang/vfilter"
	"www.velocidex.com/golang/vfilter/arg_parser"
	"www.velocidex.com/golang/vfilter/types"
)

// EvidenceChainFunction collects a tamper-evident evidence chain for a
// rule hit: the triggering data row, the rule version (optionally
// resolved from the server repository) and the decision path. The
// returned dict carries the three-table projection (hit /
// rule_version / evidence_items), per-item and chain hashes plus an
// independent verification result. The same dict can be fed back via
// the `existing` argument to verify an already collected chain.
type EvidenceChainFunctionArgs struct {
	Name           string    `vfilter:"required,field=name,doc=Name of the alert/rule hit."`
	Rule           string    `vfilter:"optional,field=rule,doc=Rule/artifact name (defaults to name)."`
	RuleVersion    string    `vfilter:"optional,field=rule_version,doc=Declared rule version."`
	RuleHash       string    `vfilter:"optional,field=rule_hash,doc=Rule definition content hash."`
	RuleDefinition string    `vfilter:"optional,field=rule_definition,doc=Archived rule definition snapshot (YAML/query)."`
	RuleSource     string    `vfilter:"optional,field=source,doc=Rule version source label (builtin/custom/repository)."`
	ClientID       string    `vfilter:"optional,field=client_id,doc=Client id that produced the hit."`
	Artifact       string    `vfilter:"optional,field=artifact,doc=Producing artifact name."`
	FlowID         string    `vfilter:"optional,field=flow_id,doc=Flow id linked to the original data source."`
	Timestamp      types.Any `vfilter:"optional,field=timestamp,doc=Hit timestamp (time or RFC3339 string)."`
	Trigger        types.Any `vfilter:"optional,field=trigger,doc=Triggering data row that matched the rule."`
	Path           types.Any `vfilter:"optional,field=path,doc=Decision path steps (list of strings or dicts)."`
	Items          types.Any `vfilter:"optional,field=items,doc=Additional evidence items (list of dicts or values)."`
	Existing       types.Any `vfilter:"optional,field=existing,doc=An existing evidence chain dict to verify instead of collecting."`
	ResolveRule    bool      `vfilter:"optional,field=resolve_rule,doc=Resolve the rule version snapshot from the server repository."`
	MaxPayload     int64     `vfilter:"optional,field=max_payload,doc=Max evidence payload bytes before truncation (default 64KiB)."`
}

type EvidenceChainFunction struct{}

func (self *EvidenceChainFunction) Call(ctx context.Context,
	scope vfilter.Scope, args *ordereddict.Dict) vfilter.Any {

	defer vql_subsystem.RegisterMonitor(ctx, "evidence_chain", args)()

	arg := &EvidenceChainFunctionArgs{}
	if _, err := arg_parser.ExtractKWArgsWithContext(ctx, scope, args, arg); err != nil {
		scope.Log("evidence_chain: %v", err)
		return &vfilter.Null{}
	}

	// Verify a chain that was already collected (e.g. embedded in an
	// alert or read from an event row).
	if arg.Existing != nil {
		if chain := decodeExistingChain(ctx, scope, arg.Existing); chain != nil {
			return buildChainResult(chain, evidence.VerifyChainView(chain))
		}
		scope.Log("evidence_chain: could not decode existing chain; collecting a new one")
	}

	ruleName := arg.Rule
	if ruleName == "" {
		ruleName = arg.Name
	}

	input := evidence.HitInput{
		AlertName: arg.Name,
		RuleName:  ruleName,
		ClientID:  arg.ClientID,
		Artifact:  arg.Artifact,
		FlowID:    arg.FlowID,
		Timestamp: parseHitTimestamp(ctx, scope, arg.Timestamp),
		Rule: &evidence.RuleInput{
			Name:          ruleName,
			Version:       arg.RuleVersion,
			ContentSHA256: arg.RuleHash,
			Definition:    arg.RuleDefinition,
			Source:        arg.RuleSource,
		},
	}

	if arg.Trigger != nil {
		if raw, err := marshalVQLValue(ctx, scope, arg.Trigger); err == nil {
			input.TriggerRawJSON = raw
		} else {
			scope.Log("evidence_chain: encode trigger: %v", err)
		}
	}
	if arg.Path != nil {
		if raw, err := marshalVQLValue(ctx, scope, arg.Path); err == nil {
			input.Path = parseDecisionPath(raw)
		}
	}
	if arg.Items != nil {
		if raw, err := marshalVQLValue(ctx, scope, arg.Items); err == nil {
			input.Items = parseEvidenceItems(raw)
		}
	}

	if arg.ResolveRule {
		input.Rule = resolveRuleVersion(ctx, scope, ruleName, input.Rule, scope.Log)
	}

	collector := evidence.NewCollector(evidence.CollectOptions{
		MaxPayloadBytes: arg.MaxPayload,
		CollectorName:   "vql:evidence_chain",
	})
	pkg, err := collector.CollectOne(ctx, input)
	if err != nil {
		scope.Log("evidence_chain: collect: %v", err)
		return ordereddict.NewDict().
			Set("error", err.Error()).
			Set("alert_name", arg.Name)
	}
	chain := pkg.Chain(pkg.Hits[0].HitID)
	return buildChainResult(chain, evidence.VerifyChainView(chain))
}

func (self EvidenceChainFunction) Info(scope vfilter.Scope, type_map *vfilter.TypeMap) *vfilter.FunctionInfo {
	return &vfilter.FunctionInfo{
		Name:     "evidence_chain",
		Doc:      "Collect a verifiable evidence chain for a rule hit (trigger data, rule version and decision path).",
		ArgType:  type_map.AddType(scope, &EvidenceChainFunctionArgs{}),
		Metadata: vql_subsystem.VQLMetadata().Build(),
		Version:  1,
	}
}

func init() {
	vql_subsystem.RegisterFunction(&EvidenceChainFunction{})
}

// marshalVQLValue materialises a VQL argument and encodes it with the
// Velociraptor JSON encoder which understands ordereddict and time.
func marshalVQLValue(ctx context.Context, scope vfilter.Scope, value types.Any) ([]byte, error) {
	materialised := vql_subsystem.Materialize(ctx, scope, value)
	return vjson.Marshal(materialised)
}

func parseHitTimestamp(ctx context.Context, scope vfilter.Scope, value types.Any) time.Time {
	if value == nil {
		return time.Time{}
	}
	materialised := vql_subsystem.Materialize(ctx, scope, value)
	switch t := materialised.(type) {
	case time.Time:
		return t.UTC()
	case *time.Time:
		if t != nil {
			return t.UTC()
		}
	case string:
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02 15:04:05"} {
			if parsed, err := time.Parse(layout, t); err == nil {
				return parsed.UTC()
			}
		}
	}
	return time.Time{}
}

// parseDecisionPath accepts a JSON array of strings or step objects.
func parseDecisionPath(raw []byte) []evidence.DecisionStep {
	var generic []any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return nil
	}
	steps := make([]evidence.DecisionStep, 0, len(generic))
	for index, elem := range generic {
		seq := index + 1
		switch t := elem.(type) {
		case string:
			steps = append(steps, evidence.DecisionStep{Seq: seq, Stage: t})
		case map[string]any:
			encoded, _ := json.Marshal(t)
			var step evidence.DecisionStep
			if err := json.Unmarshal(encoded, &step); err == nil {
				if step.Seq == 0 {
					step.Seq = seq
				}
				if step.Stage == "" {
					step.Stage = "step"
				}
				steps = append(steps, step)
			} else {
				steps = append(steps, evidence.DecisionStep{Seq: seq, Stage: fmt.Sprint(t["stage"])})
			}
		default:
			encoded, _ := json.Marshal(t)
			var step evidence.DecisionStep
			if err := json.Unmarshal(encoded, &step); err == nil {
				if step.Seq == 0 {
					step.Seq = seq
				}
				steps = append(steps, step)
			}
		}
	}
	return steps
}

// parseEvidenceItems accepts ItemInput-shaped objects, loose maps with
// data/content/payload fields, or bare values (each becomes a manual item).
func parseEvidenceItems(raw []byte) []evidence.ItemInput {
	var generic []any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return nil
	}
	items := make([]evidence.ItemInput, 0, len(generic))
	for _, elem := range generic {
		if m, ok := elem.(map[string]any); ok {
			encoded, _ := json.Marshal(m)
			var input evidence.ItemInput
			if err := json.Unmarshal(encoded, &input); err == nil {
				if input.Data == nil {
					for _, key := range []string{"data", "content", "payload", "value"} {
						if value, present := m[key]; present {
							input.Data = value
							break
						}
					}
				}
				if input.Kind == "" {
					input.Kind = evidence.KindCustom
				}
				items = append(items, input)
				continue
			}
		}
		items = append(items, evidence.ItemInput{Kind: evidence.KindManual, Data: elem})
	}
	return items
}

// resolveRuleVersion enriches the rule input with the authoritative
// artifact definition and content hash from the server repository. If
// the rule is absent (deleted or never loaded) a non-existing tombstone
// input is returned so the three-table structure stays intact.
func resolveRuleVersion(ctx context.Context, scope vfilter.Scope,
	name string, declared *evidence.RuleInput, log func(string, ...any)) *evidence.RuleInput {
	config_obj, ok := vql_subsystem.GetServerConfig(scope)
	if !ok {
		if log != nil {
			log("evidence_chain: rule resolution requires a server scope; using declared version for %s", name)
		}
		return declared
	}
	manager, err := services.GetRepositoryManager(config_obj)
	if err != nil {
		if log != nil {
			log("evidence_chain: repository manager: %v", err)
		}
		return declared
	}
	repository, err := manager.GetGlobalRepository(config_obj)
	if err != nil {
		if log != nil {
			log("evidence_chain: global repository: %v", err)
		}
		return declared
	}
	artifact, found := repository.Get(ctx, config_obj, name)
	if !found || artifact == nil {
		return &evidence.RuleInput{
			Name:         name,
			Version:      declared.Version,
			Source:       "repository",
			Exists:       boolPtr(false),
			ResolveError: "rule artifact not found in server repository (deleted or not loaded)",
		}
	}
	rule := &evidence.RuleInput{
		Name:       name,
		Version:    declared.Version,
		Source:     "repository",
		Definition: artifact.Raw,
	}
	if artifact.BuiltIn {
		rule.Source = "builtin"
	}
	if declared.ContentSHA256 != "" {
		rule.ContentSHA256 = declared.ContentSHA256
	} else if artifact.Raw != "" {
		sum := sha256.Sum256([]byte(artifact.Raw))
		rule.ContentSHA256 = hex.EncodeToString(sum[:])
	}
	return rule
}

func decodeExistingChain(ctx context.Context, scope vfilter.Scope, value types.Any) *evidence.Chain {
	raw, err := marshalVQLValue(ctx, scope, value)
	if err != nil {
		return nil
	}
	chain := &evidence.Chain{}
	if err := json.Unmarshal(raw, chain); err != nil || chain.Hit == nil {
		return nil
	}
	return chain
}

// buildChainResult renders the chain plus its independent review as a
// VQL ordereddict with stable snake_case keys.
func buildChainResult(chain *evidence.Chain, review *evidence.ChainReview) *ordereddict.Dict {
	result := evidenceToDict(chain)
	if chain.Hit != nil {
		result.Set("chain_sha256", chain.Hit.ChainSHA256)
		result.Set("status", chain.Hit.Status)
		result.Set("annotations", chain.Hit.Annotations)
	}
	result.Set("verification", evidenceToDict(review))
	return result
}

func evidenceToDict(value any) *ordereddict.Dict {
	raw, err := json.Marshal(value)
	if err != nil {
		return ordereddict.NewDict().Set("encode_error", err.Error())
	}
	dict := ordereddict.NewDict()
	if err := dict.UnmarshalJSON(raw); err != nil {
		return ordereddict.NewDict().Set("encode_error", err.Error())
	}
	return dict
}

func boolPtr(value bool) *bool { return &value }

// attachAlertEvidence builds an evidence chain for an alert() call when
// the rule supplied evidence metadata (rule version / decision path /
// extra items). The cleaned alert kwargs themselves are the trigger
// data. It is a no-op for legacy alert calls that do not pass the
// reserved arguments, preserving the existing serialised output.
func attachAlertEvidence(
	ctx context.Context,
	scope vfilter.Scope,
	arg *AlertFunctionArgs,
	kwargs *ordereddict.Dict,
	alert *services.AlertMessage) {

	if arg.Rule == "" && arg.RuleVersion == "" && arg.RuleHash == "" &&
		arg.DecisionPath == nil && arg.EvidenceSpec == nil {
		return
	}

	ruleName := arg.Rule
	if ruleName == "" {
		ruleName = arg.AlertName
	}

	input := evidence.HitInput{
		AlertName: arg.AlertName,
		RuleName:  ruleName,
		Timestamp: alert.Timestamp,
		Rule: &evidence.RuleInput{
			Name:          ruleName,
			Version:       arg.RuleVersion,
			ContentSHA256: arg.RuleHash,
			Source:        "alert_declared",
		},
	}

	if raw, err := vjson.Marshal(kwargs); err == nil {
		input.TriggerRawJSON = raw
	}
	if arg.DecisionPath != nil {
		if raw, err := marshalVQLValue(ctx, scope, arg.DecisionPath); err == nil {
			input.Path = parseDecisionPath(raw)
		}
	}
	if arg.EvidenceSpec != nil {
		if raw, err := marshalVQLValue(ctx, scope, arg.EvidenceSpec); err == nil {
			input.Items = parseEvidenceItems(raw)
		}
	}

	collector := evidence.NewCollector(evidence.CollectOptions{
		CollectorName: "alert()",
	})
	pkg, err := collector.CollectOne(ctx, input)
	if err != nil {
		scope.Log("alert: evidence chain collection failed: %v", err)
		return
	}
	alert.Evidence = pkg.Chain(pkg.Hits[0].HitID)
}
