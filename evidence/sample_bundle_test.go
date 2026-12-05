package evidence_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"www.velocidex.com/golang/velociraptor/evidence"
)

// TestGenerateSampleBundle writes a deterministic demonstration bundle
// to testdata/sample_bundle.json. The file is used by the CLI smoke test
// and can be reviewed with:
//
//	velociraptor evidence verify evidence/testdata/sample_bundle.json
func TestGenerateSampleBundle(t *testing.T) {
	now := time.Date(2026, 12, 5, 2, 0, 0, 0, time.UTC)
	collector := evidence.NewCollector(evidence.CollectOptions{
		Now:             func() time.Time { return now },
		MaxPayloadBytes: 2048,
	})

	inputs := []evidence.HitInput{
		{
			ID:        "sample-verified",
			AlertName: "PsExecDetected",
			RuleName:  "Windows.Detection.ProcessCreation",
			ClientID:  "C.SAMPLE01",
			Artifact:  "Windows.Detection.ProcessCreation",
			Timestamp: now,
			Path: []evidence.DecisionStep{
				{Seq: 1, Stage: "ingest", Expression: "watch_monitoring(artifact='Windows.Events.ProcessCreation')", Result: "row"},
				{Seq: 2, Stage: "match", Expression: "Name =~ 'psexesvc'", Result: "true"},
				{Seq: 3, Stage: "alert", Expression: "alert(name='PsExecDetected')", Result: "fired"},
			},
			Trigger: map[string]any{
				"Name":        "psexesvc.exe",
				"CommandLine": `psexesvc.exe \\HOST\admin$ -s`,
				"Pid":         8124,
				"Hostname":    "WORKSTATION-07",
			},
			Items: []evidence.ItemInput{
				{Kind: evidence.KindCustom, Source: "file:NTFS:/Windows/PSEXESVC.exe",
					Title: "dropped binary",
					Data:  map[string]any{"path": "C:\\Windows\\PSEXESVC.exe", "sha256": "9f2c..."}},
			},
			Rule: &evidence.RuleInput{
				Name: "Windows.Detection.ProcessCreation", Version: "2.3.1", Source: "builtin",
				Definition: "name: Windows.Detection.ProcessCreation\ntype: CLIENT_EVENT\nsources:\n  - query: SELECT * FROM Windows.Events.ProcessCreation WHERE Name =~ 'psexesvc'\n",
			},
		},
		{
			ID:        "sample-truncated",
			AlertName: "LargeCommandLine",
			RuleName:  "Windows.Detection.CommandLine",
			ClientID:  "C.SAMPLE02",
			Timestamp: now.Add(2 * time.Minute),
			Trigger: map[string]any{
				"CommandLine": string(makeRepeat('X', 4096)),
			},
			Rule: &evidence.RuleInput{
				Name: "Windows.Detection.CommandLine", Version: "1.0.0", Source: "custom",
				Definition: "name: Windows.Detection.CommandLine\nquery: SELECT * FROM Windows.Events.ProcessCreation WHERE CommandLine =~ '.'\n",
			},
		},
		{
			ID:        "sample-deleted-rule",
			AlertName: "RetiredRuleHit",
			RuleName:  "Windows.Detection.RetiredShadowCopy",
			ClientID:  "C.SAMPLE03",
			Timestamp: now.Add(4 * time.Minute),
			Trigger:   map[string]any{"EventID": 101, "Target": "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1"},
			Rule: &evidence.RuleInput{
				Name: "Windows.Detection.RetiredShadowCopy", Deleted: true, Exists: boolPtr(false),
				ResolveError: "evidence: rule version deleted: Windows.Detection.RetiredShadowCopy@0.9",
				Source:       "repository",
			},
		},
		{
			ID:        "sample-empty",
			AlertName: "BareAlert",
			RuleName:  "Rule.WithoutEvidence",
			ClientID:  "C.SAMPLE04",
			Timestamp: now.Add(6 * time.Minute),
			Rule:      &evidence.RuleInput{Name: "Rule.WithoutEvidence", Source: "alert_declared"},
		},
	}

	pkg, err := collector.Collect(context.Background(), inputs)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join("testdata", "sample_bundle.json")
	if err := evidence.WriteBundleFile(out, pkg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(out); err != nil {
		t.Fatal(err)
	}
}

func makeRepeat(ch byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = ch
	}
	return b
}

func boolPtr(v bool) *bool { return &v }
