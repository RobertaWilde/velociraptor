package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"www.velocidex.com/golang/velociraptor/evidence"
)

// captureStdout runs fn while redirecting os.Stdout to a pipe and
// returns everything written.
func captureStdout(t *testing.T, fn func() int) (int, string) {
	t.Helper()
	original := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w

	code := fn()

	w.Close()
	os.Stdout = original
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(r); err != nil {
		t.Fatal(err)
	}
	r.Close()
	return code, buf.String()
}

func writeCLIAnchorBundle(t *testing.T, tamper bool) string {
	t.Helper()
	collector := evidence.NewCollector(evidence.CollectOptions{
		Now: func() time.Time { return time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC) },
	})
	pkg, err := collector.CollectOne(context.Background(), evidence.HitInput{
		ID:        "cli-demo",
		AlertName: "CliAlert",
		RuleName:  "Rule.Cli",
		Timestamp: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC),
		Trigger:   map[string]any{"cmd": "whoami"},
		Path: []evidence.DecisionStep{
			{Seq: 1, Stage: "match", Expression: "cmd =~ 'whoami'", Result: "true"},
		},
		Rule: &evidence.RuleInput{
			Name:       "Rule.Cli",
			Version:    "1.0",
			Definition: "name: Rule.Cli\nquery: SELECT * FROM x\n",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if tamper {
		pkg.EvidenceItems[0].Payload = []byte(`{"cmd":"tampered"}`)
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := evidence.WriteBundleFile(path, pkg); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestEvidenceVerifyCLI(t *testing.T) {
	valid := writeCLIAnchorBundle(t, false)
	code, out := captureStdout(t, func() int {
		return runEvidenceVerify(valid, false, false)
	})
	if code != evidenceExitOK {
		t.Fatalf("valid bundle exit code = %d, want 0; output:\n%s", code, out)
	}
	if !strings.Contains(out, "VERIFIED") || !strings.Contains(out, "hits:          1") {
		t.Fatalf("text report missing expected sections:\n%s", out)
	}

	// JSON report mode.
	code, out = captureStdout(t, func() int {
		return runEvidenceVerify(valid, true, false)
	})
	if code != evidenceExitOK || !strings.Contains(out, `"verdict": "verified"`) {
		t.Fatalf("json report code=%d output=%s", code, out)
	}

	// Tampered bundle -> integrity exit code 2.
	tampered := writeCLIAnchorBundle(t, true)
	code, out = captureStdout(t, func() int {
		return runEvidenceVerify(tampered, false, false)
	})
	if code != evidenceExitInvalid {
		t.Fatalf("tampered bundle exit code = %d, want %d; output:\n%s",
			code, evidenceExitInvalid, out)
	}
	if !strings.Contains(out, "INTEGRITY FAILURE") {
		t.Fatalf("expected integrity verdict text:\n%s", out)
	}

	// Missing file -> usage/IO exit code 1.
	code, _ = captureStdout(t, func() int {
		return runEvidenceVerify(filepath.Join(t.TempDir(), "missing.json"), false, false)
	})
	if code != evidenceExitUsageOrIO {
		t.Fatalf("missing file exit code = %d, want %d", code, evidenceExitUsageOrIO)
	}
}

func TestEvidenceVerifyCLIStrictGaps(t *testing.T) {
	// A bundle with an empty-evidence hit is valid integrity-wise but
	// incomplete; strict mode must return exit code 3.
	collector := evidence.NewCollector(evidence.CollectOptions{
		Now: func() time.Time { return time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC) },
	})
	pkg, err := collector.CollectOne(context.Background(), evidence.HitInput{
		ID: "gap", AlertName: "Gap", RuleName: "Rule.Gap",
		Timestamp: time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC),
		Rule:      &evidence.RuleInput{Name: "Rule.Gap"},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "gap.json")
	if err := evidence.WriteBundleFile(path, pkg); err != nil {
		t.Fatal(err)
	}

	code, _ := captureStdout(t, func() int {
		return runEvidenceVerify(path, false, false)
	})
	if code != evidenceExitOK {
		t.Fatalf("non-strict gap exit = %d, want 0", code)
	}
	code, out := captureStdout(t, func() int {
		return runEvidenceVerify(path, false, true)
	})
	if code != evidenceExitIncomplete {
		t.Fatalf("strict gap exit = %d, want %d; output:\n%s", code, evidenceExitIncomplete, out)
	}
}

func TestEvidenceTablesCLI(t *testing.T) {
	path := writeCLIAnchorBundle(t, false)

	code, out := captureStdout(t, func() int {
		return runEvidenceTables(path, evidence.TableHits, "csv")
	})
	if code != evidenceExitOK {
		t.Fatalf("csv tables exit = %d", code)
	}
	if !strings.Contains(out, "hit_id,alert_name,rule_name") ||
		!strings.Contains(out, "cli-demo") {
		t.Fatalf("hit CSV missing header/row:\n%s", out)
	}

	code, out = captureStdout(t, func() int {
		return runEvidenceTables(path, evidence.TableEvidenceItems, "json")
	})
	if code != evidenceExitOK || !strings.Contains(out, `"evidence_id"`) {
		t.Fatalf("json evidence table code=%d out=%s", code, out)
	}

	code, _ = captureStdout(t, func() int {
		return runEvidenceTables(path, "bogus", "csv")
	})
	if code != evidenceExitUsageOrIO {
		t.Fatalf("unknown table exit = %d, want %d", code, evidenceExitUsageOrIO)
	}
}

func TestEvidenceVerifyAlertJSONL(t *testing.T) {
	alert := `{"client_id":"C.9","name":"FromAlertExport","timestamp":"2026-12-05T00:00:00Z","artifact":"Rule.FromExport","event_data":{"cmd":"id"}}
`
	path := filepath.Join(t.TempDir(), "alerts.jsonl")
	if err := os.WriteFile(path, []byte(alert), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out := captureStdout(t, func() int {
		return runEvidenceVerify(path, true, false)
	})
	if code != evidenceExitOK {
		t.Fatalf("alert JSONL review exit = %d; output:\n%s", code, out)
	}
	if !strings.Contains(out, `"total_hits": 1`) {
		t.Fatalf("expected one imported hit in JSON report:\n%s", out)
	}
}
