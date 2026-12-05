package evidence_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"www.velocidex.com/golang/velociraptor/evidence"
)

func fixedTime() time.Time {
	return time.Date(2026, 12, 5, 1, 2, 3, 0, time.UTC)
}

func newTestCollector() *evidence.Collector {
	return evidence.NewCollector(evidence.CollectOptions{
		Now: func() time.Time { return fixedTime() },
	})
}

func sampleRule() *evidence.RuleInput {
	return &evidence.RuleInput{
		Name:       "Windows.Detection.SuspiciousProcess",
		Version:    "1.4.2",
		Source:     "custom",
		Definition: "name: Windows.Detection.SuspiciousProcess\nquery: |\n  SELECT * FROM process WHERE Name =~ 'psexesvc'\n",
	}
}

func samplePath() []evidence.DecisionStep {
	return []evidence.DecisionStep{
		{Seq: 1, Stage: "source", Expression: "SELECT * FROM watch_monitoring(...)", Result: "row", Description: "event row ingested"},
		{Seq: 2, Stage: "where", Expression: "Name =~ 'psexesvc'", Result: "true", Description: "process name matched rule pattern"},
		{Seq: 3, Stage: "alert", Expression: "alert(name='PsExec', ...)", Result: "fired", Description: "alert emitted"},
	}
}

func TestCollectBasicChainAndTables(t *testing.T) {
	collector := newTestCollector()
	pkg, err := collector.CollectOne(context.Background(), evidence.HitInput{
		ID:        "hit-fixed-1",
		AlertName: "PsExecDetected",
		RuleName:  "Windows.Detection.SuspiciousProcess",
		ClientID:  "C.1234",
		Artifact:  "Windows.Detection.SuspiciousProcess",
		FlowID:    "F.1",
		Timestamp: fixedTime(),
		Path:      samplePath(),
		Trigger: map[string]any{
			"Name":        "psexesvc.exe",
			"CommandLine": `psexesvc.exe -s -d`,
			"Pid":         float64(4321),
			"Hostname":    "WORKSTATION-7",
		},
		Rule: sampleRule(),
	})
	if err != nil {
		t.Fatalf("Collect: %v", err)
	}

	if pkg.Format != evidence.BundleFormat {
		t.Fatalf("unexpected format %q", pkg.Format)
	}
	if len(pkg.Hits) != 1 || len(pkg.RuleVersions) != 1 {
		t.Fatalf("expected 1 hit and 1 rule row, got %d hits %d rules",
			len(pkg.Hits), len(pkg.RuleVersions))
	}
	hit := pkg.Hits[0]
	if hit.HitID != "hit_hit-fixed-1" {
		t.Fatalf("unexpected hit id %q", hit.HitID)
	}
	if hit.EvidenceCount != len(pkg.EvidenceItems) {
		t.Fatalf("evidence count mismatch: %d vs %d", hit.EvidenceCount, len(pkg.EvidenceItems))
	}
	// trigger_data + decision_path = 2 automatic items.
	if len(pkg.EvidenceItems) != 2 {
		t.Fatalf("expected 2 evidence items, got %d", len(pkg.EvidenceItems))
	}
	if pkg.EvidenceItems[0].Kind != evidence.KindTriggerData ||
		pkg.EvidenceItems[1].Kind != evidence.KindDecisionPath {
		t.Fatalf("unexpected item kinds: %s, %s",
			pkg.EvidenceItems[0].Kind, pkg.EvidenceItems[1].Kind)
	}
	rule := pkg.RuleVersions[0]
	if !rule.Exists || rule.Deleted {
		t.Fatalf("rule should exist: %+v", rule)
	}
	if rule.ContentSHA256 == "" {
		t.Fatal("rule content hash missing")
	}
	if hit.RuleVersionID != rule.RuleVersionID {
		t.Fatalf("FK mismatch: hit %q -> rule %q", hit.RuleVersionID, rule.RuleVersionID)
	}
	if hit.ChainSHA256 == "" {
		t.Fatal("chain hash missing")
	}

	// Independent hash check for the trigger item using a direct sha256.
	trigger := pkg.EvidenceItems[0]
	sum := sha256.Sum256(trigger.Payload)
	if got := hex.EncodeToString(sum[:]); got != trigger.ContentSHA256 {
		t.Fatalf("independent item hash mismatch: stored %s recomputed %s",
			trigger.ContentSHA256, got)
	}
	// The payload must itself be valid deterministic JSON.
	if !json.Valid(trigger.Payload) {
		t.Fatal("trigger payload is not valid JSON")
	}

	report := evidence.VerifyPackage(pkg)
	if !report.OK || report.Invalid != 0 {
		t.Fatalf("expected verified package, report: %+v findings=%+v", report, report.Findings)
	}
	if report.Chains[0].Verdict != evidence.VerdictVerified {
		t.Fatalf("expected verdict %s, got %s findings=%+v",
			evidence.VerdictVerified, report.Chains[0].Verdict, report.Chains[0].Findings)
	}
}

func TestBoundaryEmptyEvidence(t *testing.T) {
	collector := newTestCollector()
	pkg, err := collector.CollectOne(context.Background(), evidence.HitInput{
		ID:        "empty-ev",
		AlertName: "SilentRule",
		RuleName:  "Rule.With.No.Evidence",
		Timestamp: fixedTime(),
		// No Trigger, no Path, no Items.
		Rule: sampleRule(),
	})
	if err != nil {
		t.Fatal(err)
	}
	hit := pkg.Hits[0]
	if hit.EvidenceCount != 0 {
		t.Fatalf("expected 0 evidence, got %d", hit.EvidenceCount)
	}
	if hit.Status != evidence.StatusMissingEvidence {
		t.Fatalf("expected status %s, got %s", evidence.StatusMissingEvidence, hit.Status)
	}
	if !contains(hit.Annotations, evidence.AnnotationEvidenceEmpty) {
		t.Fatalf("expected evidence_empty annotation, got %v", hit.Annotations)
	}

	report := evidence.VerifyPackage(pkg)
	if !report.OK {
		t.Fatalf("empty evidence is a gap (warning), not tampering; report.OK must stay true: %+v", report.Findings)
	}
	// Empty evidence is a gap (warning), not tampering: package.OK stays
	// true because no error-severity finding exists.
	if report.Invalid != 0 {
		t.Fatalf("empty evidence must not be verdict invalid, got %d invalid chains", report.Invalid)
	}
	if report.Incomplete != 1 {
		t.Fatalf("expected 1 incomplete chain, got %d", report.Incomplete)
	}
	codes := evidence.SortedFindingCodes(report.Findings)
	if !contains(codes, evidence.FindingEvidenceEmpty) {
		t.Fatalf("expected EVIDENCE_EMPTY finding, got %v", codes)
	}
}

func TestBoundaryEmptyPayloadItem(t *testing.T) {
	collector := newTestCollector()
	pkg, err := collector.CollectOne(context.Background(), evidence.HitInput{
		ID:        "empty-item",
		AlertName: "EmptyPayload",
		RuleName:  "Rule.EmptyItem",
		Timestamp: fixedTime(),
		Trigger:   map[string]any{"ok": true},
		Items: []evidence.ItemInput{
			{Kind: evidence.KindCustom, Source: "hook", Data: nil},
			{Kind: evidence.KindCustom, Source: "blank", Data: ""},
		},
		Rule: sampleRule(),
	})
	if err != nil {
		t.Fatal(err)
	}
	report := evidence.VerifyPackage(pkg)
	codes := evidence.SortedFindingCodes(report.Findings)
	if !contains(codes, evidence.FindingItemEmpty) {
		t.Fatalf("expected EVIDENCE_ITEM_EMPTY finding, codes=%v findings=%+v", codes, report.Findings)
	}
	// The chain hash still binds all items and must verify (no tampering).
	if !report.Chains[0].ChainHashOK {
		t.Fatalf("chain hash should still verify for empty-content items")
	}
}

func TestBoundaryRuleVersionDeleted(t *testing.T) {
	resolver := evidence.RuleResolverFunc(func(_ context.Context, ruleName string) (*evidence.RuleVersion, error) {
		return nil, fmt.Errorf("%w: %s@3.1", evidence.ErrRuleVersionDeleted, ruleName)
	})
	collector := evidence.NewCollector(evidence.CollectOptions{
		Now:      func() time.Time { return fixedTime() },
		Resolver: resolver,
	})
	pkg, err := collector.CollectOne(context.Background(), evidence.HitInput{
		ID:        "deleted-rule",
		AlertName: "OldDetection",
		RuleName:  "Windows.Detection.RetiredRule",
		Timestamp: fixedTime(),
		Trigger:   map[string]any{"EventID": float64(1)},
		// No Rule supplied -> resolver is consulted and reports deletion.
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.RuleVersions) != 1 {
		t.Fatalf("expected exactly one tombstone rule row, got %d", len(pkg.RuleVersions))
	}
	rule := pkg.RuleVersions[0]
	if rule.Exists || !rule.Deleted {
		t.Fatalf("expected deleted tombstone, got %+v", rule)
	}
	if !strings.Contains(rule.ResolveError, "rule version deleted") {
		t.Fatalf("resolve error not preserved: %q", rule.ResolveError)
	}
	hit := pkg.Hits[0]
	if hit.RuleVersionID != rule.RuleVersionID {
		t.Fatal("hit must reference the tombstone rule row")
	}
	if !contains(hit.Annotations, evidence.AnnotationRuleDeleted) {
		t.Fatalf("expected rule_version_deleted annotation, got %v", hit.Annotations)
	}

	report := evidence.VerifyPackage(pkg)
	if report.Invalid != 0 {
		t.Fatalf("deleted rule is a gap not tampering; invalid=%d findings=%+v",
			report.Invalid, report.Findings)
	}
	if report.Incomplete != 1 {
		t.Fatalf("expected incomplete verdict, got %d", report.Incomplete)
	}
	codes := evidence.SortedFindingCodes(report.Findings)
	if !contains(codes, evidence.FindingRuleVersionDeleted) {
		t.Fatalf("expected RULE_VERSION_DELETED, got %v", codes)
	}
	// The chain itself remains internally consistent and independently
	// verifiable even though the rule is gone.
	if !report.Chains[0].ChainHashOK {
		t.Fatal("chain hash must verify against the tombstone row")
	}

	// Export to disk and re-verify: offline review works with no rule repo.
	bundlePath := filepath.Join(t.TempDir(), "deleted-rule.json")
	if err := evidence.WriteBundleFile(bundlePath, pkg); err != nil {
		t.Fatal(err)
	}
	loaded, err := evidence.ReadBundleFile(bundlePath)
	if err != nil {
		t.Fatal(err)
	}
	reReport := evidence.VerifyPackage(loaded)
	if reReport.Incomplete != 1 || reReport.Invalid != 0 {
		t.Fatalf("reloaded bundle review mismatch: %+v", reReport)
	}
}

func TestBoundaryEvidenceTruncated(t *testing.T) {
	big := make(map[string]any)
	big["CommandLine"] = strings.Repeat("A", 200000)
	big["Notes"] = strings.Repeat("B", 50000)
	collector := evidence.NewCollector(evidence.CollectOptions{
		Now:             func() time.Time { return fixedTime() },
		MaxPayloadBytes: 4096,
	})
	pkg, err := collector.CollectOne(context.Background(), evidence.HitInput{
		ID:        "trunc-hit",
		AlertName: "HugePayload",
		RuleName:  "Rule.Big",
		Timestamp: fixedTime(),
		Trigger:   big,
		Rule:      sampleRule(),
	})
	if err != nil {
		t.Fatal(err)
	}
	var truncatedItem *evidence.EvidenceItem
	for _, item := range pkg.EvidenceItems {
		if item.Kind == evidence.KindTriggerData {
			truncatedItem = item
		}
	}
	if truncatedItem == nil {
		t.Fatal("trigger item missing")
	}
	if truncatedItem.Truncation == nil || !truncatedItem.Truncation.Truncated {
		t.Fatalf("expected truncation record, got %+v", truncatedItem.Truncation)
	}
	tr := truncatedItem.Truncation
	if tr.OriginalBytes <= tr.StoredBytes || tr.OriginalBytes < 200000 {
		t.Fatalf("unexpected truncation sizes: original=%d stored=%d", tr.OriginalBytes, tr.StoredBytes)
	}
	if tr.FullSHA256 == "" || len(tr.FullSHA256) != 64 {
		t.Fatalf("full hash missing/malformed: %q", tr.FullSHA256)
	}
	if !contains(truncatedItem.Annotations, evidence.AnnotationEvidenceTruncated) {
		t.Fatalf("expected truncation annotation: %v", truncatedItem.Annotations)
	}
	// Stored payload must remain valid JSON and its hash must verify.
	if !json.Valid(truncatedItem.Payload) {
		t.Fatal("truncated envelope payload is not valid JSON")
	}
	report := evidence.VerifyPackage(pkg)
	ir := report.Chains[0].Items[0]
	if !ir.OK {
		t.Fatalf("stored truncated item hash must verify: %+v", ir)
	}
	codes := evidence.SortedFindingCodes(report.Findings)
	if !contains(codes, evidence.FindingEvidenceTruncated) {
		t.Fatalf("expected EVIDENCE_TRUNCATED, got %v", codes)
	}
	if report.Invalid != 0 {
		t.Fatalf("truncation is annotated gap, not corruption: %+v", report.Findings)
	}

	// Bundle round trip preserves the truncation record and hashes.
	path := filepath.Join(t.TempDir(), "trunc.json")
	if err := evidence.WriteBundleFile(path, pkg); err != nil {
		t.Fatal(err)
	}
	loaded, err := evidence.ReadBundleFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rr := evidence.VerifyPackage(loaded)
	if rr.Invalid != 0 {
		t.Fatalf("reloaded truncated bundle invalid: %+v", rr.Findings)
	}
	var foundTrunc bool
	for _, f := range rr.Findings {
		if f.Code == evidence.FindingEvidenceTruncated {
			foundTrunc = true
		}
	}
	if !foundTrunc {
		t.Fatal("truncation finding lost after bundle round trip")
	}
}

func TestBoundaryMultipleEvidencePerHit(t *testing.T) {
	collector := newTestCollector()
	pkg, err := collector.CollectOne(context.Background(), evidence.HitInput{
		ID:        "multi-ev",
		AlertName: "MultiEvidence",
		RuleName:  "Rule.Multi",
		Timestamp: fixedTime(),
		Trigger:   map[string]any{"pid": float64(100)},
		Items: []evidence.ItemInput{
			{Kind: evidence.KindCustom, Source: "file:///tmp/a", Title: "dropper", Data: map[string]any{"path": "/tmp/a", "sha256": strings.Repeat("a", 64)}},
			{Kind: evidence.KindCustom, Source: "registry", Title: "persistence", Data: map[string]any{"key": `HKCU\...\Run`, "value": "x"}},
			{Kind: evidence.KindCustom, Source: "network", Title: "c2", Data: map[string]any{"dst": "203.0.113.9", "port": float64(443)}},
		},
		Rule: sampleRule(),
	})
	if err != nil {
		t.Fatal(err)
	}
	// trigger + 3 extras = 4 items for one hit.
	if len(pkg.EvidenceItems) != 4 {
		t.Fatalf("expected 4 items for one hit, got %d", len(pkg.EvidenceItems))
	}
	hitIDs := map[string]int{}
	seqs := map[int]bool{}
	for _, item := range pkg.EvidenceItems {
		if item.HitID != pkg.Hits[0].HitID {
			t.Fatalf("item %s linked to wrong hit %q", item.EvidenceID, item.HitID)
		}
		hitIDs[item.HitID]++
		seqs[item.Seq] = true
		if item.ContentSHA256 == "" {
			t.Fatalf("item %s missing hash", item.EvidenceID)
		}
	}
	if hitIDs[pkg.Hits[0].HitID] != 4 {
		t.Fatalf("expected 4 rows under same hit, got %d", hitIDs[pkg.Hits[0].HitID])
	}
	if len(seqs) != 4 {
		t.Fatalf("expected distinct sequential seqs, got %v", seqs)
	}
	report := evidence.VerifyPackage(pkg)
	if report.OK && report.Chains[0].Verdict != evidence.VerdictVerified {
		t.Fatalf("expected verified multi-evidence chain: %+v", report.Chains[0])
	}
	for _, ir := range report.Chains[0].Items {
		if !ir.OK {
			t.Fatalf("item %s failed verification: %+v", ir.EvidenceID, ir)
		}
	}

	// The joined Chain view exposes all items independently.
	chain := pkg.Chain(pkg.Hits[0].HitID)
	if len(chain.Evidence) != 4 || chain.RuleVersion == nil || chain.Hit == nil {
		t.Fatalf("joined chain view incomplete: %+v", chain)
	}
	if vr := evidence.VerifyChainView(chain); vr.Verdict != evidence.VerdictVerified {
		t.Fatalf("VerifyChainView verdict=%s findings=%+v", vr.Verdict, vr.Findings)
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	pkg, err := newTestCollector().CollectOne(context.Background(), evidence.HitInput{
		ID: "tamper", AlertName: "TamperMe", RuleName: "Rule.Tamper",
		Timestamp: fixedTime(), Trigger: map[string]any{"cmd": "original"},
		Rule: sampleRule(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// 1) Mutate an evidence payload without updating its hash.
	tampered := *pkg.EvidenceItems[0]
	tampered.Payload = []byte(`{"cmd":"tampered"}`)
	pkg.EvidenceItems[0] = &tampered
	report := evidence.VerifyPackage(pkg)
	if report.OK {
		t.Fatal("tampered payload must fail overall OK")
	}
	codes := evidence.SortedFindingCodes(report.Findings)
	if !contains(codes, evidence.FindingContentHashMismatch) {
		t.Fatalf("expected CONTENT_HASH_MISMATCH, got %v", codes)
	}
	if !report.Chains[0].ChainHashOK {
		// The chain anchor binds the recorded digests; payload-only
		// mutation is caught by the independent item hash check while
		// the chain manifest over recorded hashes stays consistent.
		t.Fatal("payload-only tamper should leave the chain anchor self-consistent")
	}
	if report.Invalid != 1 || report.Chains[0].Verdict != evidence.VerdictInvalid {
		t.Fatalf("expected invalid verdict, got report %+v", report.Chains[0])
	}

	// 1b) Corrupt the recorded item digest itself: both item and chain
	// anchors must fail.
	digestTamper, _ := newTestCollector().CollectOne(context.Background(), evidence.HitInput{
		ID: "tamper", AlertName: "TamperMe", RuleName: "Rule.Tamper",
		Timestamp: fixedTime(), Trigger: map[string]any{"cmd": "original"},
		Rule: sampleRule(),
	})
	digestTamper.EvidenceItems[0].ContentSHA256 = strings.Repeat("f", 64)
	report1b := evidence.VerifyPackage(digestTamper)
	codes1b := evidence.SortedFindingCodes(report1b.Findings)
	if !contains(codes1b, evidence.FindingContentHashMismatch) ||
		!contains(codes1b, evidence.FindingChainHashMismatch) {
		t.Fatalf("expected item+chain mismatch, got %v", codes1b)
	}

	// 2) Restore payload but corrupt the stored chain anchor.
	original, _ := newTestCollector().CollectOne(context.Background(), evidence.HitInput{
		ID: "tamper", AlertName: "TamperMe", RuleName: "Rule.Tamper",
		Timestamp: fixedTime(), Trigger: map[string]any{"cmd": "original"},
		Rule: sampleRule(),
	})
	original.Hits[0].ChainSHA256 = strings.Repeat("0", 64)
	report2 := evidence.VerifyPackage(original)
	if report2.OK || report2.Chains[0].ChainHashOK {
		t.Fatal("corrupt chain anchor must be detected")
	}

	// 3) Corrupt the archived rule definition.
	withRule, _ := newTestCollector().CollectOne(context.Background(), evidence.HitInput{
		ID: "tamper-rule", AlertName: "R", RuleName: "Rule.Tamper",
		Timestamp: fixedTime(), Trigger: map[string]any{"a": 1}, Rule: sampleRule(),
	})
	withRule.RuleVersions[0].Definition = "name: changed\n"
	report3 := evidence.VerifyPackage(withRule)
	if !contains(evidence.SortedFindingCodes(report3.Findings), evidence.FindingRuleHashMismatch) {
		t.Fatalf("expected rule hash mismatch, findings=%+v", report3.Findings)
	}
}

func TestBundleRoundTripAndTableStructure(t *testing.T) {
	collector := newTestCollector()
	pkg, err := collector.Collect(context.Background(), []evidence.HitInput{
		{ID: "h1", AlertName: "A", RuleName: "R1", Timestamp: fixedTime(),
			Trigger: map[string]any{"x": 1}, Rule: sampleRule()},
		{ID: "h2", AlertName: "B", RuleName: "R2", Timestamp: fixedTime(),
			Items: []evidence.ItemInput{{Data: map[string]any{"y": 2}}},
			Rule:  &evidence.RuleInput{Name: "R2", Definition: "name: R2\n", Source: "builtin"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "bundle.json")
	if err := evidence.WriteBundleFile(path, pkg); err != nil {
		t.Fatal(err)
	}
	loaded, err := evidence.ReadBundleFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Format != evidence.BundleFormat || len(loaded.Hits) != 2 {
		t.Fatalf("bundle round trip lost data: %+v", loaded)
	}
	report := evidence.VerifyPackage(loaded)
	if report.Invalid != 0 {
		t.Fatalf("loaded bundle should verify: %+v", report.Findings)
	}

	// The three required tables exist with rows and FK integrity.
	hitRows := loaded.HitRows()
	itemRows := loaded.EvidenceRows()
	ruleRows := loaded.RuleVersionRows()
	if len(hitRows) != 2 || len(itemRows) == 0 || len(ruleRows) != 2 {
		t.Fatalf("table sizes wrong: hits=%d items=%d rules=%d",
			len(hitRows), len(itemRows), len(ruleRows))
	}
	ruleIDs := map[string]bool{}
	for _, row := range ruleRows {
		ruleIDs[row["rule_version_id"].(string)] = true
	}
	hitIDs := map[string]bool{}
	for _, row := range hitRows {
		hitIDs[row["hit_id"].(string)] = true
		if !ruleIDs[row["rule_version_id"].(string)] {
			t.Fatalf("hit row references missing rule version %v", row["rule_version_id"])
		}
	}
	for _, row := range itemRows {
		if !hitIDs[row["hit_id"].(string)] {
			t.Fatalf("item row references missing hit %v", row["hit_id"])
		}
		if row["content_sha256"] == "" {
			t.Fatal("item row missing content_sha256 column")
		}
	}

	// CSV export of each table is well-formed.
	for _, table := range []string{evidence.TableHits, evidence.TableEvidenceItems, evidence.TableRuleVersions} {
		rows, err := loaded.TableRows(table)
		if err != nil {
			t.Fatal(err)
		}
		var buf bytes.Buffer
		if err := evidence.WriteCSV(&buf, table, rows); err != nil {
			t.Fatal(err)
		}
		reader := csv.NewReader(&buf)
		records, err := reader.ReadAll()
		if err != nil {
			t.Fatalf("csv for %s: %v", table, err)
		}
		if len(records) != len(rows)+1 {
			t.Fatalf("csv %s expected %d records, got %d", table, len(rows)+1, len(records))
		}
	}

	// Unknown table errors.
	if _, err := loaded.TableRows("nope"); err == nil {
		t.Fatal("expected error for unknown table")
	}
}

func TestAlertJSONLImportAndOfflineReview(t *testing.T) {
	alerts := []map[string]any{
		{
			"client_id": "C.1", "name": "PsExecDetected",
			"timestamp": fixedTime().Format(time.RFC3339Nano),
			"artifact":  "Windows.Detection.ProcessCreation",
			"event_data": map[string]any{
				"CommandLine": "psexesvc.exe", "Hostname": "H1",
			},
		},
		{
			"client_id": "C.2", "name": "WebShell",
			"timestamp":  fixedTime().Add(time.Hour).Format(time.RFC3339Nano),
			"artifact":   "Windows.Detection.WebShell",
			"event_data": map[string]any{"Path": "/inetpub/wwwroot/shell.aspx"},
		},
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	for _, a := range alerts {
		if err := enc.Encode(a); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(t.TempDir(), "alerts.jsonl")
	if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	pkg, err := evidence.LoadReviewFile(path, evidence.CollectOptions{
		Now: func() time.Time { return fixedTime() },
	})
	if err != nil {
		t.Fatalf("LoadReviewFile: %v", err)
	}
	if len(pkg.Hits) != 2 {
		t.Fatalf("expected 2 imported hits, got %d", len(pkg.Hits))
	}
	report := evidence.VerifyPackage(pkg)
	if report.Invalid != 0 {
		t.Fatalf("imported alerts should verify: %+v", report.Findings)
	}
	// Every imported legacy alert gets a trigger_data evidence item.
	if len(pkg.EvidenceItems) != 2 {
		t.Fatalf("expected 2 trigger items, got %d", len(pkg.EvidenceItems))
	}
}

func TestCollectDeterministicAndUniqueIDs(t *testing.T) {
	inputs := []evidence.HitInput{
		{AlertName: "A", RuleName: "R", Timestamp: fixedTime(), Trigger: map[string]any{"k": "v"}, Rule: sampleRule()},
		{AlertName: "A", RuleName: "R", Timestamp: fixedTime(), Trigger: map[string]any{"k": "v"}, Rule: sampleRule()},
	}
	c1 := newTestCollector()
	p1, err := c1.Collect(context.Background(), inputs)
	if err != nil {
		t.Fatal(err)
	}
	c2 := newTestCollector()
	p2, err := c2.Collect(context.Background(), inputs)
	if err != nil {
		t.Fatal(err)
	}
	if p1.Hits[0].HitID != p2.Hits[0].HitID {
		t.Fatal("collection must be deterministic")
	}
	if p1.Hits[0].ChainSHA256 != p2.Hits[0].ChainSHA256 {
		t.Fatal("chain hash must be deterministic")
	}
	if p1.Hits[0].HitID == p1.Hits[1].HitID {
		t.Fatal("colliding identity inputs must get distinct hit ids")
	}
}

// TestCollectPerformance_10k enforces the hard performance gate:
// collecting evidence chains for 10,000 hits must take at most 1 second.
func TestCollectPerformance_10k(t *testing.T) {
	const n = 10000
	inputs := make([]evidence.HitInput, n)
	rules := make(map[string]*evidence.RuleVersion, 64)
	for i := 0; i < 64; i++ {
		name := fmt.Sprintf("Rule.Perf.%02d", i)
		definition := fmt.Sprintf("name: %s\nquery: SELECT * FROM x WHERE id=%d\n", name, i)
		rules[name] = &evidence.RuleVersion{
			RuleVersionID: fmt.Sprintf("rule:%s@%016x", name, i),
			RuleName:      name, Version: "1.0", Exists: true,
			ContentSHA256: func() string {
				sum := sha256.Sum256([]byte(definition))
				return hex.EncodeToString(sum[:])
			}(),
			Definition: definition,
			Source:     "builtin",
		}
	}
	resolver := &evidence.MapRuleResolver{Rules: rules}
	collector := evidence.NewCollector(evidence.CollectOptions{
		Now:      func() time.Time { return fixedTime() },
		Resolver: resolver,
	})
	for i := range inputs {
		ruleName := fmt.Sprintf("Rule.Perf.%02d", i%64)
		inputs[i] = evidence.HitInput{
			ID:        fmt.Sprintf("perf-hit-%06d", i),
			AlertName: fmt.Sprintf("PerfAlert-%06d", i),
			RuleName:  ruleName,
			ClientID:  fmt.Sprintf("C.%d", i%500),
			Artifact:  ruleName,
			Timestamp: fixedTime().Add(time.Duration(i%1000) * time.Millisecond),
			Path: []evidence.DecisionStep{
				{Seq: 1, Stage: "match", Expression: "id = " + fmt.Sprint(i), Result: "true"},
			},
			Trigger: map[string]any{
				"pid":         float64(i % 100000),
				"commandline": fmt.Sprintf("process-%d.exe --arg value-%d", i, i%256),
				"host":        fmt.Sprintf("host-%d", i%200),
			},
			Items: []evidence.ItemInput{
				{Kind: evidence.KindCustom, Source: " enrichment", Data: map[string]any{"idx": i, "ok": true}},
			},
		}
	}

	start := time.Now()
	pkg, err := collector.Collect(context.Background(), inputs)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkg.Hits) != n || len(pkg.EvidenceItems) != n*3 {
		t.Fatalf("unexpected table sizes: hits=%d items=%d", len(pkg.Hits), len(pkg.EvidenceItems))
	}
	if elapsed > time.Second {
		t.Fatalf("evidence collection for %d hits took %v, exceeds 1s gate", n, elapsed)
	}
	t.Logf("Collect %d hits (%d evidence items) in %v (gate 1s)",
		n, len(pkg.EvidenceItems), elapsed)

	// The collected bulk package must also verify end-to-end.
	report := evidence.VerifyPackage(pkg)
	if report.Invalid != 0 {
		t.Fatalf("bulk package has %d invalid chains", report.Invalid)
	}
}

// BenchmarkCollect10k measures the same hot path without the threshold
// assertion for profiling.
func BenchmarkCollect10k(b *testing.B) {
	const n = 10000
	inputs := make([]evidence.HitInput, n)
	rule := sampleRule()
	for i := range inputs {
		inputs[i] = evidence.HitInput{
			ID:        fmt.Sprintf("bench-hit-%06d", i),
			AlertName: "Bench",
			RuleName:  rule.Name,
			Timestamp: fixedTime(),
			Trigger:   map[string]any{"pid": i, "cmd": fmt.Sprintf("cmd-%d", i)},
			Path:      samplePath(),
			Rule:      rule,
		}
	}
	collector := newTestCollector()
	b.ResetTimer()
	for iteration := 0; iteration < b.N; iteration++ {
		pkg, err := collector.Collect(context.Background(), inputs)
		if err != nil || len(pkg.Hits) != n {
			b.Fatalf("collect failed: %v", err)
		}
	}
}

func contains(list []string, want string) bool {
	for _, v := range list {
		if v == want {
			return true
		}
	}
	return false
}
