package evidence

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// AlertRecord is the neutral projection of a Velociraptor
// services.AlertMessage JSON document (the Server.Internal.Alerts queue
// schema). It allows offline review of exported alert streams without a
// running Velociraptor server.
type AlertRecord struct {
	ClientID     string          `json:"client_id"`
	AlertName    string          `json:"name"`
	Timestamp    time.Time       `json:"timestamp"`
	EventData    json.RawMessage `json:"event_data"`
	Artifact     string          `json:"artifact"`
	ArtifactType string          `json:"artifact_type"`
	FlowID       string          `json:"flow_id"`

	// Evidence is an optional self-contained chain embedded by newer
	// alert producers.
	Evidence *Chain `json:"evidence,omitempty"`
}

// LoadReviewFile detects whether path contains an evidence bundle or an
// exported alert stream (JSON array or JSONL) and returns a verifiable
// Package either way.
func LoadReviewFile(path string, opts ...CollectOptions) (*Package, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if pkg, err := ReadBundleBytes(raw); err == nil {
		return pkg, nil
	}
	return PackageFromAlertBytes(raw, opts...)
}

// PackageFromAlertBytes builds a package from an alert export. Accepts a
// JSON array of AlertRecord objects, a single AlertRecord object, or
// JSONL (one alert per line).
func PackageFromAlertBytes(raw []byte, opts ...CollectOptions) (*Package, error) {
	records, err := parseAlertRecords(raw)
	if err != nil {
		return nil, err
	}
	return PackageFromAlertRecords(records, opts...)
}

func parseAlertRecords(raw []byte) ([]AlertRecord, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("evidence: empty alert input")
	}

	// JSON array.
	if trimmed[0] == '[' {
		var records []AlertRecord
		if err := json.Unmarshal(trimmed, &records); err != nil {
			return nil, fmt.Errorf("evidence: parse alert array: %w", err)
		}
		return records, nil
	}

	// Single object.
	if trimmed[0] == '{' {
		var record AlertRecord
		if err := json.Unmarshal(trimmed, &record); err == nil && (record.AlertName != "" || len(record.EventData) > 0 || record.Evidence != nil) {
			return []AlertRecord{record}, nil
		}
	}

	// JSONL: one JSON object per line.
	var records []AlertRecord
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var record AlertRecord
		if err := json.Unmarshal(line, &record); err != nil {
			// Skip non-alert lines (e.g. log envelope rows) but keep
			// going so mixed exports still yield the alerts they contain.
			continue
		}
		if record.AlertName == "" && len(record.EventData) == 0 && record.Evidence == nil {
			continue
		}
		records = append(records, record)
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, fmt.Errorf("evidence: no alert records found in input")
	}
	return records, nil
}

// PackageFromAlertRecords converts alert records into the three-table
// package. Records that already embed a verified chain contribute their
// tables directly; legacy alerts are collected with event_data as the
// trigger data and the producing artifact as the rule name.
func PackageFromAlertRecords(records []AlertRecord, opts ...CollectOptions) (*Package, error) {
	var options CollectOptions
	if len(opts) > 0 {
		options = opts[0]
	}
	collector := NewCollector(options)

	// First pass: reuse embedded chains when present so their hashes are
	// preserved exactly.
	pkg := &Package{
		Format:        BundleFormat,
		SchemaVersion: BundleSchemaVersion,
		CreatedAt:     collector.opts.Now(),
		Collector:     "alert-import",
		Hits:          []*Hit{},
		EvidenceItems: []*EvidenceItem{},
		RuleVersions:  []*RuleVersion{},
	}
	ruleIndex := map[string]*RuleVersion{}

	var inputs []HitInput
	for _, record := range records {
		if record.Evidence != nil && record.Evidence.Hit != nil {
			chain := record.Evidence
			hit := chain.Hit
			// Re-anchor identity from the alert envelope when missing.
			if hit.AlertName == "" {
				hit.AlertName = record.AlertName
			}
			if hit.ClientID == "" {
				hit.ClientID = record.ClientID
			}
			if hit.Artifact == "" {
				hit.Artifact = record.Artifact
			}
			if hit.FlowID == "" {
				hit.FlowID = record.FlowID
			}
			if hit.Timestamp.IsZero() {
				hit.Timestamp = record.Timestamp
			}
			pkg.Hits = append(pkg.Hits, hit)
			for _, item := range chain.Evidence {
				if item != nil {
					pkg.EvidenceItems = append(pkg.EvidenceItems, item)
				}
			}
			if chain.RuleVersion != nil {
				if _, seen := ruleIndex[chain.RuleVersion.RuleVersionID]; !seen {
					ruleIndex[chain.RuleVersion.RuleVersionID] = chain.RuleVersion
					pkg.RuleVersions = append(pkg.RuleVersions, chain.RuleVersion)
				}
			} else {
				rule := tombstoneRule(firstNonEmpty(record.Artifact, record.AlertName),
					"embedded chain has no rule version", false)
				hit.RuleVersionID = rule.RuleVersionID
				if _, seen := ruleIndex[rule.RuleVersionID]; !seen {
					ruleIndex[rule.RuleVersionID] = rule
					pkg.RuleVersions = append(pkg.RuleVersions, rule)
				}
			}
			continue
		}

		ruleName := firstNonEmpty(record.Artifact, record.AlertName)
		input := HitInput{
			AlertName:      record.AlertName,
			RuleName:       ruleName,
			ClientID:       record.ClientID,
			Artifact:       record.Artifact,
			FlowID:         record.FlowID,
			Timestamp:      record.Timestamp,
			TriggerRawJSON: record.EventData,
			Rule: &RuleInput{
				Name:   ruleName,
				Source: "alert_envelope",
			},
		}
		if len(record.EventData) == 0 {
			input.Trigger = nil
		}
		inputs = append(inputs, input)
	}

	if len(inputs) > 0 {
		collected, err := collector.Collect(context.Background(), inputs)
		if err != nil {
			return nil, err
		}
		pkg.Hits = append(pkg.Hits, collected.Hits...)
		pkg.EvidenceItems = append(pkg.EvidenceItems, collected.EvidenceItems...)
		for _, rule := range collected.RuleVersions {
			if _, seen := ruleIndex[rule.RuleVersionID]; !seen {
				ruleIndex[rule.RuleVersionID] = rule
				pkg.RuleVersions = append(pkg.RuleVersions, rule)
			}
		}
	}

	pkg.Stats = PackageStats{
		HitCount:          len(pkg.Hits),
		EvidenceItemCount: len(pkg.EvidenceItems),
		RuleVersionCount:  len(pkg.RuleVersions),
	}
	for _, item := range pkg.EvidenceItems {
		if item.Truncation != nil && item.Truncation.Truncated {
			pkg.Stats.TruncatedCount++
		}
	}
	for _, hit := range pkg.Hits {
		if hit.Status == StatusMissingEvidence {
			pkg.Stats.MissingCount++
		}
	}
	for _, rule := range pkg.RuleVersions {
		if rule.Deleted {
			pkg.Stats.DeletedRuleCount++
		}
	}
	return pkg, nil
}

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return "unknown-rule"
}
