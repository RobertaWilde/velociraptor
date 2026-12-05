package evidence

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// WriteBundle serialises the package as compact JSON followed by a newline.
// Compact encoding keeps json.RawMessage payload bytes stable across
// write/read cycles so hashes remain reproducible.
func WriteBundle(w io.Writer, pkg *Package) error {
	if pkg == nil {
		return fmt.Errorf("evidence: cannot write nil package")
	}
	if pkg.Format == "" {
		pkg.Format = BundleFormat
	}
	if pkg.SchemaVersion == "" {
		pkg.SchemaVersion = BundleSchemaVersion
	}
	encoded, err := json.Marshal(pkg)
	if err != nil {
		return fmt.Errorf("evidence: marshal bundle: %w", err)
	}
	if _, err := w.Write(encoded); err != nil {
		return err
	}
	_, err = w.Write([]byte("\n"))
	return err
}

// WriteBundleFile writes a bundle to path with mode 0644.
func WriteBundleFile(path string, pkg *Package) error {
	if dir := filepath.Dir(path); dir != "." && dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	fd, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer fd.Close()
	if err := WriteBundle(fd, pkg); err != nil {
		return err
	}
	return fd.Close()
}

// ReadBundle decodes a bundle from r.
func ReadBundle(r io.Reader) (*Package, error) {
	raw, err := readAllBytes(r)
	if err != nil {
		return nil, err
	}
	return ReadBundleBytes(raw)
}

// ReadBundleBytes decodes a bundle from JSON bytes and validates the
// format marker.
func ReadBundleBytes(raw []byte) (*Package, error) {
	pkg := &Package{}
	if err := json.Unmarshal(raw, pkg); err != nil {
		return nil, fmt.Errorf("evidence: parse bundle: %w", err)
	}
	if pkg.Format != BundleFormat {
		return nil, fmt.Errorf("evidence: unrecognised bundle format %q", pkg.Format)
	}
	return pkg, nil
}

// ReadBundleFile reads a bundle from path.
func ReadBundleFile(path string) (*Package, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ReadBundleBytes(raw)
}

// TableRow is a generic snake_case row used by VQL/CSV exporters.
type TableRow map[string]any

// HitRows returns the hit table as generic rows with stable columns.
func (p *Package) HitRows() []TableRow {
	rows := make([]TableRow, 0, len(p.Hits))
	for _, hit := range p.Hits {
		if hit == nil {
			continue
		}
		rows = append(rows, TableRow{
			"hit_id":          hit.HitID,
			"alert_name":      hit.AlertName,
			"rule_name":       hit.RuleName,
			"client_id":       hit.ClientID,
			"artifact":        hit.Artifact,
			"flow_id":         hit.FlowID,
			"timestamp":       hit.Timestamp.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"),
			"rule_version_id": hit.RuleVersionID,
			"evidence_count":  hit.EvidenceCount,
			"chain_sha256":    hit.ChainSHA256,
			"status":          hit.Status,
			"annotations":     strings.Join(hit.Annotations, ","),
			"decision_path":   string(MustCanonicalJSON(hit.DecisionPath)),
		})
	}
	return rows
}

// EvidenceRows returns the evidence-item table.
func (p *Package) EvidenceRows() []TableRow {
	rows := make([]TableRow, 0, len(p.EvidenceItems))
	for _, item := range p.EvidenceItems {
		if item == nil {
			continue
		}
		row := TableRow{
			"evidence_id":    item.EvidenceID,
			"hit_id":         item.HitID,
			"seq":            item.Seq,
			"kind":           item.Kind,
			"source":         item.Source,
			"title":          item.Title,
			"format":         item.Format,
			"payload":        string(item.Payload),
			"content_sha256": item.ContentSHA256,
			"annotations":    strings.Join(item.Annotations, ","),
			"truncated":      item.Truncation != nil && item.Truncation.Truncated,
		}
		if item.Truncation != nil {
			row["original_bytes"] = item.Truncation.OriginalBytes
			row["full_sha256"] = item.Truncation.FullSHA256
			row["truncation_marker"] = item.Truncation.Marker
		}
		rows = append(rows, row)
	}
	return rows
}

// RuleVersionRows returns the rule-version table.
func (p *Package) RuleVersionRows() []TableRow {
	rows := make([]TableRow, 0, len(p.RuleVersions))
	for _, rule := range p.RuleVersions {
		if rule == nil {
			continue
		}
		rows = append(rows, TableRow{
			"rule_version_id":           rule.RuleVersionID,
			"rule_name":                 rule.RuleName,
			"version":                   rule.Version,
			"content_sha256":            rule.ContentSHA256,
			"definition":                rule.Definition,
			"definition_truncated":      rule.DefinitionTruncated,
			"definition_original_bytes": rule.DefinitionOriginal,
			"source":                    rule.Source,
			"exists":                    rule.Exists,
			"deleted":                   rule.Deleted,
			"resolve_error":             rule.ResolveError,
			"archived_at":               rule.ArchivedAt.UTC().Format("2006-01-02T15:04:05.999999999Z07:00"),
		})
	}
	return rows
}

// TableRows returns the rows for the named table. Unknown names error.
func (p *Package) TableRows(table string) ([]TableRow, error) {
	switch table {
	case TableHits:
		return p.HitRows(), nil
	case TableEvidenceItems:
		return p.EvidenceRows(), nil
	case TableRuleVersions:
		return p.RuleVersionRows(), nil
	default:
		return nil, fmt.Errorf("evidence: unknown table %q (want %s, %s or %s)",
			table, TableHits, TableEvidenceItems, TableRuleVersions)
	}
}

// TableColumns returns a stable column order for the named table.
func TableColumns(table string) []string {
	switch table {
	case TableHits:
		return []string{"hit_id", "alert_name", "rule_name", "client_id", "artifact",
			"flow_id", "timestamp", "rule_version_id", "evidence_count",
			"chain_sha256", "status", "annotations", "decision_path"}
	case TableEvidenceItems:
		return []string{"evidence_id", "hit_id", "seq", "kind", "source", "title",
			"format", "payload", "content_sha256", "annotations", "truncated",
			"original_bytes", "full_sha256", "truncation_marker"}
	case TableRuleVersions:
		return []string{"rule_version_id", "rule_name", "version", "content_sha256",
			"definition", "definition_truncated", "definition_original_bytes",
			"source", "exists", "deleted", "resolve_error", "archived_at"}
	default:
		return nil
	}
}

// WriteCSV writes the named table as CSV to w.
func WriteCSV(w io.Writer, table string, rows []TableRow) error {
	columns := TableColumns(table)
	if columns == nil {
		return fmt.Errorf("evidence: unknown table %q", table)
	}
	cw := csv.NewWriter(w)
	if err := cw.Write(columns); err != nil {
		return err
	}
	for _, row := range rows {
		record := make([]string, len(columns))
		for i, col := range columns {
			value, ok := row[col]
			if !ok || value == nil {
				record[i] = ""
				continue
			}
			switch t := value.(type) {
			case string:
				record[i] = t
			case bool:
				if t {
					record[i] = "true"
				} else {
					record[i] = "false"
				}
			default:
				b, err := json.Marshal(t)
				if err != nil {
					record[i] = fmt.Sprint(t)
				} else {
					record[i] = string(b)
				}
			}
		}
		if err := cw.Write(record); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// SortedFindingCodes returns finding codes sorted for deterministic output.
func SortedFindingCodes(findings []Finding) []string {
	seen := map[string]struct{}{}
	out := []string{}
	for _, f := range findings {
		if _, ok := seen[f.Code]; ok {
			continue
		}
		seen[f.Code] = struct{}{}
		out = append(out, f.Code)
	}
	sort.Strings(out)
	return out
}
