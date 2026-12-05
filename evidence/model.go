// Package evidence implements tamper-evident evidence chains for rule
// hits (alerts).
//
// The review workflow is built on three relational tables that are
// always materialised together:
//
//   - Hit (命中): one row per alert/rule hit.
//   - EvidenceItem (证据条目): one row per piece of evidence, linked to
//     a hit by HitID. A single hit may have many items.
//   - RuleVersion (规则版本): one row per rule version, linked from a
//     hit by RuleVersionID. Tombstone rows are kept when a rule version
//     has been deleted or can no longer be resolved.
//
// Every evidence item carries a content hash computed over its canonical
// stored bytes, and every hit carries a chain hash that binds the hit
// identity, its decision path, the rule version fingerprint and all
// item hashes. Verification recomputes all hashes from the bundle alone,
// so evidence can be reviewed offline without re-running the rule.
package evidence

import (
	"encoding/json"
	"time"
)

const (
	// BundleFormat identifies the on-disk/offline review container.
	BundleFormat = "velociraptor-evidence-bundle"

	// BundleSchemaVersion is the current bundle schema version.
	BundleSchemaVersion = "1"

	// ChainManifestFormat versions the chain hash manifest.
	ChainManifestFormat = "vr-evidence-chain/v1"
)

// Table names used by the row export and the VQL table plugin.
const (
	TableHits          = "hits"
	TableEvidenceItems = "evidence_items"
	TableRuleVersions  = "rule_versions"
)

// Evidence item kinds.
const (
	KindTriggerData  = "trigger_data"
	KindDecisionPath = "decision_path"
	KindRuleSnapshot = "rule_snapshot"
	KindManual       = "manual"
	KindCustom       = "custom"
)

// Collection / review statuses.
const (
	StatusComplete        = "complete"         // Chain is fully populated.
	StatusMissingEvidence = "missing_evidence" // Hit has no evidence items.
	StatusPartial         = "partial"          // Some evidence is truncated or a rule snapshot is incomplete.
	StatusRuleMissing     = "rule_version_missing"
	StatusInvalid         = "invalid" // Integrity verification failed.
)

// Annotation codes attached to rows and chains.
const (
	AnnotationEvidenceEmpty     = "evidence_empty"
	AnnotationItemEmpty         = "evidence_item_empty"
	AnnotationEvidenceTruncated = "evidence_truncated"
	AnnotationRuleTruncated     = "rule_definition_truncated"
	AnnotationRuleDeleted       = "rule_version_deleted"
	AnnotationRuleUnresolved    = "rule_version_unresolved"
	AnnotationTamperDetected    = "tamper_detected"
)

// Finding codes produced by the offline verifier.
const (
	FindingEvidenceEmpty       = "EVIDENCE_EMPTY"
	FindingItemEmpty           = "EVIDENCE_ITEM_EMPTY"
	FindingEvidenceTruncated   = "EVIDENCE_TRUNCATED"
	FindingRuleVersionDeleted  = "RULE_VERSION_DELETED"
	FindingRuleVersionMissing  = "RULE_VERSION_MISSING"
	FindingRuleDefinitionTrunc = "RULE_DEFINITION_TRUNCATED"
	FindingContentHashMismatch = "CONTENT_HASH_MISMATCH"
	FindingRuleHashMismatch    = "RULE_HASH_MISMATCH"
	FindingChainHashMismatch   = "CHAIN_HASH_MISMATCH"
	FindingOrphanEvidence      = "ORPHAN_EVIDENCE_ITEM"
	FindingMissingRuleRow      = "MISSING_RULE_VERSION_ROW"
)

// Severity levels for findings.
const (
	SeverityError   = "error"   // Integrity failure: the chain cannot be trusted.
	SeverityWarning = "warning" // Gap or annotation: reviewable but incomplete.
	SeverityInfo    = "info"
)

// Review verdicts.
const (
	VerdictVerified          = "verified"            // All hashes match and no gaps.
	VerdictVerifiedWithNotes = "verified_with_notes" // Hashes match but warnings exist.
	VerdictIncomplete        = "incomplete"          // Expected evidence/rule data is missing.
	VerdictInvalid           = "invalid"             // Hash/chain integrity check failed.
)

// Default limits. The payload limit keeps a single oversized evidence
// blob from dominating a bundle; oversized content is retained as a
// rune-safe prefix with a truncation record and full-content hash.
const (
	DefaultMaxPayloadBytes    int64 = 64 * 1024
	DefaultMaxDefinitionBytes int64 = 256 * 1024
)

// Truncation describes evidence that was cut to fit the collection
// limits. The hash of the complete original content is preserved so the
// truncation is explicit and the missing tail can be compared later.
type Truncation struct {
	Truncated     bool   `json:"truncated"`
	LimitBytes    int64  `json:"limit_bytes,omitempty"`
	OriginalBytes int64  `json:"original_bytes,omitempty"`
	StoredBytes   int64  `json:"stored_bytes,omitempty"`
	FullSHA256    string `json:"full_sha256,omitempty"`
	Marker        string `json:"marker,omitempty"`
}

// RuleVersion is a row in the rule-version table. A row always exists
// for every hit, including tombstones for rules that were deleted or
// could not be resolved.
type RuleVersion struct {
	// RuleVersionID is the primary key, stable across collections.
	RuleVersionID string `json:"rule_version_id"`

	// RuleName is the detection rule / artifact name.
	RuleName string `json:"rule_name"`

	// Version is an optional human/rule declared version.
	Version string `json:"version,omitempty"`

	// ContentSHA256 fingerprints the rule definition (raw YAML/query
	// bytes when archived).
	ContentSHA256 string `json:"content_sha256,omitempty"`

	// Definition is the archived rule snapshot. It may be truncated.
	Definition string `json:"definition,omitempty"`

	DefinitionTruncated bool  `json:"definition_truncated,omitempty"`
	DefinitionOriginal  int64 `json:"definition_original_bytes,omitempty"`

	// Source describes where the version came from: built_in, custom,
	// repository, alert_declared, unknown.
	Source string `json:"source,omitempty"`

	// Exists is false for tombstone rows (deleted or unresolved).
	Exists bool `json:"exists"`

	// Deleted marks a rule version that was known and has since been
	// removed from the repository.
	Deleted bool `json:"deleted,omitempty"`

	// ResolveError records why resolution failed.
	ResolveError string `json:"resolve_error,omitempty"`

	ArchivedAt time.Time `json:"archived_at,omitempty"`
}

// EvidenceItem is a row in the evidence-item table.
type EvidenceItem struct {
	EvidenceID string `json:"evidence_id"`
	HitID      string `json:"hit_id"`
	Seq        int    `json:"seq"`

	// Kind classifies the item: trigger_data, decision_path,
	// rule_snapshot, manual, custom.
	Kind string `json:"kind"`

	// Source is the field path, query stage or plugin that produced it.
	Source string `json:"source,omitempty"`
	Title  string `json:"title,omitempty"`
	Note   string `json:"note,omitempty"`

	// Format describes Payload. Currently "json" (canonical JSON value).
	Format string `json:"format"`

	// Payload is the canonical JSON encoding of the evidence content.
	// For truncated content it is the truncation envelope JSON.
	Payload json.RawMessage `json:"payload,omitempty"`

	// ContentSHA256 is sha256 of the canonicalised Payload bytes. It is
	// recomputed by the offline verifier and never trusted.
	ContentSHA256 string `json:"content_sha256"`

	Truncation *Truncation `json:"truncation,omitempty"`

	Annotations []string `json:"annotations,omitempty"`
}

// DecisionStep is one node of the rule decision path (the sequence of
// conditions/stages that led to the hit).
type DecisionStep struct {
	Seq         int            `json:"seq,omitempty"`
	Stage       string         `json:"stage"`
	Description string         `json:"description,omitempty"`
	Expression  string         `json:"expression,omitempty"`
	Result      string         `json:"result,omitempty"`
	Detail      map[string]any `json:"detail,omitempty"`
}

// Hit is a row in the hit table.
type Hit struct {
	HitID string `json:"hit_id"`

	// AlertName is the alert/rule display name (AlertMessage.Name).
	AlertName string `json:"alert_name"`

	// RuleName identifies the detection rule (usually the artifact that
	// emitted the alert).
	RuleName string `json:"rule_name,omitempty"`

	ClientID string `json:"client_id,omitempty"`
	Artifact string `json:"artifact,omitempty"`
	FlowID   string `json:"flow_id,omitempty"`

	Timestamp time.Time `json:"timestamp"`

	// DecisionPath is the collected judgement path.
	DecisionPath []DecisionStep `json:"decision_path,omitempty"`

	// RuleVersionID is the foreign key to RuleVersion.
	RuleVersionID string `json:"rule_version_id"`

	EvidenceCount int `json:"evidence_count"`

	// ChainSHA256 binds this hit to its rule version and all items.
	ChainSHA256 string `json:"chain_sha256"`

	// Status and Annotations are collection-time markers; the offline
	// verifier recomputes an independent verdict.
	Status      string   `json:"status"`
	Annotations []string `json:"annotations,omitempty"`
}

// Chain is the joined view of one hit with its rule version and all
// evidence items. It is self-contained and can be embedded in an alert
// message or exported on its own.
type Chain struct {
	Hit         *Hit            `json:"hit"`
	RuleVersion *RuleVersion    `json:"rule_version,omitempty"`
	Evidence    []*EvidenceItem `json:"evidence_items"`
}

// Package is the serialisable bundle containing the three tables.
type Package struct {
	Format        string          `json:"format"`
	SchemaVersion string          `json:"schema_version"`
	CreatedAt     time.Time       `json:"created_at"`
	Collector     string          `json:"collector,omitempty"`
	Stats         PackageStats    `json:"stats"`
	Hits          []*Hit          `json:"hits"`
	EvidenceItems []*EvidenceItem `json:"evidence_items"`
	RuleVersions  []*RuleVersion  `json:"rule_versions"`
}

// PackageStats summarises the tables.
type PackageStats struct {
	HitCount          int `json:"hit_count"`
	EvidenceItemCount int `json:"evidence_item_count"`
	RuleVersionCount  int `json:"rule_version_count"`
	TruncatedCount    int `json:"truncated_count"`
	MissingCount      int `json:"missing_evidence_count"`
	DeletedRuleCount  int `json:"deleted_rule_count"`
}

// Finding is a single review observation.
type Finding struct {
	Code          string `json:"code"`
	Severity      string `json:"severity"`
	HitID         string `json:"hit_id,omitempty"`
	EvidenceID    string `json:"evidence_id,omitempty"`
	RuleVersionID string `json:"rule_version_id,omitempty"`
	Message       string `json:"message"`
}

// ItemReview is the per-evidence verification result.
type ItemReview struct {
	EvidenceID   string   `json:"evidence_id"`
	OK           bool     `json:"ok"`
	Truncated    bool     `json:"truncated"`
	Annotations  []string `json:"annotations,omitempty"`
	ExpectedHash string   `json:"expected_hash,omitempty"`
	ComputedHash string   `json:"computed_hash,omitempty"`
}

// RuleReview is the per-rule-version verification result.
type RuleReview struct {
	RuleVersionID string   `json:"rule_version_id"`
	Exists        bool     `json:"exists"`
	OK            bool     `json:"ok"`
	Annotations   []string `json:"annotations,omitempty"`
}

// ChainReview is the independent offline review of one chain.
type ChainReview struct {
	HitID       string       `json:"hit_id"`
	Verdict     string       `json:"verdict"`
	ChainHashOK bool         `json:"chain_hash_ok"`
	Items       []ItemReview `json:"items"`
	Rule        *RuleReview  `json:"rule,omitempty"`
	Findings    []Finding    `json:"findings"`
}

// Report is the full offline review report for a package.
type Report struct {
	Format     string         `json:"format"`
	VerifiedAt time.Time      `json:"verified_at"`
	TotalHits  int            `json:"total_hits"`
	Verified   int            `json:"verified"`
	WithNotes  int            `json:"verified_with_notes"`
	Incomplete int            `json:"incomplete"`
	Invalid    int            `json:"invalid"`
	Findings   []Finding      `json:"findings"`
	Chains     []*ChainReview `json:"chains"`
	// OK is true when no integrity (error) findings were found.
	OK bool `json:"ok"`
}
