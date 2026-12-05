package evidence

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ErrRuleVersionDeleted is returned by resolvers when the referenced
// rule version has been removed from the repository.
var ErrRuleVersionDeleted = errors.New("evidence: rule version deleted")

// RuleResolver enriches a hit with the authoritative rule version.
// Implementations must be safe for the collector's usage; the collector
// calls it at most once per input hit unless inputs already carry a
// Rule row.
type RuleResolver interface {
	ResolveRuleVersion(ctx context.Context, ruleName string) (*RuleVersion, error)
}

// RuleResolverFunc adapts a function to RuleResolver.
type RuleResolverFunc func(ctx context.Context, ruleName string) (*RuleVersion, error)

func (f RuleResolverFunc) ResolveRuleVersion(ctx context.Context, ruleName string) (*RuleVersion, error) {
	return f(ctx, ruleName)
}

// MapRuleResolver resolves rule versions from an in-memory map. A nil
// entry or missing name yields ErrRuleVersionDeleted-like behaviour via
// the Deleted flag on the returned row.
type MapRuleResolver struct {
	Rules map[string]*RuleVersion
}

func (r *MapRuleResolver) ResolveRuleVersion(_ context.Context, ruleName string) (*RuleVersion, error) {
	if r == nil || r.Rules == nil {
		return nil, fmt.Errorf("%w: %s", ErrRuleVersionDeleted, ruleName)
	}
	rule, ok := r.Rules[ruleName]
	if !ok || rule == nil {
		return nil, fmt.Errorf("%w: %s", ErrRuleVersionDeleted, ruleName)
	}
	return rule, nil
}

// ItemInput is one caller-supplied evidence entry.
type ItemInput struct {
	Kind   string `json:"kind,omitempty"`
	Source string `json:"source,omitempty"`
	Title  string `json:"title,omitempty"`
	Note   string `json:"note,omitempty"`

	// Data is arbitrary JSON-compatible content canonicalised by the
	// collector. Ignored when RawJSON is set.
	Data any `json:"data,omitempty"`

	// RawJSON is pre-encoded JSON content (e.g. produced by the
	// Velociraptor JSON marshaler for VQL values). It is canonicalised
	// for hashing.
	RawJSON json.RawMessage `json:"raw_json,omitempty"`

	// MaxBytes overrides the collector payload limit for this item.
	MaxBytes int64 `json:"max_bytes,omitempty"`
}

// RuleInput is the caller-supplied rule version information.
type RuleInput struct {
	RuleVersionID string `json:"rule_version_id,omitempty"`
	Name          string `json:"name"`
	Version       string `json:"version,omitempty"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
	Definition    string `json:"definition,omitempty"`
	Source        string `json:"source,omitempty"`

	// Exists overrides the derived existence flag.
	Exists       *bool  `json:"exists,omitempty"`
	Deleted      bool   `json:"deleted,omitempty"`
	ResolveError string `json:"resolve_error,omitempty"`
}

// HitInput is the neutral description of one rule hit to collect.
type HitInput struct {
	// ID optionally pins the HitID. When empty a stable hash-derived id
	// is generated.
	ID string `json:"id,omitempty"`

	AlertName string `json:"alert_name"`
	RuleName  string `json:"rule_name,omitempty"`

	ClientID  string    `json:"client_id,omitempty"`
	Artifact  string    `json:"artifact,omitempty"`
	FlowID    string    `json:"flow_id,omitempty"`
	Timestamp time.Time `json:"timestamp,omitempty"`

	// Path is the decision path (judgement route) for the hit.
	Path []DecisionStep `json:"path,omitempty"`

	// Trigger is the triggering data row. It becomes a trigger_data
	// evidence item. Ignored when TriggerRawJSON is set and neither is
	// present.
	Trigger any `json:"trigger,omitempty"`

	// TriggerRawJSON is pre-encoded triggering row JSON.
	TriggerRawJSON json.RawMessage `json:"trigger_raw_json,omitempty"`

	// Items are additional evidence entries. The collector always
	// appends the trigger and path items first.
	Items []ItemInput `json:"items,omitempty"`

	// Rule optionally carries the rule version. When nil and a
	// RuleResolver is configured it is resolved; otherwise a tombstone
	// row is created so the three-table foreign key stays intact.
	Rule *RuleInput `json:"rule,omitempty"`
}

// CollectOptions controls bulk collection.
type CollectOptions struct {
	// MaxPayloadBytes caps a single evidence payload. Values <= 0 use
	// DefaultMaxPayloadBytes.
	MaxPayloadBytes int64

	// MaxDefinitionBytes caps an archived rule definition snapshot.
	// Values <= 0 use DefaultMaxDefinitionBytes.
	MaxDefinitionBytes int64

	// Resolver optionally resolves missing rule versions.
	Resolver RuleResolver

	// Now is injectable for deterministic timestamps.
	Now func() time.Time

	// CollectorName labels the collector in the bundle metadata.
	CollectorName string
}

// Collector builds evidence packages from hit inputs. The hot path is
// pure in-memory work: no I/O and no network unless a Resolver is
// supplied.
type Collector struct {
	opts CollectOptions
}

// NewCollector creates a Collector with the given options (defaults are
// applied for zero limits).
func NewCollector(opts CollectOptions) *Collector {
	if opts.MaxPayloadBytes <= 0 {
		opts.MaxPayloadBytes = DefaultMaxPayloadBytes
	}
	if opts.MaxDefinitionBytes <= 0 {
		opts.MaxDefinitionBytes = DefaultMaxDefinitionBytes
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Now().UTC() }
	}
	return &Collector{opts: opts}
}

// Collect builds a Package containing the three tables for all inputs.
// It is optimised for high-throughput batch collection (10k hits in well
// under a second on commodity hardware).
func (c *Collector) Collect(ctx context.Context, inputs []HitInput) (*Package, error) {
	pkg := &Package{
		Format:        BundleFormat,
		SchemaVersion: BundleSchemaVersion,
		CreatedAt:     c.opts.Now(),
		Collector:     c.opts.CollectorName,
		Hits:          make([]*Hit, 0, len(inputs)),
		EvidenceItems: make([]*EvidenceItem, 0, len(inputs)*2),
		RuleVersions:  make([]*RuleVersion, 0, 8),
	}

	ruleIndex := make(map[string]*RuleVersion, 16)
	hitIDs := make(map[string]int, len(inputs))

	for i := range inputs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		input := inputs[i]
		if input.AlertName == "" && input.RuleName == "" {
			return nil, fmt.Errorf("evidence: hit input %d has no alert/rule name", i)
		}
		if input.RuleName == "" {
			input.RuleName = input.AlertName
		}
		if input.Timestamp.IsZero() {
			input.Timestamp = c.opts.Now()
		} else {
			input.Timestamp = input.Timestamp.UTC()
		}

		rule, err := c.resolveRule(ctx, input, ruleIndex)
		if err != nil {
			// Resolution errors are recorded on the tombstone row rather
			// than aborting the batch: one bad rule must not lose the
			// remaining hits. A deleted rule is a distinct tombstone with
			// the Deleted flag set so review reports RULE_VERSION_DELETED.
			rule = tombstoneRule(input.RuleName, err.Error(), errors.Is(err, ErrRuleVersionDeleted))
			rule.ArchivedAt = c.opts.Now()
		}
		if rule == nil {
			rule = tombstoneRule(input.RuleName, "rule version unavailable", false)
			rule.ArchivedAt = c.opts.Now()
		}
		if _, seen := ruleIndex[rule.RuleVersionID]; !seen {
			ruleIndex[rule.RuleVersionID] = rule
			pkg.RuleVersions = append(pkg.RuleVersions, rule)
		}

		hitID := c.deriveHitID(input, i, hitIDs)
		hit := &Hit{
			HitID:         hitID,
			AlertName:     input.AlertName,
			RuleName:      input.RuleName,
			ClientID:      input.ClientID,
			Artifact:      input.Artifact,
			FlowID:        input.FlowID,
			Timestamp:     input.Timestamp,
			DecisionPath:  input.Path,
			RuleVersionID: rule.RuleVersionID,
			Status:        StatusComplete,
		}

		annotations := make([]string, 0, 4)
		if !rule.Exists {
			if rule.Deleted {
				annotations = append(annotations, AnnotationRuleDeleted)
			} else {
				annotations = append(annotations, AnnotationRuleUnresolved)
			}
		}
		if rule.DefinitionTruncated {
			annotations = append(annotations, AnnotationRuleTruncated)
		}

		seq := 0
		hitItems := make([]*EvidenceItem, 0, 4)
		hitTruncated := false
		addItem := func(kind, source, title string, content any, rawJSON json.RawMessage, maxBytes int64) *EvidenceItem {
			seq++
			item := c.buildItem(hitID, seq, kind, source, title, content, rawJSON, maxBytes)
			pkg.EvidenceItems = append(pkg.EvidenceItems, item)
			hitItems = append(hitItems, item)
			if item.Truncation != nil && item.Truncation.Truncated {
				hitTruncated = true
			}
			if len(item.Annotations) > 0 {
				annotations = append(annotations, item.Annotations...)
			}
			return item
		}

		// 1) Triggering data (the row that matched the rule).
		if input.Trigger != nil || len(input.TriggerRawJSON) > 0 {
			addItem(KindTriggerData, "trigger", "Triggering data",
				input.Trigger, input.TriggerRawJSON, 0)
		}

		// 2) Decision path as a independently hashable entry.
		if len(input.Path) > 0 {
			addItem(KindDecisionPath, "decision_path", "Decision path",
				input.Path, nil, 0)
		}

		// 3) Caller supplied evidence entries (a hit may produce many).
		for _, extra := range input.Items {
			kind := extra.Kind
			if kind == "" {
				kind = KindManual
			}
			item := addItem(kind, extra.Source, extra.Title, extra.Data, extra.RawJSON, extra.MaxBytes)
			if extra.Note != "" {
				item.Note = extra.Note
			}
		}

		hit.EvidenceCount = seq
		if seq == 0 {
			hit.Status = StatusMissingEvidence
			annotations = append(annotations, AnnotationEvidenceEmpty)
		} else if hitTruncated || rule.DefinitionTruncated {
			hit.Status = StatusPartial
		} else if !rule.Exists {
			hit.Status = StatusRuleMissing
		}
		hit.Annotations = dedupeStrings(annotations)

		hit.ChainSHA256 = c.computeChainHash(hit, rule, hitItems)
		pkg.Hits = append(pkg.Hits, hit)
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

// CollectOne is a convenience wrapper for single-hit producers such as
// the VQL evidence_chain function.
func (c *Collector) CollectOne(ctx context.Context, input HitInput) (*Package, error) {
	return c.Collect(ctx, []HitInput{input})
}

func (c *Collector) resolveRule(ctx context.Context, input HitInput, index map[string]*RuleVersion) (*RuleVersion, error) {
	if input.Rule != nil {
		return c.materialiseRule(input.Rule), nil
	}
	if c.opts.Resolver != nil {
		rule, err := c.opts.Resolver.ResolveRuleVersion(ctx, input.RuleName)
		if err != nil {
			return nil, err
		}
		if rule == nil {
			return nil, fmt.Errorf("resolver returned no rule for %q", input.RuleName)
		}
		if rule.RuleName == "" {
			rule.RuleName = input.RuleName
		}
		if rule.RuleVersionID == "" {
			rule.RuleVersionID = ruleVersionID(rule.RuleName, rule.Version, rule.ContentSHA256)
		}
		c.applyDefinitionLimit(rule)
		if rule.ArchivedAt.IsZero() {
			rule.ArchivedAt = c.opts.Now()
		}
		return rule, nil
	}
	return nil, fmt.Errorf("no rule version supplied for %q", input.RuleName)
}

func (c *Collector) materialiseRule(in *RuleInput) *RuleVersion {
	exists := true
	if in.Exists != nil {
		exists = *in.Exists
	}
	if in.Deleted {
		exists = false
	}
	rule := &RuleVersion{
		RuleVersionID: in.RuleVersionID,
		RuleName:      in.Name,
		Version:       in.Version,
		ContentSHA256: in.ContentSHA256,
		Definition:    in.Definition,
		Source:        in.Source,
		Exists:        exists,
		Deleted:       in.Deleted,
		ResolveError:  in.ResolveError,
		ArchivedAt:    c.opts.Now(),
	}
	if rule.RuleName == "" {
		rule.RuleName = in.Name
	}
	c.applyDefinitionLimit(rule)
	if rule.RuleVersionID == "" {
		rule.RuleVersionID = ruleVersionID(rule.RuleName, rule.Version, rule.ContentSHA256)
	}
	return rule
}

// applyDefinitionLimit fingerprints the full definition before
// truncating the archived snapshot.
func (c *Collector) applyDefinitionLimit(rule *RuleVersion) {
	if rule.Definition == "" {
		return
	}
	if rule.ContentSHA256 == "" {
		rule.ContentSHA256 = sha256Hex([]byte(rule.Definition))
	}
	if int64(len(rule.Definition)) > c.opts.MaxDefinitionBytes {
		rule.DefinitionOriginal = int64(len(rule.Definition))
		rule.Definition = truncateRuneSafe(rule.Definition, c.opts.MaxDefinitionBytes)
		rule.DefinitionTruncated = true
	}
}

func (c *Collector) buildItem(hitID string, seq int, kind, source, title string,
	content any, rawJSON json.RawMessage, maxBytes int64) *EvidenceItem {
	limit := c.opts.MaxPayloadBytes
	if maxBytes > 0 {
		limit = maxBytes
	}

	item := &EvidenceItem{
		EvidenceID: fmt.Sprintf("%s-ev%02d", hitID, seq),
		HitID:      hitID,
		Seq:        seq,
		Kind:       kind,
		Source:     source,
		Title:      title,
		Format:     "json",
	}

	var full []byte
	var err error
	if len(rawJSON) > 0 {
		full, err = CanonicalJSON(rawJSON)
	} else {
		full, err = CanonicalJSON(content)
	}
	if err != nil {
		// Content that cannot be canonicalised is captured as a JSON
		// error envelope rather than dropping the evidence.
		envelope := map[string]any{
			"evidence_encode_error": err.Error(),
			"raw_type":              fmt.Sprintf("%T", content),
		}
		full = MustCanonicalJSON(envelope)
		item.Annotations = append(item.Annotations, "evidence_encode_error")
	}

	payload, trunc := applyPayloadLimit(full, limit)
	item.Payload = payload
	if trunc != nil {
		item.Truncation = trunc
		item.Annotations = append(item.Annotations, AnnotationEvidenceTruncated)
	}
	if isEmptyCanonical(full) {
		item.Annotations = append(item.Annotations, AnnotationItemEmpty)
	}

	// Payload is already compact canonical JSON; hash the exact stored
	// bytes. The offline verifier re-canonicalises before hashing so
	// whitespace differences from any encoding path cannot matter.
	item.ContentSHA256 = sha256Hex(payload)
	return item
}

// applyPayloadLimit returns the stored payload and an optional
// truncation record. Truncated content is wrapped in an envelope so the
// stored Payload remains valid canonical JSON and the full-content
// hash is preserved.
func applyPayloadLimit(full []byte, limit int64) (json.RawMessage, *Truncation) {
	if int64(len(full)) <= limit {
		return json.RawMessage(full), nil
	}
	prefix := truncateRuneSafe(string(full), limit)
	fullHash := sha256Hex(full)
	marker := fmt.Sprintf("…[evidence truncated: %d bytes retained of %d; full_sha256=%s]",
		len(prefix), len(full), fullHash)
	envelope := map[string]any{
		"truncated":       true,
		"limit_bytes":     limit,
		"original_bytes":  len(full),
		"retained_prefix": prefix,
		"full_sha256":     fullHash,
		"marker":          marker,
	}
	payload := MustCanonicalJSON(envelope)
	trunc := &Truncation{
		Truncated:     true,
		LimitBytes:    limit,
		OriginalBytes: int64(len(full)),
		StoredBytes:   int64(len(prefix)),
		FullSHA256:    fullHash,
		Marker:        marker,
	}
	return json.RawMessage(payload), trunc
}

func isEmptyCanonical(b []byte) bool {
	s := strings.TrimSpace(string(b))
	return s == "" || s == "null" || s == `""` || s == "[]" || s == "{}"
}

// truncateRuneSafe cuts s at at most maxBytes without splitting a
// UTF-8 multibyte sequence.
func truncateRuneSafe(s string, maxBytes int64) string {
	if int64(len(s)) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !isRuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func isRuneStart(b byte) bool {
	return b&0xC0 != 0x80
}

func tombstoneRule(name, resolveErr string, deleted bool) *RuleVersion {
	return &RuleVersion{
		RuleVersionID: ruleVersionID(name, "", ""),
		RuleName:      name,
		Exists:        false,
		Deleted:       deleted,
		ResolveError:  resolveErr,
		Source:        "unknown",
	}
}

func ruleVersionID(name, version, contentHash string) string {
	suffix := "unknown"
	if contentHash != "" {
		sum := sha256.Sum256([]byte(contentHash))
		suffix = hex.EncodeToString(sum[:])[:16]
	} else if version != "" {
		suffix = sanitizeIDPart(version)
	}
	return "rule:" + sanitizeIDPart(name) + "@" + suffix
}

func (c *Collector) deriveHitID(input HitInput, index int, seen map[string]int) string {
	base := input.ID
	if base == "" {
		// Cheap deterministic identity digest (no map allocation/marshal).
		identity := strings.Join([]string{
			input.AlertName, input.RuleName, input.ClientID,
			input.Artifact, input.FlowID,
			input.Timestamp.UTC().Format(time.RFC3339Nano),
			strconv.Itoa(index),
		}, "\x00")
		sum := sha256.Sum256([]byte(identity))
		base = "hit_" + hex.EncodeToString(sum[:])[:20]
	} else if !strings.HasPrefix(base, "hit_") {
		base = "hit_" + sanitizeIDPart(base)
	}
	if n, ok := seen[base]; ok {
		seen[base] = n + 1
		return fmt.Sprintf("%s-%d", base, n+1)
	}
	seen[base] = 1
	return base
}

func sanitizeIDPart(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := b.String()
	if out == "" {
		out = "unnamed"
	}
	return out
}

type chainItemManifest struct {
	EvidenceID    string `json:"evidence_id"`
	Seq           int    `json:"seq"`
	Kind          string `json:"kind"`
	ContentSHA256 string `json:"content_sha256"`
}

type chainManifest struct {
	Format           string              `json:"format"`
	HitID            string              `json:"hit_id"`
	AlertName        string              `json:"alert_name"`
	RuleName         string              `json:"rule_name"`
	ClientID         string              `json:"client_id"`
	Artifact         string              `json:"artifact"`
	FlowID           string              `json:"flow_id"`
	Timestamp        string              `json:"timestamp"`
	DecisionPathHash string              `json:"decision_path_sha256"`
	RuleVersionID    string              `json:"rule_version_id"`
	RuleContentHash  string              `json:"rule_content_sha256"`
	Items            []chainItemManifest `json:"items"`
}

// computeChainHash binds the hit identity/path, rule fingerprint and
// every item hash into one anchor digest.
func (c *Collector) computeChainHash(hit *Hit, rule *RuleVersion, items []*EvidenceItem) string {
	manifest := chainManifest{
		Format:           ChainManifestFormat,
		HitID:            hit.HitID,
		AlertName:        hit.AlertName,
		RuleName:         hit.RuleName,
		ClientID:         hit.ClientID,
		Artifact:         hit.Artifact,
		FlowID:           hit.FlowID,
		Timestamp:        hit.Timestamp.UTC().Format(time.RFC3339Nano),
		DecisionPathHash: sha256Hex(MustCanonicalJSON(hit.DecisionPath)),
		RuleVersionID:    hit.RuleVersionID,
		RuleContentHash:  rule.ContentSHA256,
		Items:            make([]chainItemManifest, 0, hit.EvidenceCount),
	}
	for _, item := range items {
		if item.HitID != hit.HitID {
			continue
		}
		manifest.Items = append(manifest.Items, chainItemManifest{
			EvidenceID:    item.EvidenceID,
			Seq:           item.Seq,
			Kind:          item.Kind,
			ContentSHA256: item.ContentSHA256,
		})
	}
	sort.Slice(manifest.Items, func(i, j int) bool {
		return manifest.Items[i].Seq < manifest.Items[j].Seq
	})
	return sha256Hex(MustCanonicalJSON(manifest))
}

func dedupeStrings(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" {
			continue
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Chain builds the joined view for a hit from the package tables.
func (p *Package) Chain(hitID string) *Chain {
	chain := &Chain{}
	for _, hit := range p.Hits {
		if hit.HitID == hitID {
			chain.Hit = hit
			break
		}
	}
	if chain.Hit == nil {
		return nil
	}
	for _, rule := range p.RuleVersions {
		if rule.RuleVersionID == chain.Hit.RuleVersionID {
			chain.RuleVersion = rule
			break
		}
	}
	for _, item := range p.EvidenceItems {
		if item.HitID == hitID {
			chain.Evidence = append(chain.Evidence, item)
		}
	}
	sort.Slice(chain.Evidence, func(i, j int) bool {
		return chain.Evidence[i].Seq < chain.Evidence[j].Seq
	})
	return chain
}

// Chains returns all joined chain views in hit order.
func (p *Package) Chains() []*Chain {
	out := make([]*Chain, 0, len(p.Hits))
	for _, hit := range p.Hits {
		if chain := p.Chain(hit.HitID); chain != nil {
			out = append(out, chain)
		}
	}
	return out
}
