package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"sort"
	"strconv"
	"time"
)

// VerifyPackage independently re-checks every hash and relational link in
// the package. It does not trust any stored digest: item hashes are
// recomputed from payload bytes, rule hashes from archived definitions
// and chain hashes from the joined tables.
func VerifyPackage(pkg *Package) *Report {
	report := &Report{
		Format:     BundleFormat,
		VerifiedAt: time.Now().UTC(),
		Findings:   []Finding{},
		Chains:     []*ChainReview{},
		OK:         true,
	}
	if pkg == nil {
		report.OK = false
		report.Findings = append(report.Findings, Finding{
			Code:     FindingChainHashMismatch,
			Severity: SeverityError,
			Message:  "nil package",
		})
		return report
	}

	ruleByID := make(map[string]*RuleVersion, len(pkg.RuleVersions))
	for _, rule := range pkg.RuleVersions {
		if rule != nil {
			ruleByID[rule.RuleVersionID] = rule
		}
	}
	itemsByHit := make(map[string][]*EvidenceItem, len(pkg.EvidenceItems))
	orphanItems := map[string]bool{}
	for _, item := range pkg.EvidenceItems {
		if item == nil {
			continue
		}
		itemsByHit[item.HitID] = append(itemsByHit[item.HitID], item)
	}
	hitIDs := make(map[string]bool, len(pkg.Hits))
	for _, hit := range pkg.Hits {
		if hit == nil {
			continue
		}
		hitIDs[hit.HitID] = true
	}
	for _, item := range pkg.EvidenceItems {
		if item != nil && !hitIDs[item.HitID] {
			orphanItems[item.EvidenceID] = true
			report.Findings = append(report.Findings, Finding{
				Code: FindingOrphanEvidence, Severity: SeverityError,
				EvidenceID: item.EvidenceID, HitID: item.HitID,
				Message: "evidence item references a missing hit",
			})
			report.OK = false
		}
	}

	for _, hit := range pkg.Hits {
		if hit == nil {
			continue
		}
		review := VerifyChain(hit, ruleByID[hit.RuleVersionID], itemsByHit[hit.HitID])
		report.Chains = append(report.Chains, review)
		report.TotalHits++
		for _, f := range review.Findings {
			report.Findings = append(report.Findings, f)
			if f.Severity == SeverityError {
				report.OK = false
			}
		}
		switch review.Verdict {
		case VerdictVerified:
			report.Verified++
		case VerdictVerifiedWithNotes:
			report.WithNotes++
		case VerdictIncomplete:
			report.Incomplete++
		case VerdictInvalid:
			report.Invalid++
		}
	}

	// Rules that exist in the table but are unreferenced are not an
	// error; they are retained version rows.
	return report
}

// VerifyChain verifies a single chain assembled from its table rows.
// It is also usable directly on a Chain embedded in an alert message.
func VerifyChain(hit *Hit, rule *RuleVersion, items []*EvidenceItem) *ChainReview {
	review := &ChainReview{
		HitID:    hit.HitID,
		Items:    []ItemReview{},
		Findings: []Finding{},
	}

	hasError := false
	hasWarning := false
	addFinding := func(code, severity, message string, evidenceID, ruleID string) {
		review.Findings = append(review.Findings, Finding{
			Code: code, Severity: severity, HitID: hit.HitID,
			EvidenceID: evidenceID, RuleVersionID: ruleID, Message: message,
		})
		if severity == SeverityError {
			hasError = true
		}
		if severity == SeverityWarning {
			hasWarning = true
		}
	}

	// --- Evidence items: independently recompute every content hash. ---
	if len(items) == 0 {
		addFinding(FindingEvidenceEmpty, SeverityWarning,
			"hit has no evidence items; only the alert record exists", "", hit.RuleVersionID)
		hasWarning = true
	}
	for _, item := range items {
		if item == nil {
			continue
		}
		ir := ItemReview{EvidenceID: item.EvidenceID, OK: true, Annotations: item.Annotations}
		// Independent recomputation: hash the exact stored payload bytes.
		// Payload is compact deterministic JSON produced at collection.
		computed := sha256Hex(item.Payload)
		ir.ComputedHash = computed
		ir.ExpectedHash = item.ContentSHA256
		if computed != item.ContentSHA256 {
			ir.OK = false
			addFinding(FindingContentHashMismatch, SeverityError,
				"content hash mismatch for evidence item (stored="+
					item.ContentSHA256+", recomputed="+computed+")",
				item.EvidenceID, hit.RuleVersionID)
		}
		if item.Truncation != nil && item.Truncation.Truncated {
			ir.Truncated = true
			addFinding(FindingEvidenceTruncated, SeverityWarning,
				"evidence item truncated: retained "+
					itoa(item.Truncation.StoredBytes)+" bytes of "+
					itoa(item.Truncation.OriginalBytes)+
					"; full_sha256="+item.Truncation.FullSHA256,
				item.EvidenceID, hit.RuleVersionID)
		}
		if containsAnnotation(item.Annotations, AnnotationItemEmpty) || isEmptyCanonical(item.Payload) {
			addFinding(FindingItemEmpty, SeverityWarning,
				"evidence item carries empty content", item.EvidenceID, hit.RuleVersionID)
		}
		review.Items = append(review.Items, ir)
	}

	// --- Rule version: existence, tombstone and definition hash. ---
	if rule == nil {
		review.Rule = &RuleReview{RuleVersionID: hit.RuleVersionID, Exists: false, OK: false}
		addFinding(FindingMissingRuleRow, SeverityError,
			"hit references rule version "+hit.RuleVersionID+" which is absent from the rule table",
			"", hit.RuleVersionID)
		hasError = true
	} else {
		rr := &RuleReview{RuleVersionID: rule.RuleVersionID, Exists: rule.Exists, Annotations: []string{}}
		switch {
		case rule.Deleted:
			rr.OK = false
			rr.Annotations = append(rr.Annotations, AnnotationRuleDeleted)
			addFinding(FindingRuleVersionDeleted, SeverityWarning,
				"rule version "+rule.RuleVersionID+" ("+rule.RuleName+
					") has been deleted from the repository; archived snapshot retained: "+
					boolText(rule.Definition != ""), "", rule.RuleVersionID)
			hasWarning = true
		case !rule.Exists:
			rr.OK = false
			rr.Annotations = append(rr.Annotations, AnnotationRuleUnresolved)
			msg := "rule version " + rule.RuleVersionID + " could not be resolved"
			if rule.ResolveError != "" {
				msg += ": " + rule.ResolveError
			}
			addFinding(FindingRuleVersionMissing, SeverityWarning, msg,
				"", rule.RuleVersionID)
			hasWarning = true
		}
		if rule.DefinitionTruncated {
			rr.Annotations = append(rr.Annotations, AnnotationRuleTruncated)
			addFinding(FindingRuleDefinitionTrunc, SeverityWarning,
				"rule definition snapshot truncated at "+itoa(rule.DefinitionOriginal)+
					" original bytes; version fingerprint "+rule.ContentSHA256+" covers the full definition",
				"", rule.RuleVersionID)
			hasWarning = true
		} else if rule.Definition != "" && rule.ContentSHA256 != "" {
			computedRuleHash := sha256Hex([]byte(rule.Definition))
			if computedRuleHash != rule.ContentSHA256 {
				rr.OK = false
				addFinding(FindingRuleHashMismatch, SeverityError,
					"rule definition hash mismatch (stored="+rule.ContentSHA256+
						", recomputed="+computedRuleHash+")", "", rule.RuleVersionID)
				hasError = true
			} else {
				rr.OK = true
			}
		} else if rule.Exists && rule.ContentSHA256 == "" {
			// A live rule row without a fingerprint cannot be independently
			// checked; flag as a gap rather than a failure.
			addFinding(FindingRuleVersionMissing, SeverityWarning,
				"rule version has no content fingerprint or archived definition",
				"", rule.RuleVersionID)
			hasWarning = true
		}
		review.Rule = rr
	}

	// --- Chain anchor: recompute the manifest digest from the tables. ---
	expectedChainHash := recomputeChainHash(hit, rule, items)
	review.ChainHashOK = expectedChainHash == hit.ChainSHA256 && hit.ChainSHA256 != ""
	if !review.ChainHashOK {
		addFinding(FindingChainHashMismatch, SeverityError,
			"chain hash mismatch (stored="+hit.ChainSHA256+
				", recomputed="+expectedChainHash+")", "", hit.RuleVersionID)
		hasError = true
	}

	switch {
	case hasError:
		review.Verdict = VerdictInvalid
	case hasWarning:
		// Distinguish pure gaps from otherwise hash-valid chains with
		// notes: truncation/deleted/missing all make the chain incomplete.
		review.Verdict = VerdictIncomplete
	default:
		review.Verdict = VerdictVerified
	}
	return review
}

// VerifyChainView verifies a self-contained Chain (e.g. embedded in an
// alert message).
func VerifyChainView(chain *Chain) *ChainReview {
	if chain == nil || chain.Hit == nil {
		return &ChainReview{Verdict: VerdictInvalid, Findings: []Finding{{
			Code: FindingChainHashMismatch, Severity: SeverityError,
			Message: "nil chain",
		}}}
	}
	return VerifyChain(chain.Hit, chain.RuleVersion, chain.Evidence)
}

// recomputeChainHash rebuilds the chain manifest exactly as the
// collector did.
func recomputeChainHash(hit *Hit, rule *RuleVersion, items []*EvidenceItem) string {
	var ruleHash string
	var ruleID string
	if rule != nil {
		ruleHash = rule.ContentSHA256
		ruleID = rule.RuleVersionID
	} else {
		ruleID = hit.RuleVersionID
	}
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
		RuleVersionID:    ruleID,
		RuleContentHash:  ruleHash,
		Items:            make([]chainItemManifest, 0, len(items)),
	}
	for _, item := range items {
		if item == nil || item.HitID != hit.HitID {
			continue
		}
		manifest.Items = append(manifest.Items, chainItemManifest{
			EvidenceID:    item.EvidenceID,
			Seq:           item.Seq,
			Kind:          item.Kind,
			ContentSHA256: item.ContentSHA256,
		})
	}
	// Items must be ordered by Seq for the digest to match collection.
	sort.Slice(manifest.Items, func(i, j int) bool {
		return manifest.Items[i].Seq < manifest.Items[j].Seq
	})
	sum := sha256.Sum256(MustCanonicalJSON(manifest))
	return hex.EncodeToString(sum[:])
}

func containsAnnotation(annotations []string, want string) bool {
	for _, a := range annotations {
		if a == want {
			return true
		}
	}
	return false
}

func boolText(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func itoa(v int64) string {
	return strconv.FormatInt(v, 10)
}
