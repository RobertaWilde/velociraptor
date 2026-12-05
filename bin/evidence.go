/*
Velociraptor - Dig Deeper
Copyright (C) 2019-2025 Rapid7 Inc.

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU Affero General Public License as published
by the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU Affero General Public License for more details.

You should have received a copy of the GNU Affero General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
*/
package main

import (
	"encoding/json"
	"fmt"
	"os"

	"www.velocidex.com/golang/velociraptor/evidence"
)

var (
	evidence_cmd = app.Command("evidence",
		"Collect, inspect and offline-verify hit evidence chains.")

	evidence_verify_cmd = evidence_cmd.Command("verify",
		"Independently verify an evidence bundle or an exported alert "+
			"stream (JSON/JSONL). Works fully offline; no Velociraptor "+
			"server or rule repository is required.")
	evidence_verify_path = evidence_verify_cmd.Arg("path",
		"Evidence bundle JSON or alert export (.json/.jsonl).").Required().String()
	evidence_verify_json = evidence_verify_cmd.Flag("json",
		"Print the full review report as JSON.").Bool()
	evidence_verify_strict = evidence_verify_cmd.Flag("strict",
		"Exit with code 2 when chains are incomplete (empty evidence, "+
			"deleted rule version or truncation) in addition to integrity failures.").Bool()

	evidence_tables_cmd = evidence_cmd.Command("tables",
		"Export the hit / evidence-item / rule-version tables.")
	evidence_tables_path = evidence_tables_cmd.Arg("path",
		"Evidence bundle JSON or alert export (.json/.jsonl).").Required().String()
	evidence_tables_table = evidence_tables_cmd.Flag("table",
		"Which table to export.").Default(evidence.TableHits).
		Enum(evidence.TableHits, evidence.TableEvidenceItems, evidence.TableRuleVersions)
	evidence_tables_format = evidence_tables_cmd.Flag("format",
		"Output format.").Default("csv").Enum("csv", "json")
)

// Exit codes used by the evidence subcommands.
const (
	evidenceExitOK         = 0
	evidenceExitUsageOrIO  = 1
	evidenceExitInvalid    = 2 // integrity verification failed
	evidenceExitIncomplete = 3 // strict mode and gaps were found
)

func runEvidenceVerify(path string, asJSON, strict bool) int {
	pkg, err := evidence.LoadReviewFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence verify: cannot load %s: %v\n", path, err)
		return evidenceExitUsageOrIO
	}
	report := evidence.VerifyPackage(pkg)

	if asJSON {
		encoded, err := json.MarshalIndent(report, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "evidence verify: encode report: %v\n", err)
			return evidenceExitUsageOrIO
		}
		fmt.Println(string(encoded))
	} else {
		printEvidenceTextReport(path, report)
	}

	if report.Invalid > 0 || !report.OK {
		return evidenceExitInvalid
	}
	if strict && report.Incomplete > 0 {
		return evidenceExitIncomplete
	}
	return evidenceExitOK
}

func printEvidenceTextReport(path string, report *evidence.Report) {
	fmt.Printf("Evidence review: %s\n", path)
	fmt.Printf("  format:        %s\n", report.Format)
	fmt.Printf("  hits:          %d\n", report.TotalHits)
	fmt.Printf("  verified:       %d\n", report.Verified)
	fmt.Printf("  with notes:    %d\n", report.WithNotes)
	fmt.Printf("  incomplete:    %d\n", report.Incomplete)
	fmt.Printf("  invalid:       %d\n", report.Invalid)

	if len(report.Findings) == 0 {
		fmt.Println("  findings:      none")
	} else {
		fmt.Printf("  findings:      %d\n", len(report.Findings))
		for _, finding := range report.Findings {
			location := finding.HitID
			if finding.EvidenceID != "" {
				location = finding.EvidenceID
			} else if finding.RuleVersionID != "" {
				location = finding.RuleVersionID
			}
			fmt.Printf("    [%s] %s %s: %s\n",
				finding.Severity, finding.Code, location, finding.Message)
		}
	}

	switch {
	case report.Invalid > 0 || !report.OK:
		fmt.Println("  verdict:       INTEGRITY FAILURE - evidence chain cannot be trusted")
	case report.Incomplete > 0:
		fmt.Println("  verdict:       REVIEWABLE WITH GAPS - see annotations above")
	case report.WithNotes > 0:
		fmt.Println("  verdict:       VERIFIED WITH NOTES")
	default:
		fmt.Println("  verdict:       VERIFIED - all hashes recomputed and matched")
	}
}

func runEvidenceTables(path, table, format string) int {
	pkg, err := evidence.LoadReviewFile(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence tables: cannot load %s: %v\n", path, err)
		return evidenceExitUsageOrIO
	}
	rows, err := pkg.TableRows(table)
	if err != nil {
		fmt.Fprintf(os.Stderr, "evidence tables: %v\n", err)
		return evidenceExitUsageOrIO
	}

	switch format {
	case "json":
		encoded, err := json.MarshalIndent(rows, "", "  ")
		if err != nil {
			fmt.Fprintf(os.Stderr, "evidence tables: encode rows: %v\n", err)
			return evidenceExitUsageOrIO
		}
		fmt.Println(string(encoded))
	default:
		if err := evidence.WriteCSV(os.Stdout, table, rows); err != nil {
			fmt.Fprintf(os.Stderr, "evidence tables: csv: %v\n", err)
			return evidenceExitUsageOrIO
		}
	}
	return evidenceExitOK
}

func init() {
	command_handlers = append(command_handlers, func(command string) bool {
		switch command {
		case evidence_verify_cmd.FullCommand():
			os.Exit(runEvidenceVerify(*evidence_verify_path,
				*evidence_verify_json, *evidence_verify_strict))
		case evidence_tables_cmd.FullCommand():
			os.Exit(runEvidenceTables(*evidence_tables_path,
				*evidence_tables_table, *evidence_tables_format))
		}
		return false
	})
}
