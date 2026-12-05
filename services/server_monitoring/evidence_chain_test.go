package server_monitoring_test

import (
	"encoding/json"
	"os"
	"strings"
	"time"

	"github.com/Velocidex/ordereddict"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"www.velocidex.com/golang/velociraptor/evidence"
	"www.velocidex.com/golang/velociraptor/file_store/test_utils"
	flows_proto "www.velocidex.com/golang/velociraptor/flows/proto"
	artifact_paths "www.velocidex.com/golang/velociraptor/paths/artifacts"
	"www.velocidex.com/golang/velociraptor/services"
	"www.velocidex.com/golang/velociraptor/services/server_monitoring"
	"www.velocidex.com/golang/velociraptor/utils"
	"www.velocidex.com/golang/velociraptor/vtesting"

	// Ensure the evidence_chain VQL function is registered in the test
	// binary even if no other imported package pulls it in.
	_ "www.velocidex.com/golang/velociraptor/vql/functions"
)

// TestEvidenceChainEnrichment drives the shipped
// Server.Alerts.EvidenceChain artifact against a legacy alert pushed to
// the Server.Internal.Alerts queue. It proves the full server-side
// path: watch_monitoring -> evidence_chain (with repository rule
// resolution) -> result row carrying the three-table chain, and that the
// chain independently verifies.
func (self *ServerMonitoringTestSuite) TestEvidenceChainEnrichment() {
	closer := utils.MockTime(utils.NewMockClock(time.Unix(1602103388, 0)))
	defer closer()

	evidenceYAML, err := os.ReadFile(
		"../../artifacts/definitions/Server/Alerts/EvidenceChain.yaml")
	require.NoError(self.T(), err)

	// A rule artifact that the enrichment will resolve by name.
	producerYAML := `name: EventTest.EvidenceRule
type: SERVER_EVENT
description: Rule used by the evidence chain end-to-end test.
sources:
- query: |
    SELECT * FROM scope()
`
	self.LoadArtifacts(string(evidenceYAML), producerYAML)

	eventTable, err := services.GetServerEventManager(self.ConfigObj)
	require.NoError(self.T(), err)
	require.NoError(self.T(), eventTable.Update(self.Ctx, self.ConfigObj, "User",
		&flows_proto.ArtifactCollectorArgs{
			Artifacts: []string{"Server.Alerts.EvidenceChain"},
		}))

	// Wait for the persistent watch_monitoring query to be active.
	tracer := eventTable.(*server_monitoring.EventTable).Tracer()
	vtesting.WaitUntil(5*time.Second, self.T(), func() bool {
		return len(tracer.Dump()) > 0
	})
	// Give the journal subscription a moment to register before pushing.
	time.Sleep(1500 * time.Millisecond)

	// Simulate a legacy alert (no embedded evidence chain) arriving on
	// the alert queue, exactly like serverLogger.processAlert would.
	alert := services.AlertMessage{
		ClientId:  "C.E2E",
		AlertName: "EvidenceHit",
		Timestamp: time.Unix(1602103388, 0).UTC(),
		EventData: ordereddict.NewDict().
			Set("CommandLine", "psexesvc.exe -s").
			Set("Hostname", "E2E-HOST"),
		Artifact:     "EventTest.EvidenceRule",
		ArtifactType: "SERVER_MONITORING",
	}
	alertJSON, err := json.Marshal(alert)
	require.NoError(self.T(), err)
	alertJSON = append(alertJSON, '\n')

	journal, err := services.GetJournal(self.ConfigObj)
	require.NoError(self.T(), err)
	require.NoError(self.T(), journal.PushJsonlToArtifact(
		self.Ctx, self.ConfigObj, alertJSON, 1,
		artifact_paths.ALERT_QUEUE.WithSuperUser().WithFrom("User")))

	fs := test_utils.GetMemoryFileStore(self.T(), self.ConfigObj)
	outPath := "/server_artifacts/Server.Alerts.EvidenceChain/2020-10-07.json"
	var outputLine string
	vtesting.WaitUntil(15*time.Second, self.T(), func() bool {
		value, pres := fs.Get(outPath)
		if !pres {
			return false
		}
		for _, line := range strings.Split(string(value), "\n") {
			line = strings.TrimSpace(line)
			if line != "" {
				outputLine = line
				return true
			}
		}
		return false
	})

	var row map[string]any
	require.NoError(self.T(), json.Unmarshal([]byte(outputLine), &row))

	// Existing alert columns are preserved (compatibility).
	assert.Equal(self.T(), "EvidenceHit", row["name"])
	assert.Equal(self.T(), "EventTest.EvidenceRule", row["artifact"])
	assert.Equal(self.T(), "C.E2E", row["client_id"])

	chainRaw, err := json.Marshal(row["EvidenceChain"])
	require.NoError(self.T(), err)
	chain := &evidence.Chain{}
	require.NoError(self.T(), json.Unmarshal(chainRaw, chain))
	require.NotNil(self.T(), chain.Hit)
	assert.Equal(self.T(), "EvidenceHit", chain.Hit.AlertName)
	assert.Equal(self.T(), "EventTest.EvidenceRule", chain.Hit.RuleName)
	require.NotNil(self.T(), chain.RuleVersion)
	assert.Equal(self.T(), "EventTest.EvidenceRule", chain.RuleVersion.RuleName)
	assert.Len(self.T(), chain.RuleVersion.ContentSHA256, 64,
		"rule version should be fingerprinted from the repository snapshot")

	// Legacy alert enrichment produces the trigger_data evidence item.
	require.Len(self.T(), chain.Evidence, 1)
	assert.Equal(self.T(), evidence.KindTriggerData, chain.Evidence[0].Kind)
	assert.Contains(self.T(), string(chain.Evidence[0].Payload), "psexesvc.exe")

	review := evidence.VerifyChainView(chain)
	assert.Equal(self.T(), evidence.VerdictVerified, review.Verdict,
		"end-to-end chain must verify: %+v", review.Findings)
	assert.True(self.T(), review.ChainHashOK)
}
