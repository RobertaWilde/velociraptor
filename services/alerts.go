package services

import (
	"time"

	"github.com/Velocidex/ordereddict"
	"www.velocidex.com/golang/velociraptor/evidence"
)

// An alert is a managed object sent by the client's alert() VQL
// function. It is especially handled by the server and routed to a
// central artifact.
type AlertMessage struct {
	// Sent by the client
	ClientId  string            `json:"client_id,omitempty"`
	AlertName string            `json:"name"`
	Timestamp time.Time         `json:"timestamp"`
	EventData *ordereddict.Dict `json:"event_data"`

	// Used to link to the original data source
	Artifact     string `json:"artifact,omitempty"`
	ArtifactType string `json:"artifact_type,omitempty"`
	FlowId       string `json:"flow_id,omitempty"`

	// Managed by the server
	AssignedToUser string `json:"assigned_user,omitempty"`
	Actioned       bool   `json:"actioned,omitempty"`

	// Evidence is an optional, self-verifiable evidence chain collected
	// at alert emission (trigger data, rule version and decision path).
	// It is absent for legacy alert producers so existing JSON output
	// and consumers are unchanged. The chain can be independently
	// verified offline with `velociraptor evidence verify`.
	Evidence *evidence.Chain `json:"evidence,omitempty"`
}
