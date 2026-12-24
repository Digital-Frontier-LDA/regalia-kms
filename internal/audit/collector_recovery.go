package audit

// STARTING AGAIN WHEN THE COLLECTOR IS BEHIND THE JOURNAL (regalia-kms-l7kx,
// docs/design/journal-collector-recovery.md). Not implemented yet: only what its tests need to compile.

import (
	"context"
	"encoding/json"
	"errors"
)

var errRecoveryNotImplemented = errors.New("the collector recovery is not implemented")

// The operations of the records a recovery leaves in the journal, and so at the collector.
const (
	CollectorBehindOperation             = "collector-behind"
	CollectorRecoveryAuthorizedOperation = "collector-recovery-authorized"
	CollectorRecoveredOperation          = "collector-recovered"
)

// RecordDigests are the digests every audit record carries: the custody manifest, the purpose policy and
// the RBAC policy that are configured.
type RecordDigests struct {
	Registry, Policy, RBAC string
}

// CatchUp is what RecordCatchUp found.
type CatchUp struct {
	Held, Journal uint64
	Recorded      bool
}

// RecordCatchUp records that the collector is behind.
func RecordCatchUp(context.Context, string, Sink, string, RecordDigests) (CatchUp, error) {
	return CatchUp{}, nil
}

// AuthorizeCollectorRecovery appends the owner's signed statement to the journal.
func AuthorizeCollectorRecovery(string, RecordDigests, json.RawMessage) error {
	return errRecoveryNotImplemented
}

// FinishCollectorRecovery sends what the collector lacks.
func FinishCollectorRecovery(context.Context, string, PositionedSink, string, RecordDigests) error {
	return errRecoveryNotImplemented
}

func appendRecoveryRecord(string, string, string, RecordDigests, json.RawMessage) error {
	return errRecoveryNotImplemented
}
