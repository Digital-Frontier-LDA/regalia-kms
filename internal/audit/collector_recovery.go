package audit

// STARTING AGAIN WHEN THE COLLECTOR IS BEHIND THE JOURNAL (regalia-kms-l7kx,
// docs/design/journal-collector-recovery.md).
//
// Two ways, and never a third. A collector that ends at or after our .shipped mark lost nothing it
// confirmed: the daemon records that it was behind and sends the rest (RecordCatchUp). A collector that is
// empty, or ends before the mark, needs the owner: regalia-kms -recover-collector checks the signed
// statement (cmd/regalia-kms), then records it here before anything is sent, sends the missing events in
// order and records the end (AuthorizeCollectorRecovery, FinishCollectorRecovery). No event is dropped or
// rewritten in either.

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// The operations of the records a recovery leaves in the journal, and so at the collector.
const (
	CollectorBehindOperation             = "collector-behind"
	CollectorRecoveryAuthorizedOperation = "collector-recovery-authorized"
	CollectorRecoveredOperation          = "collector-recovered"

	collectorRecoveryPrincipal = "system:collector-recovery"
	collectorBehindSchema      = "regalia.collector-behind/v1"
	collectorRecoveredSchema   = "regalia.collector-recovered/v1"
)

// ErrCollectorLostAgain: the collector lost events that the recorded statement does not cover, so the recovery does not go on
// with it.
var ErrCollectorLostAgain = errors.New("it lost events again, and that needs a new request")

// RecordDigests are the digests every audit record carries: the custody manifest, the purpose policy and
// the RBAC policy that are configured.
type RecordDigests struct {
	Registry, Policy, RBAC string
}

// CollectorPosition is where the journal, our .shipped mark and the collector stand, on one chain.
type CollectorPosition struct {
	JournalSequence   uint64
	JournalHash       string
	ShippedSequence   uint64
	CollectorSequence uint64
	CollectorHash     string // "" for an empty collector
	// ClientCertSHA256 is the certificate our events are filed under now, PreviousClientCertSHA256 the one the
	// .shipped mark was written under; "" when it is not known.
	ClientCertSHA256         string
	PreviousClientCertSHA256 string
	// Unfinished: the journal holds an authorization with no collector-recovered after it.
	Unfinished bool
}

// OwnerStepNeeded reports whether only the owner's signed statement lets this host start again.
func (position CollectorPosition) OwnerStepNeeded() bool {
	return position.JournalSequence > 0 &&
		(position.CollectorSequence == 0 || position.CollectorSequence < position.ShippedSequence || position.Unfinished)
}

// ReadCollectorPosition reads both sides and refuses what no recovery may start from: a journal or mark that
// does not verify, a collector that does not answer, chains that differ, a collector ahead of the journal,
// and a client certificate that changed without a hand-over. It returns the journal's events beside the
// position.
func ReadCollectorPosition(ctx context.Context, journalPath string, sink PositionedSink, site string) (CollectorPosition, []Event, error) {
	events, err := VerifyIntegrity(journalPath)
	if err != nil {
		return CollectorPosition{}, nil, fmt.Errorf("local journal: %w", err)
	}
	shipped, err := readShippedMark(journalPath)
	if err != nil {
		return CollectorPosition{}, nil, fmt.Errorf("local shipped mark: %w", err)
	}
	head, headHash, err := sink.CommittedHead(ctx, site)
	if err != nil {
		return CollectorPosition{}, nil, fmt.Errorf("collector position: %w: %w", ErrCollectorUnreachable, err)
	}
	if err := sameChain(ctx, sink, events, head, headHash); err != nil {
		return CollectorPosition{}, nil, err
	}
	if head < shipped.Sequence && certificateChanged(sink, shipped) {
		return CollectorPosition{}, nil, errCertificateChanged(sink, shipped, head)
	}
	_, unfinished := unfinishedRecovery(events)
	position := CollectorPosition{
		JournalSequence: sequenceOf(events), ShippedSequence: shipped.Sequence, CollectorSequence: head, CollectorHash: headHash,
		ClientCertSHA256: clientCertificateOf(sink), PreviousClientCertSHA256: shipped.ClientCertSHA256,
		Unfinished: unfinished,
	}
	if len(events) > 0 {
		position.JournalHash = events[len(events)-1].Hash
	}
	return position, events, nil
}

// CatchUp is what RecordCatchUp found: the collector held Held of Journal events, and Recorded says
// whether this start added the record of it.
type CatchUp struct {
	Held, Journal uint64
	Recorded      bool
}

// RecordCatchUp is the daemon's last step before it opens the recorder, whose shipper then sends the rest: if the
// collector is behind, and lost nothing it confirmed, that is recorded. It runs after ReconcileContinuity and
// after the policy journal's own check, so a start refused there adds nothing.
//
// One record per lag, not per attempt: a record the collector does not hold yet still covers this start,
// whatever has moved since (the position, the time, the request ID), so a restart loop adds one.
func RecordCatchUp(ctx context.Context, journalPath string, sink Sink, site string, digests RecordDigests) (CatchUp, error) {
	if sink == nil {
		return CatchUp{}, nil // journal-only host: there is no collector to be behind
	}
	positioned, ok := sink.(PositionedSink)
	if !ok {
		return CatchUp{}, errors.New("audit sink cannot report its committed position, so whether it is behind cannot be known")
	}
	position, events, err := ReadCollectorPosition(ctx, journalPath, positioned, site)
	if err != nil {
		return CatchUp{}, err
	}
	if position.OwnerStepNeeded() {
		return CatchUp{}, fmt.Errorf("the collector holds %d of %d events and our mark records %d: this start needs the owner's statement", position.CollectorSequence, position.JournalSequence, position.ShippedSequence)
	}
	if err := raiseHighWater(journalPath, position); err != nil {
		return CatchUp{}, err
	}
	// Continuity under this client certificate, so the mark is this certificate's from now on: after a hand-over
	// it named the old one, and before this field existed it named none.
	if position.ShippedSequence > 0 && position.ClientCertSHA256 != "" && position.ClientCertSHA256 != position.PreviousClientCertSHA256 {
		mark := highWaterMark{Sequence: position.ShippedSequence, Hash: events[position.ShippedSequence-1].Hash, ClientCertSHA256: position.ClientCertSHA256}
		if err := writeShippedMark(journalPath, mark); err != nil {
			return CatchUp{}, fmt.Errorf("local shipped mark: %w", err)
		}
	}
	found := CatchUp{Held: position.CollectorSequence, Journal: position.JournalSequence}
	if found.Held == found.Journal {
		return found, nil
	}
	for _, event := range events[found.Held:] {
		if event.Operation == CollectorBehindOperation {
			return found, nil
		}
	}
	detail, err := json.Marshal(struct {
		Schema            string `json:"schema"`
		CollectorSequence uint64 `json:"collector_sequence"`
		CollectorHash     string `json:"collector_hash"`
		JournalSequence   uint64 `json:"journal_sequence"`
		ShippedSequence   uint64 `json:"shipped_sequence"`
	}{collectorBehindSchema, position.CollectorSequence, position.CollectorHash, position.JournalSequence, position.ShippedSequence})
	if err != nil {
		return CatchUp{}, err
	}
	if err := appendRecoveryRecord(journalPath, CollectorBehindOperation, "sending-the-rest", digests, detail); err != nil {
		return CatchUp{}, err
	}
	found.Recorded = true
	return found, nil
}

// AuthorizeCollectorRecovery appends the owner's signed statement to the journal, before anything is sent. The
// caller has checked it (cmd/regalia-kms/collector_recovery.go) and holds the policy journal's lock, which is what
// keeps the daemon out.
func AuthorizeCollectorRecovery(journalPath string, digests RecordDigests, signed json.RawMessage) error {
	return appendRecoveryRecord(journalPath, CollectorRecoveryAuthorizedOperation, "authorized", digests, signed)
}

// LastCollectorAuthorization is the authorization the journal still stands on: the last one, if no collector-recovered
// follows it, whatever else does (another offline command adds its own records), or if collector-recovered is the
// journal's last event (finished is then true). Once the journal goes on after that, the authorization is history.
func LastCollectorAuthorization(events []Event) (authorization Event, finished, ok bool) {
	last := len(events) - 1
	for i := last; i >= 0; i-- {
		switch events[i].Operation {
		case CollectorRecoveredOperation:
			if i != last {
				return Event{}, false, false
			}
			finished = true
		case CollectorRecoveryAuthorizedOperation:
			return events[i], finished, true
		}
	}
	return Event{}, false, false
}

// RequireRecoveryFloor refuses to go on with a recorded recovery when the collector ends before its floor: the position
// the owner signed or, once our .shipped mark records that the collector confirmed the authorization, that mark. In a
// finished recovery it is at least the event before collector-recovered, which is written only after every event before it
// was confirmed. A collector that ends lower lost something the owner did not sign for. The position and the events are of
// one reading.
func RequireRecoveryFloor(position CollectorPosition, events []Event) error {
	authorization, finished, ok := LastCollectorAuthorization(events)
	if !ok {
		return errors.New("the journal holds no authorized collector recovery to go on with: nothing was sent")
	}
	var recorded struct {
		Recovery struct {
			CollectorSequence *uint64 `json:"collector_sequence"`
		} `json:"recovery"`
	}
	if err := json.Unmarshal(authorization.Detail, &recorded); err != nil || recorded.Recovery.CollectorSequence == nil {
		return fmt.Errorf("the authorization at event %d names no collector_sequence: nothing was sent", authorization.Sequence)
	}
	floor := *recorded.Recovery.CollectorSequence
	if position.ShippedSequence >= authorization.Sequence {
		floor = position.ShippedSequence
	}
	if finished {
		floor = max(floor, position.JournalSequence-1)
	}
	if position.CollectorSequence < floor {
		return fmt.Errorf("the collector holds %d events but held %d before: %w", position.CollectorSequence, floor, ErrCollectorLostAgain)
	}
	return nil
}

// FinishCollectorRecovery sends every event the collector lacks, the authorization included, in order and each one
// acknowledged, then records the end and sends that too. The .shipped mark does not move during the
// sending, so an interruption never looks like ordinary lag. Run again, it goes on from where it stopped.
func FinishCollectorRecovery(ctx context.Context, journalPath string, sink PositionedSink, site string, digests RecordDigests) error {
	events, err := VerifyIntegrity(journalPath)
	if err != nil {
		return fmt.Errorf("local journal: %w", err)
	}
	authorization, finished, ok := LastCollectorAuthorization(events)
	if !ok {
		return errors.New("the journal holds no authorized collector recovery to go on with: nothing was sent")
	}
	if err := sendMissing(ctx, journalPath, sink, site); err != nil {
		return err
	}
	if finished {
		return nil
	}
	detail, err := json.Marshal(struct {
		Schema                string `json:"schema"`
		AuthorizationSequence uint64 `json:"authorization_sequence"`
		AuthorizationHash     string `json:"authorization_hash"`
	}{collectorRecoveredSchema, authorization.Sequence, authorization.Hash})
	if err != nil {
		return err
	}
	if err := appendRecoveryRecord(journalPath, CollectorRecoveredOperation, "complete", digests, detail); err != nil {
		return err
	}
	return sendMissing(ctx, journalPath, sink, site)
}

// sendMissing sends the events after the collector's last one, in order, stops at the first that is not
// acknowledged, and moves the .shipped mark only once the collector says it holds the journal's last event. It holds the
// position it reads to the recovery's floor, each time: the collector can lose events between two sendings. The .high-water
// mark goes first (raiseHighWater).
func sendMissing(ctx context.Context, journalPath string, sink PositionedSink, site string) error {
	position, events, err := ReadCollectorPosition(ctx, journalPath, sink, site)
	if err != nil {
		return err
	}
	if err := RequireRecoveryFloor(position, events); err != nil {
		return err
	}
	if err := raiseHighWater(journalPath, position); err != nil {
		return err
	}
	for _, event := range events[position.CollectorSequence:] {
		if err := sendEvent(ctx, sink, event); err != nil {
			return fmt.Errorf("event %d of %d was not acknowledged: %w", event.Sequence, position.JournalSequence, err)
		}
	}
	head, headHash, err := sink.CommittedHead(ctx, site)
	if err != nil {
		return fmt.Errorf("collector position: %w: %w", ErrCollectorUnreachable, err)
	}
	if head != position.JournalSequence || headHash != position.JournalHash {
		return fmt.Errorf("the collector acknowledged every event but reports %d as its last, not %d", head, position.JournalSequence)
	}
	mark := highWaterMark{Sequence: head, Hash: headHash, ClientCertSHA256: position.ClientCertSHA256}
	if err := writeShippedMark(journalPath, mark); err != nil {
		return fmt.Errorf("local shipped mark: %w", err)
	}
	return nil
}

// raiseHighWater brings the .high-water mark up to the journal's last event, if it is behind. A record is durable before its
// mark is written, so a write that failed, or a crash, leaves the mark behind. It has to be repaired before the collector is
// sent those events: once .shipped is ahead of .high-water, VerifyIntegrity takes one of them for forged and nothing opens
// the journal again. The position is one ReadCollectorPosition's, so the journal has just been verified against both marks.
func raiseHighWater(journalPath string, position CollectorPosition) error {
	mark, err := readAuditHighWater(journalPath)
	if err != nil {
		return fmt.Errorf("local high-water mark: %w", err)
	}
	if mark.Sequence >= position.JournalSequence {
		return nil
	}
	if err := writeAuditHighWater(journalPath, highWaterMark{Sequence: position.JournalSequence, Hash: position.JournalHash}); err != nil {
		return fmt.Errorf("local high-water mark: %w", err)
	}
	return nil
}

// appendRecoveryRecord appends one record with no shipper running, so what is sent, and when, stays the caller's.
func appendRecoveryRecord(journalPath, operation, outcome string, digests RecordDigests, detail json.RawMessage) error {
	requestID, err := newRecordID()
	if err != nil {
		return err
	}
	recorder, err := Open(journalPath, nil)
	if err != nil {
		return fmt.Errorf("audit journal: %w", err)
	}
	recordErr := recorder.Record(context.Background(), Draft{
		Timestamp: time.Now().UTC(), RequestID: requestID, Principal: collectorRecoveryPrincipal, Decision: "allow",
		Operation: operation, Outcome: outcome, Detail: detail,
		RegistryDigest: digests.Registry, PolicyDigest: digests.Policy, RBACDigest: digests.RBAC,
	}, false)
	if err := errors.Join(recordErr, recorder.Close()); err != nil {
		return fmt.Errorf("audit record %s: %w", operation, err)
	}
	return nil
}

// newRecordID is a random UUID, the shape every record's request ID has.
func newRecordID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("record id: %w", err)
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
