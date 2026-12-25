package audit

// COLLECTOR RECONCILIATION — the off-host memory for the journal (see
// doc/AUDIT-COLLECTOR-RECONCILIATION.md). On-host rules (#223's marks, the chain itself) are
// all satisfiable by whoever can write the state directory: truncate the journal, rewrite the
// marks to match, and every local check passes. The collector commits each event's exact hash
// before acknowledging it, so its per-stream head is the one value the host cannot author.
// This is the moment that memory gets used.

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// PositionedSink is a sink whose collector can report the last event it committed for a
// stream. HTTPSink implements it; a sink that cannot has no off-host memory to reconcile
// against, and ReconcileContinuity says so rather than pretending.
type PositionedSink interface {
	Sink
	// CommittedHead returns the sequence and hash of the last event the collector committed
	// durably for this stream, or (0, "") when it has never committed anything.
	CommittedHead(ctx context.Context, site string) (uint64, string, error)
}

// receiptSink is a sink whose collector can say which event it holds at one position. HTTPSink implements it.
type receiptSink interface {
	Receipt(ctx context.Context, sequence uint64) (Receipt, error)
}

// alarmSink is a sink that can raise an alarm at the collector. HTTPSink implements it.
type alarmSink interface {
	ReportAlarm(ctx context.Context, sequence uint64, hash, reason string) error
}

// identifiedSink is a sink that knows which client certificate the collector files its events under.
type identifiedSink interface {
	ClientCertificateSHA256() string
}

// receiptSearchLimit bounds, in all, the questions asked to find where two chains first differ: the refusal is
// already decided, so a slow collector may not hold it up.
const receiptSearchLimit = 20 * time.Second

// ownerStep is what every refusal the owner can lift ends with.
const ownerStep = "Nothing was sent. If the collector's operator confirms the loss, the owner can sign a statement for this " +
	"position: regalia-kms -config <file> -collector-recovery-request <file> (deploy/baremetal/AUDIT-COLLECTOR.md, 4.3)"

// ReconcileContinuity refuses to let the daemon serve a journal that disagrees with what it
// already shipped. Fail-closed in every branch: the acceptable outcomes are a genuinely fresh
// stream and demonstrated continuity; everything else — a rewritten journal, history the host
// no longer holds, a collector that forgot, a local mark ahead of the collector — is an
// incident, and the daemon's job is to be an alarm rather than a fresh start.
//
// A collector that lost events it had confirmed (it ends before our .shipped mark) also gets an
// alarm, which reaches its operator although this daemon does not start. The way forward from
// there, and from an empty collector, is the owner's signed statement (collector_recovery.go).
// While a recorded statement can still finish its recovery there is no alarm: the owner signed
// for that loss.
func ReconcileContinuity(ctx context.Context, journalPath string, sink Sink, site string) error {
	positioned, ok := sink.(PositionedSink)
	if !ok {
		if sink == nil {
			return nil // journal-only host: no off-host memory exists to reconcile against
		}
		return fmt.Errorf("audit sink cannot report its committed position, so the journal's continuity against the off-host copy cannot be established")
	}
	events, err := VerifyIntegrity(journalPath)
	if err != nil {
		return fmt.Errorf("local journal: %w", err)
	}
	head, headHash, err := positioned.CommittedHead(ctx, site)
	if err != nil {
		return fmt.Errorf("collector position: %w: %w", ErrCollectorUnreachable, err)
	}
	// The local .shipped mark only ever LAGS the collector (it is written after
	// acknowledgement), so being ahead of the collector means that the collector lost what
	// it had committed, or that the mark was forged.
	shipped, err := readShippedForReconcile(journalPath)
	if err != nil {
		return fmt.Errorf("local shipped mark: %w", err)
	}
	return reconcilePositions(ctx, positioned, events, head, headHash, shipped)
}

func reconcilePositions(ctx context.Context, sink PositionedSink, events []Event, head uint64, headHash string, shipped highWaterMark) error {
	if head == 0 && len(events) == 0 {
		return nil
	}
	lost := head < shipped.Sequence
	refusal := sameChain(ctx, sink, events, head, headHash)
	authorization, unfinished := unfinishedRecovery(events)
	switch {
	case refusal != nil:
	case lost && certificateChanged(sink, shipped):
		refusal = errCertificateChanged(sink, shipped, head)
	case unfinished:
		// The floor the owner step holds the same file to, so the advice is the one it will take.
		position := CollectorPosition{JournalSequence: sequenceOf(events), ShippedSequence: shipped.Sequence, CollectorSequence: head}
		lostAgain := RequireRecoveryFloor(position, events)
		if lostAgain == nil {
			return fmt.Errorf("a collector recovery was authorized at event %d and is not finished (the collector holds %d): run regalia-kms -recover-collector again with the same signed file, whose content is also in that event", authorization.Sequence, head)
		}
		refusal = fmt.Errorf("a collector recovery was authorized at event %d and is not finished, and the same signed file no longer finishes it: %w. %s", authorization.Sequence, lostAgain, ownerStep)
	case lost && head > 0:
		refusal = fmt.Errorf("local shipped mark records sequence %d but the collector committed only through %d — a mark ahead of the collector means that it lost events it had confirmed, or that the mark was forged. %s", shipped.Sequence, head, ownerStep)
	case head == 0:
		refusal = fmt.Errorf("collector holds nothing for this stream but the journal has %d events (our mark records %d as acknowledged) — the off-host memory forgot what this host already shipped, or never held it. %s", len(events), shipped.Sequence, ownerStep)
	default:
		return nil
	}
	if lost {
		// The alarm changes nothing here: raised or not, the daemon does not start.
		if err := raiseLossAlarm(ctx, sink, shipped, head); err != nil {
			refusal = fmt.Errorf("%w (the alarm could not be raised at the collector: %v)", refusal, err)
		}
	}
	return refusal
}

// sameChain refuses a collector that holds more than this journal, or another event at its last
// position. A collector that holds nothing disagrees with nothing.
func sameChain(ctx context.Context, sink PositionedSink, events []Event, head uint64, headHash string) error {
	if head == 0 {
		return nil
	}
	last := sequenceOf(events)
	if head > last {
		return fmt.Errorf("the collector committed through sequence %d but the local journal ends at %d — the host holds less history than it already shipped; the missing events exist off-host and their absence here is an incident%s", head, last, agreementAt(ctx, sink, events))
	}
	// Indexing, not searching: verifyEvents guarantees sequences are contiguous from 1
	// (it refuses any event whose sequence is not len(events)+1), so event N lives at
	// N-1. If that contiguity rule ever gains an exception, this line is the one that
	// breaks with it — the guarantee, not the luck, is what makes it an index.
	local := events[head-1]
	if local.Hash != headHash {
		search, cancel := context.WithTimeout(ctx, receiptSearchLimit)
		defer cancel()
		return fmt.Errorf("the journal's event at sequence %d does not match what this site already shipped (collector hash %s) — the journal was rewritten after the off-host copy was made; %s", head, headHash, firstDifference(search, sink, events, head, headHash))
	}
	return nil
}

// agreementAt says, for a collector that holds more than this journal, whether the two agree at the
// journal's last event.
func agreementAt(ctx context.Context, sink PositionedSink, events []Event) string {
	last := sequenceOf(events)
	if last == 0 {
		return ""
	}
	search, cancel := context.WithTimeout(ctx, receiptSearchLimit)
	defer cancel()
	theirs, err := heldHash(search, sink, last)
	switch {
	case err != nil:
		return fmt.Sprintf("; whether the two agree at event %d is not known", last)
	case theirs == events[last-1].Hash:
		return fmt.Sprintf("; the collector reports the same event %d", last)
	}
	return "; " + firstDifference(search, sink, events, last, theirs)
}

// firstDifference names the first event the two chains do not share, knowing that they differ at
// event high. Each hash covers every event before it, so agreement at one position is agreement up to
// it, and a binary search finds the point. The receipts' signatures are not checked: this is what the
// collector REPORTS, for the operator, and decides nothing.
func firstDifference(ctx context.Context, sink PositionedSink, events []Event, high uint64, theirs string) string {
	known, low := high, uint64(1)
	for low < high {
		middle := low + (high-low)/2
		hash, err := heldHash(ctx, sink, middle)
		if err != nil {
			return fmt.Sprintf("they differ at or before event %d", known)
		}
		if hash == events[middle-1].Hash {
			low = middle + 1
		} else {
			high, theirs = middle, hash
		}
	}
	return fmt.Sprintf("the collector reports they first differ at event %d: ours %s, the collector's %s", high, events[high-1].Hash, theirs)
}

// heldHash is the hash the collector reports at one position of this stream.
func heldHash(ctx context.Context, sink PositionedSink, sequence uint64) (string, error) {
	receipts, ok := sink.(receiptSink)
	if !ok {
		return "", errors.New("this sink gives no receipts")
	}
	receipt, err := receipts.Receipt(ctx, sequence)
	if err != nil {
		return "", err
	}
	if !auditHashPattern.MatchString(receipt.EventHash) {
		return "", errors.New("the receipt names no event hash")
	}
	return receipt.EventHash, nil
}

// raiseLossAlarm tells the collector's operator that the collector ends before what it had confirmed.
func raiseLossAlarm(ctx context.Context, sink PositionedSink, shipped highWaterMark, head uint64) error {
	alarms, ok := sink.(alarmSink)
	if !ok {
		return errors.New("this sink raises no alarms")
	}
	return alarms.ReportAlarm(ctx, shipped.Sequence, shipped.Hash, fmt.Sprintf(
		"this host's mark records event %d as acknowledged but this collector holds only %d under this client certificate: events it confirmed are missing, or the certificate changed without a hand-over", shipped.Sequence, head))
}

func clientCertificateOf(sink Sink) string {
	identified, ok := sink.(identifiedSink)
	if !ok {
		return ""
	}
	return identified.ClientCertificateSHA256()
}

// certificateChanged reports whether the .shipped mark was written under another client certificate than
// this sink's. An older mark names none, and says nothing either way.
func certificateChanged(sink Sink, shipped highWaterMark) bool {
	current := clientCertificateOf(sink)
	return shipped.ClientCertSHA256 != "" && current != "" && shipped.ClientCertSHA256 != current
}

func errCertificateChanged(sink Sink, shipped highWaterMark, head uint64) error {
	return fmt.Errorf("the client certificate changed: our mark records sequence %d as acknowledged under certificate %s, and the collector holds %d under the current one, %s. The events are filed under the old certificate: hand it over to the new one first (deploy/baremetal/AUDIT-COLLECTOR.md, 4.3). Nothing was sent, and no statement is signed for this case: it would split the stream for good", shipped.Sequence, shipped.ClientCertSHA256, head, clientCertificateOf(sink))
}

// unfinishedRecovery is the authorization that no collector-recovered follows, if there is one, whatever other records came
// after it. Until it is finished the daemon stays out: one event sent would otherwise make the case look like ordinary lag.
func unfinishedRecovery(events []Event) (authorization Event, unfinished bool) {
	authorization, finished, ok := LastCollectorAuthorization(events)
	return authorization, ok && !finished
}

func sequenceOf(events []Event) uint64 {
	if len(events) == 0 {
		return 0
	}
	return events[len(events)-1].Sequence
}

// readShippedForReconcile reads the collector-acknowledged mark. A missing mark is sequence 0: nothing is
// known to have been acknowledged, so nothing can be seen to have been lost.
func readShippedForReconcile(journalPath string) (highWaterMark, error) {
	shipped, err := readShippedMark(journalPath)
	if err != nil {
		return highWaterMark{}, err
	}
	return shipped, nil
}
