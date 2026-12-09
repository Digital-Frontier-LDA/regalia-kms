package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
)

// THE SEQUENCE RECOVERY DRILL (regalia-kms-47g, chain track G-C3): sign, CheckTx refuses, the
// account is wedged, recover from a trusted chain observation, the next transaction signs -- every
// step audited, and no sequence executed twice.
//
// The KMS half is the production code: the parser's transaction, policy.Engine over the durable
// policy.FileState journal, the audit.Recorder journal, and recoverCosmosSequence, the operator op.
// The chain half is a model, drillChain, holding the one rule the drill is about: an account
// sequence executes at most once, CheckTx refuses any other sequence than the next, and a CheckTx
// refusal does not advance it. Signing is a software P-256 key over a digest that binds the
// sequence, as the SignDoc's AuthInfo does; the token and the real broadcast are covered by the
// devnet e2e (e2e/cosmos-simapp-kms-tx.sh), not here. The "daemon" is the engine, journal and
// recorder held open between start and stop, so the recovery runs with them closed, as the
// procedure requires.

type drillTx struct {
	sequence  uint64
	digest    [32]byte
	signature []byte
}

type drillChain struct {
	next      uint64
	key       *ecdsa.PublicKey
	executed  map[uint64][32]byte
	refuseOne string // the next CheckTx refuses for this reason, without advancing the sequence
}

func (chain *drillChain) broadcast(tx drillTx) error {
	if reason := chain.refuseOne; reason != "" {
		chain.refuseOne = ""
		return fmt.Errorf("CheckTx: %s", reason)
	}
	if tx.sequence != chain.next {
		return fmt.Errorf("CheckTx: account sequence mismatch, expected %d, got %d", chain.next, tx.sequence)
	}
	if !ecdsa.VerifyASN1(chain.key, tx.digest[:], tx.signature) {
		return errors.New("CheckTx: signature verification failed")
	}
	chain.executed[tx.sequence] = tx.digest
	chain.next++
	return nil
}

type sequenceDrill struct {
	t                    *testing.T
	statePath, auditPath string
	policies             []policy.Policy
	tx                   *policy.CosmosTransaction
	signDoc              []byte
	key                  *ecdsa.PrivateKey
	chain                *drillChain
	now                  time.Time
	requests             int

	state    *policy.FileState
	engine   *policy.Engine
	recorder *audit.Recorder
}

var drillDigests = recoveryDigests{
	registry: "sha256:" + strings.Repeat("1", 64), policy: "sha256:" + strings.Repeat("2", 64), rbac: "sha256:" + strings.Repeat("3", 64),
}

func newSequenceDrill(t *testing.T) *sequenceDrill {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "internal", "policy", "testdata", "signdoc-akashnet2-msgsend.hex"))
	if err != nil {
		t.Fatal(err)
	}
	signDoc, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	tx, err := policy.ParseCosmosSignDoc(signDoc)
	if err != nil {
		t.Fatalf("the fixture SignDoc was refused: %v", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	directory := t.TempDir()
	return &sequenceDrill{
		t: t, statePath: filepath.Join(directory, "policy-state.jsonl"), auditPath: filepath.Join(directory, "audit.jsonl"),
		policies: []policy.Policy{{
			ID: "wallet-policy", ObjectID: "wallet", Purpose: "cosmos-transaction", Environment: "staging",
			Operation: "sign", Algorithm: "secp256k1", ContentTypes: []string{policy.CosmosSignDocContentType},
			MaxPayloadBytes: 10000, MaxFuture: time.Minute, Cosmos: &policy.CosmosPolicy{
				ChainIDs: []string{tx.ChainID}, AccountNumbers: []uint64{tx.AccountNumber},
				MessageTypes: []string{tx.Messages[0].Type}, Sources: []string{tx.Messages[0].Source},
				Destinations: []string{tx.Messages[0].Destination}, MaxGasLimit: 300000,
				MaxFee: map[string]uint64{"uakt": 10000}, MaxPerTransaction: map[string]uint64{"uakt": 1_000_000},
				MaxPerDay: map[string]uint64{"uakt": 1_000_000_000},
			},
		}},
		tx: tx, signDoc: signDoc, key: key,
		chain: &drillChain{next: 7, key: &key.PublicKey, executed: map[uint64][32]byte{}},
		now:   time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC),
	}
}

func (d *sequenceDrill) clock() time.Time { return d.now }

func (d *sequenceDrill) start() {
	d.t.Helper()
	state, err := policy.OpenFileState(d.statePath)
	if err != nil {
		d.t.Fatalf("the daemon's policy journal did not open: %v", err)
	}
	engine, err := policy.New(d.policies, state, d.clock)
	if err != nil {
		d.t.Fatal(err)
	}
	recorder, err := audit.Open(d.auditPath, nil)
	if err != nil {
		d.t.Fatalf("the daemon's audit journal did not open: %v", err)
	}
	d.state, d.engine, d.recorder = state, engine, recorder
}

func (d *sequenceDrill) stop() {
	d.t.Helper()
	if err := d.recorder.Close(); err != nil {
		d.t.Fatal(err)
	}
	if err := d.state.Close(); err != nil {
		d.t.Fatal(err)
	}
	d.state, d.engine, d.recorder = nil, nil, nil
}

func (d *sequenceDrill) requestID() string {
	d.requests++
	return fmt.Sprintf("00000000-0000-4000-8000-%012d", d.requests)
}

// sign is one signing request through the policy, audited as the coordinator audits it: the
// decision, and on success the journal head it was authorized at.
func (d *sequenceDrill) sign(sequence uint64, nonce string) (drillTx, policy.Decision, string) {
	d.t.Helper()
	transaction := *d.tx
	transaction.Sequence = sequence
	id := d.requestID()
	var sequenceBytes [8]byte
	binary.BigEndian.PutUint64(sequenceBytes[:], sequence)
	digest := sha256.Sum256(append(append(append([]byte{}, d.signDoc...), sequenceBytes[:]...), nonce...))
	decision := d.engine.Evaluate(context.Background(), policy.Request{
		RequestID: id, Principal: "spiffe://regalia/workload/drill", ObjectID: "wallet",
		Purpose: "cosmos-transaction", Environment: "staging", Operation: "sign", Algorithm: "secp256k1",
		ContentType: policy.CosmosSignDocContentType, PayloadBytes: int64(len(d.signDoc)),
		ExpiresAt: d.now.Add(30 * time.Second), Nonce: nonce, Cosmos: &transaction,
		PayloadSHA256: hex.EncodeToString(digest[:]),
	})
	draft := audit.Draft{
		Timestamp: d.now, RequestID: id, Principal: "spiffe://regalia/workload/drill", Decision: "deny",
		ObjectID: "wallet", Purpose: "cosmos-transaction", Operation: "sign",
		Outcome:        fmt.Sprintf("policy-%s:%s", decision.Code, decision.Rule),
		RegistryDigest: drillDigests.registry, PolicyDigest: drillDigests.policy, RBACDigest: drillDigests.rbac,
	}
	var tx drillTx
	if decision.Allowed {
		tx = drillTx{sequence: sequence, digest: digest}
		signature, err := ecdsa.SignASN1(rand.Reader, d.key, tx.digest[:])
		if err != nil {
			d.t.Fatal(err)
		}
		tx.signature = signature
		draft.Decision, draft.Outcome = "allow", "signed"
		draft.PolicySequence, draft.PolicyHash = d.state.Head()
	}
	if err := d.recorder.Record(context.Background(), draft, false); err != nil {
		d.t.Fatalf("auditing request %s: %v", id, err)
	}
	return tx, decision, id
}

func (d *sequenceDrill) recover(input sequenceRecoveryInput) (string, error) {
	d.t.Helper()
	engine, err := policy.New(d.policies, discardingState{}, d.clock)
	if err != nil {
		d.t.Fatal(err)
	}
	var out strings.Builder
	err = recoverCosmosSequence(d.statePath, d.auditPath, engine, drillDigests, input, d.clock, &out)
	return out.String(), err
}

func (d *sequenceDrill) auditEvents() []audit.Event {
	d.t.Helper()
	events, err := audit.VerifyIntegrity(d.auditPath)
	if err != nil {
		d.t.Fatalf("the audit journal does not verify: %v", err)
	}
	return events
}

// recoveryOutcomes are the first words of the drill's recovery audit records, in order.
func (d *sequenceDrill) recoveryRecords() []audit.Event {
	d.t.Helper()
	var records []audit.Event
	for _, event := range d.auditEvents() {
		if event.Operation == sequenceRecoveryOperation {
			records = append(records, event)
		}
	}
	return records
}

func outcomesOf(records []audit.Event) string {
	var outcomes []string
	for _, event := range records {
		outcomes = append(outcomes, strings.Fields(event.Outcome)[0])
	}
	return strings.Join(outcomes, ",")
}

func TestTheSequenceRecoveryDrill(t *testing.T) {
	d := newSequenceDrill(t)
	d.start()

	// 1. SIGN, AND CHECKTX REFUSES. The journal spends 7; the chain still expects 7.
	first, decision, failedRequest := d.sign(7, "nonce_drill_first_7")
	if !decision.Allowed {
		t.Fatalf("the first transaction was refused: %#v", decision)
	}
	d.chain.refuseOne = "insufficient fees"
	if err := d.chain.broadcast(first); err == nil || d.chain.next != 7 {
		t.Fatalf("the drill's CheckTx refusal did not happen as staged: err=%v next=%d", err, d.chain.next)
	}

	// 2. THE WEDGE. The chain's sequence is refused as a repeat.
	if _, decision, _ := d.sign(7, "nonce_drill_retry_7"); decision.Allowed || decision.Rule != "sequence" {
		t.Fatalf("before recovery, the chain's sequence 7 was not refused by the policy: %#v", decision)
	}

	trusted := sequenceRecoveryInput{
		ObjectID: "wallet", ChainID: d.tx.ChainID, AccountNumber: d.tx.AccountNumber,
		ObservedNext: d.chain.next, ObservedHeight: 1000, Source: policy.SequenceObservationAccountQuery,
		Operator: "drill-operator", FailedRequestID: failedRequest,
	}

	// 3. NOT WHILE THE DAEMON HOLDS THE JOURNAL. Refused, and nothing is audited or written.
	headBefore, _ := d.state.Head()
	auditBefore := len(d.auditEvents())
	if _, err := d.recover(trusted); err == nil || !strings.Contains(err.Error(), "stop the daemon first") {
		t.Fatalf("a recovery ran while the daemon held the policy journal: %v", err)
	}
	if head, _ := d.state.Head(); head != headBefore || len(d.auditEvents()) != auditBefore {
		t.Fatal("a recovery refused for the journal lock still changed a journal")
	}
	d.stop()

	// 4. NOT FROM A BROADCAST ANSWER, nor forward. Refused, and the refusals audited.
	untrusted := trusted
	untrusted.Source = "checktx-response"
	if _, err := d.recover(untrusted); !errors.Is(err, policy.ErrSequenceRecovery) {
		t.Fatalf("a recovery from a broadcast answer was not refused: %v", err)
	}
	forward := trusted
	forward.ObservedNext, forward.ObservedHeight = 12, 1001
	if _, err := d.recover(forward); !errors.Is(err, policy.ErrSequenceRecovery) {
		t.Fatalf("a forward recovery was not refused: %v", err)
	}

	// 5. RECOVER FROM A TRUSTED CHAIN OBSERVATION. One slot back: no signature above 7 exists, so
	// nothing is orphaned above it; the live signature AT 7 is listed, as it competes for 7.
	out, err := d.recover(trusted)
	if err != nil {
		t.Fatalf("the recovery from a trusted observation was refused: %v", err)
	}
	if !strings.Contains(out, "now expects sequence 7 (the journal expected 8)") || !strings.Contains(out, "live signature: sequence=7 nonce=nonce_drill_first_7") {
		t.Fatalf("the recovery did not report what it changed and which signature stays live: %q", out)
	}
	again := trusted
	again.ObservedHeight = 1002
	if _, err := d.recover(again); !errors.Is(err, policy.ErrSequenceRecovery) {
		t.Fatalf("a second recovery of a recovered account was not refused: %v", err)
	}

	// 6. THE NEXT TRANSACTION SIGNS, after a daemon restart that replays the recovery.
	d.start()
	if _, decision, _ := d.sign(7, "nonce_drill_first_7"); decision.Allowed || decision.Code != policy.CodeReplay {
		t.Fatalf("after recovery the failed request's nonce was spendable again: %#v", decision)
	}
	next, decision, _ := d.sign(7, "nonce_drill_recovered_7")
	if !decision.Allowed {
		t.Fatalf("after recovery the chain's sequence 7 did not sign: %#v", decision)
	}
	if err := d.chain.broadcast(next); err != nil {
		t.Fatalf("the recovered transaction was refused by the chain: %v", err)
	}
	// 7. The pre-recovery signature for 7 competed for the same slot and lost: refused.
	if err := d.chain.broadcast(first); err == nil {
		t.Fatal("the pre-recovery signature for 7 executed after the recovered one: a sequence executed twice")
	}
	following, decision, _ := d.sign(8, "nonce_drill_recovered_8")
	if !decision.Allowed {
		t.Fatalf("sequence 8 did not sign: %#v", decision)
	}
	if err := d.chain.broadcast(following); err != nil {
		t.Fatalf("sequence 8 was refused by the chain: %v", err)
	}
	if len(d.chain.executed) != 2 || d.chain.executed[7] != next.digest {
		t.Fatalf("the chain executed %d transactions, want the recovered 7 and the next 8", len(d.chain.executed))
	}
	d.stop()

	// 8. ALL OF IT AUDITED, and the policy journal holds the recovery as a verified event.
	summary, err := policy.VerifyState(d.statePath)
	if err != nil {
		t.Fatalf("the policy journal does not verify after the drill: %v", err)
	}
	// Reservations: 7 before; 7, 8 after. The recovery is the second journal event.
	if summary.Reservations != 3 || summary.SequenceRecoveries != 1 || summary.HeadSequence != 4 {
		t.Fatalf("policy journal summary %+v, want 3 reservations, 1 sequence recovery, head 4", summary)
	}
	signs := 0
	for _, event := range d.auditEvents() {
		if event.Operation == "sign" {
			signs++
		}
	}
	// 7, 7 (sequence), then after the restart 7 (replay), 7, 8.
	if signs != 5 {
		t.Fatalf("%d sign records, want 5", signs)
	}
	recoveries := d.recoveryRecords()
	// A refused recovery is checked before its first record, so it writes one denial and no "allow"
	// (the #804 review, N1); only the recovery that is applied records its intent and live signature.
	want := "sequence-recovery-refused," + // the broadcast answer
		"sequence-recovery-refused," + // forward
		"sequence-recovery-requested,sequence-recovery-orphan,sequence-recovered," + // the trusted observation
		"sequence-recovery-refused" // the second run
	if got := outcomesOf(recoveries); got != want {
		t.Fatalf("recovery audit records\n got %s\nwant %s", got, want)
	}
	for index, event := range recoveries {
		if event.Principal != "operator:drill-operator" || event.ObjectID != "wallet" {
			t.Errorf("a recovery record does not name its operator and object: %+v", event)
		}
		if applied := index >= 2 && index <= 4; (event.Decision == "allow") != applied {
			t.Errorf("record %d (%s) has decision %q: only the applied recovery's records are allowed", index, strings.Fields(event.Outcome)[0], event.Decision)
		}
	}
	recovered := recoveries[4]
	if recovered.Decision != "allow" || recovered.PolicySequence != 2 || !strings.Contains(recovered.Outcome, "expected_before=8") ||
		!strings.Contains(recovered.Outcome, "observed_next_sequence=7") || !strings.Contains(recovered.Outcome, "source=account-query") ||
		!strings.Contains(recovered.Outcome, "failed_request_id="+failedRequest) {
		t.Fatalf("the recovery's outcome record does not carry its observation and the journal event it wrote: %+v", recovered)
	}
	if orphan := recoveries[3]; !strings.Contains(orphan.Outcome, "sequence=7 nonce_hex="+hex.EncodeToString([]byte("nonce_drill_first_7"))+" payload_sha256="+hex.EncodeToString(first.digest[:])) {
		t.Fatalf("the live signature was not audited with its sequence, nonce and payload digest: %+v", orphan)
	}
	// The denial names the rule and the typed value's length, never the refused value itself.
	if refused := recoveries[0]; refused.Decision != "deny" || !strings.Contains(refused.Outcome, "rule=source ") ||
		!strings.Contains(refused.Outcome, "source_length=16") || strings.Contains(refused.Outcome, "checktx-response") {
		t.Fatalf("the refused broadcast-answer recovery was not audited as a denial: %+v", refused)
	}
}

// S1, THE DRILL VARIANT: ONE INTENT, TWO SEQUENCES. The journal signs 7 (CheckTx refuses it) and then
// 8 (the chain refuses it: 7 is unfilled). The obvious next move is to re-request the slot-8
// transfer at the recovered 7, and that executes it twice: once at 7, and once more when the old
// slot-8 signature, still valid on chain, lands at 8. The op refuses the recovery until the operator
// acknowledges the orphaned signature, and lists it to the operator either way. The refusal is
// audited as one denial; the live signatures are audited when the recovery is applied.
func TestARecoveryOverOrphanedSignaturesNeedsAcknowledgementAndListsThem(t *testing.T) {
	d := newSequenceDrill(t)
	d.start()
	first, _, failedRequest := d.sign(7, "nonce_drill_first_7")
	d.chain.refuseOne = "insufficient fees"
	if err := d.chain.broadcast(first); err == nil {
		t.Fatal("the staged CheckTx refusal did not happen")
	}
	slot8, decision, _ := d.sign(8, "nonce_drill_transfer_x")
	if !decision.Allowed {
		t.Fatalf("sequence 8 was refused by the policy: %#v", decision)
	}
	if err := d.chain.broadcast(slot8); err == nil {
		t.Fatal("the chain executed 8 while it expected 7")
	}
	d.stop()

	input := sequenceRecoveryInput{
		ObjectID: "wallet", ChainID: d.tx.ChainID, AccountNumber: d.tx.AccountNumber,
		ObservedNext: 7, ObservedHeight: 1000, Source: policy.SequenceObservationAccountQuery,
		Operator: "drill-operator", FailedRequestID: failedRequest,
	}
	slot8Line := "live signature: sequence=8 nonce=nonce_drill_transfer_x payload_sha256=" + hex.EncodeToString(slot8.digest[:])
	out, err := d.recover(input)
	if !errors.Is(err, policy.ErrSequenceRecovery) || !strings.Contains(err.Error(), "orphaned signatures") {
		t.Fatalf("a recovery orphaning the slot-8 signature was not refused: %v", err)
	}
	if !strings.Contains(out, slot8Line) {
		t.Fatalf("the refusal did not list the orphaned slot-8 signature:\n%s", out)
	}
	if got := outcomesOf(d.recoveryRecords()); got != "sequence-recovery-refused" {
		t.Fatalf("the refused recovery's audit records: %s", got)
	}

	input.AcknowledgeOrphans, input.ObservedHeight = true, 1001
	out, err = d.recover(input)
	if err != nil {
		t.Fatalf("the acknowledged recovery was refused: %v", err)
	}
	if !strings.Contains(out, slot8Line) || !strings.Contains(out, "never re-request its intent at a different sequence") {
		t.Fatalf("the acknowledged recovery did not list the live signature and the rule:\n%s", out)
	}
	recovered := d.recoveryRecords()
	if last := recovered[len(recovered)-1]; !strings.HasPrefix(last.Outcome, "sequence-recovered") || !strings.Contains(last.Outcome, "acknowledged_orphaned_signatures=true") {
		t.Fatalf("the acknowledgement is not in the outcome record: %+v", last)
	}

	// WHY THE ACKNOWLEDGEMENT EXISTS: the slot-8 transfer re-requested at 7 executes, and then the
	// old slot-8 signature for the same transfer executes too. The procedure forbids this request.
	d.start()
	again, decision, _ := d.sign(7, "nonce_drill_transfer_x_again")
	if !decision.Allowed {
		t.Fatalf("after recovery 7 did not sign: %#v", decision)
	}
	if err := d.chain.broadcast(again); err != nil {
		t.Fatal(err)
	}
	if err := d.chain.broadcast(slot8); err != nil {
		t.Fatalf("the orphaned slot-8 signature did not become executable once 7 was filled: %v", err)
	}
	if len(d.chain.executed) != 2 {
		t.Fatalf("the chain executed %d transactions", len(d.chain.executed))
	}
	d.stop()
}

// THE BELOW-FIRST-RESERVATION DRILL (regalia-kms-n4xu): A TOO-HIGH FIRST REQUEST, AUDITED END TO END.
// The account's first request carries 100, the chain expects 95: CheckTx refuses it, and the journal
// is wedged AHEAD of the chain with no path back below the first sequence it reserved. The op
// refuses until the operator acknowledges, then re-anchors to the trusted observation of 95. Every
// record of that recovery names the flag and the old and new sequences, 95 signs next, and the old
// signatures for 100 and 101 are refused by the chain: a sequence signs at most once.
func TestABelowFirstReservationRecoveryIsAuditedAndReanchorsWithoutDoubleSigning(t *testing.T) {
	d := newSequenceDrill(t)
	d.chain.next = 95
	d.start()
	// 1. THE FIRST REQUEST CARRIES A SEQUENCE ABOVE THE CHAIN'S, AND CHECKTX REFUSES IT. The journal
	// spends 100; the chain still expects 95.
	first, decision, failedRequest := d.sign(100, "nonce_below_floor_first_100")
	if !decision.Allowed {
		t.Fatalf("the first request was refused by the policy, so the wedge cannot arise: %#v", decision)
	}
	d.chain.refuseOne = "insufficient fees"
	if err := d.chain.broadcast(first); err == nil || d.chain.next != 95 {
		t.Fatalf("the drill's CheckTx refusal did not happen as staged: err=%v next=%d", err, d.chain.next)
	}
	// 2. THE WEDGE, ONE STEP DEEPER: the journal signs 101, which the chain cannot use while 95 is
	// unfilled.
	next101, decision, _ := d.sign(101, "nonce_below_floor_second_101")
	if !decision.Allowed {
		t.Fatalf("sequence 101 was refused by the policy: %#v", decision)
	}
	if err := d.chain.broadcast(next101); err == nil {
		t.Fatal("the chain executed 101 while it expected 95")
	}
	d.stop()

	base := sequenceRecoveryInput{
		ObjectID: "wallet", ChainID: d.tx.ChainID, AccountNumber: d.tx.AccountNumber,
		ObservedNext: d.chain.next, ObservedHeight: 1000, Source: policy.SequenceObservationAccountQuery,
		Operator: "drill-operator", FailedRequestID: failedRequest,
	}
	// 3. WITHOUT THE ACKNOWLEDGEMENT: refused as below-first-reservation, audited as one denial that
	// names the rule.
	if _, err := d.recover(base); !errors.Is(err, policy.ErrSequenceRecovery) || !strings.Contains(err.Error(), "below the first sequence") {
		t.Fatalf("a below-floor recovery without the acknowledgement was not refused: %v", err)
	}
	// And it still needs the orphan acknowledgement, because 100 and 101 are both above 95 and stay
	// live.
	base.AcknowledgeBelowFirstReservation = true
	if _, err := d.recover(base); !errors.Is(err, policy.ErrSequenceRecovery) || !strings.Contains(err.Error(), "orphaned signatures") {
		t.Fatalf("a below-floor recovery over live signatures without the orphan acknowledgement was not refused: %v", err)
	}
	base.AcknowledgeOrphans = true

	// 4. WITH BOTH ACKNOWLEDGEMENTS: the recovery re-anchors the account to the observation.
	out, err := d.recover(base)
	if err != nil {
		t.Fatalf("the acknowledged below-floor recovery was refused: %v", err)
	}
	if !strings.Contains(out, "now expects sequence 95 (the journal expected 102)") {
		t.Fatalf("the recovery did not report the re-anchor:\n%s", out)
	}

	// 5. THE RECOVERY IS AUDITED: every record that carries the detail names the flag and the new
	// sequence; the applied recovery's outcome names the old sequence (expected_before) as well, so
	// the re-anchor -- old 102, new 95 -- is audited together. The orphan records carry the live
	// signatures (100 and 101), not the detail.
	records := d.recoveryRecords() // audit.VerifyIntegrity passes inside
	if got := outcomesOf(records); got != "sequence-recovery-refused,sequence-recovery-refused,sequence-recovery-requested,sequence-recovery-orphan,sequence-recovery-orphan,sequence-recovered" {
		t.Fatalf("recovery audit records\n got %s", got)
	}
	for _, index := range []int{0, 1, 2, 5} {
		if !strings.Contains(records[index].Outcome, "acknowledged_below_first_reservation=") ||
			!strings.Contains(records[index].Outcome, "observed_next_sequence=95") {
			t.Errorf("recovery record %d does not name the flag and the new sequence: %+v", index, records[index])
		}
	}
	if recovered := records[5]; recovered.Decision != "allow" || !strings.Contains(recovered.Outcome, "expected_before=102") ||
		!strings.Contains(recovered.Outcome, "acknowledged_below_first_reservation=true") {
		t.Errorf("the recovery's outcome record does not name the old sequence and the flag: %+v", recovered)
	}
	for _, index := range []int{0, 1} {
		if strings.Contains(records[index].Outcome, "expected_before=") {
			t.Errorf("recovery record %d is a denial and names expected_before: %+v", index, records[index])
		}
	}
	// THE INTENT RECORD NAMES THE OLD SEQUENCE TOO (the #804 review, #2): it is written before the
	// policy journal is touched, so the re-anchor's old and new sequences are in the same record.
	if requested := records[2]; !strings.Contains(requested.Outcome, "expected_before=102") {
		t.Errorf("the intent record does not name the sequence the recovery replaced: %+v", requested)
	}
	if refused := records[1]; refused.Decision != "deny" || !strings.Contains(refused.Outcome, "rule=unacknowledged-orphans") {
		t.Errorf("the second denial does not name the orphan rule: %+v", refused)
	}
	if !strings.Contains(records[3].Outcome, "sequence=100 nonce_hex=") || !strings.Contains(records[4].Outcome, "sequence=101 nonce_hex=") {
		t.Errorf("the orphan records do not name the live signatures:\n%s\n%s", records[3].Outcome, records[4].Outcome)
	}
	// The below-floor acknowledgement is journaled too: the event is re-checked at every open.
	if summary, err := policy.VerifyState(d.statePath); err != nil || summary.SequenceRecoveries != 1 {
		t.Fatalf("the below-floor recovery is not in force in the policy journal: %+v %v", summary, err)
	}

	// 6. 95 SIGNS NEXT, and the old signatures for 100 and 101 are refused by the chain: a sequence
	// signs at most once.
	d.start()
	if _, decision, _ := d.sign(95, "nonce_below_floor_first_100"); decision.Allowed || decision.Code != policy.CodeReplay {
		t.Fatalf("after the re-anchor the first request's nonce was spendable again: %#v", decision)
	}
	recovered95, decision, _ := d.sign(95, "nonce_below_floor_recovered_95")
	if !decision.Allowed {
		t.Fatalf("after the below-floor re-anchor sequence 95 did not sign: %#v", decision)
	}
	if err := d.chain.broadcast(recovered95); err != nil {
		t.Fatalf("the re-anchored transaction was refused by the chain: %v", err)
	}
	if err := d.chain.broadcast(first); err == nil {
		t.Fatal("the old signature for 100 executed after the re-anchor: a sequence signed twice")
	}
	if err := d.chain.broadcast(next101); err == nil {
		t.Fatal("the old signature for 101 executed after the re-anchor: a sequence signed twice")
	}
	if len(d.chain.executed) != 1 {
		t.Fatalf("the chain executed %d transactions, want only the re-anchored 95", len(d.chain.executed))
	}
	d.stop()
}

// THE WHOLE STORY OF THE ORPHANED SLOTS (regalia-kms-n4xu), END TO END: a too-high first request,
// an audited re-anchor below the floor, the slots the re-anchor leaves behind, the account wedged
// at them by design, and the operator's way past them once the orphaned transactions have landed.
func TestTheOrphanedSlotsAreNeverSignedAgainAndTheAccountMovesPastThem(t *testing.T) {
	d := newSequenceDrill(t)
	d.chain.next = 95
	d.start()
	// 1. THE ACCOUNT'S FIRST REQUEST CARRIES 100, AND THE CHAIN REFUSES IT. The journal spends
	// 100 and 101; the chain still expects 95.
	first, decision, failedRequest := d.sign(100, "nonce_orphan_first_100")
	if !decision.Allowed {
		t.Fatalf("the first request was refused by the policy: %#v", decision)
	}
	d.chain.refuseOne = "insufficient fees"
	if err := d.chain.broadcast(first); err == nil || d.chain.next != 95 {
		t.Fatalf("the drill's CheckTx refusal did not happen as staged: err=%v next=%d", err, d.chain.next)
	}
	second, decision, _ := d.sign(101, "nonce_orphan_second_101")
	if !decision.Allowed {
		t.Fatalf("sequence 101 was refused by the policy: %#v", decision)
	}
	if err := d.chain.broadcast(second); err == nil {
		t.Fatal("the chain executed 101 while it expected 95")
	}
	d.stop()

	// 2. THE AUDITED RE-ANCHOR BELOW THE FLOOR.
	base := sequenceRecoveryInput{
		ObjectID: "wallet", ChainID: d.tx.ChainID, AccountNumber: d.tx.AccountNumber,
		ObservedNext: 95, ObservedHeight: 1000, Source: policy.SequenceObservationAccountQuery,
		Operator: "drill-operator", FailedRequestID: failedRequest,
		AcknowledgeBelowFirstReservation: true, AcknowledgeOrphans: true,
	}
	out, err := d.recover(base)
	if err != nil {
		t.Fatalf("the acknowledged below-floor recovery was refused: %v", err)
	}
	if !strings.Contains(out, "now expects sequence 95 (the journal expected 102)") {
		t.Fatalf("the recovery did not report the re-anchor:\n%s", out)
	}

	// 3. THE ACCOUNT SIGNS 95 TO 99, AND IS WEDGED AT THE ORPHANED SLOTS: 100 and 101 are refused
	// by name, because a below-first-reservation re-anchor orphaned them.
	d.start()
	for sequence := uint64(95); sequence <= 99; sequence++ {
		signed, decision, _ := d.sign(sequence, fmt.Sprintf("nonce_orphan_caught_up_%d", sequence))
		if !decision.Allowed {
			t.Fatalf("sequence %d did not sign after the re-anchor: %#v", sequence, decision)
		}
		if err := d.chain.broadcast(signed); err != nil {
			t.Fatalf("the chain refused sequence %d: %v", sequence, err)
		}
	}
	for _, sequence := range []uint64{100, 101} {
		if _, decision, _ := d.sign(sequence, fmt.Sprintf("nonce_orphan_again_%d", sequence)); decision.Allowed || decision.Rule != "orphaned-slot" {
			t.Fatalf("the orphaned slot %d was signed again: %#v", sequence, decision)
		}
	}
	d.stop()

	// 4. THE ORPHANED TRANSACTIONS LAND: the chain reaches 102, two slots ahead of the journal.
	if err := d.chain.broadcast(first); err != nil {
		t.Fatalf("the orphaned signature for 100 did not land: %v", err)
	}
	if err := d.chain.broadcast(second); err != nil {
		t.Fatalf("the orphaned signature for 101 did not land: %v", err)
	}
	if d.chain.next != 102 {
		t.Fatalf("the chain expects sequence %d, want 102", d.chain.next)
	}

	// 5. THE OPERATOR'S PATH: a recovery with an observation above the orphaned range, and the
	// acknowledgement that says those slots were spent on chain. Without it the move is refused,
	// and the refusal names the way out.
	forward := base
	forward.ObservedNext, forward.ObservedHeight = 102, 2000
	if _, err := d.recover(forward); !errors.Is(err, policy.ErrSequenceRecovery) ||
		!strings.Contains(err.Error(), "-acknowledge-orphaned-slots-executed") {
		t.Fatalf("a forward move across the orphaned slots without the acknowledgement was not refused: %v", err)
	}
	forward.AcknowledgeOrphanedSlotsExecuted = true
	out, err = d.recover(forward)
	if err != nil {
		t.Fatalf("the acknowledged forward move across the orphaned slots was refused: %v", err)
	}
	if !strings.Contains(out, "now expects sequence 102 (the journal expected 100)") {
		t.Fatalf("the forward move did not report what it changed:\n%s", out)
	}

	// 6. 102 SIGNS NEXT: a slot this journal never signed.
	d.start()
	signed, decision, _ := d.sign(102, "nonce_orphan_after_102")
	if !decision.Allowed {
		t.Fatalf("sequence 102 did not sign after the forward move: %#v", decision)
	}
	if err := d.chain.broadcast(signed); err != nil {
		t.Fatalf("the chain refused sequence 102: %v", err)
	}
	d.stop()

	// 7. THE AUDIT RECORDS NAME THE ACKNOWLEDGEMENT, AND THE POLICY JOURNAL HOLDS BOTH RECOVERIES.
	records := d.recoveryRecords() // audit.VerifyIntegrity passes inside
	if got := outcomesOf(records); got != "sequence-recovery-requested,sequence-recovery-orphan,sequence-recovery-orphan,sequence-recovered,"+
		"sequence-recovery-refused,sequence-recovery-requested,sequence-recovered" {
		t.Fatalf("recovery audit records\n got %s", got)
	}
	if last := records[len(records)-1]; !strings.Contains(last.Outcome, "acknowledged_orphaned_slots_executed=true") ||
		!strings.Contains(last.Outcome, "observed_next_sequence=102") {
		t.Fatalf("the forward move's outcome record does not name the acknowledgement and the sequence: %+v", last)
	}
	// THE DENIAL IS FOUND BY ITS OUTCOME, NOT BY ITS POSITION: the audit trail's order is not a
	// fact this test should depend on.
	var denied *audit.Event
	for index := range records {
		if strings.HasPrefix(records[index].Outcome, "sequence-recovery-refused") {
			denied = &records[index]
			break
		}
	}
	if denied == nil || denied.Decision != "deny" || !strings.Contains(denied.Outcome, "rule=forward-over-orphaned-slots") {
		t.Fatalf("the refusal of the unacknowledged forward move does not name its rule: %+v", denied)
	}
	summary, err := policy.VerifyState(d.statePath)
	if err != nil || summary.SequenceRecoveries != 2 {
		t.Fatalf("the two recoveries are not in force in the policy journal: %+v %v", summary, err)
	}
}

// THE INTENT RECORD NAMES THE SEQUENCE THE RECOVERY REPLACED (the #804 review, #2). It is written
// BEFORE the policy journal is touched, so without the old sequence the audit trail says what the
// recovery observed but not what it moved: a crash between the intent and the outcome would leave
// the old sequence in the policy journal's event alone.
func TestTheIntentRecordNamesTheSequenceTheRecoveryReplaced(t *testing.T) {
	d := newSequenceDrill(t)
	d.start()
	first, _, failedRequest := d.sign(7, "nonce_drill_first_7")
	d.chain.refuseOne = "insufficient fees"
	_ = d.chain.broadcast(first)
	d.stop()
	// The journal spent 7 and the chain never used it: the journal expects 8.
	if _, err := d.recover(sequenceRecoveryInput{
		ObjectID: "wallet", ChainID: d.tx.ChainID, AccountNumber: d.tx.AccountNumber,
		ObservedNext: 7, ObservedHeight: 1000, Source: policy.SequenceObservationAccountQuery,
		Operator: "drill-operator", FailedRequestID: failedRequest,
	}); err != nil {
		t.Fatalf("the recovery was refused: %v", err)
	}
	records := d.recoveryRecords()
	requested := records[0]
	if !strings.HasPrefix(requested.Outcome, "sequence-recovery-requested") ||
		!strings.Contains(requested.Outcome, "expected_before=8") {
		t.Fatalf("the intent record does not name the sequence the recovery replaced: %+v", requested)
	}
	if !strings.Contains(requested.Outcome, "observed_next_sequence=7") {
		t.Fatalf("the intent record does not name the sequence it moved to: %+v", requested)
	}
}

// S2: A FAULT AFTER THE APPEND IS INDETERMINATE, NEVER "REFUSED". The high-water mark cannot be
// written after the recovery event is durable; the op prints and audits an indeterminate outcome,
// and the recovery is in force (the journal verifies with it).
func TestAFaultAfterTheAppendIsAuditedAsIndeterminateNotRefused(t *testing.T) {
	d := newSequenceDrill(t)
	d.start()
	first, _, failedRequest := d.sign(7, "nonce_drill_first_7")
	d.chain.refuseOne = "insufficient fees"
	_ = d.chain.broadcast(first)
	d.stop()
	blocker := d.statePath + ".high-water.tmp"
	if err := os.Mkdir(blocker, 0o700); err != nil {
		t.Fatal(err)
	}
	out, err := d.recover(sequenceRecoveryInput{
		ObjectID: "wallet", ChainID: d.tx.ChainID, AccountNumber: d.tx.AccountNumber,
		ObservedNext: 7, ObservedHeight: 1000, Source: policy.SequenceObservationAccountQuery,
		Operator: "drill-operator", FailedRequestID: failedRequest,
	})
	if !errors.Is(err, policy.ErrRecoveryIndeterminate) || errors.Is(err, policy.ErrSequenceRecovery) || errors.Is(err, errRecoveryAppliedUnaudited) {
		t.Fatalf("a high-water fault after the append was not indeterminate: %v", err)
	}
	if !strings.Contains(out, "INDETERMINATE") || !strings.Contains(out, "-verify-policy-state") {
		t.Fatalf("the operator was not told the outcome is indeterminate and to verify first:\n%s", out)
	}
	if got := outcomesOf(d.recoveryRecords()); got != "sequence-recovery-requested,sequence-recovery-orphan,sequence-recovery-indeterminate" {
		t.Fatalf("the audit trail for an indeterminate recovery: %s", got)
	}
	// THE INDETERMINATE RECORD NAMES THE SEQUENCE THE RECOVERY REPLACED (the #804 review, #2): it
	// is the last record before the outcome is known, so the old sequence belongs in it.
	records := d.recoveryRecords()
	if indeterminate := records[len(records)-1]; !strings.Contains(indeterminate.Outcome, "expected_before=8") ||
		!strings.Contains(indeterminate.Outcome, "observed_next_sequence=7") {
		t.Fatalf("the indeterminate record does not name the sequence the recovery replaced: %+v", indeterminate)
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	summary, err := policy.VerifyState(d.statePath)
	if err != nil || summary.SequenceRecoveries != 1 {
		t.Fatalf("the recovery is not in force after the fault: %+v %v", summary, err)
	}
}

// N2 OF THE #804 REVIEW: A RECOVERY WHOSE RECORDS WOULD NOT FIT THE AUDIT JOURNAL IS REFUSED BEFORE
// ITS FIRST RECORD. Without the bound, a long policy id passes every rule, the recovery event is
// durable, and only then is the success record refused for length. The refusal is one denial and
// the policy journal is untouched; a policy id that brings the widest outcome to exactly the limit
// is the control, and recovers.
func TestARecoveryWhoseOutcomeWouldOverflowTheAuditIsRefusedFirst(t *testing.T) {
	// The bound is the audit journal's own: a field of exactly auditFieldLimit is recorded, one more
	// is refused.
	limitPath := filepath.Join(t.TempDir(), "audit.jsonl")
	limitRecorder, err := audit.Open(limitPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, length := range []int{auditFieldLimit, auditFieldLimit + 1} {
		err := limitRecorder.Record(context.Background(), audit.Draft{
			Timestamp: time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC), RequestID: "00000000-0000-4000-8000-000000000001",
			Principal: "operator:drill-operator", Decision: "deny", ObjectID: "wallet", Operation: sequenceRecoveryOperation,
			Outcome:        strings.Repeat("o", length),
			RegistryDigest: drillDigests.registry, PolicyDigest: drillDigests.policy, RBACDigest: drillDigests.rbac,
		}, false)
		if (err == nil) != (length == auditFieldLimit) {
			t.Fatalf("the audit journal's limit is not %d: an outcome of %d characters gave %v", auditFieldLimit, length, err)
		}
	}
	if err := limitRecorder.Close(); err != nil {
		t.Fatal(err)
	}

	d := newSequenceDrill(t)
	d.start()
	first, _, failedRequest := d.sign(7, "nonce_drill_first_7")
	d.chain.refuseOne = "insufficient fees"
	_ = d.chain.broadcast(first)
	d.stop()
	input := sequenceRecoveryInput{
		ObjectID: "wallet", ChainID: d.tx.ChainID, AccountNumber: d.tx.AccountNumber,
		ObservedNext: 7, ObservedHeight: 1000, Source: policy.SequenceObservationAccountQuery,
		Operator: "drill-operator", FailedRequestID: failedRequest,
	}
	atLimit := auditFieldLimit - widestRecoveryOutcome(recoveryDetail(input, ""))
	if atLimit <= 0 {
		t.Fatalf("the drill's detail alone is over the limit (%d)", atLimit)
	}

	d.policies[0].ID = strings.Repeat("p", atLimit+1)
	_, err = d.recover(input)
	if !errors.Is(err, policy.ErrSequenceRecovery) || !strings.Contains(err.Error(), "over the audit journal's 512") {
		t.Fatalf("a recovery whose outcome would be %d characters was not refused: %v", auditFieldLimit+1, err)
	}
	records := d.recoveryRecords()
	if len(records) != 1 || records[0].Decision != "deny" || !strings.HasPrefix(records[0].Outcome, "sequence-recovery-refused audit-outcome-over-limit length=513 limit=512") {
		t.Fatalf("the over-limit refusal was not audited as one denial: %+v", records)
	}
	if summary, err := policy.VerifyState(d.statePath); err != nil || summary.SequenceRecoveries != 0 || summary.HeadSequence != 1 {
		t.Fatalf("the over-limit refusal changed the policy journal: %+v %v", summary, err)
	}

	d.policies[0].ID = strings.Repeat("p", atLimit)
	if widest := widestRecoveryOutcome(recoveryDetail(input, d.policies[0].ID)); widest != auditFieldLimit {
		t.Fatalf("the control's widest outcome is %d, want exactly %d", widest, auditFieldLimit)
	}
	if _, err := d.recover(input); err != nil {
		t.Fatalf("a recovery whose widest outcome is exactly the limit was refused: %v", err)
	}
	if got := outcomesOf(d.recoveryRecords()); got != "sequence-recovery-refused,sequence-recovery-requested,sequence-recovery-orphan,sequence-recovered" {
		t.Fatalf("the at-limit recovery's audit records: %s", got)
	}
}

// auditMarker is the key-material marker the audit journal refuses in any field. It is composed, and
// every fixture below is built from it at run time, so the repository's secret scanner does not read
// the tests' own fixtures as credentials (.gitleaks.toml: composition, never an allowlist).
var auditMarker = "AGE-SECRET" + "-KEY"

// alternatingCase is s in alternating letter case, the variant a case-sensitive check would miss.
func alternatingCase(s string) string {
	b := []byte(strings.ToLower(s))
	for i := range b {
		if i%2 == 1 && b[i] >= 'a' && b[i] <= 'z' {
			b[i] -= 'a' - 'A'
		}
	}
	return string(b)
}

// C1 OF THE #804 CODERABBIT REVIEW, END TO END: A NONCE THE SIGNING API ACCEPTS BUT THE AUDIT JOURNAL
// REFUSES MUST NOT BLOCK A RECOVERY. A nonce is [A-Za-z0-9_-]{16,128}, so AGE-SECRET-KEY in any
// letter case is a valid nonce; the audit journal refuses that marker in any field. The signature
// at 7 carries such a nonce and is orphaned above nothing but listed at 7, the one at 8 is a normal
// one. Recorded raw, the orphan record is refused and every recovery at or below 7 fails for good.
// Recorded as nonce_hex, the recovery is applied, the audit journal verifies, and the raw nonce
// appears only in the operator's listing.
func TestARecoveryOverAnOrphanWhoseNonceTripsTheAuditSecretScanProceeds(t *testing.T) {
	for _, nonce := range []string{"nonce_drill_" + strings.ToLower(auditMarker) + "_7", "nonce_" + auditMarker + "_00007"} {
		t.Run(nonce, func(t *testing.T) {
			if audit.SafeField("nonce="+nonce) == nil {
				t.Fatalf("the audit journal accepts %q raw: this case no longer tests anything", nonce)
			}
			d := newSequenceDrill(t)
			d.start()
			first, decision, failedRequest := d.sign(7, nonce)
			if !decision.Allowed {
				t.Fatalf("the signing policy refused nonce %q, so the hazard cannot arise: %#v", nonce, decision)
			}
			d.chain.refuseOne = "insufficient fees"
			if err := d.chain.broadcast(first); err == nil {
				t.Fatal("the staged CheckTx refusal did not happen")
			}
			slot8, decision, _ := d.sign(8, "nonce_drill_normal_8")
			if !decision.Allowed {
				t.Fatalf("sequence 8 was refused by the policy: %#v", decision)
			}
			if err := d.chain.broadcast(slot8); err == nil {
				t.Fatal("the chain executed 8 while it expected 7")
			}
			d.stop()

			out, err := d.recover(sequenceRecoveryInput{
				ObjectID: "wallet", ChainID: d.tx.ChainID, AccountNumber: d.tx.AccountNumber,
				ObservedNext: 7, ObservedHeight: 1000, Source: policy.SequenceObservationAccountQuery,
				Operator: "drill-operator", FailedRequestID: failedRequest, AcknowledgeOrphans: true,
			})
			if err != nil {
				t.Fatalf("the recovery over an orphan with nonce %q failed: %v", nonce, err)
			}
			if summary, err := policy.VerifyState(d.statePath); err != nil || summary.SequenceRecoveries != 1 {
				t.Fatalf("the recovery is not in the policy journal: %+v %v", summary, err)
			}
			records := d.recoveryRecords() // audit.VerifyIntegrity passes inside
			if got := outcomesOf(records); got != "sequence-recovery-requested,sequence-recovery-orphan,sequence-recovery-orphan,sequence-recovered" {
				t.Fatalf("the recovery's audit records: %s", got)
			}
			if !strings.Contains(records[1].Outcome, "sequence=7 nonce_hex="+hex.EncodeToString([]byte(nonce))+" ") {
				t.Fatalf("the orphan record does not carry the nonce as nonce_hex: %s", records[1].Outcome)
			}
			for _, record := range records {
				if strings.Contains(record.Outcome, nonce) || strings.Contains(strings.ToUpper(record.Outcome), auditMarker) {
					t.Fatalf("a recovery record carries the raw nonce: %s", record.Outcome)
				}
			}
			// The operator's listing keeps the nonce as the client sent it.
			if !strings.Contains(out, "live signature: sequence=7 nonce="+nonce+" payload_sha256=") {
				t.Fatalf("the operator's listing does not show the raw nonce:\n%s", out)
			}
		})
	}
}

// THE ONE RULE, AS A CONTRACT ROW: whatever nonce the signing API accepts, the orphan line the audit
// journal records passes the audit journal's own checks. Every case variant of the markers the
// audit refuses that a nonce can spell (PRIVATE KEY needs a space, which no nonce has), at the widest
// numbers and the longest nonce, through the real recorder.
func TestEveryAcceptableNonceMakesARecordableOrphanLine(t *testing.T) {
	recorder, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.Close()
	nonces := []string{
		strings.ToLower(auditMarker) + "-0000", auditMarker + "-0000", alternatingCase(auditMarker) + "-0000",
		"x_" + auditMarker + "-1_y", strings.Repeat(auditMarker+"-", 9)[:128],
	}
	for index, nonce := range nonces {
		if audit.SafeField(nonce) == nil {
			t.Fatalf("%q does not trip the audit journal's scanner: this row tests nothing", nonce)
		}
		line := "sequence-recovery-orphan " + liveSignatureLine(policy.OrphanedReservation{
			JournalSequence: ^uint64(0), Sequence: ^uint64(0), Nonce: nonce, PayloadSHA256: strings.Repeat("f", 64),
		})
		if len(line) > auditFieldLimit {
			t.Fatalf("the orphan line for a %d-character nonce is %d characters", len(nonce), len(line))
		}
		err := recorder.Record(context.Background(), audit.Draft{
			Timestamp: time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC), RequestID: fmt.Sprintf("00000000-0000-4000-8000-%012d", index+1),
			Principal: "operator:drill-operator", Decision: "allow", ObjectID: "wallet", Operation: sequenceRecoveryOperation,
			Outcome:        line,
			RegistryDigest: drillDigests.registry, PolicyDigest: drillDigests.policy, RBACDigest: drillDigests.rbac,
		}, false)
		if err != nil {
			t.Errorf("the orphan line for nonce %q was refused by the audit journal: %v", nonce, err)
		}
	}
}

// THE WIDEST DENIAL FITS THE AUDIT JOURNAL. The denial replaces the detail with lengths, so it
// does not grow with the detail -- but the outcome bound does not cover it either, and a denial
// that did not fit would leave the refusal unaudited.
func TestTheWidestDenialFitsTheAuditJournal(t *testing.T) {
	widest := widestRefusedOutcome()
	if widest > auditFieldLimit {
		t.Fatalf("the widest denial is %d characters, over the audit journal's %d", widest, auditFieldLimit)
	}
	recorder, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer recorder.Close()
	if err := recorder.Record(context.Background(), audit.Draft{
		Timestamp: time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC), RequestID: "00000000-0000-4000-8000-000000000001",
		Principal: "operator:drill-operator", Decision: "deny", ObjectID: "wallet", Operation: sequenceRecoveryOperation,
		Outcome:        strings.Repeat("d", widest),
		RegistryDigest: drillDigests.registry, PolicyDigest: drillDigests.policy, RBACDigest: drillDigests.rbac,
	}, false); err != nil {
		t.Fatalf("the widest denial was refused by the audit journal: %v", err)
	}
}

// auditFailingOn is the audit journal with one fault: a record whose outcome starts with prefix is
// refused, as a full disk would refuse it.
type auditFailingOn struct {
	recoveryAudit
	prefix string
}

func (failing auditFailingOn) Record(ctx context.Context, draft audit.Draft, requireRemote bool) error {
	if strings.HasPrefix(draft.Outcome, failing.prefix) {
		return errors.New("append audit event: no space left on device")
	}
	return failing.recoveryAudit.Record(ctx, draft, requireRemote)
}

// C2 OF THE #804 CODERABBIT REVIEW: A RECOVERY WHOSE EVENT IS DURABLE BUT WHOSE OUTCOME RECORD FAILED IS
// APPLIED, AND IS REPORTED SO -- never as REFUSED, which would leave the operator believing nothing
// changed, and a rerun is refused as "not wedged".
func TestARecoveryAppliedButNotAuditedIsReportedAppliedNotRefused(t *testing.T) {
	d := newSequenceDrill(t)
	d.start()
	first, _, failedRequest := d.sign(7, "nonce_drill_first_7")
	d.chain.refuseOne = "insufficient fees"
	_ = d.chain.broadcast(first)
	d.stop()
	genuine := openRecoveryAudit
	t.Cleanup(func() { openRecoveryAudit = genuine })
	openRecoveryAudit = func(path string) (recoveryAudit, error) {
		recorder, err := genuine(path)
		if err != nil {
			return nil, err
		}
		return auditFailingOn{recoveryAudit: recorder, prefix: "sequence-recovered"}, nil
	}
	input := sequenceRecoveryInput{
		ObjectID: "wallet", ChainID: d.tx.ChainID, AccountNumber: d.tx.AccountNumber,
		ObservedNext: 7, ObservedHeight: 1000, Source: policy.SequenceObservationAccountQuery,
		Operator: "drill-operator", FailedRequestID: failedRequest,
	}
	out, err := d.recover(input)
	if !errors.Is(err, errRecoveryAppliedUnaudited) || errors.Is(err, policy.ErrSequenceRecovery) || errors.Is(err, policy.ErrRecoveryIndeterminate) {
		t.Fatalf("an applied recovery with a failed outcome record was not reported as applied-unaudited: %v", err)
	}
	if label := recoveryLabel(err); !strings.Contains(label, "APPLIED_UNAUDITED") || strings.Contains(label, "REFUSED") {
		t.Fatalf("run() would label it %q", label)
	}
	if !strings.Contains(out, "APPLIED_UNAUDITED") || !strings.Contains(out, "-verify-policy-state") {
		t.Fatalf("the operator was not told the recovery is in force and to verify first:\n%s", out)
	}
	if summary, err := policy.VerifyState(d.statePath); err != nil || summary.SequenceRecoveries != 1 {
		t.Fatalf("the recovery is not in force: %+v %v", summary, err)
	}
	if got := outcomesOf(d.recoveryRecords()); got != "sequence-recovery-requested,sequence-recovery-orphan" {
		t.Fatalf("the audit trail of an applied-unaudited recovery: %s", got)
	}
	openRecoveryAudit = genuine
	input.ObservedHeight = 1001
	if _, err := d.recover(input); !errors.Is(err, policy.ErrSequenceRecovery) || !strings.Contains(err.Error(), "not wedged") {
		t.Fatalf("a rerun after an applied-unaudited recovery was not refused as not wedged: %v", err)
	}
}

func TestRecoveryLabels(t *testing.T) {
	for _, row := range []struct {
		err        error
		want, deny string
	}{
		{fmt.Errorf("%w: forward", policy.ErrSequenceRecovery), "sequence recovery REFUSED", ""},
		{fmt.Errorf("%w: sync", policy.ErrRecoveryIndeterminate), "INDETERMINATE", "REFUSED"},
		{fmt.Errorf("%w: disk full", errRecoveryAppliedUnaudited), "APPLIED_UNAUDITED", "REFUSED"},
	} {
		label := recoveryLabel(row.err)
		if !strings.Contains(label, row.want) || (row.deny != "" && strings.Contains(label, row.deny)) {
			t.Errorf("%v is labelled %q, want %q", row.err, label, row.want)
		}
		if row.want != "sequence recovery REFUSED" && !strings.Contains(label, "-verify-policy-state") {
			t.Errorf("%q does not send the operator to -verify-policy-state", label)
		}
	}
}

// AN OPERATOR NAME THE AUDIT JOURNAL WOULD REFUSE IS REFUSED UP FRONT, before any journal is opened
// (the #804 CodeRabbit sweep), not at the first record halfway through the op.
func TestAnOperatorNameTheAuditWouldRefuseIsRefusedBeforeAnyJournalIsOpened(t *testing.T) {
	d := newSequenceDrill(t)
	for _, operator := range []string{"x-" + strings.ToLower(auditMarker) + "-y", "X-" + auditMarker + "-Y", "on call " + strings.ToLower("PRIVATE"+" KEY")} {
		_, err := d.recover(sequenceRecoveryInput{
			ObjectID: "wallet", ChainID: d.tx.ChainID, AccountNumber: d.tx.AccountNumber,
			ObservedNext: 7, ObservedHeight: 1000, Source: policy.SequenceObservationAccountQuery,
			Operator: operator, FailedRequestID: "00000000-0000-4000-8000-000000000001",
		})
		if !errors.Is(err, policy.ErrSequenceRecovery) || !strings.Contains(err.Error(), "operator's name") {
			t.Errorf("operator %q was not refused up front: %v", operator, err)
		}
	}
	for _, path := range []string{d.statePath, d.auditPath} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a refused recovery created %s", path)
		}
	}
}

// A REFUSED RECOVERY'S DENIAL CARRIES THE RULE AND LENGTHS, NOT THE REFUSED VALUES (the #804 CodeRabbit
// sweep). A source refused for its shape that also spells an audit marker would otherwise leave the
// refusal unaudited; here it is one denial, and the audit journal verifies.
func TestARefusedRecoveryIsAuditedByRuleNotByTheRefusedValues(t *testing.T) {
	d := newSequenceDrill(t)
	d.start()
	first, _, failedRequest := d.sign(7, "nonce_drill_first_7")
	d.chain.refuseOne = "insufficient fees"
	_ = d.chain.broadcast(first)
	d.stop()
	for _, source := range []string{"x-" + strings.ToLower(auditMarker) + "-y", "checktx\tresponse"} {
		_, err := d.recover(sequenceRecoveryInput{
			ObjectID: "wallet", ChainID: d.tx.ChainID, AccountNumber: d.tx.AccountNumber,
			ObservedNext: 7, ObservedHeight: 1000, Source: source,
			Operator: "drill-operator", FailedRequestID: failedRequest,
		})
		if !errors.Is(err, policy.ErrSequenceRecovery) || strings.Contains(err.Error(), "could not be audited") {
			t.Fatalf("source %q: not refused, or the refusal went unaudited: %v", source, err)
		}
	}
	records := d.recoveryRecords() // audit.VerifyIntegrity passes inside
	if got := outcomesOf(records); got != "sequence-recovery-refused,sequence-recovery-refused" {
		t.Fatalf("the refusals' audit records: %s", got)
	}
	for _, record := range records {
		if record.Decision != "deny" || !strings.Contains(record.Outcome, "rule=source ") || strings.Contains(strings.ToLower(record.Outcome), "secret") ||
			strings.Contains(record.Outcome, "chain_id=") || strings.Contains(record.Outcome, "failed_request_id=") {
			t.Fatalf("a denial carries a refused value, or not its rule: %+v", record)
		}
	}
}

func TestARecoveryForAnAccountNoPolicyGovernsIsRefusedBeforeAnyJournalIsOpened(t *testing.T) {
	d := newSequenceDrill(t)
	for name, input := range map[string]sequenceRecoveryInput{
		"another object":  {ObjectID: "other", ChainID: d.tx.ChainID, AccountNumber: d.tx.AccountNumber},
		"another chain":   {ObjectID: "wallet", ChainID: "cosmoshub-4", AccountNumber: d.tx.AccountNumber},
		"another account": {ObjectID: "wallet", ChainID: d.tx.ChainID, AccountNumber: d.tx.AccountNumber + 1},
	} {
		input.ObservedNext, input.ObservedHeight, input.Source = 7, 1000, policy.SequenceObservationAccountQuery
		input.Operator, input.FailedRequestID = "drill-operator", "00000000-0000-4000-8000-000000000001"
		if _, err := d.recover(input); err == nil || !strings.Contains(err.Error(), "no Cosmos sign policy") {
			t.Errorf("%s: %v", name, err)
		}
	}
	for _, path := range []string{d.statePath, d.auditPath} {
		if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("a refused recovery created %s", path)
		}
	}
}

func TestTheRecoveryFlagsAreAllRequiredAndNumbersAreDecimal(t *testing.T) {
	complete := sequenceRecoveryFlags{
		objectID: "wallet", chainID: "akashnet-2", accountNumber: "0", observedNext: "0", observedHeight: "12",
		source: "account-query", operator: "oncall", failedRequestID: "00000000-0000-4000-8000-000000000001",
	}
	input, err := parseSequenceRecoveryFlags(complete)
	if err != nil {
		t.Fatalf("a complete set of flags was refused: %v", err)
	}
	// 0 is a real account number and a real sequence, so it must parse as 0, not as "absent".
	if input.AccountNumber != 0 || input.ObservedNext != 0 || input.ObservedHeight != 12 || input.ObjectID != "wallet" {
		t.Fatalf("parsed %+v", input)
	}
	// The acknowledgement flags are optional and default to absent: an operator who does not type
	// -acknowledge-orphaned-signatures, -acknowledge-below-first-reservation or
	// -acknowledge-orphaned-slots-executed is not giving them.
	if input.AcknowledgeOrphans || input.AcknowledgeBelowFirstReservation || input.AcknowledgeOrphanedSlotsExecuted {
		t.Fatalf("the acknowledgement flags were not absent by default: %+v", input)
	}
	complete.acknowledgeBelowFirstReservation = true
	if input, err := parseSequenceRecoveryFlags(complete); err != nil || !input.AcknowledgeBelowFirstReservation {
		t.Fatalf("-acknowledge-below-first-reservation did not parse: %+v %v", input, err)
	}
	complete.acknowledgeOrphanedSlotsExecuted = true
	if input, err := parseSequenceRecoveryFlags(complete); err != nil || !input.AcknowledgeOrphanedSlotsExecuted {
		t.Fatalf("-acknowledge-orphaned-slots-executed did not parse: %+v %v", input, err)
	}
	missing := complete
	missing.observedHeight, missing.operator = "", ""
	if _, err := parseSequenceRecoveryFlags(missing); err == nil || err.Error() != "-recover-cosmos-sequence requires -observed-height, -operator" {
		t.Fatalf("missing flags were not named: %v", err)
	}
	for _, bad := range []string{"-1", "7.0", "0x10", "seven", "18446744073709551616"} {
		wrong := complete
		wrong.observedNext = bad
		if _, err := parseSequenceRecoveryFlags(wrong); err == nil || !strings.Contains(err.Error(), "-observed-next-sequence") {
			t.Errorf("-observed-next-sequence %q was accepted: %v", bad, err)
		}
	}
}

func TestTheRecoveryRequiresAConfiguration(t *testing.T) {
	err := driveRun(t, "-recover-cosmos-sequence", "wallet", "-chain-id", "akashnet-2")
	if err == nil || err.Error() != "-recover-cosmos-sequence requires -config" {
		t.Fatalf("a recovery without -config was not refused as such: %v", err)
	}
}

func TestRecoveryIDsAreTheAuditRequestIDShape(t *testing.T) {
	seen := map[string]bool{}
	for range 64 {
		id, err := newRecoveryID()
		if err != nil {
			t.Fatal(err)
		}
		if len(id) != 36 || strings.Count(id, "-") != 4 || id[14] != '4' || seen[id] {
			t.Fatalf("recovery id %q is not a fresh version-4 UUID", id)
		}
		seen[id] = true
	}
}
