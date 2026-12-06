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
	decision := d.engine.Evaluate(context.Background(), policy.Request{
		RequestID: id, Principal: "spiffe://regalia/workload/drill", ObjectID: "wallet",
		Purpose: "cosmos-transaction", Environment: "staging", Operation: "sign", Algorithm: "secp256k1",
		ContentType: policy.CosmosSignDocContentType, PayloadBytes: int64(len(d.signDoc)),
		ExpiresAt: d.now.Add(30 * time.Second), Nonce: nonce, Cosmos: &transaction,
	})
	draft := audit.Draft{
		Timestamp: d.now, RequestID: id, Principal: "spiffe://regalia/workload/drill", Decision: "deny",
		ObjectID: "wallet", Purpose: "cosmos-transaction", Operation: "sign",
		Outcome:        fmt.Sprintf("policy-%s:%s", decision.Code, decision.Rule),
		RegistryDigest: drillDigests.registry, PolicyDigest: drillDigests.policy, RBACDigest: drillDigests.rbac,
	}
	var tx drillTx
	if decision.Allowed {
		var sequenceBytes [8]byte
		binary.BigEndian.PutUint64(sequenceBytes[:], sequence)
		tx = drillTx{sequence: sequence, digest: sha256.Sum256(append(append(append([]byte{}, d.signDoc...), sequenceBytes[:]...), nonce...))}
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

	// 2. THE WEDGE. The chain's sequence is refused as a repeat; the next one is accepted by the
	// policy and refused by the chain.
	if _, decision, _ := d.sign(7, "nonce_drill_retry_7"); decision.Allowed || decision.Rule != "sequence" {
		t.Fatalf("before recovery, the chain's sequence 7 was not refused by the policy: %#v", decision)
	}
	ahead, decision, _ := d.sign(8, "nonce_drill_ahead_8")
	if !decision.Allowed {
		t.Fatalf("before recovery, sequence 8 was refused by the policy: %#v", decision)
	}
	if err := d.chain.broadcast(ahead); err == nil {
		t.Fatal("the chain model executed sequence 8 while it expected 7")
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

	// 4. NOT FROM A BROADCAST ANSWER. The expected sequence in CheckTx's error text is what the node
	// that answered the broadcast said, not a chain observation. Refused, and the refusal audited.
	untrusted := trusted
	untrusted.Source = "checktx-response"
	if _, err := d.recover(untrusted); !errors.Is(err, policy.ErrSequenceRecovery) {
		t.Fatalf("a recovery from a broadcast answer was not refused: %v", err)
	}
	// Nor forward, past what the journal reserved.
	forward := trusted
	forward.ObservedNext, forward.ObservedHeight = 12, 1001
	if _, err := d.recover(forward); !errors.Is(err, policy.ErrSequenceRecovery) {
		t.Fatalf("a forward recovery was not refused: %v", err)
	}

	// 5. RECOVER FROM A TRUSTED CHAIN OBSERVATION.
	out, err := d.recover(trusted)
	if err != nil {
		t.Fatalf("the recovery from a trusted observation was refused: %v", err)
	}
	if !strings.Contains(out, "now expects sequence 7 (the journal expected 9)") {
		t.Fatalf("the recovery did not report what it changed: %q", out)
	}
	// Running it twice is refused: the journal now expects what the chain reports.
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

	// 7. NO DOUBLE SPEND. The first signature for 7 is still a valid signature, and the chain refuses
	// it: 7 is used. The signature issued for 8 before the recovery competes with the KMS's next 8
	// for the same slot -- whichever lands first executes, and the other is refused.
	if err := d.chain.broadcast(first); err == nil {
		t.Fatal("the pre-recovery signature for 7 executed after the recovered one: a sequence executed twice")
	}
	competing, decision, _ := d.sign(8, "nonce_drill_recovered_8")
	if !decision.Allowed {
		t.Fatalf("after recovery sequence 8 did not sign: %#v", decision)
	}
	if err := d.chain.broadcast(ahead); err != nil {
		t.Fatalf("the pre-recovery signature for 8 was refused although 8 was unused: %v", err)
	}
	if err := d.chain.broadcast(competing); err == nil {
		t.Fatal("two transactions executed at sequence 8")
	}
	if d.chain.executed[8] != ahead.digest || len(d.chain.executed) != 2 {
		t.Fatalf("the chain executed %d transactions, want exactly one at 7 and one at 8", len(d.chain.executed))
	}
	// The journal and the chain agree again with no second recovery: both expect 9.
	last, decision, _ := d.sign(9, "nonce_drill_recovered_9")
	if !decision.Allowed {
		t.Fatalf("sequence 9 did not sign: %#v", decision)
	}
	if err := d.chain.broadcast(last); err != nil {
		t.Fatalf("sequence 9 was refused by the chain: %v", err)
	}
	d.stop()

	// 8. ALL OF IT AUDITED, and the policy journal holds the recovery as a verified event.
	summary, err := policy.VerifyState(d.statePath)
	if err != nil {
		t.Fatalf("the policy journal does not verify after the drill: %v", err)
	}
	// Reservations: 7, 8 before; 7, 8, 9 after. The recovery is the third journal event.
	if summary.Reservations != 5 || summary.SequenceRecoveries != 1 || summary.HeadSequence != 6 {
		t.Fatalf("policy journal summary %+v, want 5 reservations, 1 sequence recovery, head 6", summary)
	}
	var recoveries, signs []audit.Event
	for _, event := range d.auditEvents() {
		switch event.Operation {
		case sequenceRecoveryOperation:
			recoveries = append(recoveries, event)
		case "sign":
			signs = append(signs, event)
		}
	}
	// Every signing request, allowed or refused, has its record: 7, 7 (sequence), 8, then after the
	// restart 7 (replay), 7, 8, 9.
	if len(signs) != 7 {
		t.Fatalf("%d sign records, want 7", len(signs))
	}
	var outcomes []string
	for _, event := range recoveries {
		outcomes = append(outcomes, strings.Fields(event.Outcome)[0])
		if event.Principal != "operator:drill-operator" || event.ObjectID != "wallet" || !strings.Contains(event.Outcome, "failed_request_id="+failedRequest) {
			t.Errorf("a recovery record does not name its operator, object and failed request: %+v", event)
		}
	}
	want := []string{
		"sequence-recovery-requested", "sequence-recovery-refused", // the broadcast answer
		"sequence-recovery-requested", "sequence-recovery-refused", // forward
		"sequence-recovery-requested", "sequence-recovered", // the trusted observation
		"sequence-recovery-requested", "sequence-recovery-refused", // the second run
	}
	if strings.Join(outcomes, ",") != strings.Join(want, ",") {
		t.Fatalf("recovery audit records %v, want %v", outcomes, want)
	}
	recovered := recoveries[5]
	if recovered.Decision != "allow" || recovered.PolicySequence != 3 || !strings.Contains(recovered.Outcome, "expected_before=9") ||
		!strings.Contains(recovered.Outcome, "observed_next_sequence=7") || !strings.Contains(recovered.Outcome, "source=account-query") {
		t.Fatalf("the recovery's outcome record does not carry its observation and the journal event it wrote: %+v", recovered)
	}
	if refused := recoveries[1]; refused.Decision != "deny" || !strings.Contains(refused.Outcome, "source=checktx-response") {
		t.Fatalf("the refused broadcast-answer recovery was not audited as a denial: %+v", refused)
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
