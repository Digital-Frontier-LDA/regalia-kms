package policy

// Tests for the wire decoder's canonical field-order refusal
// (cosmos-authinfo-parser / reject-noncanonical-cosmos-signdoc).
//
// The walker (walkFields) now tracks the most recently seen field number and
// refuses any field whose number is strictly below it — an out-of-order field.
// Repeated fields (the same number, e.g. MsgSend.amount's coins) are legal and
// still accepted; a *scalar* field appearing twice is refused by each parser's
// own per-field "appears twice" guard, not by the walker.

import (
	"strings"
	"testing"
)

// 2.1: a SignDoc with chain_id (field 3) before body_bytes (field 1) is
// refused. The canonical order is body_bytes(1), auth_info(2), chain_id(3),
// account_number(4).
func TestSignDocRefusesOutOfOrderChainIDBeforeBody(t *testing.T) {
	// body_bytes is field 1; chain_id is field 3. Emitting chain_id first puts
	// field 3 before field 1, so when body_bytes (1) arrives after chain_id (3)
	// the walker sees 1 < 3 and refuses.
	doc := append(encodeString(3, "cosmoshub-4"), encodeLengthDelimited(1, canonicalMsgSendTxBody())...)
	_, err := ParseCosmosSignDoc(doc)
	if err == nil || !strings.Contains(err.Error(), "not in canonical order") {
		t.Fatalf("DEFECT: out-of-order SignDoc (chain_id before body_bytes) was not refused: err=%v", err)
	}
}

// 2.2: an AuthInfo with fee (field 2) before signer_infos (field 1) is refused.
func TestAuthInfoRefusesFeeBeforeSignerInfos(t *testing.T) {
	// Build a SignDoc whose auth_info has the fee field before the signer field.
	// signer_infos is AuthInfo field 1; fee is AuthInfo field 2.
	coin := append(encodeString(1, "uatom"), encodeString(2, "1000")...)
	fee := append(encodeLengthDelimited(1, coin), encodeTopVarint(2, 200000)...)
	single := encodeTopVarint(1, 1)
	modeInfo := encodeLengthDelimited(1, single)
	signer := append(encodeLengthDelimited(2, modeInfo), encodeTopVarint(3, 7)...)
	// fee (field 2) before signer_infos (field 1):
	authInfo := append(encodeLengthDelimited(2, fee), encodeLengthDelimited(1, signer)...)
	doc := append(encodeLengthDelimited(1, canonicalMsgSendTxBody()), encodeLengthDelimited(2, authInfo)...)
	doc = append(doc, encodeString(3, "cosmoshub-4")...)
	doc = append(doc, encodeTopVarint(4, 42)...)
	_, err := ParseCosmosSignDoc(doc)
	if err == nil || !strings.Contains(err.Error(), "not in canonical order") {
		t.Fatalf("DEFECT: out-of-order AuthInfo (fee before signer_infos) was not refused: err=%v", err)
	}
}

// 2.3: a MsgDelegate with amount (field 3) before validator_address (field 2)
// is refused.
func TestMsgDelegateRefusesAmountBeforeValidator(t *testing.T) {
	// MsgDelegate: delegator_address(1), validator_address(2), amount(3, Coin).
	// Emitting amount (3) before validator_address (2) is out of order.
	coin := append(encodeString(1, "uakt"), encodeString(2, "1")...)
	input := append(encodeString(1, "akash1source"), encodeLengthDelimited(3, coin)...)
	input = append(input, encodeString(2, "akashvaloper1validator")...)
	_, _, _, err := decodeMsgDelegate(input)
	if err == nil || !strings.Contains(err.Error(), "not in canonical order") {
		t.Fatalf("DEFECT: out-of-order MsgDelegate (amount before validator) was not refused: err=%v", err)
	}
}

// 2.4: a document with a legal omitted field (a gap in field numbers) is still
// accepted. Field numbers need not be contiguous; they need only be ascending.
func TestCanonicalGapIsAccepted(t *testing.T) {
	// A MsgSend whose Coin omits field 2 (amount) is structurally missing a
	// required field, so use a gap that is *legal*: the SignDoc omits
	// account_number (field 4) — a higher field after a lower one, with a gap.
	// body_bytes(1), auth_info(2), chain_id(3): field 4 is simply absent. This
	// is a gap (3 then nothing), which must be accepted (the parser may require
	// account_number to be present, but the *ordering* check must not refuse it;
	// we assert the refusal, if any, is not an ordering refusal).
	doc := append(encodeLengthDelimited(1, canonicalMsgSendTxBody()), encodeLengthDelimited(2, encodeAuthInfo())...)
	doc = append(doc, encodeString(3, "cosmoshub-4")...)
	_, err := ParseCosmosSignDoc(doc)
	if err != nil && strings.Contains(err.Error(), "not in canonical order") {
		t.Fatalf("DEFECT: a legal field-number gap was refused as out-of-order: err=%v", err)
	}
	// If account_number is required the parser may still refuse it for being
	// absent — that is a presence guard, not an ordering one, and is acceptable.
}

// 2.5: the canonical fixture (canonical field order) still parses.
func TestCanonicalSignDocStillParses(t *testing.T) {
	got, err := ParseCosmosSignDoc(canonicalSignDoc())
	if err != nil {
		t.Fatalf("DEFECT: the canonical SignDoc no longer parses after the ordering check: %v", err)
	}
	if got.ChainID != "cosmoshub-4" || got.AccountNumber != 42 {
		t.Fatalf("canonical parse returned wrong fields: chain=%q acct=%d", got.ChainID, got.AccountNumber)
	}
}

// Repeated fields (the same field number, e.g. two coins in MsgSend.amount) are
// legal and must still be accepted — the walker refuses only a *lower* number
// after a higher one, never an equal one.
func TestRepeatedLengthDelimitedFieldsStillAccepted(t *testing.T) {
	// A MsgSend with two coins: amount is field 3 (repeated, length-delimited).
	// Two field-3 entries in a row are a repeated field, not out-of-order.
	coin1 := append(encodeString(1, "uatom"), encodeString(2, "1000")...)
	coin2 := append(encodeString(1, "uakt"), encodeString(2, "2000")...)
	msg := append(encodeString(1, "cosmos1source"), encodeString(2, "cosmos1dest")...)
	msg = append(msg, encodeLengthDelimited(3, coin1)...)
	msg = append(msg, encodeLengthDelimited(3, coin2)...)
	body := encodeTxBody([][2][]byte{{[]byte("/cosmos.bank.v1beta1.MsgSend"), msg}})
	doc := encodeSignDoc("cosmoshub-4", 42, body)
	_, err := ParseCosmosSignDoc(doc)
	if err != nil {
		t.Fatalf("DEFECT: a MsgSend with two (repeated) coins was refused: %v", err)
	}
}
