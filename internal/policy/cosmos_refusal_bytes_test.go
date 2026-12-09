package policy

import (
	"errors"
	"testing"
)

// This test sends the exact bytes the parser's fee summing is written for. It was missing
// before the spectrace join key existed: repeated-amount-entries-for-one-denomination described
// behavior the parser implemented, but no test exercised it, so the join key reported it as an
// orphan.
//
// Two siblings are NOT here: tip-field-present and fee-payer-field-present. The parser accepts a
// length-delimited Fee field 3 or 4 (cosmos-sdk tx.proto: Fee.payer = 3, Fee.granter = 4), so a
// test that claimed those refusals would pass only on a malformed-wire fixture. Those refusals
// are pending work, and the scenarios stay unclaimed rather than claimed by a test that does not
// exercise them.
//
// unsupported-sign-mode-is-refused (the DIRECT_AUX arm the bead named "secp256r1") is no longer
// pending: the parser now reads the ModeInfo and refuses every arm that is not the direct sign
// mode, claimed by cosmos_signmode_test.go (regalia-kms-6sn).

// signDocWithAuth builds a complete SignDoc around the given AuthInfo bytes.
func signDocWithAuth(auth []byte) []byte {
	var buf []byte
	buf = append(buf, encodeLengthDelimited(1, canonicalMsgSendTxBody())...)
	buf = append(buf, encodeLengthDelimited(2, auth)...)
	buf = append(buf, encodeString(3, "cosmoshub-4")...)
	buf = append(buf, encodeTopVarint(4, 42)...)
	return buf
}

// spec: cosmos-authinfo-parser/repeated-amount-entries-for-one-denomination
func TestParseFeeSumsRepeatedAmountEntriesForOneDenomination(t *testing.T) {
	// Two Coin entries with the same denomination must be summed, not refused.
	// This is the carve-out the structural-invariants requirement calls out: a
	// repeated length-delimited Fee.amount is legitimate and summed.
	coinA := append(encodeString(1, "uatom"), encodeString(2, "1000")...)
	coinB := append(encodeString(1, "uatom"), encodeString(2, "2500")...)
	fee := []byte{}
	fee = append(fee, encodeLengthDelimited(1, coinA)...)
	fee = append(fee, encodeLengthDelimited(1, coinB)...) // same field number, repeated
	fee = append(fee, encodeTopVarint(2, 200000)...)
	modeInfo := encodeLengthDelimited(1, encodeTopVarint(1, 1))
	signer := append(encodeLengthDelimited(2, modeInfo), encodeTopVarint(3, 7)...)
	auth := append(encodeLengthDelimited(1, signer), encodeLengthDelimited(2, fee)...)

	got, err := ParseCosmosSignDoc(signDocWithAuth(auth))
	if err != nil {
		t.Fatalf("expected repeated same-denomination Fee.amount to be accepted, got: %v", err)
	}
	// The parser keeps the entries (the policy layer sums per denomination, per
	// the spec), so assert BOTH same-denom entries survived the walk — proving
	// the repeat was not refused — and that their amounts are the two values.
	var uatom []uint64
	for _, c := range got.Fee {
		if c.Denom == "uatom" {
			uatom = append(uatom, c.Amount)
		}
	}
	if len(uatom) != 2 || (uatom[0]+uatom[1]) != 3500 {
		t.Fatalf("parsed Fee uatom entries = %v, want two entries summing to 3500", uatom)
	}
}

// TestParseCosmosSignDocRefusesAuthInfoMissingSignerOrFee (regalia-kms-1bga):
// parseAuthInfo must refuse an AuthInfo that carries no SignerInfo or no Fee
// ITSELF, and by name: the refusal says the AuthInfo lacks a signer or a fee (a
// disjunction; it does not say which). An
// empty AuthInfo was refused before this too, but later and less specifically, as
// a "non-canonical SignDoc encoding" -- a diagnosis about the encoder's field
// order and varints rather than about the AuthInfo that carries neither a signer
// nor a fee.
//
// The sign mode is not what this checks: the signer/fee check requires only that
// a SignerInfo and a Fee are present. parseSignerInfo, which requires a mode_info,
// and parseModeInfo, which refuses every sign mode but SIGN_MODE_DIRECT, run only
// after it. The last row pins that order: a SignerInfo with an unsupported sign
// mode and no Fee is refused as missing a signer or a fee, not as an unsupported
// sign mode.
func TestParseCosmosSignDocRefusesAuthInfoMissingSignerOrFee(t *testing.T) {
	coin := append(encodeString(1, "uatom"), encodeString(2, "1000")...)
	fee := append(encodeLengthDelimited(1, coin), encodeTopVarint(2, 200000)...)
	feeOnlyAuth := encodeLengthDelimited(2, fee)
	// A WELL-FORMED SignerInfo, built the way encodeAuthInfo() builds it: a
	// mode_info (field 2) carrying a ModeInfo message whose single mode (field 1)
	// is set, and a sequence (field 3). With that signer present, the only part
	// this AuthInfo lacks is the Fee -- so the row exercises the missing-fee half
	// of the check, not the missing-signer half.
	modeInfo := encodeLengthDelimited(1, encodeTopVarint(1, 1))
	signer := append(encodeLengthDelimited(2, modeInfo), encodeTopVarint(3, 7)...)
	signerOnlyAuth := encodeLengthDelimited(1, signer)
	// A SignerInfo whose mode_info is single{mode: 127} (SIGN_MODE_LEGACY_AMINO_JSON,
	// which parseModeInfo refuses), and no Fee. The signer/fee check runs before
	// parseSignerInfo, so the refusal is the missing signer or fee, not the
	// unsupported sign mode.
	aminoModeInfo := encodeLengthDelimited(1, encodeTopVarint(1, 127))
	aminoSigner := append(encodeLengthDelimited(2, aminoModeInfo), encodeTopVarint(3, 7)...)
	aminoSignerOnlyAuth := encodeLengthDelimited(1, aminoSigner)

	const wantMsg = "malformed canonical Cosmos SignDoc: AuthInfo missing signer or fee"

	cases := []struct {
		name string
		auth []byte
	}{
		{name: "empty AuthInfo", auth: nil},
		{name: "AuthInfo with fee but no SignerInfo", auth: feeOnlyAuth},
		{name: "AuthInfo with a SignerInfo but no Fee", auth: signerOnlyAuth},
		{name: "AuthInfo with an unsupported-sign-mode SignerInfo and no Fee", auth: aminoSignerOnlyAuth},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseCosmosSignDoc(signDocWithAuth(tc.auth))
			if err == nil {
				t.Fatalf("ParseCosmosSignDoc accepted %s, want %q", tc.name, wantMsg)
			}
			if !errors.Is(err, ErrCosmosSignDoc) {
				t.Fatalf("ParseCosmosSignDoc error %v does not wrap ErrCosmosSignDoc", err)
			}
			if err.Error() != wantMsg {
				t.Fatalf("ParseCosmosSignDoc error = %q, want %q", err.Error(), wantMsg)
			}

			_, _, _, _, err = parseAuthInfo(tc.auth)
			if err == nil {
				t.Fatalf("parseAuthInfo accepted %s, want %q", tc.name, wantMsg)
			}
			if !errors.Is(err, ErrCosmosSignDoc) {
				t.Fatalf("parseAuthInfo error %v does not wrap ErrCosmosSignDoc", err)
			}
			if err.Error() != wantMsg {
				t.Fatalf("parseAuthInfo error = %q, want %q", err.Error(), wantMsg)
			}
		})
	}
}
