package policy

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// regalia-kms-6sn: the SignDoc parser accepted a ModeInfo it cannot sign. The KMS signs a
// SIGN_MODE_DIRECT SignDoc — the SHA-256 digest of the canonical bytes (docs/design/
// chain-signing-dispatch.md) — so the only ModeInfo whose document it can sign is
// single{mode: SIGN_MODE_DIRECT}. Every other arm names a document built around a different sign
// mode the KMS has no path for: signing it would spend the account sequence on a transaction the
// chain then refuses. The parser only checked that mode_info was PRESENT and never read the mode,
// so the secp256r1 direct sign-mode arm (single{mode: 3}) sailed through. That arm — and every
// other unsupported one — is refused here with ErrCosmosSignDoc, before policy and before the
// token, exactly like every other malformed document.
//
// The wire shape is the upstream one, not an invention. Every generated fixture
// (internal/policy/testdata, COSMOS-SUPPORT.md) carries ModeInfo 0a02 0801 — the single arm
// (ModeInfo field 1) holding single{mode: 1}. The secp256r1 arm is that same shape with the
// SignMode enum value 3, i.e. 0a02 0803: a real, well-formed encoding, the identical document
// with one byte changed. So its refusal is a SIGN-MODE refusal, not a malformed-wire one — the
// failure mode cosmos_refusal_bytes_test.go warns against ("a test that claimed those refusals
// would ... pass only on a malformed-wire fixture").
//
// spec: cosmos-authinfo-parser/unsupported-sign-mode-is-refused
func TestParseSignerInfoRefusesSecp256r1Mode(t *testing.T) {
	// single{mode: 3} — the secp256r1 direct sign mode — is the arm the bead names. Everything
	// else in the document is canonical, so the only rule that can refuse it is the sign-mode
	// refusal. This is the detector for AC3: delete the refusal in cosmos.go and the document
	// parses (with a sequence), so this test turns RED.
	signDoc := signDocWithModeInfo(t, []byte{0x0a, 0x02, 0x08, 0x03})
	parsed, err := ParseCosmosSignDoc(signDoc)
	if err == nil {
		t.Fatalf("accepted a SignDoc with the secp256r1 sign mode (%+v); the spec says an unsupported sign mode is refused", parsed)
	}
	if !errors.Is(err, ErrCosmosSignDoc) {
		t.Fatalf("err = %v, want it to wrap ErrCosmosSignDoc", err)
	}
	if !strings.Contains(err.Error(), "unsupported sign mode") {
		t.Fatalf("refused by the wrong rule: got %q, want the unsupported sign-mode rule", err)
	}
	// The parser produced no transaction, so no account sequence was surfaced for it to consume.
	if parsed != nil {
		t.Fatalf("a refused SignDoc yielded a transaction %+v; the refusal must happen before a sequence is produced", parsed)
	}
}

// AC1, every unsupported arm: a ModeInfo that is not single{SIGN_MODE_DIRECT} is refused, not
// just the secp256r1 one. The single arm with another sign mode (unspecified, a future mode),
// and the other oneof arms (multisig, legacy) all name documents the KMS has no signing path for.
func TestParseSignerInfoRefusesEveryUnsupportedModeInfo(t *testing.T) {
	rows := []struct {
		name     string
		modeInfo []byte
		want     string
	}{
		// an empty single arm: the arm is present but carries no mode at all. This is also the
		// on-the-wire form of single{mode: 0} (SIGN_MODE_UNSPECIFIED) — proto3 omits an unset
		// varint, so there is no distinct byte sequence for "arm present, mode unset".
		{"an empty single arm (the unset mode)", []byte{0x0a, 0x00}, "unsupported sign mode"},
		// single{mode: 3}: the secp256r1 direct sign mode — the bead's arm.
		{"the secp256r1 direct mode", []byte{0x0a, 0x02, 0x08, 0x03}, "unsupported sign mode"},
		// single{mode: 255}: a mode this build has never heard of — refuse, do not guess. 255 is a
		// two-byte varint (ff 01), so the arm body is three bytes.
		{"a future sign mode", []byte{0x0a, 0x03, 0x08, 0xff, 0x01}, "unsupported sign mode"},
		// the multisig oneof arm: a ModeInfo with no single arm is not a direct sign mode.
		{"the multisig arm", []byte{0x12, 0x00}, "sign mode"},
		// the legacy_amino_signing oneof arm: an amino sign mode, which the KMS never signed.
		{"the legacy arm", []byte{0x1a, 0x00}, "sign mode"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			refuses(t, signDocWithModeInfo(t, row.modeInfo), row.want)
		})
	}
}

// The control: the direct sign mode the KMS actually signs. If this started being refused, the
// rows above would be refusing the fixture rather than the mode, so the baseline is asserted too.
func TestParseSignerInfoAcceptsTheDirectSignMode(t *testing.T) {
	got, err := ParseCosmosSignDoc(canonicalSignDoc())
	if err != nil {
		t.Fatalf("the SIGN_MODE_DIRECT SignDoc was refused (got %v); the KMS signs this mode", err)
	}
	if got.Sequence != 7 {
		t.Fatalf("Sequence = %d, want 7 — the direct mode is accepted and parsed", got.Sequence)
	}
}

// signDocWithModeInfo builds the canonical SignDoc with its SignerInfo.mode_info set to the given
// ModeInfo message. Every other field is the canonical document's (encodeSignDoc/encodeAuthInfo),
// so the only rule that can refuse the result is the ModeInfo. It is BUILT, not byte-swapped,
// because a byte swap that changes the ModeInfo's length would leave the parent lengths
// (SignerInfo, AuthInfo, SignDoc) stale and refuse the document for a length mismatch rather than
// for the sign mode — exactly the "pass only on a malformed-wire fixture" failure the sibling test
// warns against. Building re-derives every nested length, so a 2-byte arm and a 4-byte arm are both
// well-formed and both reach the sign-mode rule.
func signDocWithModeInfo(t *testing.T, modeInfo []byte) []byte {
	t.Helper()
	// SignerInfo: mode_info (field 2, the given ModeInfo) and sequence (field 3) = 7.
	signer := append(encodeLengthDelimited(2, modeInfo), encodeTopVarint(3, 7)...)
	// Fee: one uatom coin and gas 200000 — the same fee encodeAuthInfo uses, so it is not the
	// thing being tested.
	coin := append(encodeString(1, "uatom"), encodeString(2, "1000")...)
	fee := append(encodeLengthDelimited(1, coin), encodeTopVarint(2, 200000)...)
	// AuthInfo: signer (field 1) and fee (field 2).
	auth := append(encodeLengthDelimited(1, signer), encodeLengthDelimited(2, fee)...)
	// SignDoc: body, auth, chain, account — the canonical field order and values.
	var buf bytes.Buffer
	buf.Write(encodeLengthDelimited(1, canonicalMsgSendTxBody()))
	buf.Write(encodeLengthDelimited(2, auth))
	buf.Write(encodeString(3, "cosmoshub-4"))
	buf.Write(encodeTopVarint(4, 42))
	return buf.Bytes()
}
