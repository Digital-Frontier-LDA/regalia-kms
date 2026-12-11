package policy

// THE PINNED AKASH ValidateBasic, MIRRORED (the #806 triage S18, regalia-kms-wx5y). The chain runs
// MsgCreateCertificate.ValidateBasic in CheckTx (node/cert/v1/msgs.go:34-46, over
// ParseAndValidateCertificate, node/cert/v1/cert.go:13-62): a refusal or a panic there leaves the
// account sequence where it was while the KMS has already reserved it. So the parser refuses, before
// policy, what that ValidateBasic refuses: a pubkey that is not exactly one EC PUBLIC KEY block
// parsing as ECDSA, a cert that is not exactly one CERTIFICATE block parsing as x509, a cert whose
// signature does not verify under the pubkey, and a CN that is not a bech32 address equal to the
// owner. Every key and PEM below is built at runtime (crypto/ecdsa, x509.CreateCertificate): nothing
// secret-shaped is committed, and no PEM file is read.

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

// bech32Encode encodes data (8-bit) as a bech32 string with HRP hrp, as the inverse of the
// parser's decoder. It reuses the parser's primitives (pinned against the BIP-173 vectors below),
// so a wrong checksum here is caught by the round-trip rows.
func bech32Encode(hrp string, data []byte) string {
	conv, err := bech32ConvertBits(data, 8, 5, true)
	if err != nil {
		panic(err)
	}
	withPad := make([]byte, 0, len(conv)+6)
	withPad = append(withPad, conv...)
	withPad = append(withPad, 0, 0, 0, 0, 0, 0)
	chk := bech32Polymod(hrp, withPad) ^ 1
	out := hrp + "1"
	for _, v := range conv {
		out += string(bech32Charset[v])
	}
	for i := 5; i >= 0; i-- {
		out += string(bech32Charset[(chk>>(5*uint(i)))&31])
	}
	return out
}

// fixedOwnerBytes is a deterministic, public 20-byte payload (a stand-in for an account's raw
// address): the bech32 address it encodes to is derived, never committed, and carries no secret.
func fixedOwnerBytes(seed byte) []byte {
	b := make([]byte, 20)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return b
}

func pemBlock(label string, der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: label, Bytes: der}))
}

// makeCertDER is a self-signed certificate whose Subject CN is cn, signed by key.
func makeCertDER(t *testing.T, key *ecdsa.PrivateKey, cn string) []byte {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	return der
}

// certIdentity is a runtime owner/cert/pubkey triple that the chain's ValidateBasic accepts: the
// owner is a bech32 account address, the cert's CN is that owner, and the cert is signed by the
// key whose public key the pubkey carries.
type certIdentity struct {
	key     *ecdsa.PrivateKey
	owner   string
	certDER []byte
	cert    string
	pubkey  string
}

func validCertIdentity(t *testing.T, ownerBytes []byte) certIdentity {
	t.Helper()
	owner := bech32Encode("akash", ownerBytes)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	certDER := makeCertDER(t, key, owner)
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	return certIdentity{key: key, owner: owner, certDER: certDER, cert: pemBlock("CERTIFICATE", certDER), pubkey: pemBlock("EC PUBLIC KEY", pubDER)}
}

// certMessage is a MsgCreateCertificate's wire bytes (owner, cert, pubkey, fields 1-3).
func certMessage(owner, cert, pub string) []byte {
	m := append(encodeString(1, owner), encodeLengthDelimited(2, []byte(cert))...)
	return append(m, encodeLengthDelimited(3, []byte(pub))...)
}

// certificateSignDocFor wraps one cert message in the generated fixture's SignDoc envelope, so the
// row is exercised through ParseCosmosSignDoc exactly as the chain would see it.
func certificateSignDocFor(t *testing.T, owner, cert, pub string) []byte {
	t.Helper()
	original := consoleFixture(t, "msgcreatecertificate")
	typeURL, _, auth := splitFixture(t, original)
	return rebuildFixture(typeURL, certMessage(owner, cert, pub), auth)
}

// flipLastChar changes one data/checksum character of a bech32 string, so its checksum no longer
// verifies: a deterministic, address-shaped string the chain's decoder refuses.
func flipLastChar(s string) string {
	last := s[len(s)-1]
	repl := byte('p')
	if last == 'p' {
		repl = 'q'
	}
	return s[:len(s)-1] + string(repl)
}

func TestMsgCreateCertificateFollowsValidateBasic(t *testing.T) {
	a := validCertIdentity(t, fixedOwnerBytes(1))
	b := validCertIdentity(t, fixedOwnerBytes(2))
	ecPrivDER, err := x509.MarshalECPrivateKey(a.key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	edPubDER, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatalf("MarshalPKIXPublicKey: %v", err)
	}
	rows := []struct {
		name  string
		want  string
		owner string
		cert  string
		pub   string
	}{
		// The accepted boundary: a fully valid certificate (each rule satisfied), for two owners.
		{"a valid self-signed certificate", "", a.owner, a.cert, a.pubkey},
		{"a second owner's certificate", "", b.owner, b.cert, b.pubkey},
		// Rule 1: the pubkey is exactly one EC PUBLIC KEY block parsing as ECDSA (cert.go:14-31).
		{"an EC PRIVATE KEY pubkey", "not EC PUBLIC KEY", a.owner, a.cert, pemBlock("EC PRIVATE KEY", ecPrivDER)},
		{"a two-block pubkey", "pubkey is not exactly one PEM block", a.owner, a.cert, a.pubkey + a.pubkey},
		{"a non-PEM pubkey", "pubkey is not exactly one PEM block", a.owner, a.cert, "not a pem block"},
		{"a non-ECDSA pubkey", "not an ECDSA public key", a.owner, a.cert, pemBlock("EC PUBLIC KEY", edPubDER)},
		// Rule 2: the cert is exactly one CERTIFICATE block parsing as x509 (cert.go:33-45).
		{"an EC PUBLIC KEY-labelled cert", "not CERTIFICATE", a.owner, pemBlock("EC PUBLIC KEY", a.certDER), a.pubkey},
		{"a two-block cert", "cert is not exactly one PEM block", a.owner, a.cert + a.cert, a.pubkey},
		{"a non-PEM cert", "cert is not exactly one PEM block", a.owner, "not a pem block", a.pubkey},
		{"a cert that is not an x509 certificate", "does not parse as an x509 certificate", a.owner, pemBlock("CERTIFICATE", []byte("fixture")), a.pubkey},
		// Rule 3: the cert signature verifies under the pubkey (cert.go:47-53).
		{"a cert signed by another key", "does not verify under its public key", a.owner, b.cert, a.pubkey},
		// Rule 4: the CN is a bech32 address equal to the owner (msgs.go:35-38; cert.go:55-62).
		{"a CN that is not bech32", "CommonName", a.owner, pemBlock("CERTIFICATE", makeCertDER(t, a.key, "not-bech32")), a.pubkey},
		{"a CN that is a different address", "does not match the owner", a.owner, pemBlock("CERTIFICATE", makeCertDER(t, a.key, b.owner)), a.pubkey},
		// The chain's bech32 decoder folds case (btcutil lowercases the whole string before the
		// checksum and the prefix), so a CN that differs from the owner only in case is the same
		// address and the chain accepts the certificate.
		{"a CN that differs from the owner only in case", "", a.owner, pemBlock("CERTIFICATE", makeCertDER(t, a.key, strings.ToUpper(a.owner))), a.pubkey},
		// A CN under another prefix is not an account address: the chain's AccAddressFromBech32
		// refuses it, and so does this mirror. The CN encodes the owner's own bytes (a's
		// fixedOwnerBytes(1)) on purpose: the prefix is the only difference, so the row cannot
		// pass through the CN-mismatch refusal, and dropping the prefix check would accept it.
		{"a CN under another prefix", "CommonName", a.owner, pemBlock("CERTIFICATE", makeCertDER(t, a.key, bech32Encode("cosmos", fixedOwnerBytes(1)))), a.pubkey},
		{"an owner that is not bech32", "is not a bech32 address", flipLastChar(a.owner), a.cert, a.pubkey},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			_, err := ParseCosmosSignDoc(certificateSignDocFor(t, row.owner, row.cert, row.pub))
			if row.want == "" {
				if err != nil {
					t.Fatalf("the chain's ValidateBasic accepts this, but it was refused: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), row.want) {
				t.Fatalf("DEFECT: the chain's ValidateBasic refuses this at CheckTx, but it was not refused as malformed with %q (err=%v): the KMS would spend a sequence the chain never moves", row.want, err)
			}
		})
	}
}

// The accepted certificate reaches policy as a zero-value message named by its owner.
func TestAParsedCertificateCarriesItsOwnerAsSource(t *testing.T) {
	a := validCertIdentity(t, fixedOwnerBytes(3))
	got, err := ParseCosmosSignDoc(certificateSignDocFor(t, a.owner, a.cert, a.pubkey))
	if err != nil {
		t.Fatalf("a valid certificate was refused: %v", err)
	}
	if len(got.Messages) != 1 || got.Messages[0].Type != typeMsgCreateCertificate ||
		got.Messages[0].Source != a.owner || len(got.Messages[0].Amounts) != 0 {
		t.Fatalf("parsed %+v, want one zero-value MsgCreateCertificate from %s", got.Messages, a.owner)
	}
}

// placeholderCertificatePEMs returns the certificate and the public key the committed fixture
// carries: the placeholders the chain's ValidateBasic refuses.
func placeholderCertificatePEMs(t *testing.T) (string, string) {
	t.Helper()
	_, value, _ := splitFixture(t, consoleFixture(t, "msgcreatecertificate"))
	message, err := decodeStrict(msgCreateCertificateSchema, value)
	if err != nil {
		t.Fatalf("the fixture's certificate message did not decode: %v", err)
	}
	cert, pubkey := message.text(2), message.text(3)
	if cert == "" || pubkey == "" {
		t.Fatal("the fixture carries no certificate or public key")
	}
	return cert, pubkey
}

// THE PLACEHOLDER CERTIFICATE, REFUSED BY NAME. The fixture's owner is a placeholder that is not valid
// bech32, so the chain refuses the fixture as committed at its owner check (msgs.go:35-38) before it
// ever reaches a certificate rule; the rows below put the fixture's own placeholder PEMs under a valid
// runtime owner, so the rules that fire are the certificate's own. A KMS-signed message carrying them
// would have burned a sequence at CheckTx.
func TestThePlaceholderCertificateIsRefused(t *testing.T) {
	identity := validCertIdentity(t, fixedOwnerBytes(4))
	cert, pubkey := placeholderCertificatePEMs(t)
	// The fixture as committed is refused by the owner check: its owner is a placeholder that is
	// not valid bech32, so the chain refuses it before it reaches a certificate rule.
	t.Run("the committed fixture", func(t *testing.T) {
		_, err := ParseCosmosSignDoc(consoleFixture(t, "msgcreatecertificate"))
		if !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), "MsgCreateCertificate owner") {
			t.Fatalf("DEFECT: the committed placeholder fixture was not refused by the owner check: %v", err)
		}
	})
	rows := []struct {
		name string
		want string
		cert string
		pub  string
	}{
		// cert.go:14-31: the placeholder public key is not an EC PUBLIC KEY block parsing as ECDSA.
		{"the placeholder public key", "MsgCreateCertificate.pubkey", cert, pubkey},
		// cert.go:33-45: the placeholder certificate is not a CERTIFICATE block parsing as x509.
		{"the placeholder certificate", "MsgCreateCertificate.cert", cert, identity.pubkey},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			_, err := ParseCosmosSignDoc(certificateSignDocFor(t, identity.owner, row.cert, row.pub))
			if !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), row.want) {
				t.Fatalf("DEFECT: the chain's ValidateBasic refuses this at CheckTx, but it was not refused as malformed with %q (err=%v): the KMS would spend a sequence the chain never moves",
					row.want, err)
			}
			if strings.Contains(err.Error(), "MsgCreateCertificate owner") {
				t.Fatalf("DEFECT: the placeholder was refused by the owner check, not by %q: %v", row.want, err)
			}
		})
	}
}

// THE BECH32 PRIMITIVES, PINNED. The parser's decoder must agree with the BIP-173 vectors the
// chain's own decoder (btcutil bech32) accepts and refuses, and the test encoder must round-trip
// through it. A wrong generator polynomial or a wrong checksum direction would otherwise pass every
// certificate row while refusing real addresses.
func TestBech32PrimitivesFollowBIP173(t *testing.T) {
	valid := []struct {
		str  string
		hrp  string
		zero bool // empty 5-bit data
	}{
		{"A12UEL5L", "a", true},
		{"split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w", "split", false},
	}
	for _, v := range valid {
		t.Run("valid/"+v.str, func(t *testing.T) {
			hrp, data, err := bech32Decode(v.str)
			if err != nil {
				t.Fatalf("the BIP-173-valid %q was refused: %v", v.str, err)
			}
			if hrp != v.hrp {
				t.Fatalf("hrp = %q, want %q", hrp, v.hrp)
			}
			if v.zero && len(data) != 0 {
				t.Fatalf("data = %d bytes, want empty", len(data))
			}
		})
	}
	// BIP-173-invalid: the two ...y9e2w / A1G7SGD8 strings carry a corrupted checksum, and the
	// two 12UEL5L variants mix upper and lower case; the chain's decoder refuses each of them.
	refused := []string{
		"split1checkupstagehandshakeupstreamerranterredcaperred2y9e2w",
		"A1G7SGD8",
		"a12UEL5L",
		"A12uEL5L",
	}
	for _, str := range refused {
		t.Run("refused/"+str, func(t *testing.T) {
			if _, _, err := bech32Decode(str); err == nil {
				t.Fatalf("DEFECT: the BIP-173-invalid %q was accepted", str)
			}
		})
	}
	// The encoder is pinned against the empty-data vector and a round-trip through the decoder.
	if got := bech32Encode("a", nil); got != "a12uel5l" {
		t.Fatalf("bech32Encode(a, []) = %q, want a12uel5l", got)
	}
	for _, seed := range []byte{1, 2, 20} {
		payload := fixedOwnerBytes(seed)
		encoded := bech32Encode("akash", payload)
		hrp, decoded, err := bech32Decode(encoded)
		if err != nil {
			t.Fatalf("the encoder's %q was refused by the decoder: %v", encoded, err)
		}
		if hrp != "akash" || len(decoded) != len(payload) || string(decoded) != string(payload) {
			t.Fatalf("round trip = (%q, %v), want (akash, %v)", hrp, decoded, payload)
		}
		// The account-address wrapper accepts a valid akash address...
		if _, err := bech32AccountAddress(encoded); err != nil {
			t.Fatalf("a valid akash address was refused: %v", err)
		}
		// ...and the same address in upper case: the chain's decoder folds case before it checks
		// the checksum and the prefix, so the upper case is the same address and the chain
		// accepts it (a certificate whose CN differs from the owner only in case).
		if _, err := bech32AccountAddress(strings.ToUpper(encoded)); err != nil {
			t.Fatalf("the upper-case form of a valid akash address was refused: %v", err)
		}
		// ...and refuses the same valid bytes under another HRP (a valid checksum, wrong prefix)
		// and under a bech32 string too long for the chain's decoder.
		if _, err := bech32AccountAddress(bech32Encode("cosmos", payload)); err == nil {
			t.Fatalf("DEFECT: an address with the wrong HRP was accepted")
		}
		long := bech32Encode("akash", fixedOwnerBytes(seed)) + strings.Repeat("q", 2000)
		if _, err := bech32AccountAddress(long); err == nil {
			t.Fatalf("DEFECT: a %d-character address, longer than the chain's 1023, was accepted", len(long))
		}
	}
}
