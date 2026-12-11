package policy

// CONTENT-TYPE SIGNER DISPATCH AND THE NO-BLIND-SIGNING LOAD GUARD (regalia-kms-bze.8,
// docs/design/chain-signing-dispatch.md). Each refusal row asserts a substring of its own message, and
// the known-good rows run beside them, so a New() that refused everything could not pass.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func loadChainPolicy(policy Policy) error {
	_, err := New([]Policy{policy}, &reservationState{}, time.Now)
	return err
}

// ed25519DigestPolicy is the one Ed25519 use the KMS serves today: a release-artifact digest.
func ed25519DigestPolicy() Policy {
	return Policy{
		ID: "release-ed25519", ObjectID: "release-signing-key", Purpose: "release-artifact", Environment: "production",
		Operation: "sign", Algorithm: "ed25519", ContentTypes: []string{"application/vnd.regalia.digest"},
		MaxPayloadBytes: 32, MaxFuture: time.Minute,
	}
}

func TestDispatchPicksDigestForCosmosAndRawMessageForSolana(t *testing.T) {
	payload := []byte("a payload long enough to tell a digest from the bytes themselves")
	cosmos, ok := ChainContentFor(CosmosSignDocContentType)
	if !ok || cosmos.Chain != ChainCosmos || cosmos.Input != SigningInputSHA256Digest {
		t.Fatalf("Cosmos SignDoc row = %+v (%v), want chain cosmos signing a SHA-256 digest", cosmos, ok)
	}
	digest := sha256.Sum256(payload)
	if got := cosmos.SigningBytes(payload); !bytes.Equal(got, digest[:]) {
		t.Fatalf("the Cosmos row hands the token %x, want SHA-256 of the SignDoc %x", got, digest[:])
	}
	solana, ok := ChainContentFor(SolanaMessageContentType)
	if !ok || solana.Chain != ChainSolana || solana.Input != SigningInputRawMessage {
		t.Fatalf("Solana message row = %+v (%v), want chain solana signing the raw message", solana, ok)
	}
	if got := solana.SigningBytes(payload); !bytes.Equal(got, payload) {
		t.Fatalf("the Solana row hands the token %x, want the message bytes themselves (PureEdDSA hashes internally)", got)
	}
	if !reflect.DeepEqual(cosmos.Algorithms, []string{"secp256k1", "p256"}) || !reflect.DeepEqual(solana.Algorithms, []string{"ed25519"}) {
		t.Fatalf("key algorithms: cosmos %v, solana %v", cosmos.Algorithms, solana.Algorithms)
	}
	for _, contentType := range []string{"application/vnd.regalia.digest", "application/octet-stream", "application/vnd.regalia.data-key", ""} {
		if _, chain := ChainContentFor(contentType); chain {
			t.Fatalf("%q is dispatched as chain content; only a chain transaction type may be", contentType)
		}
	}
	if got := (ChainContent{Input: "unknown"}).SigningBytes(payload); got != nil {
		t.Fatalf("a row with an unknown signing input hands the token %x, want nothing", got)
	}
}

func TestParseChainTransactionIsParseCosmosSignDocForCosmos(t *testing.T) {
	signDoc := readReferenceHex(t, "signdoc-akashnet2-msgsend.hex")
	want, err := ParseCosmosSignDoc(signDoc)
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseChainTransaction(CosmosSignDocContentType, signDoc)
	if err != nil || got.Chain != ChainCosmos || !reflect.DeepEqual(got.Cosmos, want) {
		t.Fatalf("ParseChainTransaction = %+v, %v; want chain cosmos carrying exactly ParseCosmosSignDoc's result", got, err)
	}
	// The refusal is ParseCosmosSignDoc's own, not a new one: the coordinator keeps its audit outcome.
	truncated := signDoc[:len(signDoc)-1]
	_, wantErr := ParseCosmosSignDoc(truncated)
	_, gotErr := ParseChainTransaction(CosmosSignDocContentType, truncated)
	if wantErr == nil || gotErr == nil || gotErr.Error() != wantErr.Error() || errors.Is(gotErr, ErrChainUnsupported) {
		t.Fatalf("a malformed SignDoc: ParseChainTransaction error %v, want ParseCosmosSignDoc's %v", gotErr, wantErr)
	}
}

func TestParseChainTransactionRefusesSolanaUntilItsParserExists(t *testing.T) {
	if _, err := ParseChainTransaction(SolanaMessageContentType, make([]byte, 200)); !errors.Is(err, ErrChainUnsupported) {
		t.Fatalf("a Solana message was not refused as unsupported: %v", err)
	}
	if _, err := ParseChainTransaction("application/octet-stream", []byte("x")); !errors.Is(err, ErrChainUnsupported) {
		t.Fatalf("non-chain content was not refused by the chain parser: %v", err)
	}
}

func TestEd25519SignPolicyWithNoChainSectionIsRefusedAtLoad(t *testing.T) {
	rows := []struct {
		name   string
		change func(*Policy)
		want   string
	}{
		{"opaque content", func(p *Policy) { p.ContentTypes = []string{"application/octet-stream"} }, "sign opaque content with no chain section"},
		{"opaque beside a digest", func(p *Policy) {
			p.ContentTypes = []string{"application/vnd.regalia.digest", "application/octet-stream"}
		}, "sign opaque content with no chain section"},
		{"payload one byte over a digest bound", func(p *Policy) { p.MaxPayloadBytes = MaxUnparsedEd25519PayloadBytes + 1 }, "65-byte payloads with no chain section"},
		{"a whole Solana packet", func(p *Policy) { p.MaxPayloadBytes = 1232 }, "1232-byte payloads with no chain section"},
		{"Solana message content", func(p *Policy) { p.ContentTypes = []string{SolanaMessageContentType} }, "lists solana content"},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			candidate := ed25519DigestPolicy()
			row.change(&candidate)
			err := loadChainPolicy(candidate)
			if err == nil || !strings.Contains(err.Error(), row.want) {
				t.Fatalf("DEFECT: an ed25519 key that could sign unread bytes loaded or was refused for another reason: %v (want %q)", err, row.want)
			}
		})
	}
	// The known-good half: the release-artifact digest policy, and the bound itself, still load.
	if err := loadChainPolicy(ed25519DigestPolicy()); err != nil {
		t.Fatalf("the 32-byte Ed25519 digest policy was refused: %v", err)
	}
	atBound := ed25519DigestPolicy()
	atBound.MaxPayloadBytes = MaxUnparsedEd25519PayloadBytes
	if err := loadChainPolicy(atBound); err != nil {
		t.Fatalf("an Ed25519 digest policy at the %d-byte bound was refused: %v", MaxUnparsedEd25519PayloadBytes, err)
	}
}

func TestSolanaContentIsRefusedAtLoadOnEveryAlgorithm(t *testing.T) {
	for _, algorithm := range []string{"ed25519", "secp256k1", "p256"} {
		candidate := ed25519DigestPolicy()
		candidate.Algorithm, candidate.ContentTypes = algorithm, []string{SolanaMessageContentType}
		if err := loadChainPolicy(candidate); err == nil || !strings.Contains(err.Error(), "no solana policy section") {
			t.Fatalf("a %s policy listing Solana message content loaded: %v", algorithm, err)
		}
	}
}

// The guard is for sign with an ed25519 key. Other algorithms and operations are not judged by it:
// their behaviour is unchanged by this bead.
func TestNoChainGuardLeavesOtherPoliciesAlone(t *testing.T) {
	opaque := ed25519DigestPolicy()
	opaque.Algorithm, opaque.ContentTypes, opaque.MaxPayloadBytes = "p256", []string{"application/octet-stream"}, 4096
	if err := loadChainPolicy(opaque); err != nil {
		t.Fatalf("a p256 opaque sign policy was refused by the ed25519 guard: %v", err)
	}
	if err := loadChainPolicy(basePolicy()); err != nil {
		t.Fatalf("the Cosmos base policy was refused: %v", err)
	}
}

func TestSmallestSolanaMessageExceedsTheUnparsedEd25519Bound(t *testing.T) {
	// header (3) + account-key count (1) + one account key (32) + recent blockhash (32) + instruction
	// count (1): a message with no instructions at all. Anything a Solana signer signs is at least this.
	const smallestSolanaMessage = 3 + 1 + 32 + 32 + 1
	if MaxUnparsedEd25519PayloadBytes >= smallestSolanaMessage {
		t.Fatalf("the unparsed Ed25519 bound (%d) admits a %d-byte Solana message", MaxUnparsedEd25519PayloadBytes, smallestSolanaMessage)
	}
}
