package policy

import (
	"crypto/sha256"
	"errors"
	"fmt"
)

// THE CONTENT TYPE SELECTS THE CHAIN, AND THE CHAIN SELECTS WHAT THE TOKEN SIGNS
// (docs/design/chain-signing-dispatch.md, regalia-kms-bze.8).
//
// A Cosmos signature is ECDSA over the SHA-256 digest of the canonical SignDoc; a Solana signature is
// PureEdDSA over the serialized message itself. The caller always sends the whole document: the KMS
// parses it, applies policy to what it parsed, and only then derives the bytes the token signs. The
// caller never chooses that input.

// Chain names a chain family whose transactions the KMS parses before policy.
type Chain string

const (
	ChainCosmos Chain = "cosmos"
	ChainSolana Chain = "solana"
)

// SigningInput names what the token is handed for a chain content type.
type SigningInput string

const (
	// SigningInputSHA256Digest: the token signs SHA-256 of the payload with a pre-hashed mechanism.
	SigningInputSHA256Digest SigningInput = "sha256-digest"
	// SigningInputRawMessage: the token signs the payload itself (PureEdDSA hashes internally).
	SigningInputRawMessage SigningInput = "raw-message"
)

// SolanaMessageContentType is the content type of a serialized Solana transaction message, legacy or
// v0. No parser and no policy section exist for it in this build (regalia-kms-bze.9, bze.10), so a
// policy that lists it does not load and a request that carries it is refused before policy.
const SolanaMessageContentType = "application/vnd.solana.message"

// MaxUnparsedEd25519PayloadBytes bounds what an ed25519 sign policy with no chain section may admit.
// It keeps a release-artifact digest (32 bytes, up to a 64-byte SHA-512) and refuses anything a chain
// message could be: the smallest Solana message is 69 bytes (3-byte header, one 32-byte account key,
// a 32-byte blockhash and two one-byte length prefixes).
const MaxUnparsedEd25519PayloadBytes = 64

// ChainContent is one row of the dispatch table.
type ChainContent struct {
	ContentType string
	Chain       Chain
	// Algorithms are the key algorithms a signature over this content can be verified under. In this
	// build the field is informational: nothing reads it at load. A key of another algorithm fails
	// closed anyway, at verification for Cosmos (after the token has signed) and before policy for a
	// chain with no parser. Enforcing it at load, before any signature, is a follow-up.
	Algorithms []string
	Input      SigningInput
}

var chainContents = map[string]ChainContent{
	CosmosSignDocContentType: {CosmosSignDocContentType, ChainCosmos, []string{"secp256k1", "p256"}, SigningInputSHA256Digest},
	SolanaMessageContentType: {SolanaMessageContentType, ChainSolana, []string{"ed25519"}, SigningInputRawMessage},
}

// ChainContentFor reports the dispatch row for a content type, and false for content that is not a
// chain transaction (a digest, opaque bytes, a data key).
func ChainContentFor(contentType string) (ChainContent, bool) {
	content, ok := chainContents[contentType]
	return content, ok
}

// SigningBytes returns what the token signs for this content: the SHA-256 digest of the payload, or
// the payload itself. It never returns the payload for a digest row, and returns nil for a row whose
// input it does not know, so a mistaken table entry signs nothing.
func (content ChainContent) SigningBytes(payload []byte) []byte {
	switch content.Input {
	case SigningInputSHA256Digest:
		digest := sha256.Sum256(payload)
		return digest[:]
	case SigningInputRawMessage:
		return payload
	}
	return nil
}

// ChainTransaction is the chain-neutral result of a trusted parser over the complete payload. It is
// never populated from client assertions. Exactly one chain's field is set, the one Chain names.
type ChainTransaction struct {
	Chain  Chain
	Cosmos *CosmosTransaction
}

// ErrChainUnsupported refuses chain content this build has no parser for. It is a refusal before
// policy and before the token: nothing is reserved and nothing is signed.
var ErrChainUnsupported = errors.New("no parser for this chain content in this build")

// ParseChainTransaction parses a chain payload by its content type. Cosmos is exactly
// ParseCosmosSignDoc, errors included; every other chain is refused with ErrChainUnsupported until its
// parser lands.
func ParseChainTransaction(contentType string, payload []byte) (*ChainTransaction, error) {
	content, ok := ChainContentFor(contentType)
	if !ok {
		return nil, fmt.Errorf("%w: %q is not a chain content type", ErrChainUnsupported, contentType)
	}
	switch content.Chain {
	case ChainCosmos:
		transaction, err := ParseCosmosSignDoc(payload)
		if err != nil {
			return nil, err
		}
		return &ChainTransaction{Chain: ChainCosmos, Cosmos: transaction}, nil
	}
	return nil, fmt.Errorf("%w: %s", ErrChainUnsupported, content.Chain)
}

// hasChainSection reports whether a policy names a policy section for a chain. Cosmos is the only
// section this build has.
func hasChainSection(policy Policy) bool {
	return policy.Cosmos != nil
}

// checkChainContent is the load guard for chain content (no blind signing). It refuses:
//   - a policy that lists the content of a chain with no policy section in this build (Solana), on
//     any algorithm: such content could only be signed unread;
//   - an ed25519 sign policy with no chain section that lists opaque content or admits payloads longer
//     than MaxUnparsedEd25519PayloadBytes: a key that signs arbitrary bytes under a policy that cannot
//     read them signs any transaction its caller builds.
//
// Cosmos content is not judged here: its section and guards are unchanged (policy.New).
func checkChainContent(policy Policy) error {
	for _, contentType := range policy.ContentTypes {
		content, ok := ChainContentFor(contentType)
		if ok && content.Chain != ChainCosmos {
			return fmt.Errorf("policy %q lists %s content, and this build has no %s policy section to read it", policy.ID, content.Chain, content.Chain)
		}
	}
	if policy.Operation != "sign" || policy.Algorithm != "ed25519" || hasChainSection(policy) {
		return nil
	}
	for _, contentType := range policy.ContentTypes {
		if contentType == "application/octet-stream" {
			return fmt.Errorf("policy %q lets an ed25519 key sign opaque content with no chain section", policy.ID)
		}
	}
	if policy.MaxPayloadBytes > MaxUnparsedEd25519PayloadBytes {
		return fmt.Errorf("policy %q lets an ed25519 key sign %d-byte payloads with no chain section (at most %d)", policy.ID, policy.MaxPayloadBytes, MaxUnparsedEd25519PayloadBytes)
	}
	return nil
}
