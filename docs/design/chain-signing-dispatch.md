# ADR: chain-neutral signing dispatch by content type

Status: accepted for v1.0 (regalia-kms-bze.8). Tracking issue: #802.

## Context

The first consumer of the KMS signs chain transactions: Cosmos SDK transactions (secp256k1) now, and
Solana transactions (Ed25519) once the token they move migrates. The two schemes sign different
things:

| Scheme | What the signer signs | Signature |
|---|---|---|
| Cosmos SDK, `SIGN_MODE_DIRECT` | the SHA-256 digest of the canonical `SignDoc` (ECDSA, pre-hashed) | 64-byte `r‖s`, low S |
| Solana | the serialized transaction message itself (PureEdDSA, RFC 8032, no pre-hash) | 64 bytes |

Before this change the coordinator knew one chain by name: it parsed and hashed a request whose
content type was the Cosmos SignDoc type, and passed everything else to the token untouched. Adding a
second chain that way would have meant a second set of special cases in the sign path.

## Decision

1. **The content type selects the chain, and the chain selects the signing input.** A table in
   `internal/policy/chain.go` maps each chain content type to its chain, the key algorithms its
   signature can be verified under, and what the token is handed:

   | content type | chain | key algorithms | the token signs |
   |---|---|---|---|
   | `application/vnd.cosmos.tx+protobuf` | cosmos | secp256k1, p256 | SHA-256 of the payload |
   | `application/vnd.solana.message` | solana | ed25519 | the payload, unchanged |

   The key-algorithm column is informational in this build: nothing enforces it at load. A key of
   another algorithm still fails closed, at verification for Cosmos (after the token has signed)
   and before policy for a chain with no parser. Refusing such a policy at load, before any
   signature, is a follow-up.

   The caller never chooses the input: it sends the whole document, and the KMS parses it, applies
   policy to what it parsed, and only then derives the bytes the token signs.
2. **`ChainTransaction` is the chain-neutral result of a trusted parser.** It names the chain and
   carries that chain's parsed form (`Cosmos` today). `ParseChainTransaction` dispatches on the
   content type. A chain with no parser in this build is refused before policy and before the token
   (`ErrChainUnsupported`, audit outcome `policy-chain-unsupported`).
3. **No blind signing with an Ed25519 key.** A policy is refused at load when:
   - it lists a chain content type whose chain has no policy section in this build (Solana until
     regalia-kms-bze.9 and bze.10 land), whatever its algorithm;
   - it signs with an `ed25519` key, names no chain section, and either lists
     `application/octet-stream` or admits payloads longer than 64 bytes.

   The 64-byte bound keeps the one existing Ed25519 use, a 32-byte release-artifact digest
   (`regalia-sign`), and refuses everything a chain message could be: the smallest Solana message
   (a 3-byte header, one 32-byte account key, a 32-byte blockhash and the two length prefixes) is
   already 69 bytes. A key that can sign arbitrary bytes under a policy that cannot read them would
   sign any transaction its caller builds.
   **A deliberate narrowing of the bead's acceptance criterion** (approved, regalia-kms-bze.8). The
   criterion reads "an ed25519 object with no chain section is refused at load". Applied literally, it
   would also refuse the Ed25519 release-artifact digest policy that `regalia-sign` already depends
   on. The rule above keeps the criterion's intent, no blind chain signing, without that breakage.
   Every Solana message is at least 69 bytes: a 3-byte header, a one-byte account-key count, one
   32-byte account key (the fee payer), a 32-byte recent blockhash and a one-byte instruction count.
   An ed25519 policy with no chain section admits at most 64 bytes, so no Solana message can be
   signed under it. `TestSmallestSolanaMessageExceedsTheUnparsedEd25519Bound` pins that margin.

   **The Cosmos key types (regalia-kms-bze.2).** A policy that lists the Cosmos SignDoc type with no
   Cosmos section is refused on every algorithm, and a `secp256k1` sign policy with no Cosmos section
   is refused whatever it lists, since the token signs secp256k1 pre-hashed and a digest is all a
   Cosmos signature needs. A `p256` sign policy with no Cosmos section still loads: p256 also signs
   release digests, and nothing at load tells a release key from a Cosmos secp256r1 account. That
   residual is recorded in COSMOS-SUPPORT.md ("Blind-signing residual: p256") and pinned by
   `TestASectionlessDigestPolicyStillLoadsForNonChainKeyTypes`; a chain-key marker is the follow-up.
4. **Cosmos is unchanged.** The Cosmos row reproduces the existing behaviour exactly: the same parser,
   the same refusal outcomes (`policy-cosmos-malformed`, `cosmos-signer-key-unbound`), the same
   SHA-256 digest handed to the token, the same verification before success. The Cosmos policy
   section, its load guards and `ReservesCosmosSequence` are not touched.
5. **Verification is per chain and fails closed.** A chain whose verifier is not built cannot return
   a signature: the sign path refuses it before the token. The runner also refuses, as unverified,
   any chain without a verifier, should a later change reach it.

## Owner ruling recorded here (G-X1, 2026-12-06)

Chain keys are **seed-derived and imported**: the secp256k1 key is imported into the HSM under the
device key-encryption key; the Ed25519 key is imported into a smartcard PIV slot. Both derive from
one Shamir-backed seed made at the first key ceremony, so the move from one chain to the other needs
no second ceremony. Boot and image-signing keys stay generated on the card. This ADR adds no key
generation or import code: it only ensures that the sign path can serve both key types without
re-architecture.

## Not in this change

- The Solana message parser (legacy and v0) and the Solana policy section (regalia-kms-bze.9,
  regalia-kms-bze.10). Until both land, a Solana policy does not load.
- Ed25519 signature verification before success for Solana. It lands with the parser.
- Any change to the Cosmos message set or policy dimensions (regalia-kms-bze.1, regalia-kms-bze.2).
