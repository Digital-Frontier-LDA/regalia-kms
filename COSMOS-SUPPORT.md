# Cosmos support inventory

This is the current, deliberately narrow Cosmos transaction contract. It is a pre-1.0 inventory,
not a claim of general Cosmos SDK compatibility.

## Accepted wire envelope

The KMS accepts `application/vnd.cosmos.tx+protobuf` only for a canonical Cosmos SDK
`tx.v1beta1.SignDoc`. The parser requires exactly one each of `body_bytes`, `auth_info_bytes`,
`chain_id`, and `account_number`, rejects unknown fields and wrong wire types, and rejects repeated
scalar fields. `TxBody` must contain at least one message encoded as `google.protobuf.Any`.

Only the canonical encoding is accepted: the four fields in field-number order, every tag, length
and varint in its minimal form, and a field holding its zero value (`account_number` 0, an empty
string or bytes) left out, which is how a generated encoder writes it and how a chain rebuilds it to
verify. A document that means the same transaction in any other encoding (fields reordered, a
non-minimal varint, an explicit `account_number` 0) is refused (`ErrCosmosSignDoc`, audit outcome
`policy-cosmos-malformed`) before policy, so it spends no nonce, sequence or quota. It is refused, not
re-encoded: the KMS signs only bytes the caller sent.

The complete SignDoc is parsed before policy evaluation. A malformed or unsupported document is
refused before hardware use. The independent generated fixture in
[`internal/policy/testdata/signdoc-akashnet2-msgsend.hex`](internal/policy/testdata/signdoc-akashnet2-msgsend.hex)
proves the wire shape outside the repository's hand-written test encoder.

## Message support

| message type | decoded fields | status |
|---|---|---|
| `/cosmos.bank.v1beta1.MsgSend` | source, destination, denomination, decimal amount | implemented and tested |
| `/cosmos.staking.v1beta1.MsgDelegate` | delegator, validator, denomination, decimal amount | implemented and tested |
| every other message type | none | refused until a dedicated parser and policy tests exist |

The parser currently rejects unknown `Any` type URLs rather than passing opaque messages to a
signer. This is intentional: a policy cannot constrain a message it cannot inspect.

## Policy semantics currently enforced

- chain ID allowlist;
- account-number allowlist;
- source-address allowlist;
- message-type allowlist;
- destination allowlist;
- denomination allowlist;
- per-transaction denomination caps;
- durable UTC-day denomination caps;
- replay nonce reservation;
- verified approver signatures;
- canonical SignDoc parsing before policy and hardware.
- SHA-256 hashing of the canonical SignDoc before the hardware signing operation. The token signs
  that digest with pre-hashed ECDSA (`CKM_ECDSA`), so the signature is over exactly the digest a
  Cosmos verifier computes;
- in-daemon verification of every signature before success (below).

## Signature verification before success

Before a Cosmos signature is returned, the daemon reads the object's public key from the token
(`public-key`) and verifies the signature against SHA-256 of the canonical SignDoc. The token's own
report of its key is never enough on its own, because a token that signs with the wrong key reports
that wrong key. The key must also be bound to something the token does not choose:

- when the binding pins `public_key_sha256`, the key read must hash to the pin;
- when the SignDoc's single `SignerInfo` carries `public_key` (the key the chain verifies with),
  the key read must be the same point. The SignDoc's key is compressed SEC1 -- exactly 33 bytes,
  prefix `02` or `03`, a point on the curve -- and the token's an uncompressed SPKI, so the two are
  compared as points, not bytes. The Cosmos SDK refuses an uncompressed (65-byte) `public_key` at
  key decode, so a SignDoc that carries one would be spent here and refused by the chain; it is
  refused the same way a key of the wrong type is (below), on the pinned and the unpinned route
  alike. Its type must be the one for the object's curve: `/cosmos.crypto.secp256k1.PubKey` for
  `secp256k1`, `/cosmos.crypto.secp256r1.PubKey` for `p256`.

A binding with neither cannot sign. A DevAut-only binding (no `public_key_sha256`) signing a SignDoc
that leaves `public_key` out, or that carries a key of another type or one that is not a point, is
refused with `INVALID_ARGUMENT` and audited `cosmos-signer-key-unbound`, before policy reserves
anything and before the token is called. The Cosmos SDK lets a signer omit `public_key` once its key
is on chain, so an unpinned binding refuses those transactions. The remedy is to pin the binding's
`public_key_sha256` at commissioning (a pinned binding signs with or without the SignDoc's key), or
to have the caller always include the signer's public key.

The signature must be raw `r||s` with `r` and `s` in `[1, N-1]`, never reduced modulo `N`, and
`s` low (at most `N/2`) on both curves, as the Cosmos SDK's secp256k1 and secp256r1 keys require.
The Nitrokey backend normalises secp256k1 signatures to low S; it does not normalise `p256`, so a
`p256` Cosmos object whose token returns the high-S twin gets `signature-unverified` for it. `p384`
has no Cosmos key type, and it and any other algorithm are refused before the token is called. A
signature that does not verify is never success: the caller gets a non-retryable `INTERNAL` error
with no signature, and the audit trail records `signature-unverified`. It is a token or daemon defect
for an operator to look at, not an outage. A token that signs but then cannot answer `public-key` is
an outage: `backend-failed`, retryable, as any other backend error.

Policy's reservation for that request stands, as it does for an indeterminate hardware result: its
nonce and the account sequence it carried are spent, while the chain never saw a valid transaction
for that sequence. A request carrying the sequence the chain still expects is then refused as a
repeat, and one carrying the next sequence is accepted by policy but not by the chain.

The account is then wedged: the journal is ahead of the chain. The same happens whenever a
signature never lands (CheckTx refuses it, or the broadcast is lost). The procedure below is the one
supported way out.

## Procedure: Cosmos sequence recovery

**Covers:** a Cosmos account whose policy journal has spent one or more sequences that the chain
never used. Causes: CheckTx refused the signed transaction (fees, gas, a message the chain rejects),
the broadcast was lost, or the signature was `signature-unverified` or indeterminate.

**Symptom:** the account's signing requests are denied with rule `sequence`, while the chain answers
broadcasts with an account sequence mismatch. A request for the sequence the chain expects is refused
as a repeat. A request for the sequence after it is signed, and the chain then refuses it.

**What it does:** `regalia-kms -recover-cosmos-sequence` moves the account's next expected sequence
back to the sequence a trusted chain observation reports.

**The observation is not authenticated.** The operator types it, and `account-query` is the
operator's statement of where it came from. Nothing checks a node signature, a light-client proof
or the height. What protects the account is the rules below, not authenticity. A wrong value that
passes them can only move the sequence back, no lower than the account's first reserved sequence
and the last recovery's observation. It has the same effect as a genuine lower observation. The step is recorded as a hash-chained
event in the policy journal and in the audit journal. It never moves the sequence forward, and it
frees no nonce and no quota.

**Inputs.** All are required, and none has a default:

| Flag | Value |
|---|---|
| `-config` | the daemon's configuration; the policy, policy journal, custody manifest and audit journal are read from it |
| `-recover-cosmos-sequence` | the Cosmos object id the failed request signed with |
| `-chain-id`, `-account-number` | the account, as the object's sign policy lists it |
| `-observed-next-sequence` | the account's `sequence` from the account query: the sequence its next transaction must carry |
| `-observed-height` | the block height the account was queried at |
| `-observation-source` | `account-query`, the only accepted value |
| `-operator` | your name, recorded in both journals |
| `-failed-request-id` | the `request_id` of the failed request's audit records |
| `-acknowledge-orphaned-signatures` | required only when the journal authorized signatures above the observed sequence (see "Orphaned signatures" below); give it only after reviewing the listed signatures |

**Steps:**

1. Stop submitting signing requests for the account. Note the failed request's `request_id`.
2. Observe the chain. Query the account from a full node you trust, at a stated height (for example
   `<chain binary> query auth account <address> --height <height> --node <trusted node>`), and
   note its `sequence` and the height. Do **not** use the expected sequence printed in a broadcast
   or CheckTx error. That number comes from whichever node answered the broadcast, so it is not a
   chain observation. The op refuses every source except `account-query`.
3. Stop the daemon. The op opens the policy journal for writing and takes its exclusive lock, so it
   is refused while the daemon holds the journal. On an active/passive pair, run it on the site that
   holds the lease, against that site's journal.
4. Run the op:

   ```
   regalia-kms -config <daemon config> -recover-cosmos-sequence <object id> \
     -chain-id <chain id> -account-number <account number> \
     -observed-next-sequence <sequence> -observed-height <height> \
     -observation-source account-query -operator <name> -failed-request-id <request id>
   ```

   On success it prints the following, and the policy journal now expects `<sequence>`:

   ```
   sequence recovered: chain <chain id> account <account number> now expects sequence <sequence> (the journal expected <previous>)
   policy state journal head <n> sha256:<hash>; audit request id <uuid>
   ```

   Before deciding, it lists every signature the journal authorized at or above `<sequence>`, one
   `live signature: sequence=<s> nonce=<nonce> payload_sha256=<digest> journal_event=<n>` line each,
   and audits each one. A refusal prints `sequence recovery REFUSED: <reason>` and changes nothing.
   A write fault after the recovery event's append began prints `sequence recovery INDETERMINATE`,
   and is audited as `sequence-recovery-indeterminate`. The event may be durable and, if so, is in
   force at the next open. Run `-verify-policy-state` before anything else
   (`TestAFaultAfterTheAppendIsAuditedAsIndeterminateNotRefused`).
5. Run `regalia-kms -verify-policy-state <journal>`. It should report the recovery. Then start the
   daemon. At start it ships the recovery's audit records to the collector, like any other backlog.
6. Before resuming, give the caller the listed live signatures. Each one stays valid on chain, and
   anyone holding a copy can land it (see "Orphaned signatures"). Never re-request a listed
   transaction's intent at a different sequence. Resubmit it at its original sequence, or assume it
   may execute. Then resume signing from `<sequence>`.

**What the op refuses.** A refusal changes neither the policy journal nor the account's state. Once both journals are open,
the refusal is recorded in the audit journal as a denial (`TestTheSequenceRecoveryDrill`).

| Refusal | Why |
|---|---|
| the daemon holds the journal | the lock means the recovery cannot race a reservation |
| no sign policy for the object lists the chain and account | a mistyped chain ID or account number |
| a source other than `account-query` | a broadcast or CheckTx answer is not an observation (`TestARecoveryRefusesAnUntrustedObservationSource`) |
| the observed sequence is ahead of the journal's | sequences were spent that this KMS never reserved: the key signed somewhere else, or the observation is wrong. This is an incident to escalate, not a recovery (`TestARecoveryNeverMovesTheSequenceForward`) |
| the observed sequence equals the journal's | nothing is wedged (`TestARecoveryIsRefusedWhenThereIsNothingToRecover`) |
| no reservation for the account yet | nothing to recover: the first request's sequence is taken as it is |
| below the first sequence the journal ever reserved for the account | an account's sequence never decreases, so the observation is of another chain, from a stale node, or a typo (`TestARecoveryBelowTheFirstReservedSequenceIsRefused`) |
| a height not above the last recovery's height for the account, or a sequence below the one that recovery observed | a stale or reused observation (`TestARecoveryRefusesAStaleObservation`) |
| signatures were authorized above the observed sequence, without `-acknowledge-orphaned-signatures` | they become executable once the observed slot is filled, so re-requesting their intents could execute them twice (`TestARecoveryOverOrphanedSignaturesNeedsAcknowledgementAndListsThem`) |

**Orphaned signatures, and replay argued per intent.** The chain executes at most one transaction per
account sequence, so no sequence runs twice. That is not enough. An intent (a transfer the caller
asked for) runs twice if it is signed at two sequences that both execute. Every signature the
journal authorized at or above the observed sequence is still valid on chain. A broadcast has
already put copies of it out of the KMS's reach, and SignDocs carry no expiry.

- The signature at the observed sequence competes with the KMS's next signature for that slot, and
  exactly one of them executes.
- The signatures above it are **orphaned**. They could not execute while the observed slot was
  unfilled, and they all become executable once it is filled. Suppose the journal signed transfer X
  at 8, and the operator re-requests X at the recovered 7: X executes at 7, and the old signature
  then executes X again at 8.

So a transaction signed for an orphaned slot stays live. **Never re-request its intent at a
different sequence: resubmit it at its original sequence, or assume it may execute.** The op refuses
a recovery over orphaned signatures unless `-acknowledge-orphaned-signatures` is given. The
acknowledgement is recorded in the journal event and the audit records. Either way, the op lists and
audits every live signature with its sequence, nonce and payload digest
(`TestARecoveryOverOrphanedSignaturesNeedsAcknowledgementAndListsThem`, which also shows the double
execution the rule prevents). Signatures from before an earlier recovery are listed too, because they
are still live (`TestOrphansFromBeforeAnEarlierRecoveryAreStillListed`).

Beyond that, the recovery frees no nonce and no quota. The failed request cannot be replayed, and
every transaction that can execute was authorized and charged by the journal
(`TestARecoveryFreesNoNonceAndNoQuota`). The drill signs, has CheckTx refuse, recovers, and signs
again. It then rebroadcasts the signature issued before the recovery and checks that the chain
refuses it (`TestTheSequenceRecoveryDrill`).

**What is audited.** The op writes these records to the audit journal, each with operation
`cosmos-sequence-recovery`, principal `operator:<name>`, the object, and the observation and failed
request id in its outcome:

1. `sequence-recovery-requested`, before the policy journal is touched;
2. `sequence-recovery-orphan`, one for each live signature at or above the observed sequence;
3. `sequence-recovered expected_before=<previous>`, carrying the policy journal head of the recovery
   event; or `sequence-recovery-refused`, as a denial; or `sequence-recovery-indeterminate` after a
   write fault once the append began.

If the op crashes between the two records, the policy journal shows whether the recovery event was
written. The recovery event itself records the observation, the operator, the failed request and the
sequence it replaced. It is checked again against every rule above whenever the journal is opened or
verified, so a journal carrying a recovery those rules refuse does not open
(`TestAForgedForwardRecoveryIsRefusedAtOpenAndVerification`).

**Not covered:** the etcd-backed operational state (`internal/opstate`), which the daemon does not
use yet, has no recovery op. Editing, truncating or replacing the policy journal is still not a
recovery path. The journal refuses a truncated, rewritten or broken-chain file at open.

## Sequence, fee, and gas semantics

The parser exposes signer sequence, fee coins, and gas limit from `AuthInfo`. Cosmos policies require
a positive gas limit at or below `max_gas_limit`, and every fee coin must be explicitly allowlisted at or below
its `max_fee` cap. The durable policy journal requires each subsequent reservation for an object to
carry the next account sequence; gaps and repeats refuse before hardware use. A sequence is consumed
when the reservation is durably committed, including an indeterminate later hardware result, so a
retry cannot accidentally reuse it.

The current policy does not query a live chain. Operators must initialize the first expected sequence
from a trusted chain observation during commissioning and keep the active/passive signer state and
policy journal together through failover. After the first reservation, the only way to move an
account's expected sequence is the sequence recovery procedure above, and it only moves it back.

## Hardware qualification command

The software pipeline is runnable without a token. For a staging PicoHSM2 or compatible PKCS#11
device, `e2e/cosmos-hardware-sign-verify.sh` hashes the
generated SignDoc fixture, signs the digest through the configured secp256k1 object, and verifies
the raw ECDSA result against the public key read from that same token. It requires explicit
`REGALIA_COSMOS_PKCS11_MODULE`, a token selector (`REGALIA_COSMOS_PKCS11_SERIAL` with any module but
SoftHSM, where the card is chosen by serial only; a label or slot with SoftHSM), and
`REGALIA_COSMOS_PKCS11_PIN` variables; it never guesses a PIN or runs as part of ordinary tests.
The same check can be selected after the standard software battery with
`e2e/run.sh --mode cosmos-hardware`.

## Expansion rule

Adding a message type requires all of the following in one reviewed change:

1. generated upstream protobuf fixture;
2. parser implementation that rejects unknown and duplicate fields;
3. explicit policy dimensions for every security-relevant field;
4. allow and refusal tests, including a test proving the refusal occurs before hardware;
5. end-to-end signing and signature-verification coverage.

Sequence handling, fee/gas limits, replay, quota durability, and active/passive wallet failover are
separate controls and must not be inferred from message parsing alone.

## Evidence boundary

The repository currently proves SignDoc parsing, policy decisions, concrete PKCS#11 signing, and
signature verification against a disposable SoftHSM token. With an explicitly supplied, reviewed
Cosmos SDK `simd` binary, `e2e/cosmos-simapp-tx.sh` also submits a real `MsgSend` and confirms its
commitment through RPC. This proves chain acceptance for the disposable devnet, not acceptance by a
production chain and not that the devnet transaction was signed by the KMS hardware. Physical
PicoHSM2 qualification likewise requires an approved operator PIN and is never substituted by the
SoftHSM credential.
