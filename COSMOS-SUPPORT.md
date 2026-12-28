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

A number the chain decodes from text is held to the chain's decoder in the same way: a deployment's
resource quantities (`math.Int`) and its price (`math.LegacyDec`, carried as the value times 10^18)
are accepted only as canonical unsigned decimals inside the chain's range. Any other spelling (a sign,
a decimal point, a `0x` prefix, a leading zero the chain would read as octal) or an empty value (which
the chain decodes to nil, not zero, and its validation can panic on) is refused before
policy, because a transaction the chain cannot decode would fail at `CheckTx` after its sequence was
spent. The same holds for the other values the chain's decoder range-checks: a grant's or fee
allowance's `expiration` (a `Timestamp`: seconds in [0001-01-01, 10000-01-01), nanos in [0, 1e9))
and a deployment's reclamation `min_window` (a `Duration`: the protobuf range, and it must fit a Go
`time.Duration`), and every string in a console message, which must be UTF-8. Every coin
denomination the parser decodes, including one policy never reads (a zero deprecated `spend_limit`),
must match the SDK's denomination rule (`[a-zA-Z][a-zA-Z0-9/:._-]{2,127}`), and a positive deprecated
`spend_limit` is refused: the chain refuses both at `DeliverTx`, after the fee and sequence are spent.

Every Akash console message is also held to the stateless `ValidateBasic` of the pinned
`pkg.akt.dev/go` v0.4.8 messages, which the chain runs at `CheckTx`; a refusal there, or a panic the
chain recovers, would fail the transaction after its sequence was spent. The parser refuses what that
`ValidateBasic` refuses: a deployment's hash that is not 32 bytes, a `dseq` of 0, a negative
`min_window`, a group with no name, a resource with id 0, an id repeated in a group, no `cpu`, `gpu`
or `memory`, no storage, an absent or out-of-bounds quantity (per unit: CPU 10 to 384000, GPU 0 to 24,
memory 1 MiB to 2 TiB, storage 5 MiB to 32 TiB; per group, CPU, GPU and memory times `count` at most
50 units' worth, and CPU and memory above 0), a GPU with 0 units and attributes, an attribute key
outside the chain's pattern or repeated, a price with an invalid denomination, absent or above
10000000, a group priced in two denominations or in one other than a non-zero deposit's; an escrow
`xid` that is not `owner/dseq` (deployment) or `owner/dseq/gseq/oseq/provider` (bid), and a zero
deposit; a lease whose `dseq`, `gseq` or `oseq` is 0, whose `bseq` is not 0, or that is a self-bid; a
mint whose recipient is not its owner, or that burns zero. A `MsgCreateCertificate` is held to its own
`ValidateBasic` (`cert/v1/msgs.go:34-46`, over `ParseAndValidateCertificate`, `cert/v1/cert.go:13-62`):
the owner is a bech32 account address; the public key is exactly one PEM `EC PUBLIC KEY` block parsing
as an ECDSA key; the certificate is exactly one PEM `CERTIFICATE` block parsing as x509; the
certificate's signature verifies under that key; and the certificate's Subject `CN` is a bech32
account address equal to the owner. The rules and their upstream lines are in
`internal/policy/cosmos_validate_basic_test.go` and `internal/policy/cosmos_certificate_test.go`, one
table per message type. A refusal names a number by its length, never by its digits.

Not mirrored, recorded rather than implied:

- **Bech32 validity** of the addresses those `ValidateBasic` methods parse (a deployment or lease
  owner, a provider, an `xid` owner). Sources are bounded by `policy.sources` and counterparties by the
  rule lists; a mistyped address in policy is an operator error. One address is bounded by no list: the
  provider in a bid-scope escrow `xid` (`owner/dseq/gseq/oseq/provider`), which is checked only to be
  non-empty, so a non-bech32 provider there fails at `CheckTx`. It is reachable only under a policy
  whose `MsgAccountDeposit` rule lists the bid scope; the console policy lists only deployment. The
  certificate is the exception: its owner and `CN` are checked as bech32 (above), because the chain
  parses them in `ValidateBasic` and a refusal there spends the sequence.

The complete SignDoc is parsed before policy evaluation. A malformed or unsupported document is
refused before hardware use. The independent generated fixture in
[`internal/policy/testdata/signdoc-akashnet2-msgsend.hex`](internal/policy/testdata/signdoc-akashnet2-msgsend.hex)
proves the wire shape outside the repository's hand-written test encoder.

## Message support

Every message type below is decoded by a strict per-type schema (`internal/policy/cosmos_msgs.go`):
an unknown field, a non-repeated field given twice, a wrong wire type, an out-of-range `uint32`, and an
enum value the schema does not name are refused at every depth, before policy and before the token.
A repeated enum is accepted packed (the chain's gogoproto encoder) and unpacked (the console's
TypeScript encoder writes `Deposit.sources` one tagged varint per element); both are the same list.

| message type | decoded and judged | counterparty (`message_rules`) | coins counted | status |
|---|---|---|---|---|
| `/cosmos.bank.v1beta1.MsgSend` | source, destination, coins | top-level `destinations` | amount | implemented and tested |
| `/cosmos.staking.v1beta1.MsgDelegate` | delegator, validator, coin | top-level `destinations` | amount | implemented and tested |
| `/cosmos.authz.v1beta1.MsgGrant` | granter, grantee, authorization type (only `/akash.escrow.v1.DepositAuthorization`), scopes, spend limits, expiration (decoded, not judged) | grantee | `spend_limits` (a positive deprecated `spend_limit` is refused, as the chain refuses it) | implemented and tested |
| `/cosmos.feegrant.v1beta1.MsgGrantAllowance` | granter, grantee, allowance type (only `BasicAllowance`), spend limit | grantee | `spend_limit`; an empty one (unlimited) is refused by policy | implemented and tested |
| `/cosmos.authz.v1beta1.MsgRevoke` | granter, grantee, revoked `msg_type_url` | grantee | none (zero-value) | implemented and tested |
| `/cosmos.feegrant.v1beta1.MsgRevokeAllowance` | granter, grantee | grantee | none (zero-value) | implemented and tested |
| `/cosmos.authz.v1beta1.MsgExec` | grantee (the signer), one level of executed messages, each decoded and judged by its own rule | executed messages' granters | the executed messages' coins | implemented and tested |
| `/akash.bme.v1.MsgMintACT` | owner, recipient, coins burned | recipient | coins burned | implemented and tested |
| `/akash.escrow.v1.MsgAccountDeposit` | signer, escrow scope, account owner (from `xid`), amount, sources of funds | account owner | deposit amount | implemented and tested |
| `/akash.deployment.v1beta4.MsgCreateDeployment` | owner, groups (full resource schema), hash, deposit, sources of funds | none | deposit amount | implemented and tested |
| `/akash.deployment.v1beta4.MsgUpdateDeployment` | owner, hash | none | none (zero-value) | implemented and tested |
| `/akash.deployment.v1beta4.MsgCloseDeployment` | owner | none | none (zero-value) | implemented and tested |
| `/akash.market.v1beta5.MsgCreateLease` | owner, bid (dseq, gseq, oseq, provider, bseq) | provider | none (zero-value) | implemented and tested |
| `/akash.cert.v1.MsgCreateCertificate` | owner (bech32), public key (one `EC PUBLIC KEY` PEM block, ECDSA), certificate (one `CERTIFICATE` PEM block, x509, signature verifying under the key, `CN` a bech32 address equal to the owner) | none | none (zero-value) | implemented and tested; no end-to-end fixture (below) |
| every other message type | none | | | refused until a dedicated parser and policy tests exist |

The certificate row is the one type whose committed fixture is a **placeholder the parser refuses**,
not a message it parses: `internal/policy/testdata/cosmos-msgs/msgcreatecertificate.hex` carries the
placeholder owner (`akash1` + 38 × `q`), which is not valid bech32, and placeholder PEMs (the word
`fixture`) for the certificate and the public key. The chain refuses that document at its owner
check (`cert/v1/msgs.go:35-38`), before any certificate rule, so the parser refuses it too, before
policy and before the token. The type therefore has **no end-to-end path test**: nothing signs it and
verifies the signature through the hardware path, which the expansion rule asks for. The certificate
rules themselves are covered, one per rule, in `internal/policy/cosmos_certificate_test.go`, where a
valid certificate is built at runtime. Recorded rather than implied.

The parser rejects unknown `Any` type URLs rather than passing opaque messages to a signer, and an
`Any` carrying `type_url` or `value` twice. This is intentional: a policy cannot constrain a
message it cannot inspect. For the same reason a `MsgGrant` of any other authorization (a bank
`SendAuthorization`, a `GenericAuthorization`) and a fee allowance other than `BasicAllowance` are
refused at parse, not measured as granting nothing, and a `MsgExec` executing a `MsgExec` is refused.

Known limits, recorded rather than implied: a grant's and an allowance's expiration and a
deployment's group prices are decoded and schema-checked but not judged by policy (the deposit bounds
what a deployment can spend); `TxBody` memo and `timeout_height` are still refused.

Each type has an upstream-generated fixture in
[`internal/policy/testdata/cosmos-msgs`](internal/policy/testdata/cosmos-msgs); CI regenerates them with
the upstream Go bindings ([`tools/cosmosmsgfixtures`](tools/cosmosmsgfixtures)) and fails on any byte
difference. The certificate's fixture is the one the parser refuses (above).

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
- canonical SignDoc parsing before policy and hardware;
- per-type message rules (`cosmos.message_rules`, below);
- a policy that lists `application/vnd.cosmos.tx+protobuf` with no `cosmos` section is refused at
  load, whatever its key type (secp256k1, p256, ed25519): it would sign SignDocs with none of these
  limits applied;
- a secp256k1 `sign` policy with no `cosmos` section is refused at load, whatever content it admits:
  the token signs secp256k1 with pre-hashed ECDSA, so a digest or opaque policy would sign
  SHA-256(SignDoc) handed over as a digest. secp256k1 has no non-chain use in this KMS.

### Blind-signing residual: p256

A **p256** `sign` policy with no `cosmos` section still loads, because p256 also signs release and
artifact digests. A Cosmos chain can accept `secp256r1` account keys, so **a p256 key that is a chain
account is protected only if its policy names a `cosmos` section**: given a section-less digest policy,
it would sign SHA-256 of any SignDoc unread. Nothing at load can yet tell such a key from a release key;
a chain-key marker in the custody manifest is the tracked follow-up. Ed25519's section-less rules are
the chain-dispatch load guard's (no opaque content, at most 64 bytes).
- SHA-256 hashing of the canonical SignDoc before the hardware signing operation. The token signs
  that digest with pre-hashed ECDSA (`CKM_ECDSA`), so the signature is over exactly the digest a
  Cosmos verifier computes;
- in-daemon verification of every signature before success (below).

### Message rules

Every listed message type other than `MsgSend` and `MsgDelegate` needs an entry in
`cosmos.message_rules`, keyed by type URL, and every dimension that type has must be named
explicitly. There are no wildcards: an empty list, `*`, an empty string, or a duplicate refuses the
policy at load, as does a dimension the type does not have, a value the parser can never produce, a
rule for a type nothing lists, and a misspelt key.

| dimension | types that have it | judged under |
|---|---|---|
| `counterparties` | MsgGrant, MsgGrantAllowance, MsgRevoke, MsgRevokeAllowance, MsgMintACT, MsgAccountDeposit, MsgCreateLease; on MsgExec, the granters it may act for | `cosmos-destination` (`cosmos-source` for MsgExec) |
| `authorizations` | MsgGrant, MsgGrantAllowance (authorization type), MsgRevoke (revoked type URL) | `cosmos-message` |
| `scopes` | MsgGrant (`deployment`, `bid`), MsgAccountDeposit (`deployment`, `bid`); for a `bid` deposit the counterparty judged is the deployment owner, not the provider whose bid escrow is paid | `cosmos-message` |
| `deposit_sources` | MsgAccountDeposit, MsgCreateDeployment (`balance`, `grant`) | `cosmos-message` |
| `inner_types` | MsgExec | `cosmos-message` |
| `zero_value` | required `true` on every type that moves no coins (revokes, update, close, lease, certificate); refused on any other | `cosmos-message` |

A value-bearing message carrying no coins is refused (an unlimited fee allowance is the case that
matters). A zero-value message carrying coins is refused. Granted authority (grant spend limits, fee
allowance limits) counts toward `max_per_transaction` and the durable daily cap exactly as moved coins
do, so authority cannot be granted past the day's cap across many transactions. Fees are not counted
toward the daily cap: each fee coin is bounded per transaction by `max_fee` only, so a zero-value
message still pays fees after the day's cap is spent. Counting fees toward the daily cap is tracked as
regalia-kms-t71i.

`MsgExec` is evaluated one level deep: each executed message must be a type listed in the exec
rule's `inner_types`, is judged by its own rule for counterparties, scopes and sources of funds, adds
its coins to the totals, and may not itself execute anything. A type may be listed in `inner_types`
without being in `message_types`, which admits it only when executed. The top-level `destinations`
list governs only `MsgSend` and `MsgDelegate`, and a policy that sets it without listing either is
refused. A worked policy is
[`internal/policy/testdata/cosmos-msgs/console-policy.json`](internal/policy/testdata/cosmos-msgs/console-policy.json).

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
the broadcast was lost, the signature was `signature-unverified` or indeterminate, or the KMS refused
the request with `DEPENDENCY_UNAVAILABLE` after reserving the sequence, because the audit collector
did not acknowledge its record ([AUDIT-COLLECTOR.md](deploy/baremetal/AUDIT-COLLECTOR.md), section 4.1).

**Symptom:** the account's signing requests are denied with rule `sequence`, while the chain answers
broadcasts with an account sequence mismatch. A request for the sequence the chain expects is refused
as a repeat. A request for the sequence after it is signed, and the chain then refuses it. After a
below-first-reservation re-anchor, the requests for the slots it orphaned are denied with rule
`orphaned-slot` instead (see "The orphaned slots" below).

**What it does:** `regalia-kms -recover-cosmos-sequence` moves the account's next expected sequence
back to the sequence a trusted chain observation reports. One explicit acknowledgement,
`-acknowledge-below-first-reservation`, also re-anchors the account below the first sequence this
journal ever reserved for it -- the case of an account whose first request carried a sequence above
the chain's; a stale or mistyped observation lands below that floor too, and the acknowledgement
does not make it right -- and without it the op never goes below that floor. One other explicit
acknowledgement, `-acknowledge-orphaned-slots-executed`, moves the account forward across the slots
such a re-anchor orphaned, once they have been spent on chain; without it the op never moves the
sequence forward.

**The observation is not authenticated.** The operator types it, and `account-query` is the
operator's statement of where it came from. Nothing checks a node signature, a light-client proof
or the height. What protects the account is the rules below, not authenticity, and **the rules
compare the observation with the journal, never with the chain.** A wrong value that passes them can
only move the sequence back from what the journal expects, no lower than the account's first
reserved sequence (unless the operator acknowledges a below-first-reservation re-anchor, below) and
the last recovery's observation. That does not make it right, and it can land
on either side of the chain's true value:

- **Too low:** the next signature carries a sequence the chain already used, and the chain refuses
  it. That is another wedge, plus orphans, which the operator is shown and must acknowledge.
- **Too high:** for example, a mistyped 8 when the journal expects 9 and the chain 7. It passes, and
  needs no acknowledgement when nothing was signed above 8. The chain then refuses 8, and **the
  correct observation of 7 is refused for good**, because a later recovery may not report a lower
  sequence than an earlier one. The account stays wedged (closed: its signatures no longer land)
  until a path to correct a mistaken recovery exists (regalia-kms-ajh6)
  (`TestAMistakenRecoveryBlocksTheCorrectOneUntilACorrectionPathExists`).

So read the account query twice before typing it. The step is recorded as a hash-chained event in
the policy journal and in the audit journal. It never moves the sequence forward, except across the
slots a below-first-reservation re-anchor orphaned, once they are spent on chain and only with the
explicit `-acknowledge-orphaned-slots-executed` acknowledgement (above); and it frees no nonce and no
quota.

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
| `-acknowledge-below-first-reservation` | required only when the observed sequence is below the first this journal ever reserved for the account, which is the case of an account whose first request carried a sequence above the chain's; give it only for that case, never for a stale or mistyped observation, which it does not make right. It re-anchors the account to that trusted observation (see "Below the first reserved sequence" below) and still requires `-acknowledge-orphaned-signatures` |
| `-acknowledge-orphaned-slots-executed` | required only when the chain reports a sequence ahead of the journal's and every sequence it skips is one this journal signed before a below-first-reservation re-anchor, so those slots were spent on chain; it moves the account forward across the orphaned slots and across nothing else (see "The orphaned slots" below) |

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

   It lists every signature the journal authorized at or above `<sequence>`, one
   `live signature: sequence=<s> nonce=<nonce> payload_sha256=<digest> journal_event=<n>` line each,
   whatever the outcome, and audits each one when the recovery is applied. The listing shows the
   nonce as the client sent it; the audit record carries it as `nonce_hex` (see "What is audited").
   The other outcomes:

   - A refusal prints `sequence recovery REFUSED: <reason>`, writes one denial to the audit
     journal, and changes nothing else.
   - A write fault after the recovery event's append began prints `sequence recovery INDETERMINATE`,
     and is audited as `sequence-recovery-indeterminate`. The event may be durable and, if so, is in
     force at the next open. Run `-verify-policy-state` before anything else
     (`TestAFaultAfterTheAppendIsAuditedAsIndeterminateNotRefused`).
   - A recovery that is applied but whose outcome record cannot be written (an audit journal fault)
     prints `sequence recovery APPLIED_UNAUDITED`. **It is in force, not refused:** the intent and
     orphan records exist, the outcome record does not. Run `-verify-policy-state`, then check the
     audit journal, before starting the daemon. Rerunning the op is refused as "not wedged"
     (`TestARecoveryAppliedButNotAuditedIsReportedAppliedNotRefused`).
5. Run `regalia-kms -verify-policy-state <journal>`. It should report the recovery. Then start the
   daemon. At start it ships the recovery's audit records to the collector, like any other backlog.
6. Before resuming, give the caller the listed live signatures. Each one stays valid on chain, and
   anyone holding a copy can land it (see "Orphaned signatures"). Never re-request a listed
   transaction's intent at a different sequence. Resubmit it at its original sequence, or assume it
   may execute. Then resume signing from `<sequence>`.

**What the op refuses.** A refusal changes neither the policy journal nor the account's state. Every
rule is checked, read-only, before the first audit record, so once both journals are open a refusal
is recorded as exactly one denial, and never as an allowed intent (`TestTheSequenceRecoveryDrill`,
`TestCheckingARecoveryAppliesEveryRuleAndWritesNothing`).

| Refusal | Why |
|---|---|
| the daemon holds the journal | the lock means the recovery cannot race a reservation |
| an operator name the audit journal would refuse (a control character, or PRIVATE KEY or AGE-SECRET-KEY in any letter case) | it is every record's principal, so it is refused before any journal is opened (`TestAnOperatorNameTheAuditWouldRefuseIsRefusedBeforeAnyJournalIsOpened`) |
| no sign policy for the object lists the chain and account | a mistyped chain ID or account number |
| a source other than `account-query` | a broadcast or CheckTx answer is not an observation (`TestARecoveryRefusesAnUntrustedObservationSource`) |
| the observed sequence is ahead of the journal's (except as in the next two rows) | sequences were spent that this KMS never reserved: the key signed somewhere else, or the observation is wrong. This is an incident to escalate, not a recovery (`TestARecoveryNeverMovesTheSequenceForward`) |
| the observed sequence is ahead of the journal's, and every sequence it skips is one this journal signed before a below-first-reservation re-anchor, without `-acknowledge-orphaned-slots-executed` | those slots were spent on chain, so the account may move across them -- but only with that acknowledgement, and only across them (`TestTheOrphanedSlotsOfABelowFirstReservationReanchorAreNeverSignedAgain`, `TestAForwardMoveCrossesOnlyTheOrphanedSlots`) |
| the journal is wedged at a recorded orphaned range's first slot (it expects that slot next) and the observed sequence is inside that range (past its first slot, at or below its last), with or without `-acknowledge-orphaned-slots-executed` | only some of the orphaned slots landed: the chain spent only slots this journal signed, so it is no incident, but the slots from the observed one to the last of the range are still to land. The refusal (`orphaned-slots-pending`) names them; recover to the slot after the range only once they execute (`TestAForwardMoveInsideTheOrphanedSlotsWaitsForTheRest`) |
| the observed sequence equals the journal's | nothing is wedged (`TestARecoveryIsRefusedWhenThereIsNothingToRecover`) |
| no reservation for the account yet | nothing to recover: the first request's sequence is taken as it is |
| below the first sequence the journal ever reserved for the account, without `-acknowledge-below-first-reservation` | nothing anchors that first sequence to the chain: it is whatever the account's first request carried. Below it the journal holds no reservation that explains the observation: it is of another chain, from a stale node, or a typo, or the first request carried a sequence above the chain's. The explicit `-acknowledge-below-first-reservation` acknowledgement re-anchors the account to that trusted observation (below); it is required when and only when the observation is below the floor (`TestARecoveryBelowTheFirstReservedSequenceIsRefused`, `TestAnAcknowledgedRecoveryBelowTheFirstReservedSequenceReanchorsTheAccount`) |
| a height not above the last recovery's height for the account, or a sequence below the one that recovery observed | a stale or reused observation (`TestARecoveryRefusesAStaleObservation`) |
| signatures were authorized above the observed sequence, without `-acknowledge-orphaned-signatures` | they become executable once the observed slot is filled, so re-requesting their intents could execute them twice (`TestARecoveryOverOrphanedSignaturesNeedsAcknowledgementAndListsThem`) |
| the recovery's widest audit outcome would exceed the audit journal's 512 characters (a long policy id, chain id, source or request id) | otherwise its success record would be refused by the audit journal after the recovery event is durable. The denial records the lengths, not the detail (`TestARecoveryWhoseOutcomeWouldOverflowTheAuditIsRefusedFirst`) |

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
acknowledgement is recorded in the journal event and the audit records. Either way, the op lists
every live signature with its sequence, nonce and payload digest, and audits each one (with the
nonce as `nonce_hex`) when the recovery is applied
(`TestARecoveryOverOrphanedSignaturesNeedsAcknowledgementAndListsThem`, which also shows the double
execution the rule prevents). Signatures from before an earlier recovery are listed too, because they
are still live (`TestOrphansFromBeforeAnEarlierRecoveryAreStillListed`).

Beyond that, the recovery frees no nonce and no quota. The failed request cannot be replayed, and
every transaction that can execute was authorized and charged by the journal
(`TestARecoveryFreesNoNonceAndNoQuota`). The drill signs, has CheckTx refuse, recovers, and signs
again. It then rebroadcasts the signature issued before the recovery and checks that the chain
refuses it (`TestTheSequenceRecoveryDrill`).

**Below the first reserved sequence (regalia-kms-n4xu).** Nothing anchors an account's first
sequence to the chain: the first reservation takes whatever the account's first request carried, and
no commissioning step observes the chain. A first request that carried a sequence above the chain's
-- refused at CheckTx, for example -- leaves the journal AHEAD of the chain with no path back: every
recovery is refused, because none may go below the first sequence this journal reserved. The account
is wedged (closed: its signatures no longer land). The explicit
`-acknowledge-below-first-reservation` acknowledgement is the operator's way out:

- It applies **only below the floor** -- when the observed sequence is below the first this journal
  ever reserved. That is a backward move, so it can never move the sequence forward. It never signs
  a sequence twice: the slots it signed above the observation become **orphaned slots** (below),
  which the journal refuses by name for ever.
- It still requires `-acknowledge-orphaned-signatures`, because every signature the journal
  authorized above the observation stays valid on chain and is listed, as for any recovery.
- It does **not** waive the other rules: the observation must still be below the journal's
  expectation, at a height newer than the account's last recovery, and not lower than that
  recovery's observation. In particular it cannot correct a mistaken earlier recovery -- the
  never-decreases rule still applies (the "too high" case above, `regalia-kms-ajh6`, is a
  separate path).
- It is audited. The acknowledgement is a field of the policy journal's recovery event (hash-chained,
  re-checked at every open and verification), and every audit record of the recovery carries
  `acknowledged_below_first_reservation=` and the observed sequence. The records that carry the
  detail -- the `sequence-recovery-requested expected_before=<old>` and the
  `sequence-recovered expected_before=<old>` -- carry the old sequence too, so the re-anchor's old
  and new sequences are in the same record.
  (`TestAnAcknowledgedRecoveryBelowTheFirstReservedSequenceReanchorsTheAccount`,
  `TestABelowFirstReservationRecoveryIsAuditedAndReanchorsWithoutDoubleSigning`)

**The orphaned slots (regalia-kms-n4xu).** A re-anchor below the floor leaves behind every sequence
the journal had signed above the observation -- the account's first through its highest reserved
sequence. Their signatures stay valid on chain, and they are now **spent**: the journal records that
range in the recovery event (hash-chained, re-checked at every open and verification) and refuses
those slots **by name**, for ever. A signing request for one of them is denied with rule
`orphaned-slot`.

So the account is **wedged at the orphaned slots, by design**: it signs up to them and then stops,
because signing them again would sign a slot twice. That is the price of a re-anchor below the
floor, and it is the price of the trusted observation the operator stood behind.

The operator's way past is a recovery with an observation **above** the orphaned range, once the
orphaned transactions have landed on chain (resubmit them at their original sequences, as for any
live signature). That move skips only the slots the journal signed and orphaned, so it takes one
more explicit acknowledgement, `-acknowledge-orphaned-slots-executed`, and it may skip nothing else:

- a chain that is ahead by **more** means a slot this journal never signed was spent: an incident to
  escalate, refused as `forward`;
- a chain that is ahead by **less** stops inside the orphaned range: only some orphaned slots have
  landed, and the journal refuses to sign the rest again, so the account waits for the remaining
  orphaned slots to land: refused as `orphaned-slots-pending`, which names them.

Only the slot after the orphaned range is signed next, and it is a slot this journal never signed.
(`TestTheOrphanedSlotsOfABelowFirstReservationReanchorAreNeverSignedAgain`,
`TestTheOrphanedSlotsSurviveAReopenAndVerification`,
`TestAForwardMoveCrossesOnlyTheOrphanedSlots`,
`TestAForwardMoveInsideTheOrphanedSlotsWaitsForTheRest`,
`TestTheOrphanedSlotsAreNeverSignedAgainAndTheAccountMovesPastThem`)

**What is audited.** The op writes these records to the audit journal, each with operation
`cosmos-sequence-recovery`, principal `operator:<name>` and the object. **No client-chosen or refused
string reaches an audit field raw:** the audit journal refuses some values the signing API and the
operator can produce (key-material markers in any letter case, control characters), and such a
value would otherwise make the record, and so the recovery, impossible.

- A refused recovery writes one record, `sequence-recovery-refused rule=<rule>`, as a denial, and
  nothing else. It carries the rule that refused it, the account and observed numbers, and the
  lengths of the chain ID, source, failed request id and policy id, never those strings themselves
  (`TestARefusedRecoveryIsAuditedByRuleNotByTheRefusedValues`).
- A recovery that passes every rule writes, in order:
  1. `sequence-recovery-requested expected_before=<previous>`, with the sequence the recovery
     replaces, the observation and the failed request id, before the policy journal is touched;
  2. `sequence-recovery-orphan sequence=<s> nonce_hex=<hex> payload_sha256=<digest> journal_event=<n>`,
     one for each live signature at or above the observed sequence. The nonce is the client's, so it
     is recorded hex-encoded: lossless, and only `[0-9a-f]`
     (`TestARecoveryOverAnOrphanWhoseNonceTripsTheAuditSecretScanProceeds`,
     `TestEveryAcceptableNonceMakesARecordableOrphanLine`);
  3. `sequence-recovered expected_before=<previous>`, carrying the policy journal head of the
     recovery event; or `sequence-recovery-indeterminate expected_before=<previous>` after a write
     fault once the append began. If this record cannot be written after the event is durable, there
     is no third record and the op reports `APPLIED_UNAUDITED` (above).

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

The current policy does not query a live chain, and nothing anchors an account's first sequence to
it: the first reservation takes whatever sequence the account's first request carried. A first
request that carried a sequence above the chain's leaves the account wedged ahead of the chain; the
sequence recovery procedure above recovers it **only with**
`-acknowledge-below-first-reservation`, because otherwise it refuses to go below the first reserved
sequence (regalia-kms-n4xu, "Below the first reserved sequence" above). Keep the active/passive
signer state and policy journal together through failover. After the first reservation, the only way
to move an account's expected sequence is the sequence recovery procedure above, and it moves it
back, and forward only across exactly a recorded orphaned range, once every slot in it has executed,
with `-acknowledge-orphaned-slots-executed`.

Stored-result release for an identical retry is implemented (see LIMITATIONS.md):
`cmd/regalia-kms/main.go` installs the result store, `cmd/regalia-kms/serving.go` wires the live
release checks (`SetReleaseLeaseReader`), and `Coordinator.Execute`
(`internal/operations/coordinator.go`) runs `tryReleaseStoredResult` before policy evaluation. A
stored result is released only while it has not expired, the node is admitted, and both its fencing
epoch and its state epoch equal the live ones; a standing entry or created marker is never voided.
Void tooling and a production caller for expired-result collection remain unbuilt. With site fencing
on, a lease renewal comes at least every 10 minutes with a higher epoch, so a client must ask again
at once after a lost answer (after a renewal only the operator's manual sequence re-anchor above is
left); without fencing, the entry's expiry, a restore or a take-over ends it.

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
