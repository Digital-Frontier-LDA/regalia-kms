#!/usr/bin/env python3
"""Replacing a node, and keeping its retired hardware out (#76, Phase 16 of #59).

A node that failed for good is replaced by ONE root-signed manifest: it enrolls the new node under a new
node ID with a new EK, AK, WireGuard keys and HSM serials, and moves the old one to RETIRED (REVOKED_STOLEN
if the hardware is gone). The old entry stays in the manifest for ever: membership.accept() treats a
terminal entry as a tombstone that no signer may drop, alter or revive, so the per-manifest uniqueness
rule refuses every later reuse of its identities.

What this module adds is the other half: once a peer has accepted that manifest, the old hardware must be
refused by every decision the peer makes, and the new node must pass them.

  * attest_policy(manifest, measurements): the peer's attestation policy is BUILT FROM the manifest. Only
    nodes that may still be unlocked or serve are in it, each pinned to the manifest's EK Name. A retired
    node is then unknown to attest.py (no challenge, no nonce, no quote accepted), and a retired TPM that
    presents itself as the new node fails on the EK.
  * may_unlock(...): the bootstrap decision for a requester: the membership matrix and the peer's
    freshness (heartbeat.authorize), and a fresh quote from the requester verified under the EK and AK the
    manifest names for it (lease.reattest).
  * check_replacement(current, candidate, old_id, new_id): what the root's operator asserts before
    signing, and a peer may assert after accepting: the old node is terminal, the new one shares no
    identity with any node the manifest has ever listed, and nobody else changed.
  * check_sole_node_replacement(before, revoked, candidate, old_id, new_id): the single-node profile's
    other path (regalia-kms-dx7.19): the owner revokes the only node, and the root's next manifest
    enrols its replacement, under the same rules taken across the two steps.

Runtime leases need nothing new: lease.issue() and lease.verify() already judge subject and issuer by
the verifier's current manifest.

NOT HERE: restoring the service keys onto the new node's HSM (the DKEK domain, #64), configuring WireGuard
peers on real hosts, and the physical rehearsal.
"""
from deploy.baremetal import attest, heartbeat, lease, membership

Refused, require = membership.Refused, membership.require

TERMINAL = ("RETIRED", "REVOKED_STOLEN")


def attest_policy(manifest, measurements, peer_id=None):
    """The attestation policy a peer holds under `manifest`. `measurements` maps a node ID to that node's
    reference values, {"tpm_firmware_version": ..., "pcrs": {...}} (attest.py's policy fields, without the
    EK), or {"accepted": [...]} with one or two sets, which is what measurements.bind(manifest, document)
    returns for the document the manifest commits to. Every node that may `request` or `serve` gets an entry pinned to the manifest's EK Name; `peer_id`
    (the peer itself) is left out. A node that may be attested but has no reference values is a refusal,
    not an omission: the peer would otherwise refuse it at boot for a reason nobody configured."""
    require(isinstance(measurements, dict), "measurements must map node IDs to reference values")
    nodes, policy = membership.validate(manifest), {}
    for node_id, node in nodes.items():
        if node_id == peer_id or not membership.CAPABILITIES[node["state"]] & {"request", "serve"}:
            continue
        reference = measurements.get(node_id)
        require(isinstance(reference, dict), "no reference measurements for %s, which the manifest lets attest" % node_id)
        # one set (the firmware version and the PCRs), or the one-or-two accepted sets measurements.bind() gives (#75)
        membership.exact(reference, ("accepted",) if "accepted" in reference else ("tpm_firmware_version", "pcrs"),
                         "measurements of %s" % node_id)
        policy[node_id] = dict(reference, ek_name=node["ek_name"])
    require(policy, "the manifest leaves no node this peer could attest")
    document = {"schema": attest.POLICY_SCHEMA, "nodes": policy}
    try:
        attest.validate_policy(document)
    except attest.Refused as refusal:
        raise Refused("the attestation policy is refused: %s" % refusal)
    return document


def may_unlock(manifest, peer_id, requester_id, session_id, evidence, attester, freshness):
    """Whether `peer_id` gives `requester_id` its bootstrap contribution: the requester may be unlocked and
    the peer may authorize under a live heartbeat, and the requester has just proved, with a fresh quote,
    that it is the hardware the manifest names. Returns the seconds of freshness left."""
    heartbeat.authorize(manifest, peer_id, requester_id, freshness)   # before any evidence is consumed
    membership.hex_field(session_id, 64, "session_id")
    # The freshness of the unlock is the attester-issued nonce inside `evidence` (good once, two minutes);
    # no nonce chosen by the requester takes part.
    # A disk key is asked for from the initrd, before the root volume is open, and from nowhere else: on
    # per-phase measurements a booted system, even on an approved image, is refused one.
    lease.reattest(attester, evidence, requester_id, session_id, manifest, membership.validate(manifest)[requester_id], phase="initrd")
    # and again, after it: the verification takes time, and the answer must hold when it is given
    return heartbeat.authorize(manifest, peer_id, requester_id, freshness)


def identities(node):
    """Every value that identifies a node's hardware: its TPM names, its WireGuard keys, its SSH host key
    (schema v2), its TPM signing key (v4, by its hex), its root volume's UUID and key digest (v6), its HSM serials."""
    return {value for _, value in membership.identity_values(node)} | {"hsm:" + s for s in node["hsm_serials"]}


def check_replacement(current, candidate, old_id, new_id):
    """`candidate` replaces `old_id` by `new_id` and does nothing else. Raises Refused with the reason.

    Where policy_version commits to a measurement document (measurements.py, #75) the new node needs an
    entry in it, so policy_version changes with the replacement and this check refuses it: use
    measurements.check_replacement, which also compares the two documents."""
    _check_replacement(current, candidate, old_id, new_id, policy_version_may_change=False)


def check_sole_node_replacement(before, revoked, candidate, old_id, new_id):
    """A single-node chain's replacement after the owner's revocation (regalia-kms-dx7.19), which no single manifest
    carries: `revoked` (the next manifest after `before`) moves `old_id`, the only live node of `before`, to
    REVOKED_STOLEN and changes nothing else; `candidate` (the next after `revoked`) enrols `new_id` in its place,
    `old_id` kept as its tombstone exactly as revoked. Taken from `before` to `candidate`, that is
    check_replacement's rules (a new node ID, no identity of any node the chain listed reused, the signer rules
    naming the new node in place of the old, nobody else changed); policy_version may change, as enrolment's
    replacement check lets it. Raises Refused with the reason."""
    require(isinstance(old_id, str) and isinstance(new_id, str), "node IDs are text")
    first, middle, last = (membership.validate(man) for man in (before, revoked, candidate))
    require(all(man.get("topology", {}).get("profile") == membership.SINGLE_NODE for man in (before, revoked, candidate)),
            "a sole node's replacement is a single-node chain's")
    _chained(before, revoked, "the revocation")
    _chained(revoked, candidate, "the replacement")
    live = sorted(n for n, node in first.items() if node["state"] not in TERMINAL)
    require(live == [old_id], "%s is not the only live node of epoch %d (%s)" % (old_id, before["epoch"], ", ".join(live) or "none is"))
    require(set(middle) == set(first) and middle[old_id]["state"] == "REVOKED_STOLEN",
            "epoch %d does not revoke %s as REVOKED_STOLEN" % (revoked["epoch"], old_id))
    require(dict(middle[old_id], state=None) == dict(first[old_id], state=None)
            and all(middle[n] == node for n, node in first.items() if n != old_id)
            and {k: v for k, v in revoked.items() if k not in ("epoch", "prev_digest", "issued_at", "nodes")}
            == {k: v for k, v in before.items() if k not in ("epoch", "prev_digest", "issued_at", "nodes")},
            "the revocation at epoch %d changes something other than the state of %s" % (revoked["epoch"], old_id))
    require(new_id not in middle, "%s is already a node: a replacement gets a new node ID" % new_id)
    require(old_id in last and last[old_id] == middle[old_id], "the tombstone of %s must stay as epoch %d revoked it" % (old_id, revoked["epoch"]))
    _replaces(before, candidate, old_id, new_id, policy_version_may_change=True)


def _chained(current, candidate, what):
    require(candidate["epoch"] == current["epoch"] + 1 and candidate["prev_digest"] == membership.digest(current),
            "%s must be the next manifest: epoch %d, chained to the current one" % (what, current["epoch"] + 1))


def _check_replacement(current, candidate, old_id, new_id, policy_version_may_change):
    """check_replacement, for measurements.check_replacement only: with the flag, policy_version may
    change, and the caller answers for WHAT changed by comparing the documents. Not a public switch."""
    require(isinstance(old_id, str) and isinstance(new_id, str), "node IDs are text")
    _chained(current, candidate, "the replacement")
    _replaces(current, candidate, old_id, new_id, policy_version_may_change)


def _replaces(current, candidate, old_id, new_id, policy_version_may_change):
    """What a replacement changes from `current` to `candidate`, the epochs aside."""
    old, new = membership.validate(current), membership.validate(candidate)
    require(old_id in old, "%s is not in the current manifest" % old_id)
    require(old[old_id]["state"] not in TERMINAL, "%s is already %s: it was replaced before, and a tombstone is not replaced again"
            % (old_id, old.get(old_id, {}).get("state")))
    require(new_id not in old, "%s is already a node: a replacement gets a new node ID" % new_id)
    require(old_id in new and new[old_id]["state"] in TERMINAL, "%s must stay listed, as RETIRED or REVOKED_STOLEN" % old_id)
    require(new_id in new and membership.CAPABILITIES[new[new_id]["state"]], "%s must be enrolled in a state that can do something" % new_id)
    used = set().union(*(identities(node) for node in old.values()))
    reused = sorted(identities(new[new_id]) & used)
    require(not reused, "%s reuses an identity the manifest already lists: %s" % (new_id, ", ".join(reused)))
    require(set(new) == set(old) | {new_id}, "a replacement adds %s and nothing else" % new_id)
    for node_id, node in old.items():
        if node_id == old_id:
            require({k: v for k, v in new[node_id].items() if k != "state"} == {k: v for k, v in node.items() if k != "state"},
                    "the retired entry of %s must keep its identities" % old_id)
        else:
            require(new[node_id] == node, "a replacement does not change %s" % node_id)
    for k in membership.ROOT_FIELDS:
        if k == "policy_version" and policy_version_may_change:
            continue
        if k in membership.SINGLE_RULES + ("revocation_signers",):
            # v4: the new node takes the old one's place in the signer rules, and nothing else there changes
            require(candidate.get(k) == membership.rename_party(current.get(k), old_id, new_id),
                    "a replacement names %s in place of %s in %s and changes nothing else there" % (new_id, old_id, k))
        else:
            require(candidate.get(k) == current.get(k), "a replacement does not change %s" % k)
