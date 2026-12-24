"""Membership schema v6 (regalia-kms-8uuc): v5 plus a node field, `root_volume`, which says which LUKS2 volume is the node's
root: the volume key's digest and the data segment's parameters, as the volume's header states them. Only the root sets
it or changes it, a tombstone keeps it, and its UUID and its digest are each on one node only.
tests/vectors/make-membership-v6.py records the accept() calls made here for the Go port."""
import base64
import copy
import json
import pathlib
import unittest

from deploy.baremetal import membership as m
from deploy.baremetal import replacement
from deploy.baremetal import revoke
from tests.test_baremetal_heartbeat import T0
from tests.test_baremetal_membership import ROOT, ROOT_PUB, sign
from tests.test_baremetal_membership_v4 import manifest4, nodes4, quorum, restored
from tests.test_baremetal_membership_v5 import A, B, O1, Case, manifest5, one, single5

VECTORS = pathlib.Path(__file__).resolve().parent / "vectors" / "membership-v6.json"
SCHEMA_V6 = "regalia.membership/v6"             # written out: the format's name, whatever the module calls it
GONE = object()


def b64(byte, n=32):
    return base64.b64encode(bytes([byte]) * n).decode()


def volume(i):
    """A root volume of its own per number, in the one shape the installer makes."""
    return {"schema": "regalia.root-volume/v1", "uuid": "%08x-8000-4000-8000-%012x" % (0xD15C0000 + i, i),
            "digest": {"type": "pbkdf2", "hash": "sha256", "iterations": 100000 + i, "salt": b64(0xB0 + i), "digest": b64(0xE0 + i)},
            "segment": {"type": "crypt", "offset": "16777216", "size": "dynamic", "iv_tweak": "0", "encryption": "aes-xts-plain64",
                        "sector_size": 512}}


def edited(document, *changes):
    """A copy of `document` with each (path, value) set, or removed where the value is GONE."""
    out = copy.deepcopy(document)
    for path, value in changes:
        at = out
        for step in path[:-1]:
            at = at[step]
        if value is GONE:
            del at[path[-1]]
        else:
            at[path[-1]] = copy.deepcopy(value)
    return out


def nodes6(**states):
    return [dict(n, root_volume=volume(i)) for i, n in enumerate(nodes4(**states))]


def one6(nid="a", state="ACTIVE", vol=None):
    i = "abcd".index(nid)
    return dict(one(nid, state, i), root_volume=volume(i if vol is None else vol))


def manifest6(epoch, prev, nodes, **fields):
    return dict(manifest5(epoch, prev, nodes, **fields), schema=SCHEMA_V6)


def single6(epoch, prev, nodes=None, nid="a", **fields):
    return dict(single5(epoch, prev, nodes or [one6(nid)], nid, **fields), schema=SCHEMA_V6)


class Move(Case):
    """From v5 to v6 by the root alone, and never back."""

    def test_the_root_moves_a_v5_chain_to_v6(self):
        v5 = self.genesis(manifest5(1, "", nodes4()))
        v6 = m.accept(v5, sign(manifest6(2, m.digest(v5), nodes6()), ROOT), ROOT_PUB)
        self.assertEqual((v6["schema"], [n["root_volume"] for n in v6["nodes"]]), (SCHEMA_V6, [volume(0), volume(1), volume(2)]))
        after = m.accept(v6, sign(manifest6(3, m.digest(v6), nodes6(b="MAINTENANCE")), ROOT), ROOT_PUB)
        self.assertEqual((after["epoch"], after["schema"]), (3, SCHEMA_V6))

    def test_the_root_moves_a_single_node_chain_and_it_goes_on_under_v6(self):
        v5 = self.genesis(single5(1, ""))
        v6 = m.accept(v5, sign(single6(2, m.digest(v5)), ROOT), ROOT_PUB)
        after = m.accept(v6, sign(single6(3, m.digest(v6), [one6("a", "MAINTENANCE")]), ROOT), ROOT_PUB)
        self.assertEqual([m.profile(man) for man in (v5, v6, after)], [m.SINGLE_NODE] * 3)

    def test_a_first_manifest_may_be_v6(self):
        self.assertEqual(self.genesis(manifest6(1, "", nodes6()))["schema"], SCHEMA_V6)
        self.assertEqual(self.genesis(single6(1, ""))["schema"], SCHEMA_V6)

    def test_no_quorum_moves_the_schema(self):
        reason = "only the root can change the schema (regalia.membership/v5 to regalia.membership/v6)"
        v5 = self.genesis(manifest5(1, "", nodes4()))
        self.refused(reason, m.accept, v5, quorum(manifest6(2, m.digest(v5), nodes6()), A, B), ROOT_PUB)
        lone = self.genesis(single5(1, ""))
        self.refused(reason, m.accept, lone, quorum(single6(2, m.digest(lone)), O1), ROOT_PUB)

    def test_nothing_moves_a_chain_back_from_v6(self):
        reason = "schema regalia.membership/v5 cannot follow regalia.membership/v6: the schema only moves forward"
        v6 = self.genesis(manifest6(1, "", nodes6()))
        back = manifest5(2, m.digest(v6), nodes4())
        self.refused(reason, m.accept, v6, sign(back, ROOT), ROOT_PUB)
        self.refused(reason, m.accept, v6, quorum(back, A, B), ROOT_PUB)

    def test_the_move_keeps_the_topology(self):
        lone = self.genesis(single5(1, ""))
        self.refused("topology is set at genesis and never changes, for any signer", m.accept, lone,
                     sign(manifest6(2, m.digest(lone), nodes6()), ROOT), ROOT_PUB)

    def test_a_v4_chain_moves_to_v6_only_as_three_nodes(self):
        rule = {"threshold": 2, "parties": ["a", "owner"]}
        v4 = self.genesis(manifest4(1, "", nodes4(b="RETIRED", c="RETIRED"), heartbeat_signers=rule))
        nodes = [one6("a")] + nodes4(b="RETIRED", c="RETIRED")[1:]
        self.refused("a regalia.membership/v4 chain is a three-node cluster: its move to regalia.membership/v6 names the topology "
                     "{multi-node, 3 nodes} (one node is a new genesis)", m.accept, v4,
                     sign(single6(2, m.digest(v4), nodes), ROOT), ROOT_PUB)
        moved = m.accept(v4, sign(manifest6(2, m.digest(v4), nodes, heartbeat_signers=rule), ROOT), ROOT_PUB)
        self.assertEqual(moved["schema"], SCHEMA_V6)


class Designed(Case):
    """What a manifest's topology decides is decided by a v6 one as by a v5 one."""

    def test_a_v6_manifest_has_the_profile_and_the_floors_its_topology_gives(self):
        for name, man, want in (("v5, one node", single5(1, ""), (m.SINGLE_NODE, 1, 1)), ("v6, one node", single6(1, ""), (m.SINGLE_NODE, 1, 1)),
                                ("v5, three nodes", manifest5(1, "", nodes4()), (m.MULTI_NODE, 3, 2)),
                                ("v6, three nodes", manifest6(1, "", nodes6()), (m.MULTI_NODE, 3, 2))):
            with self.subTest(name):
                self.assertEqual((m.profile(man), m.designed_nodes(man), m.node_floor(man)), want)

    def test_what_only_a_multi_node_cluster_does_is_refused_on_one_v6_node(self):
        self.refused("a survivor authorization is refused under the single-node profile", m.not_single_node, single6(1, ""),
                     "a survivor authorization")

    def test_a_v6_topology_that_names_no_profile_is_refused_never_read_as_multi_node(self):
        for topology in (None, "single-node", {"profile": "two-node"}):
            with self.subTest(topology):
                self.refused("topology.profile must be single-node or multi-node", m.profile, {"schema": SCHEMA_V6, "topology": topology})


class RootVolume(Case):
    """The field's exact form: nothing missing, nothing added, and the one shape the initrd opens."""

    def test_every_node_in_service_has_one_and_only_under_v6(self):
        missing = "nodes[%d] fields mismatch: missing=['root_volume'] unknown=[]"
        unknown = "nodes[%d] fields mismatch: missing=[] unknown=['root_volume']"
        for name, reason, man in (
                ("no node has one", missing % 0, manifest6(1, "", nodes4())),
                ("the last node has none", missing % 2, manifest6(1, "", edited(nodes6(), ((2, "root_volume"), GONE)))),
                ("a quarantined node has none", missing % 1, manifest6(1, "", edited(nodes6(b="QUARANTINED"), ((1, "root_volume"), GONE)))),
                ("under v5", unknown % 0, manifest5(1, "", nodes6())),
                ("a v5 tombstone's", unknown % 2, manifest5(1, "", nodes4()[:2] + nodes6(c="RETIRED")[2:]))):
            with self.subTest(name):
                self.invalid(reason, man)

    def test_it_is_validated(self):
        for name, path, value, reason in (
                ("text", (), "volume", " must be an object"),
                ("null", (), None, " must be an object"),
                ("no schema", ("schema",), GONE, " fields mismatch: missing=['schema'] unknown=[]"),
                ("no uuid", ("uuid",), GONE, " fields mismatch: missing=['uuid'] unknown=[]"),
                ("no digest", ("digest",), GONE, " fields mismatch: missing=['digest'] unknown=[]"),
                ("no segment", ("segment",), GONE, " fields mismatch: missing=['segment'] unknown=[]"),
                ("an extra field", ("label",), "regalia-root", " fields mismatch: missing=[] unknown=['label']"),
                ("another schema", ("schema",), "regalia.root-volume/v2", ".schema must be regalia.root-volume/v1"),
                ("a uuid in capitals", ("uuid",), volume(0)["uuid"].upper(), ".uuid must be a UUID in lowercase"),
                ("a uuid without dashes", ("uuid",), volume(0)["uuid"].replace("-", ""), ".uuid must be a UUID in lowercase"),
                ("a uuid one digit short", ("uuid",), volume(0)["uuid"][:-1], ".uuid must be a UUID in lowercase"),
                ("a uuid and a line break", ("uuid",), volume(0)["uuid"] + "\n", ".uuid must be a UUID in lowercase"),
                ("a uuid not text", ("uuid",), 7, ".uuid must be a UUID in lowercase"),
                ("a digest not an object", ("digest",), b64(0xE0), ".digest must be an object"),
                ("a digest without its salt", ("digest", "salt"), GONE, ".digest fields mismatch: missing=['salt'] unknown=[]"),
                ("a digest with its keyslots", ("digest", "keyslots"), ["0"],
                 ".digest fields mismatch: missing=[] unknown=['keyslots']"),
                ("another digest type", ("digest", "type"), "argon2id", '.digest.type must be "pbkdf2"'),
                ("another digest hash", ("digest", "hash"), "sha1", '.digest.hash must be "sha256"'),
                ("iterations as text", ("digest", "iterations"), "100000",
                 ".digest.iterations must be an integer from 1000 to 2147483647"),
                ("iterations true", ("digest", "iterations"), True,
                 ".digest.iterations must be an integer from 1000 to 2147483647"),
                ("too few iterations", ("digest", "iterations"), 999,
                 ".digest.iterations must be an integer from 1000 to 2147483647"),
                ("too many iterations", ("digest", "iterations"), 2 ** 31,
                 ".digest.iterations must be an integer from 1000 to 2147483647"),
                ("a salt one byte short", ("digest", "salt"), b64(0xB0, 31), ".digest.salt must be the base64 of 32 bytes"),
                ("a digest one byte long", ("digest", "digest"), b64(0xE0, 33), ".digest.digest must be the base64 of 32 bytes"),
                ("an empty digest", ("digest", "digest"), "", ".digest.digest must be the base64 of 32 bytes"),
                ("a digest in hex", ("digest", "digest"), "e0" * 32, ".digest.digest must be the base64 of 32 bytes"),
                ("a digest without its padding", ("digest", "digest"), b64(0xE0)[:-1],
                 ".digest.digest must be the base64 of 32 bytes"),
                ("a digest and a line break", ("digest", "digest"), b64(0xE0) + "\n",
                 ".digest.digest must be the base64 of 32 bytes"),
                ("a second spelling of the digest", ("digest", "digest"), b64(0xE0)[:-2] + "B=",
                 ".digest.digest must be the base64 of 32 bytes"),
                ("a digest not text", ("digest", "digest"), None, ".digest.digest must be the base64 of 32 bytes"),
                ("a segment not an object", ("segment",), [], ".segment must be an object"),
                ("a segment without its cipher", ("segment", "encryption"), GONE,
                 ".segment fields mismatch: missing=['encryption'] unknown=[]"),
                ("a segment with integrity", ("segment", "integrity"), {"type": "none"},
                 ".segment fields mismatch: missing=[] unknown=['integrity']"),
                ("another segment type", ("segment", "type"), "linear", '.segment.type must be "crypt"'),
                ("a null cipher", ("segment", "encryption"), "cipher_null-ecb", '.segment.encryption must be "aes-xts-plain64"'),
                ("another offset", ("segment", "offset"), "0", '.segment.offset must be "16777216"'),
                ("an offset as a number", ("segment", "offset"), 16777216, '.segment.offset must be "16777216"'),
                ("a fixed size", ("segment", "size"), "1048576", '.segment.size must be "dynamic"'),
                ("another IV tweak", ("segment", "iv_tweak"), "8", '.segment.iv_tweak must be "0"'),
                ("another sector size", ("segment", "sector_size"), 4096, ".segment.sector_size must be 512"),
                ("a sector size as text", ("segment", "sector_size"), "512", ".segment.sector_size must be 512")):
            with self.subTest(name):
                self.invalid("nodes[0].root_volume" + reason, single6(1, "", edited([one6()], ((0, "root_volume") + path, value))))
        self.assertEqual(self.genesis(single6(1, ""))["nodes"][0]["root_volume"], volume(0))          # the control: unchanged, it is taken

    def test_a_tombstones_is_validated_too(self):
        self.invalid("nodes[2].root_volume.digest.digest must be the base64 of 32 bytes",
                     manifest6(1, "", edited(nodes6(c="RETIRED"), ((2, "root_volume", "digest", "digest"), "e2" * 32))))


class OnlyTheRoot(Case):
    def test_a_quorum_cannot_change_it(self):
        first = self.genesis(manifest6(1, "", nodes6()))
        reason = "a revocation quorum cannot change root_volume of a"
        nodes = nodes6(b="QUARANTINED")
        for name, path, value in (("the volume", ("root_volume",), volume(7)), ("its UUID", ("root_volume", "uuid"), volume(7)["uuid"]),
                                  ("its digest", ("root_volume", "digest", "digest"), volume(7)["digest"]["digest"]),
                                  ("its iterations", ("root_volume", "digest", "iterations"), 200000)):
            with self.subTest(name):
                self.refused(reason, m.accept, first, quorum(manifest6(2, m.digest(first), edited(nodes, ((0,) + path, value))), A, B), ROOT_PUB)
        self.refused(reason, m.accept, first,
                     quorum(manifest6(2, m.digest(first), edited(nodes, ((0, "root_volume"), volume(7)))), O1), ROOT_PUB)
        kept = m.accept(first, quorum(manifest6(2, m.digest(first), nodes), A, B), ROOT_PUB)          # the control: the same revocation alone
        self.assertEqual((kept["nodes"][1]["state"], kept["nodes"][0]["root_volume"]), ("QUARANTINED", volume(0)))

    def test_a_quorum_cannot_change_only_the_salt(self):
        """The salt is no identity (two nodes may have one salt), and yet only the root changes it."""
        first = self.genesis(manifest6(1, "", nodes6()))
        salted = edited(nodes6(b="QUARANTINED"), ((0, "root_volume", "digest", "salt"), volume(7)["digest"]["salt"]))
        self.refused("a revocation quorum cannot change root_volume of a", m.accept, first,
                     quorum(manifest6(2, m.digest(first), salted), A, B), ROOT_PUB)

    def test_a_quorum_cannot_drop_it_from_a_live_node(self):
        first = self.genesis(manifest6(1, "", nodes6()))
        bare = edited(nodes6(b="QUARANTINED"), ((0, "root_volume"), GONE))
        self.refused("nodes[0] fields mismatch: missing=['root_volume'] unknown=[]", m.accept, first,
                     quorum(manifest6(2, m.digest(first), bare), A, B), ROOT_PUB)

    def test_the_root_changes_it(self):
        """A replaced disk: the next epoch names the new volume and only that one."""
        first = self.genesis(single6(1, ""))
        swapped = single6(2, m.digest(first), [one6("a", vol=7)])
        self.refused("a revocation quorum cannot change root_volume of a", m.accept, first, quorum(swapped, O1), ROOT_PUB)
        self.assertEqual(m.accept(first, sign(swapped, ROOT), ROOT_PUB)["nodes"][0]["root_volume"], volume(7))

    def test_the_owner_revokes_under_v6_and_the_root_replaces(self):
        first = self.genesis(single6(1, ""))
        stolen = m.accept(first, quorum(single6(2, m.digest(first), [one6("a", "REVOKED_STOLEN")]), O1), ROOT_PUB)
        self.assertEqual((m.may(stolen, "a", "serve"), stolen["nodes"][0]["root_volume"]), (False, volume(0)))
        replaced = single6(3, m.digest(stolen), [one6("a", "REVOKED_STOLEN"), one6("d")], nid="d")
        self.assertTrue(m.may(m.accept(stolen, sign(replaced, ROOT), ROOT_PUB), "d", "serve"))

    def test_a_proposed_revocation_keeps_the_schema_and_the_volume(self):
        nxt = revoke.candidate(single6(1, ""), "a", "QUARANTINED", T0)
        self.assertEqual((nxt["schema"], nxt["nodes"][0]), (SCHEMA_V6, one6("a", "QUARANTINED")))


class Tombstones(Case):
    """A retired node's volume stays on record, whoever signs: neither changed, dropped nor added."""
    FIELD = " (root_volume is neither added nor dropped)"      # a refusal names the field at issue

    def test_retiring_a_node_keeps_it(self):
        first = self.genesis(manifest6(1, "", nodes6()))
        kept = nodes6(c="RETIRED")
        for who, signed in (("the root", lambda man: sign(man, ROOT)), ("a quorum", lambda man: quorum(man, A, B))):
            for name, change, reason in (
                    ("another volume", ((2, "root_volume"), volume(7)), "c becomes RETIRED and its root_volume cannot change in the same manifest"),
                    ("another digest", ((2, "root_volume", "digest", "digest"), volume(7)["digest"]["digest"]),
                     "c becomes RETIRED and its root_volume cannot change in the same manifest"),
                    ("no volume", ((2, "root_volume"), GONE), "c becomes RETIRED and its fields cannot change in the same manifest" + self.FIELD)):
                with self.subTest(who=who, change=name):
                    self.refused("tombstone: " + reason, m.accept, first, signed(manifest6(2, m.digest(first), edited(kept, change))), ROOT_PUB)
            retired = m.accept(first, signed(manifest6(2, m.digest(first), kept)), ROOT_PUB)
            self.assertEqual(retired["nodes"][2]["root_volume"], volume(2))

    def test_a_tombstone_keeps_it_in_every_later_epoch(self):
        kept = nodes6(c="RETIRED")
        first = self.genesis(manifest6(1, "", kept))
        second = m.accept(first, sign(manifest6(2, m.digest(first), kept), ROOT), ROOT_PUB)
        for current in (first, second):
            for name, changes, reason in (
                    ("another UUID", [((2, "root_volume", "uuid"), volume(7)["uuid"])], "its root_volume cannot change"),
                    ("another digest", [((2, "root_volume", "digest", "digest"), volume(7)["digest"]["digest"])], "its root_volume cannot change"),
                    ("no volume", [((2, "root_volume"), GONE)], "its fields cannot change" + self.FIELD),
                    ("another volume as it becomes REVOKED_STOLEN", [((2, "root_volume"), volume(7)), ((2, "state"), "REVOKED_STOLEN")],
                     "its root_volume cannot change")):
                with self.subTest(epoch=current["epoch"], change=name):
                    man = manifest6(current["epoch"] + 1, m.digest(current), edited(kept, *changes))
                    self.refused("tombstone: c is RETIRED and " + reason, m.accept, current, sign(man, ROOT), ROOT_PUB)
        stolen = m.accept(second, sign(manifest6(3, m.digest(second), nodes6(c="REVOKED_STOLEN")), ROOT), ROOT_PUB)
        self.assertEqual(stolen["nodes"][2]["root_volume"], volume(2))

    def test_a_node_retired_before_v6_is_given_none(self):
        """Its disk may be gone: the tombstone keeps the fields it had, and no volume is made up for it."""
        bare, given = nodes6()[:2] + nodes4(c="RETIRED")[2:], nodes6(c="RETIRED")
        v5 = self.genesis(manifest5(1, "", nodes4(c="RETIRED")))
        v6 = m.accept(v5, sign(manifest6(2, m.digest(v5), bare), ROOT), ROOT_PUB)
        self.assertNotIn("root_volume", v6["nodes"][2])
        for current in (v5, v6):
            with self.subTest(epoch=current["epoch"]):
                self.refused("tombstone: c is RETIRED and its fields cannot change" + self.FIELD, m.accept, current,
                             sign(manifest6(current["epoch"] + 1, m.digest(current), given), ROOT), ROOT_PUB)
        live = self.genesis(manifest5(1, "", nodes4()))                          # and one retired by the very manifest that moves the chain
        self.refused("tombstone: c becomes RETIRED and its fields cannot change in the same manifest" + self.FIELD, m.accept, live,
                     sign(manifest6(2, m.digest(live), given), ROOT), ROOT_PUB)
        self.assertEqual(m.accept(live, sign(manifest6(2, m.digest(live), bare), ROOT), ROOT_PUB)["epoch"], 2)

    def test_no_quorum_changes_or_drops_a_tombstones(self):
        kept = nodes6(c="RETIRED")
        first = self.genesis(manifest6(1, "", kept))
        for name, path, value, reason in (
                ("another UUID", ("root_volume", "uuid"), volume(7)["uuid"], "its root_volume cannot change"),
                ("another digest", ("root_volume", "digest", "digest"), volume(7)["digest"]["digest"], "its root_volume cannot change"),
                ("no volume", ("root_volume",), GONE, "its fields cannot change" + self.FIELD)):
            with self.subTest(name):
                man = manifest6(2, m.digest(first), edited(kept, ((2,) + path, value)))
                self.refused("tombstone: c is RETIRED and " + reason, m.accept, first, quorum(man, A, B), ROOT_PUB)
        same = m.accept(first, quorum(manifest6(2, m.digest(first), kept), A, B), ROOT_PUB)           # the control: the tombstone as it was
        self.assertEqual(same["nodes"][2]["root_volume"], volume(2))

    def test_no_quorum_gives_one_to_a_node_retired_before_v6(self):
        bare = nodes6()[:2] + nodes4(c="RETIRED")[2:]
        v5 = self.genesis(manifest5(1, "", nodes4(c="RETIRED")))
        v6 = m.accept(v5, sign(manifest6(2, m.digest(v5), bare), ROOT), ROOT_PUB)
        self.refused("tombstone: c is RETIRED and its fields cannot change" + self.FIELD, m.accept, v6,
                     quorum(manifest6(3, m.digest(v6), nodes6(c="RETIRED")), A, B), ROOT_PUB)
        same = m.accept(v6, quorum(manifest6(3, m.digest(v6), bare), A, B), ROOT_PUB)                 # the control: still none
        self.assertNotIn("root_volume", same["nodes"][2])


class Unique(Case):
    """The UUID and the digest are each on one node only. Comparing whole volumes would let one key digest stand under two
    UUIDs, or one UUID over two."""

    def test_two_nodes_never_share_a_volume(self):
        first = volume(0)
        for name, path, value, field in (("the volume", (), first, "uuid"), ("its UUID over another digest", ("uuid",), first["uuid"], "uuid"),
                                         ("its digest under another UUID", ("digest", "digest"), first["digest"]["digest"], "digest")):
            with self.subTest(name):
                self.invalid("root_volume.%s of b is already used (root_volume.%s of a)" % (field, field),
                             manifest6(1, "", edited(nodes6(), ((1, "root_volume") + path, value))))
        # the control: what is no identity (the salt, the iterations) may be equal
        self.genesis(manifest6(1, "", edited(nodes6(), ((1, "root_volume", "digest", "salt"), first["digest"]["salt"]),
                                             ((1, "root_volume", "digest", "iterations"), first["digest"]["iterations"]))))

    def test_a_tombstones_volume_is_never_enrolled_again(self):
        for state in ("RETIRED", "REVOKED_STOLEN"):
            nodes = nodes6(c=state)
            first = self.genesis(manifest6(1, "", nodes))
            for field, path, value in (("uuid", ("uuid",), volume(2)["uuid"]), ("digest", ("digest", "digest"), volume(2)["digest"]["digest"])):
                with self.subTest(state=state, field=field, on="a new node"):
                    new = edited(one6("d"), (("root_volume",) + path, value))
                    self.refused("root_volume.%s of d is already used (root_volume.%s of c)" % (field, field), m.accept, first,
                                 sign(manifest6(2, m.digest(first), nodes + [new]), ROOT), ROOT_PUB)
                with self.subTest(state=state, field=field, on="a live node"):
                    self.refused("root_volume.%s of c is already used (root_volume.%s of a)" % (field, field), m.accept, first,
                                 sign(manifest6(2, m.digest(first), edited(nodes, ((0, "root_volume") + path, value))), ROOT), ROOT_PUB)
            self.assertEqual(m.accept(first, sign(manifest6(2, m.digest(first), nodes + [one6("d")]), ROOT), ROOT_PUB)["epoch"], 2)

    def test_a_surviving_disk_is_not_enrolled_under_a_new_node_id(self):
        """The node's TPM or board is replaced and its disk is not: the tombstone holds the volume, so the new node ID needs
        a volume of its own (a reinstall, then the files restored)."""
        first = self.genesis(single6(1, ""))
        same = single6(2, m.digest(first), [one6("a", "RETIRED"), one6("b", vol=0)], nid="b")
        self.refused("root_volume.uuid of b is already used (root_volume.uuid of a)", m.accept, first, sign(same, ROOT), ROOT_PUB)
        fresh = m.accept(first, sign(single6(2, m.digest(first), [one6("a", "RETIRED"), one6("b")], nid="b"), ROOT), ROOT_PUB)
        replacement.check_replacement(first, fresh, "a", "b")

    def test_the_move_to_v6_gives_no_volume_twice(self):
        """The volumes enter a v5 chain in the manifest that moves it: that one is held to the rule too."""
        v5 = self.genesis(manifest5(1, "", nodes4()))
        for field, path, value in (("uuid", ("uuid",), volume(0)["uuid"]), ("digest", ("digest", "digest"), volume(0)["digest"]["digest"])):
            with self.subTest(field):
                twice = edited(nodes6(), ((1, "root_volume") + path, value))
                self.refused("root_volume.%s of b is already used (root_volume.%s of a)" % (field, field), m.accept, v5,
                             sign(manifest6(2, m.digest(v5), twice), ROOT), ROOT_PUB)

    def test_a_replacement_counts_both_values(self):
        self.assertEqual(replacement.identities(one6("a")) - replacement.identities(one("a")),
                         {volume(0)["uuid"], volume(0)["digest"]["digest"]})


class Vectors(unittest.TestCase):
    def test_the_shared_vectors_are_what_this_python_decides(self):
        """tests/vectors/membership-v6.json, which the Go port reads, replayed here: a vector the Python no longer decides
        the same way fails, so the file cannot drift from the code."""
        cases = json.loads(VECTORS.read_text())["cases"]
        seen = {"accepted": 0, "refused": 0}
        for case in cases:
            with self.subTest(case["name"]):
                try:
                    outcome = {"accepted": m.digest(m.accept(restored(case["current"]), restored(case["envelope"]), restored(case["root_public"])))}
                except m.Refused as refusal:
                    outcome = {"refused": str(refusal)}
                want = {k: case[k] for k in ("accepted", "refused") if k in case}
                self.assertEqual(outcome, want)
                seen[next(iter(want))] += 1
        self.assertTrue(seen["accepted"] >= 29 and seen["refused"] >= 96, seen)


if __name__ == "__main__":
    unittest.main()
