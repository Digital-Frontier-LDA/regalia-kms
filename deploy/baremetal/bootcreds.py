"""The boot credentials of a KMS host: what its initrd needs to ask its peers for its disk (#66).

    render(manifest, site, device)       {credential name: bytes}, the files the initrd reads
    esp_files(site, envelopes, root_key, device, anchor)
                                         {path on the ESP: bytes}: the ONE call enrol and the update path make

render() is deterministic: the same manifest and site config give the same bytes on every machine, so a
peer (or a reviewer) recomputes what a host's ESP must hold, and from it the PCR 12 the host measures
(espcreds.pcr12). It composes the renderers that already exist (unlock.boot_config, bootnet's boot
WireGuard configuration and ruleset) and writes JSON as membership.canonical does. It reads nothing and
writes nothing.

esp_files() verifies the signed chain itself (membership.accept_chain, under the pinned root) AND against this
host's TPM high-water anchor (`anchor`, its membership.HighWater), as Store.load does before it writes: a
validly signed chain that is stale (below the anchor: a restored disk, a withheld update) or that forks from
the manifest the TPM recorded is refused. A stale chain would render an older manifest's peers, a node
revoked since among them, and a PCR 12 the peers no longer expect. It returns
what the ESP must hold at #66's B3 (the initrd verifies the chain and renders the four credentials itself:
cmd/regalia-unlock -render, regalia-boot-render.service):
  * loader/credentials/regalia.site.cred: the site document (site_document), measured into PCR 12 by
    systemd-stub: it changes only when the site does;
  * EFI/regalia/membership.json: the signed chain, canonical JSON, NOT measured: a membership change no
    longer moves PCR 12, since the initrd verifies the chain from the root the image pins and against the
    TPM anchor, as here;
  * None for each of the four credentials an earlier stage rendered onto the ESP (RENDERED): a file the
    caller must remove, so that nothing stale is measured beside the site document.
It still renders the four from the chain (and refuses as render() does, e.g. a host left with no peer), so
that nothing is written for a chain the initrd would then refuse. The sealed credentials (the local half,
the WG-BOOT key) are not here: they are made once, at enrolment, by whoever holds the TPM.

first_esp_files() gives the same files for enrolment alone, while the TPM holds no anchor yet.
"""
import re

from deploy.baremetal import bootnet, membership, sitecfg, unlock

Refused, require = membership.Refused, membership.require

# The PCRs a booting host's quote covers, and its peers judge: the Secure Boot state, the signed image's
# PCR 11, and the ESP credentials (espcreds).
UNLOCK_PCRS = (7, 11, 12)
CREDENTIALS_DIR = "loader/credentials"
# the signed chain on the ESP, read by the initrd (cmd/regalia-unlock/render.go, chainOnESP); not measured
CHAIN_ON_ESP = "EFI/regalia/membership.json"
# the credentials render() gives, by name (each is <name>.cred on the ESP)
RENDERED = ("regalia.unlock-config", "regalia.wg-boot-conf", "regalia.boot-nft", "regalia.boot-env")


# regalia.site: what the initrd needs of the site configuration, and nothing else, as canonical JSON (B3: the
# one measured, non-secret file; the credentials derived from the manifest are rendered from it in the initrd,
# by cmd/regalia-unlock/bootcfg, which is held to render() byte for byte).
SITE_SCHEMA = "regalia.boot-site/v1"
SITE_KEYS = ("schema", "host_ipv4", "device", "boot_mesh")
SITE_MAX_BYTES = 16 * 1024


def site_document(site, device):
    """regalia.site for the host `site` (sitecfg-validated, with a boot_mesh) whose root volume is `device`:
    canonical bytes, so a peer recomputes them and the PCR 12 they give."""
    mesh = site["boot_mesh"]
    require(mesh is not None, "the site config has no boot_mesh: this is a single-site host")
    document = {"schema": SITE_SCHEMA, "host_ipv4": site["host_ipv4"], "device": device, "boot_mesh": mesh}
    read_site(membership.canonical(document))                  # what is written is what the initrd reads back
    return membership.canonical(document)


def read_site(raw):
    """regalia.site as the initrd reads it: strict JSON in canonical bytes, the boot_mesh checked by sitecfg's
    own rules (the zone and port checks need the whole site config: sitecfg.validate made them when the file
    was written, and PCR 12 attests it). Returns (site, device): a site that render() takes."""
    require(isinstance(raw, bytes) and len(raw) <= SITE_MAX_BYTES, "regalia.site is at most %d bytes" % SITE_MAX_BYTES)
    document = membership.load(raw, SITE_MAX_BYTES)
    require(membership.canonical(document) == raw, "regalia.site is not in canonical form")
    membership.exact(document, SITE_KEYS, "regalia.site")
    require(document["schema"] == SITE_SCHEMA, "regalia.site: schema must be %s" % SITE_SCHEMA)
    require(isinstance(document["device"], str) and unlock.ROOT_DEVICE_RE.fullmatch(document["device"]) is not None,
            "regalia.site: device must be /dev/disk/by-uuid/<canonical lowercase uuid>")
    try:
        host = sitecfg._address(document["host_ipv4"], "host_ipv4")
        context = {"host_ipv4": host, "kms_port": None, "ssh_port": None, "client_cidrs": [], "monitoring_cidrs": [],
                   "admin_cidrs": [], "outbound": []}
        mesh = sitecfg._boot_mesh(document["boot_mesh"], context)
    except sitecfg.InvalidSite as invalid:
        raise Refused("regalia.site: %s" % invalid) from None
    require(mesh is not None, "regalia.site: boot_mesh must not be null")
    require(mesh == document["boot_mesh"], "regalia.site: boot_mesh is not in sitecfg's normal form")
    return {"host_ipv4": host, "boot_mesh": mesh}, document["device"]


def boot_env(site):
    """regalia.boot-env, as initrd/wg-boot reads it: the card by MAC address, host_ipv4 with its prefix, the
    gateway (empty when the peers are on the link) and the node's address inside the tunnel."""
    mesh = site["boot_mesh"]
    require(mesh is not None, "the site config has no boot_mesh: this is a single-site host")
    return ("BOOT_NIC_MAC=%s\nBOOT_ADDRESS=%s/%d\nBOOT_GATEWAY=%s\nBOOT_TUNNEL=%s\n"
            % (mesh["nic_mac"], site["host_ipv4"], mesh["prefix"], mesh["gateway"] or "", mesh["address"])).encode()


def render(manifest, site, device):
    """The credentials a host's initrd reads under `manifest`, for the host `site` (a sitecfg-validated site
    configuration with a boot_mesh) whose root volume is `device`: {name: bytes}. A single-node host gets the
    owner-peer unlock configuration (regalia.unlock-boot/v2); both profiles are held byte for byte to the initrd's
    cmd/regalia-unlock/bootcfg renderer by the shared vectors."""
    endpoints = bootnet.unlock_endpoints(site, manifest)
    config = unlock.boot_config(manifest, site["boot_mesh"]["node_id"], device, UNLOCK_PCRS, endpoints)
    return {"regalia.unlock-config": membership.canonical(config),
            "regalia.wg-boot-conf": bootnet.boot_wg_conf(site, manifest).encode(),
            "regalia.boot-nft": bootnet.boot_ruleset(site, manifest).encode(),
            "regalia.boot-env": boot_env(site)}


def anchored(envelopes, root_key, anchor):
    """The current manifest of `envelopes`, verified from epoch 1 under `root_key` and against the TPM anchor
    as Store.load does before it writes (cmd/regalia-unlock/membership.Anchored, the initrd's, decides alike):
    a chain below the high-water is a ROLLBACK, one whose manifest at the recorded epoch is not the recorded
    one is a CONFLICT (the crash window, a record one epoch behind the counter, is accepted as verify does),
    and one further ahead than advance() would go is an anomaly. Reads the TPM; changes nothing.

    It reads without the writer's lock (it runs as root, the writer as regalia-sync): a commit racing it can
    show as the crash window (accepted), as "the anchor changed during the read", or as a CONFLICT that is the
    commit and not a fork. Enrolment and the update path are rerun, and a second read decides."""
    manifests = _accepted(envelopes, root_key)
    current = manifests[-1]
    high = anchor.value()
    require(current["epoch"] >= high, "ROLLBACK: the chain ends at epoch %d but the TPM high-water is %d; fetch the chain from a peer"
            % (current["epoch"], high))
    digests = membership.Store._digests(manifests)

    def digest_of(epoch):
        # a commit between the two reads can move the high-water past this chain: that is a ROLLBACK too,
        # never an IndexError
        require(epoch <= len(manifests), "ROLLBACK: the chain ends at epoch %d but the TPM recorded epoch %d; fetch the chain from a peer"
                % (len(manifests), epoch))
        return digests(epoch)
    high = anchor.verify(digest_of, lock=False)
    require(current["epoch"] - high <= anchor.MAX_JUMP, "epoch jump %d exceeds the bound %d: anomaly" % (current["epoch"] - high, anchor.MAX_JUMP))
    return current


def esp_files(site, envelopes, root_key, device, anchor):
    """{path on the ESP: bytes, or None for a file to remove} for the host `site` describes, under the chain
    `envelopes` (a list of signed envelopes from epoch 1) verified against `root_key` and this host's TPM
    anchor (`anchored`): the site document, the chain, and the earlier stage's four credentials removed.
    Refused when the chain does not verify, is not the anchored one, or leaves the host no peer."""
    return _files(anchored(envelopes, root_key, anchor), site, envelopes, device)


def first_esp_files(site, envelopes, root_key, device, anchor):
    """esp_files for a host's FIRST enrolment alone, before its TPM holds any anchor (regalia-kms-u3zp): the ESP is written
    before the anchor is defined, so that no crash between the two leaves a host whose boot is refused. The chain is
    verified under `root_key` alone: no anchor exists that it could be older than, or fork from. Refused once the TPM holds
    any of the anchor's indices (a node in service, or an enrolment past this step: esp_files decides there), and when the
    TPM does not answer. The initrd renders nothing from this chain while there is no anchor. From the anchor's definition
    (epoch 0, no manifest recorded) to the store's first commit it renders from ANY chain the root signed, within the jump
    bound; no peer holds a path to the disk yet, so nothing opens unattended. From that commit on, only from the anchored
    chain."""
    return _files(unanchored(envelopes, root_key, anchor), site, envelopes, device)


def unanchored(envelopes, root_key, anchor):
    """The current manifest of `envelopes`, verified from epoch 1 under `root_key`, on a TPM that says it holds none of
    `anchor`'s indices. Reads the TPM; changes nothing."""
    manifests = _accepted(envelopes, root_key)
    held = anchor._defined() & anchor.indices()
    require(not held, "the TPM holds a membership anchor, or part of one (%s): only a chain it vouches for is written to the ESP"
            % ", ".join("0x%x" % index for index in sorted(held)))
    return manifests[-1]


def _accepted(envelopes, root_key):
    """The manifests of `envelopes`, each accepted after the one before, from the root-signed epoch 1 under `root_key`."""
    require(isinstance(envelopes, list) and envelopes, "the membership chain must be a non-empty list of envelopes")
    current, manifests = None, []
    for envelope in envelopes:
        nxt = membership.accept(current, envelope, root_key)
        require(nxt is not current, "the chain repeats epoch %d" % nxt["epoch"])
        manifests.append(nxt)
        current = nxt
    return manifests


def _files(manifest, site, envelopes, device):
    """What the ESP must hold under `manifest`, the verified tip of `envelopes` (esp_files, first_esp_files)."""
    render(manifest, site, device)                    # what the initrd will render must render: refused here, not at boot
    chain = membership.canonical(envelopes)
    require(len(chain) <= membership.MAX_CHAIN_BYTES, "the membership chain is over %d bytes" % membership.MAX_CHAIN_BYTES)
    files = {"%s/%s.cred" % (CREDENTIALS_DIR, name): None for name in RENDERED}
    files["%s/regalia.site.cred" % CREDENTIALS_DIR] = site_document(site, device)
    files[CHAIN_ON_ESP] = chain
    return dict(sorted(files.items()))
