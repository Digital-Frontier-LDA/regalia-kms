"""The bare-metal KMS host's site configuration: its address, its two listening ports and who may reach
them, and the only destinations it may reach (ADR-0002 D21/D22). Strict: every field required, no other
allowed, every address a valid IPv4 network. firewall.py renders the host's nftables ruleset from it and
network_probe.py checks the result from each zone, so the two can never describe different policies.

    {
      "schema": "regalia.baremetal-site/v1",
      "site": "site-a",
      "host_ipv4": "192.0.2.10",
      "kms_port": 8443, "ssh_port": 22,             # ssh_port: closed from every zone (q-20: no sshd; network_probe checks it)
      "client_cidrs": ["198.51.100.0/24"],          # may reach kms_port
      "monitoring_cidrs": ["203.0.113.128/32"],     # may reach kms_port (health, metrics)
      "admin_cidrs": ["203.0.113.0/28"],            # may ping; no SSH (q-20: ABSENT, ruled under owner delegation 2026-11-25)
      "outbound": [                                  # the ONLY destinations the host may reach
        {"name": "audit", "cidr": "203.0.113.192/32", "proto": "tcp", "port": 6514},
        {"name": "dns", "cidr": "203.0.113.194/32", "proto": "udp", "port": 53},     # this host's resolver: resolv.conf
        {"name": "dns-tcp", "cidr": "203.0.113.194/32", "proto": "tcp", "port": 53}  # is rendered from it (resolv_conf)
      ],
      "time": {"nts": [                              # authenticated time (#303): NTS servers only, at least two, from
        {"name": "nts.netnod.se", "cidrs": ["194.58.200.0/24"]},   # independent operators (three ride out one);
        {"name": "ptbtime1.ptb.de", "cidrs": ["192.53.103.0/24"]}, # each by the name its certificate carries, and the
        {"name": "time.cloudflare.com", "cidrs": ["162.159.200.0/24"]}   # addresses (/24 or narrower) it may answer from:
      ]},                                            #   NTS-KE (TCP 4460) and NTP (UDP 123) go there and nowhere else
      "boot_mesh": null,                             # a single-site host; or, in a three-site cluster (#66):
      "service_mesh": null                           # and, with a boot_mesh, the tunnel regalia-sync uses (#80)
    }

    "boot_mesh": {
      "node_id": "alder",                           # this host's node ID in the membership manifest
      "interface": "wg-unlock",                      # the running host's WireGuard interface for unlock requests
      "listen_port": 51820,                          # its UDP port, reachable from the peers' declared addresses only
      "address": "10.89.0.1",                        # this node's address inside the tunnel
      "unlock_port": 7443,                           # TCP, inside the tunnel only: deploy/baremetal/unlock.py's serve()
      "nic_mac": "52:54:00:12:34:56",                # the initrd's network card, by its MAC address (lower case): its
                                                     #   name can differ between the installed system and the initrd
      "prefix": 24,                                  # host_ipv4's prefix length on that card, in the initrd
      "gateway": "192.0.2.1",                        # the initrd's gateway to the peers' underlays, inside that
                                                     #   prefix; null: every underlay is on the link (wg-boot
                                                     #   then routes by default on the card), which this file
                                                     #   cannot show: network_probe.py checks reachability
      "peers": [                                     # the other nodes: where each is, outside and inside the tunnel
        {"node_id": "birch", "underlay": "198.51.100.7", "address": "10.89.0.2"},
        {"node_id": "acacia", "underlay": "198.51.100.9", "address": "10.89.0.3"}
      ]
    }

    "boot_mesh": {..., "peers": [],                  # a SINGLE-NODE host (regalia-kms-dx7.6, docs/design/single-node.md 4.9):
      "owner": {"underlay": "203.0.113.50",          #   no other node; the boot mesh's only peer is the owner's unlock
                "address": "10.89.0.9"}              #   endpoint, where it is outside and inside the tunnel. Its
    }                                                #   WireGuard key is the manifest's owner_wg_pub, never here; and
                                                     #   such a host has no service_mesh (no wg-svc)

    "service_mesh": {                                # needs a boot_mesh: the node ID and the peers' underlays are its
      "interface": "wg-svc",                         # the WireGuard interface of the running services (regalia-sync)
      "listen_port": 51821,                          # its UDP port, ONE for the whole mesh: every node listens on this
                                                     #   number, and it is reachable from the peers' addresses only
      "sync_port": 7444                              # TCP, inside the tunnel only: deploy/baremetal/sync.py
    }

Inside the service tunnel every address is in SERVICE_PREFIX and is derived from a node's WireGuard key
(deploy/baremetal/wgsvc.py), so this file names none of them.

WHO is a WireGuard peer, and with which key, is never in this file: it comes from the signed membership
manifest (deploy/baremetal/bootnet.py, wgsvc.py). This file says only where the nodes are, and names no key.
(#199 retired the revocation authority, the one peer that was not a node of the manifest.)
"""
import ipaddress
import json
import re

SCHEMA = "regalia.baremetal-site/v1"
KEYS = ("schema", "site", "host_ipv4", "kms_port", "ssh_port", "client_cidrs", "monitoring_cidrs", "admin_cidrs",
        "outbound", "time", "boot_mesh", "service_mesh")
TIME_KEYS = ("nts",)
NTS_KEYS = ("name", "cidrs")
NTS_MINIMUM, NTS_MAXIMUM = 2, 8        # authtime.MINIMUM agreeing sources; a bound on what is rendered
NTS_PORTS = (("tcp", 4460), ("udp", 123))   # NTS-KE, then NTP: rendered from `time` only, never an `outbound` entry
# TCP :22 is SSH's, reserved whatever ssh_port says (q-20, #791 independent review MUST 4): no service of this host may
# listen on it, so os_probe.sshd_absent (which finds anything on :22) and this config can never disagree
SSH_PORT = 22
NTS_SERVER = r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+"      # a host name, or an IPv4 address
OUTBOUND_KEYS = ("name", "cidr", "proto", "port")
MESH_KEYS = ("node_id", "interface", "listen_port", "address", "unlock_port", "nic_mac", "prefix", "gateway", "peers")
MAC = r"[0-9a-f]{2}(:[0-9a-f]{2}){5}"
MESH_PEER_KEYS = ("node_id", "underlay", "address")
OWNER_KEYS = ("underlay", "address")         # a single-node boot mesh's one peer, the owner (dx7.6)
SINGLE_NODE, MULTI_NODE = "single-node", "multi-node"     # membership's profiles, as the site's shape gives them
SERVICE_KEYS = ("interface", "listen_port", "sync_port")
NODE_EXPORTER_PORT = 9100                  # node_exporter, from monitoring_cidrs only, behind mutual TLS (#305)
SERVICE_PREFIX = "fd72:6567:6c61::/48"     # every address inside the service tunnel (wgsvc.PREFIX: a test holds them equal)
NODE_ID = r"[a-z0-9][a-z0-9-]{0,31}"


class InvalidSite(ValueError):
    pass


def require(cond, message):
    if not cond:
        raise InvalidSite(message)


def _port(value, label):
    require(isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535,
            "%s must be a port number 1-65535" % label)
    return value


def _networks(value, label):
    require(isinstance(value, list) and value, "%s must be a non-empty list of IPv4 CIDRs" % label)
    out = []
    for c in value:
        try:
            net = ipaddress.ip_network(c, strict=True)
        except (TypeError, ValueError) as error:
            raise InvalidSite("%s: %r is not an IPv4 network (%s)" % (label, c, error))
        require(net.version == 4, "%s: %s is not IPv4" % (label, c))
        require(net.prefixlen > 0, "%s: %s would allow every address" % (label, c))
        out.append(str(net))
    require(len(set(out)) == len(out), "%s lists a network twice" % label)
    return out


def validate(doc):
    require(isinstance(doc, dict), "the site config must be a JSON object")
    missing, unknown = set(KEYS) - set(doc), set(doc) - set(KEYS)
    require(not missing and not unknown, "site fields mismatch: missing=%s unknown=%s" % (sorted(missing), sorted(unknown)))
    require(doc["schema"] == SCHEMA, "schema must be %s" % SCHEMA)
    require(isinstance(doc["site"], str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", doc["site"]),
            "site must be a short lowercase name")
    try:
        host = ipaddress.IPv4Address(doc["host_ipv4"])
    except (TypeError, ValueError):
        raise InvalidSite("host_ipv4 must be an IPv4 address")
    require(not (host.is_unspecified or host.is_loopback or host.is_multicast), "host_ipv4 must be a host address")
    kms, ssh = _port(doc["kms_port"], "kms_port"), _port(doc["ssh_port"], "ssh_port")
    require(kms != ssh, "kms_port and ssh_port must differ")
    require(kms != SSH_PORT, "kms_port must not be %d: TCP :%d is SSH's, and a production KMS host has none (q-20)" % (SSH_PORT, SSH_PORT))
    require(NODE_EXPORTER_PORT not in (kms, ssh), "kms_port and ssh_port must not be %d, node_exporter's (#305)" % NODE_EXPORTER_PORT)
    cfg = {"schema": SCHEMA, "site": doc["site"], "host_ipv4": str(host), "kms_port": kms, "ssh_port": ssh,
           "client_cidrs": _networks(doc["client_cidrs"], "client_cidrs"),
           "monitoring_cidrs": _networks(doc["monitoring_cidrs"], "monitoring_cidrs"),
           "admin_cidrs": _networks(doc["admin_cidrs"], "admin_cidrs"), "outbound": []}
    # The zones carry different permissions (admin: ping only, no SSH since q-20; client and monitoring: the KMS port
    # only), so an address in both would be allowed both and fail the probe matrix: admin must not overlap them.
    for a in cfg["admin_cidrs"]:
        for c in cfg["client_cidrs"] + cfg["monitoring_cidrs"]:
            require(not ipaddress.ip_network(a).overlaps(ipaddress.ip_network(c)),
                    "admin network %s overlaps the KMS-caller network %s: zones must be disjoint" % (a, c))
    require(isinstance(doc["outbound"], list) and doc["outbound"], "outbound must list the audit sink at least")
    names = set()
    for i, o in enumerate(doc["outbound"]):
        require(isinstance(o, dict) and set(o) == set(OUTBOUND_KEYS), "outbound[%d] needs exactly %s" % (i, list(OUTBOUND_KEYS)))
        require(isinstance(o["name"], str) and re.fullmatch(r"[a-z0-9-]{1,32}", o["name"]) and o["name"] not in names,
                "outbound[%d].name must be a unique short name" % i)
        names.add(o["name"])
        require(o["proto"] in ("tcp", "udp"), "outbound[%d].proto must be tcp or udp" % i)
        require((o["proto"], o["port"]) not in NTS_PORTS, "outbound[%d] opens %s/%s: time traffic is rendered from `time` "
                "(NTS only, to its servers), never opened here: no plain-NTP fallback" % (i, o["proto"], o["port"]))
        cfg["outbound"].append({"name": o["name"], "cidr": _networks([o["cidr"]], "outbound[%d].cidr" % i)[0],
                                "proto": o["proto"], "port": _port(o["port"], "outbound[%d].port" % i)})
    require("audit" in names, "outbound must include the 'audit' sink")
    cfg["time"] = _time(doc["time"])
    cfg["boot_mesh"] = _boot_mesh(doc["boot_mesh"], cfg)
    cfg["service_mesh"] = _service_mesh(doc["service_mesh"], cfg)
    return cfg


def _time(time_):
    """The NTS servers (#303): NTS_MINIMUM to NTS_MAXIMUM, distinct names, each with one to four IPv4 networks no
    wider than /24, from which it may answer. chrony.conf (authtime.conf), node.json's time_servers (enrol) and
    the firewall's time rules are all rendered from this, so the names chrony uses and the names authtime
    judges cannot differ. That the servers belong to independent operators is the site's claim."""
    require(isinstance(time_, dict) and set(time_) == set(TIME_KEYS), "time must hold exactly %s" % list(TIME_KEYS))
    servers = time_["nts"]
    require(isinstance(servers, list) and NTS_MINIMUM <= len(servers) <= NTS_MAXIMUM,
            "time.nts must list %d to %d NTS servers (three, from three operators, ride out one)" % (NTS_MINIMUM, NTS_MAXIMUM))
    out = []
    for i, server in enumerate(servers):
        label = "time.nts[%d]" % i
        require(isinstance(server, dict) and set(server) == set(NTS_KEYS), "%s needs exactly %s" % (label, list(NTS_KEYS)))
        require(isinstance(server["name"], str) and len(server["name"]) <= 253 and re.fullmatch(NTS_SERVER, server["name"]),
                "%s.name must be a host name (the one its certificate carries)" % label)
        require(isinstance(server["cidrs"], list) and 1 <= len(server["cidrs"]) <= 4, "%s.cidrs must list one to four networks" % label)
        cidrs = _networks(server["cidrs"], label + ".cidrs")
        require(all(ipaddress.ip_network(c).prefixlen >= 24 for c in cidrs), "%s.cidrs: no wider than /24: the host reaches "
                "those servers only" % label)
        out.append({"name": server["name"], "cidrs": cidrs})
    names = [s["name"] for s in out]
    require(len(set(names)) == len(names), "time.nts lists a server twice")
    return {"nts": out}


def _address(value, label):
    require(isinstance(value, str), "%s must be an IPv4 address, as text" % label)     # IPv4Address(True) is 0.0.0.1
    try:
        address = ipaddress.IPv4Address(value)
    except ValueError:
        raise InvalidSite("%s must be an IPv4 address" % label)
    require(not (address.is_unspecified or address.is_loopback or address.is_multicast or address.is_link_local or address.is_reserved),
            "%s must be a host address" % label)
    return str(address)


def _boot_mesh(mesh, cfg):
    """The addresses of the boot mesh (#66), or None for a single-site host. Every address is one host;
    no two nodes share one, inside or outside the tunnel; the tunnel's addresses are not the host's own."""
    if mesh is None:
        return None
    # dx7.6: a single-node host's boot mesh names the owner, and no other node; any other boot mesh names no owner
    single = isinstance(mesh, dict) and "owner" in mesh
    require(isinstance(mesh, dict) and set(mesh) == set(MESH_KEYS + (("owner",) if single else ())),
            "boot_mesh must be null or hold exactly %s" % list(MESH_KEYS + (("owner",) if single else ())))
    require(isinstance(mesh["node_id"], str) and re.fullmatch(NODE_ID, mesh["node_id"]), "boot_mesh.node_id is not a node ID")
    # Its own WireGuard interface, by name: the firewall trusts what arrives on it to come from a peer's
    # key. Named after a physical interface, the unlock rule would open the port on the wire.
    require(isinstance(mesh["interface"], str) and re.fullmatch(r"wg-[a-z0-9-]{1,12}", mesh["interface"]) and mesh["interface"] != "wg-boot",
            "boot_mesh.interface must be a WireGuard interface of its own, named wg-… (at most 15 characters, and not wg-boot, the initrd's)")
    listen, unlock = _port(mesh["listen_port"], "boot_mesh.listen_port"), _port(mesh["unlock_port"], "boot_mesh.unlock_port")
    # the host listens on unlock_port only as a node peer's unlock service; on a single-node host it is the owner's port, at
    # the owner's address (dx7.6, CodeRabbit on #740), so the local conflict check is the node-peer mesh's alone
    require(single or unlock not in (cfg["kms_port"], cfg["ssh_port"], NODE_EXPORTER_PORT, SSH_PORT),
            "boot_mesh.unlock_port must differ from kms_port, ssh_port and node_exporter's %d, and not be SSH's %d" % (NODE_EXPORTER_PORT, SSH_PORT))
    out = {"node_id": mesh["node_id"], "interface": mesh["interface"], "listen_port": listen, "unlock_port": unlock,
           "address": _address(mesh["address"], "boot_mesh.address"), "peers": []}
    # Where the initrd's own traffic goes (#66, regalia.boot-env): its card by MAC address (an interface name
    # can differ between the installed system and the initrd, and a wrong one strands the host), the prefix
    # host_ipv4 has on it, and the gateway to the peers, if any. A unicast card address, never all zeros.
    require(isinstance(mesh["nic_mac"], str) and re.fullmatch(MAC, mesh["nic_mac"]) and mesh["nic_mac"] != "00:00:00:00:00:00"
            and not int(mesh["nic_mac"][:2], 16) & 1, "boot_mesh.nic_mac must be a unicast MAC address, lower case and colon-separated")
    require(isinstance(mesh["prefix"], int) and not isinstance(mesh["prefix"], bool) and 1 <= mesh["prefix"] <= 32,
            "boot_mesh.prefix must be a prefix length from 1 to 32")
    out.update(nic_mac=mesh["nic_mac"], prefix=mesh["prefix"], gateway=None)
    if mesh["gateway"] is not None:
        gateway = _address(mesh["gateway"], "boot_mesh.gateway")
        link = ipaddress.IPv4Network("%s/%d" % (cfg["host_ipv4"], mesh["prefix"]), strict=False)
        require(ipaddress.IPv4Address(gateway) in link and gateway != cfg["host_ipv4"],
                "boot_mesh.gateway must be another address inside %s (host_ipv4 and its prefix), or null" % link)
        require(link.prefixlen >= 31 or gateway not in (str(link.network_address), str(link.broadcast_address)),
                "boot_mesh.gateway must be a host of %s, not its network or broadcast address" % link)
        out["gateway"] = gateway
    if single:
        require(mesh["peers"] == [], "a single-node boot_mesh lists no peers: its one peer is the owner (boot_mesh.owner)")
    else:
        require(isinstance(mesh["peers"], list) and 1 <= len(mesh["peers"]) <= 8, "boot_mesh.peers must list 1 to 8 nodes")
    nodes, inside, outside = {out["node_id"]}, {out["address"]}, {cfg["host_ipv4"]}
    require(out["address"] != cfg["host_ipv4"], "boot_mesh.address is the tunnel's address, not host_ipv4")
    if single:
        owner = mesh["owner"]
        require(isinstance(owner, dict) and set(owner) == set(OWNER_KEYS), "boot_mesh.owner needs exactly %s" % list(OWNER_KEYS))
        entry = {"underlay": _address(owner["underlay"], "boot_mesh.owner.underlay"), "address": _address(owner["address"], "boot_mesh.owner.address")}
        require(entry["address"] not in inside and entry["underlay"] not in outside and entry["address"] not in outside
                and entry["underlay"] not in inside and entry["address"] != entry["underlay"],
                "boot_mesh.owner: no two ends share an address, inside or outside the tunnel, and no address is both")
        inside.add(entry["address"]), outside.add(entry["underlay"])
        out["owner"] = entry
    for i, peer in enumerate(mesh["peers"]):
        require(isinstance(peer, dict) and set(peer) == set(MESH_PEER_KEYS), "boot_mesh.peers[%d] needs exactly %s" % (i, list(MESH_PEER_KEYS)))
        require(isinstance(peer["node_id"], str) and re.fullmatch(NODE_ID, peer["node_id"]) and peer["node_id"] not in nodes,
                "boot_mesh.peers[%d].node_id must be another node's ID, listed once" % i)
        entry = {"node_id": peer["node_id"], "underlay": _address(peer["underlay"], "boot_mesh.peers[%d].underlay" % i),
                 "address": _address(peer["address"], "boot_mesh.peers[%d].address" % i)}
        require(entry["address"] not in inside and entry["underlay"] not in outside and entry["address"] not in outside
                and entry["underlay"] not in inside and entry["address"] != entry["underlay"],
                "boot_mesh.peers[%d]: no two nodes share an address, inside or outside the tunnel, and no address is both" % i)
        nodes.add(entry["node_id"]), inside.add(entry["address"]), outside.add(entry["underlay"])
        out["peers"].append(entry)
    # A tunnel address inside a zone would carry that zone's permission into the tunnel: the KMS port, or
    # the admin zone's ping, for whoever holds a boot key. The zones and the tunnel are disjoint. (The firewall also drops
    # everything else that arrives on the mesh interface; this refuses the configuration that needs it.)
    zones = [(k, n) for k in ("client_cidrs", "monitoring_cidrs", "admin_cidrs") for n in cfg[k]] + [("outbound", o["cidr"]) for o in cfg["outbound"]]
    for address in sorted(inside):
        for zone, network in zones:
            require(ipaddress.ip_address(address) not in ipaddress.ip_network(network),
                    "the tunnel address %s is inside %s (%s): the tunnel and the zones must be disjoint" % (address, zone, network))
    return out


def _service_mesh(mesh, cfg):
    """The service tunnel (#80), or None. It names an interface and two ports of its own. The nodes are the boot
    mesh's: this host's ID and the peers' underlays."""
    if mesh is None:
        return None
    boot = cfg["boot_mesh"]
    require(boot is not None, "service_mesh needs a boot_mesh: the node ID and the peers' addresses are its")
    require("owner" not in boot, "a single-node host has no service_mesh: no wg-svc, it has no peer to sync with (dx7.6)")
    require(isinstance(mesh, dict) and set(mesh) == set(SERVICE_KEYS), "service_mesh must be null or hold exactly %s" % list(SERVICE_KEYS))
    # An interface of its own, as the boot mesh's: the firewall trusts what arrives on it to have come through
    # WireGuard. The same name as the boot mesh's would put the two planes' rules on one interface.
    require(isinstance(mesh["interface"], str) and re.fullmatch(r"wg-[a-z0-9-]{1,12}", mesh["interface"])
            and mesh["interface"] not in ("wg-boot", boot["interface"]),
            "service_mesh.interface must be a WireGuard interface of its own, named wg-… (at most 15 characters; not wg-boot, "
            "and not the boot mesh's)")
    listen, sync = _port(mesh["listen_port"], "service_mesh.listen_port"), _port(mesh["sync_port"], "service_mesh.sync_port")
    require(listen != boot["listen_port"], "service_mesh.listen_port must differ from boot_mesh.listen_port: two interfaces, two ports")
    require(sync not in (cfg["kms_port"], cfg["ssh_port"], boot["unlock_port"], NODE_EXPORTER_PORT, SSH_PORT),
            "service_mesh.sync_port must differ from kms_port, ssh_port, boot_mesh.unlock_port and node_exporter's %d, and not be SSH's %d: one number, "
            "one service" % (NODE_EXPORTER_PORT, SSH_PORT))
    return {"interface": mesh["interface"], "listen_port": listen, "sync_port": sync}


def profile(cfg):
    """The topology profile the site's shape is for: SINGLE_NODE for a boot mesh whose one peer is the owner, MULTI_NODE for
    one of node peers, None for a host with no boot mesh. Never the profile itself: that is the manifest's."""
    mesh = cfg["boot_mesh"]
    return None if mesh is None else SINGLE_NODE if "owner" in mesh else MULTI_NODE


def require_profile(cfg, manifest_profile):
    """Refused unless the site's shape is for `manifest_profile` (membership.profile of the verified manifest): a single-node
    boot mesh only under a single-node manifest, a boot mesh of node peers only under a multi-node one (dx7.6)."""
    shape = profile(cfg)
    require(shape == manifest_profile, "the site configuration is for a %s host and the manifest is %s: the site's boot mesh is "
            "accepted only under the profile it is for" % (shape or "single-site", manifest_profile))


RESOLVER = "dns"          # the outbound entry that is this host's DNS server (regalia-kms-r1s.14)
DNS_PORT = 53


def _is_address(name):
    try:
        ipaddress.IPv4Address(name)
    except ValueError:
        return False
    return True


def resolver(cfg):
    """This host's DNS server (regalia-kms-r1s.14): the address of the validated site's outbound entry named "dns", which
    must be UDP port 53 to one address, with an entry for TCP port 53 to the same address beside it (a truncated reply is
    retried over TCP, which the firewall would otherwise drop). None when the site has no "dns" entry and names every NTS
    server by address: nothing then resolves a name.

    REFUSED BY NAME (InvalidSite) when time.nts names a server by host name and there is no "dns" entry, or the entry is
    not UDP port 53 to one address, or no TCP port 53 entry goes to its server: chronyd could not resolve the names
    (authtime renders `server NAME nts`), so the host would never authenticate time and would serve nothing. enrol's
    install_config and regalia-site-check refuse such a site; firewall.py still renders it (the ruleset is not wrong)."""
    names = [server["name"] for server in cfg["time"]["nts"] if not _is_address(server["name"])]
    entries = [o for o in cfg["outbound"] if o["name"] == RESOLVER]
    if not entries:
        require(not names, "time.nts names %s by host name and outbound has no %r entry: nothing resolves those names, so "
                "chronyd never reaches them and time is never authenticated. Declare this site's DNS server as outbound %r "
                "(udp port %d) and again for tcp port %d" % (", ".join(names), RESOLVER, RESOLVER, DNS_PORT, DNS_PORT))
        return None
    (entry,) = entries                                   # validate() refuses a name twice
    network = ipaddress.ip_network(entry["cidr"])
    require(entry["proto"] == "udp" and entry["port"] == DNS_PORT and network.prefixlen == 32,
            "outbound %r must be udp port %d to one address (a /32), the nameserver resolv.conf names: it is %s port %d to %s"
            % (RESOLVER, DNS_PORT, entry["proto"], entry["port"], entry["cidr"]))
    require(any(o["proto"] == "tcp" and o["port"] == DNS_PORT and o["cidr"] == entry["cidr"] for o in cfg["outbound"]),
            "outbound has no tcp port %d entry to the %r server %s: a truncated reply is retried over TCP, so DNS needs both "
            "udp and tcp port %d (add {\"name\": \"dns-tcp\", \"cidr\": \"%s\", \"proto\": \"tcp\", \"port\": %d})"
            % (DNS_PORT, RESOLVER, entry["cidr"], DNS_PORT, entry["cidr"], DNS_PORT))
    return str(network.network_address)


def resolv_conf(cfg):
    """/etc/resolv.conf for this host, rendered from its site configuration as firewall.py renders the ruleset
    (regalia-kms-r1s.14): one nameserver line, resolver(cfg)'s address. enrol's install_config writes it at its /var name
    (hostpaths: /etc/resolv.conf is a link there; the image carries none, regalia-kms-r1s.6). None when resolver(cfg) is
    None; refused, by name, where resolver(cfg) refuses."""
    address = resolver(cfg)
    if address is None:
        return None
    return ("# Generated by deploy/baremetal/sitecfg.py from the %s site config's outbound %r entry, at enrolment. "
            "Do not edit by hand.\nnameserver %s\n" % (cfg["site"], RESOLVER, address))


def _unique(pairs):
    """json object_pairs_hook: a repeated key is refused at every level. json.load would keep only the
    last value, so a second admin_cidrs could silently replace the admin zone."""
    out = {}
    for k, v in pairs:
        require(k not in out, "duplicate field %r in the site config" % k)
        out[k] = v
    return out


def parse(text):
    try:
        return validate(json.loads(text, object_pairs_hook=_unique))
    except json.JSONDecodeError as error:
        raise InvalidSite("not valid JSON: %s" % error)


def load(path):
    with open(path, encoding="utf-8") as f:
        return parse(f.read())
