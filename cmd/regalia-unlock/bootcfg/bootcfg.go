// Package bootcfg renders, in the initrd, the boot credentials a host's ESP held until B3 (#66):
// the unlock configuration, the boot WireGuard configuration, the boot ruleset and boot.env, from the
// measured site document (regalia.site) and the manifest the chain verification accepted. It is
// deploy/baremetal/bootcreds.py's render() and read_site(), held to them byte for byte by
// tests/vectors/bootcreds-v1.json.
package bootcfg

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strings"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/membership"
)

const (
	SiteSchema       = "regalia.boot-site/v1"
	siteMaxBytes     = 16 * 1024
	bootSchema       = "regalia.unlock-boot/v1" // unlock.BOOT_SCHEMA
	bootSingleSchema = "regalia.unlock-boot/v2" // unlock.BOOT_SINGLE_SCHEMA
	table            = "regalia_boot"           // bootnet.TABLE
	bootIF           = "wg-boot"                // bootnet.BOOT_INTERFACE
)

// UnlockPCRs is bootcreds.UNLOCK_PCRS: the PCRs a booting host's quote covers.
var UnlockPCRs = []int{7, 11, 12}

var (
	nodeIDPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	interfacePattern = regexp.MustCompile(`^wg-[a-z0-9-]{1,12}$`)
	macPattern       = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
	// RootDevicePattern is the only root volume path accepted by the initrd (regalia-kms-dc7 C1):
	// /dev/disk/by-uuid/<canonical lowercase 8-4-4-4-12 uuid>.
	RootDevicePattern = regexp.MustCompile(`^/dev/disk/by-uuid/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	tpmNamePattern    = regexp.MustCompile(`^000b[0-9a-f]{64}$`)
	siteKeys          = []string{"schema", "host_ipv4", "device", "boot_mesh"}
	meshKeys          = []string{"node_id", "interface", "listen_port", "address", "unlock_port", "nic_mac", "prefix", "gateway", "peers"}
	peerKeys          = []string{"node_id", "underlay", "address"}
	// dx7.6: a single-node host's boot mesh names the owner, and no other node (sitecfg.OWNER_KEYS)
	singleMeshKeys = append(append([]string(nil), meshKeys...), "owner")
	ownerKeys      = []string{"underlay", "address"}
)

// ValidRootDevice reports whether device is strictly /dev/disk/by-uuid/<canonical lowercase 8-4-4-4-12 uuid> (C1).
func ValidRootDevice(device string) bool {
	return RootDevicePattern.MatchString(device)
}

// Peer is one boot_mesh peer: where it is, outside the tunnel and inside.
type Peer struct{ NodeID, Underlay, Address string }

// Site is regalia.site, read and checked.
type Site struct {
	HostIPv4, Device                   string
	NodeID, Interface, Address, NICMAC string
	ListenPort, UnlockPort, Prefix     int
	Gateway                            string // "" for none (the peers are on the link)
	Peers                              []Peer
	Owner                              *Peer // a single-node host's one peer (dx7.6), its NodeID "owner"; nil otherwise
}

// Refused is a refusal: the class of its reason (the same classes as bootcreds-v1.json's, so a refusal for
// another reason than the Python's fails the vector test) and the reason itself.
type Refused struct{ Class, Reason string }

func (r *Refused) Error() string { return r.Reason }

func refuse(class, format string, args ...any) error {
	return &Refused{Class: class, Reason: fmt.Sprintf(format, args...)}
}

// rewrap keeps the class of a refusal under a longer reason.
func rewrap(err error, prefix string) error {
	if r, ok := err.(*Refused); ok {
		return &Refused{Class: r.Class, Reason: prefix + r.Reason}
	}
	return refuse("manifest", "%s%v", prefix, err)
}

func exact(value any, keys []string, label string) (map[string]any, error) {
	object, ok := value.(map[string]any)
	if !ok {
		return nil, refuse("fields", "%s must be an object", label)
	}
	if len(object) != len(keys) {
		return nil, refuse("fields", "%s fields mismatch", label)
	}
	for _, k := range keys {
		if _, has := object[k]; !has {
			return nil, refuse("fields", "%s fields mismatch", label)
		}
	}
	return object, nil
}

// address is sitecfg._address: an IPv4 address as text, a host address (not unspecified, loopback,
// multicast, link-local or reserved).
func address(value any, label string) (netip.Addr, error) {
	text, ok := value.(string)
	if !ok {
		return netip.Addr{}, refuse("address", "%s must be an IPv4 address, as text", label)
	}
	a, err := netip.ParseAddr(text)
	if err != nil || !a.Is4() || a.String() != text {
		return netip.Addr{}, refuse("address", "%s must be an IPv4 address", label)
	}
	reserved := netip.MustParsePrefix("240.0.0.0/4").Contains(a)
	if a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() || reserved {
		return netip.Addr{}, refuse("address", "%s must be a host address", label)
	}
	return a, nil
}

// port is sitecfg._port (and _boot_mesh's prefix): an integer in range, never a boolean.
func integer(value any, low, high int, class, message string) (int, error) {
	if _, isBool := value.(bool); isBool {
		return 0, refuse(class, "%s", message)
	}
	n, ok := asInt(value)
	if !ok || n < low || n > high {
		return 0, refuse(class, "%s", message)
	}
	return n, nil
}

func asInt(value any) (int, bool) {
	switch v := value.(type) {
	case int:
		return v, true
	case interface{ Int64() (int64, error) }:
		n, err := v.Int64()
		return int(n), err == nil && n >= -1<<31 && n < 1<<31
	}
	return 0, false
}

// ReadSite is bootcreds.read_site: strict JSON in canonical bytes, its boot_mesh checked by sitecfg's own
// rules. Not re-made here, because they need the whole site config: the zones' disjointness from the tunnel,
// and unlock_port against kms_port and ssh_port. sitecfg.validate made them when the file was written, and
// PCR 12 attests the file.
func ReadSite(raw []byte) (Site, error) {
	var site Site
	if len(raw) > siteMaxBytes {
		return site, refuse("size", "regalia.site is at most %d bytes", siteMaxBytes)
	}
	document, err := membership.LoadDocument(raw)
	if err != nil {
		return site, refuse("not-json", "regalia.site: %v", err)
	}
	if string(membership.Canonical(document)) != string(raw) {
		return site, refuse("not-canonical", "regalia.site is not in canonical form")
	}
	doc, err := exact(document, siteKeys, "regalia.site")
	if err != nil {
		return site, err
	}
	if doc["schema"] != SiteSchema {
		return site, refuse("schema", "regalia.site: schema must be %s", SiteSchema)
	}
	device, ok := doc["device"].(string)
	if !ok || !ValidRootDevice(device) {
		return site, refuse("device", "regalia.site: device must be /dev/disk/by-uuid/<canonical lowercase uuid>")
	}
	host, err := address(doc["host_ipv4"], "host_ipv4")
	if err != nil {
		return site, err
	}
	site.HostIPv4, site.Device = host.String(), device
	if doc["boot_mesh"] == nil {
		return site, refuse("no-mesh", "regalia.site: boot_mesh must not be null")
	}
	// readMesh fills site (its Owner too) before site is read for the return: in one return statement the order of the
	// two is unspecified (CodeRabbit on #740)
	err = readMesh(doc["boot_mesh"], host, &site)
	return site, err
}

// readMesh is sitecfg._boot_mesh, in the context read_site gives it (no KMS or SSH port, no zones).
func readMesh(value any, host netip.Addr, site *Site) error {
	keys := meshKeys
	if object, ok := value.(map[string]any); ok {
		if _, single := object["owner"]; single {
			keys = singleMeshKeys
		}
	}
	mesh, err := exact(value, keys, "boot_mesh")
	if err != nil {
		return refuse("fields", "regalia.site: boot_mesh must be null or hold exactly %v", keys)
	}
	single := len(keys) == len(singleMeshKeys)
	id, _ := mesh["node_id"].(string)
	if !nodeIDPattern.MatchString(id) {
		return refuse("node-id", "regalia.site: boot_mesh.node_id is not a node ID")
	}
	iface, _ := mesh["interface"].(string)
	if !interfacePattern.MatchString(iface) || iface == bootIF {
		return refuse("interface", "regalia.site: boot_mesh.interface must be a WireGuard interface of its own")
	}
	if site.ListenPort, err = integer(mesh["listen_port"], 1, 65535, "port", "regalia.site: boot_mesh.listen_port must be a port number 1-65535"); err != nil {
		return err
	}
	if site.UnlockPort, err = integer(mesh["unlock_port"], 1, 65535, "port", "regalia.site: boot_mesh.unlock_port must be a port number 1-65535"); err != nil {
		return err
	}
	tunnel, err := address(mesh["address"], "boot_mesh.address")
	if err != nil {
		return rewrap(err, "regalia.site: ")
	}
	mac, _ := mesh["nic_mac"].(string)
	if !macPattern.MatchString(mac) || mac == "00:00:00:00:00:00" || first(mac)&1 == 1 {
		return refuse("mac", "regalia.site: boot_mesh.nic_mac must be a unicast MAC address, lower case and colon-separated")
	}
	if site.Prefix, err = integer(mesh["prefix"], 1, 32, "prefix", "regalia.site: boot_mesh.prefix must be a prefix length from 1 to 32"); err != nil {
		return err
	}
	if mesh["gateway"] != nil {
		gateway, err := address(mesh["gateway"], "boot_mesh.gateway")
		if err != nil {
			return rewrap(err, "regalia.site: ")
		}
		link := netip.PrefixFrom(host, site.Prefix).Masked()
		if !link.Contains(gateway) || gateway == host {
			return refuse("gateway", "regalia.site: boot_mesh.gateway must be another address inside %s (host_ipv4 and its prefix), or null", link)
		}
		if site.Prefix < 31 && (gateway == link.Addr() || gateway == broadcast(link)) {
			return refuse("gateway", "regalia.site: boot_mesh.gateway must be a host of %s, not its network or broadcast address", link)
		}
		site.Gateway = gateway.String()
	}
	peers, ok := mesh["peers"].([]any)
	if single && (!ok || len(peers) != 0) {
		return refuse("peer-count", "regalia.site: a single-node boot_mesh lists no peers: its one peer is the owner (boot_mesh.owner)")
	}
	if !single && (!ok || len(peers) < 1 || len(peers) > 8) {
		return refuse("peer-count", "regalia.site: boot_mesh.peers must list 1 to 8 nodes")
	}
	if tunnel == host {
		return refuse("tunnel-is-host", "regalia.site: boot_mesh.address is the tunnel's address, not host_ipv4")
	}
	nodes, inside, outside := map[string]bool{id: true}, map[netip.Addr]bool{tunnel: true}, map[netip.Addr]bool{host: true}
	if single {
		owner, err := exact(mesh["owner"], ownerKeys, "boot_mesh.owner")
		if err != nil {
			return refuse("fields", "regalia.site: boot_mesh.owner needs exactly %v", ownerKeys)
		}
		underlay, err := address(owner["underlay"], "boot_mesh.owner.underlay")
		if err != nil {
			return rewrap(err, "regalia.site: ")
		}
		inner, err := address(owner["address"], "boot_mesh.owner.address")
		if err != nil {
			return rewrap(err, "regalia.site: ")
		}
		if inside[inner] || outside[underlay] || outside[inner] || inside[underlay] || inner == underlay {
			return refuse("shared-address", "regalia.site: boot_mesh.owner: no two ends share an address, inside or outside the tunnel, and no address is both")
		}
		site.Owner = &Peer{membership.OwnerParty, underlay.String(), inner.String()}
	}
	for i, value := range peers {
		label := fmt.Sprintf("boot_mesh.peers[%d]", i)
		peer, err := exact(value, peerKeys, label)
		if err != nil {
			return refuse("fields", "regalia.site: %s needs exactly %v", label, peerKeys)
		}
		pid, _ := peer["node_id"].(string)
		if !nodeIDPattern.MatchString(pid) || nodes[pid] {
			return refuse("peer-id", "regalia.site: %s.node_id must be another node's ID, listed once", label)
		}
		underlay, err := address(peer["underlay"], label+".underlay")
		if err != nil {
			return rewrap(err, "regalia.site: ")
		}
		inner, err := address(peer["address"], label+".address")
		if err != nil {
			return rewrap(err, "regalia.site: ")
		}
		if inside[inner] || outside[underlay] || outside[inner] || inside[underlay] || inner == underlay {
			return refuse("shared-address", "regalia.site: %s: no two nodes share an address, inside or outside the tunnel, and no address is both", label)
		}
		nodes[pid], inside[inner], outside[underlay] = true, true, true
		site.Peers = append(site.Peers, Peer{pid, underlay.String(), inner.String()})
	}
	site.NodeID, site.Interface, site.Address, site.NICMAC = id, iface, tunnel.String(), mac
	return nil
}

func first(mac string) byte {
	b, _ := hex.DecodeString(mac[:2])
	return b[0]
}

func broadcast(p netip.Prefix) netip.Addr {
	a := p.Addr().As4()
	n := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
	n |= (1<<(32-p.Bits()) - 1)
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)})
}

type authorizer struct {
	node  map[string]any
	where Peer
}

// others is bootnet._others(cfg, manifest, "authorize"): the other nodes that may authorize, with their
// manifest entries and their addresses, sorted by node ID; a node that may and has no address is refused.
func others(site Site, manifest map[string]any) ([]authorizer, error) {
	nodes, err := membership.Validate(manifest)
	if err != nil {
		return nil, rewrap(err, "")
	}
	if _, named := nodes[site.NodeID]; !named {
		return nil, refuse("node-absent", "%s is not in the manifest", site.NodeID)
	}
	// bootnet._single: each boot-mesh shape only under its own profile.
	profile, _ := membership.Profile(manifest) // Validate above already checked the profile.
	if profile == membership.ProfileSingleNode {
		if site.Owner == nil {
			return nil, refuse("profile", "the site configuration is for a multi-node host and the manifest is single-node: the site's boot "+
				"mesh is accepted only under the profile it is for")
		}
		owner := map[string]any{"node_id": membership.OwnerParty, "wg_service_pub": manifest["owner_wg_pub"]}
		return []authorizer{{owner, *site.Owner}}, nil
	}
	if site.Owner != nil {
		return nil, refuse("profile", "the site configuration is for a single-node host and the manifest is multi-node: the site's boot "+
			"mesh is accepted only under the profile it is for")
	}
	where := map[string]Peer{}
	for _, p := range site.Peers {
		where[p.NodeID] = p
	}
	var out []authorizer
	for _, entry := range manifest["nodes"].([]any) {
		node := entry.(map[string]any)
		id := node["node_id"].(string)
		if id == site.NodeID || !membership.May(manifest, id, "authorize") {
			continue
		}
		p, known := where[id]
		if !known {
			return nil, refuse("no-address", "the site config has no boot-mesh address for %s, which the manifest lets authorize", id)
		}
		out = append(out, authorizer{node, p})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].node["node_id"].(string) < out[j].node["node_id"].(string) })
	return out, nil
}

func wgKey(hexKey string) string {
	raw, _ := hex.DecodeString(hexKey)
	return base64.StdEncoding.EncodeToString(raw)
}

func set(values []string) string { return "{ " + strings.Join(values, ", ") + " }" }

// Render is bootcreds.render: {credential name: bytes}.
func Render(manifest map[string]any, site Site) (map[string][]byte, error) {
	peers, err := others(site, manifest)
	if err != nil {
		return nil, err
	}
	endpoints := map[string]string{}
	for _, p := range peers {
		endpoints[p.where.NodeID] = fmt.Sprintf("%s:%d", p.where.Address, site.UnlockPort)
	}
	// unlock.boot_config: the peers in the manifest's order
	var pins []any
	profile, _ := membership.Profile(manifest)
	single := profile == membership.ProfileSingleNode
	var ownerKeys []any
	if single {
		for _, entry := range manifest["owner_keys"].([]any) {
			key := entry.(map[string]any)
			if key["alg"] == "ed25519" {
				ownerKeys = append(ownerKeys, map[string]any{"alg": key["alg"], "key": key["key"]})
			}
		}
		if len(ownerKeys) == 0 {
			return nil, refuse("owner-key", "the manifest names no ed25519 owner key: the owner's response could not be checked")
		}
		pins = []any{map[string]any{"node_id": membership.OwnerParty, "endpoint": endpoints[membership.OwnerParty]}}
	} else {
		for _, entry := range manifest["nodes"].([]any) {
			node := entry.(map[string]any)
			id := node["node_id"].(string)
			endpoint, has := endpoints[id]
			if id == site.NodeID || !has || !membership.May(manifest, id, "authorize") {
				continue
			}
			for _, k := range []string{"ek_name", "ak_name"} {
				if !tpmNamePattern.MatchString(node[k].(string)) {
					return nil, refuse("tpm-name", "peer.%s must be a SHA-256 TPM Name", k)
				}
			}
			pins = append(pins, map[string]any{"node_id": id, "endpoint": endpoint, "ek_name": node["ek_name"], "ak_name": node["ak_name"]})
		}
	}
	if len(pins) == 0 {
		return nil, refuse("no-peer", "the manifest leaves %s no peer with an address", site.NodeID)
	}
	if len(pins) > 8 {
		return nil, refuse("peer-count", "peers must list 1 to 8 peers")
	}
	if !ValidRootDevice(site.Device) {
		return nil, refuse("device", "device must be /dev/disk/by-uuid/<canonical lowercase uuid>")
	}
	pcrs := make([]any, len(UnlockPCRs))
	for i, p := range UnlockPCRs {
		pcrs[i] = p
	}
	config := map[string]any{"schema": bootSchema, "node_id": site.NodeID, "device": site.Device, "pcrs": pcrs, "peers": pins}
	if single {
		config["schema"], config["topology"], config["owner_keys"] = bootSingleSchema, membership.ProfileSingleNode, ownerKeys
	}

	// bootnet.boot_wg_conf: by their WG-SERVICE keys, at their declared addresses, sorted by node ID
	wg := "[Interface]\n"
	var underlays, addresses []string
	for _, p := range peers {
		wg += fmt.Sprintf("\n[Peer]\n# %s\nPublicKey = %s\nAllowedIPs = %s/32\nEndpoint = %s:%d\n",
			p.where.NodeID, wgKey(p.node["wg_service_pub"].(string)), p.where.Address, p.where.Underlay, site.ListenPort)
		underlays, addresses = append(underlays, p.where.Underlay), append(addresses, p.where.Address)
	}
	ruleset := fmt.Sprintf(`# Generated by deploy/baremetal/bootnet.py for %[1]s under manifest epoch %[2]v. Do not edit by hand.
table inet %[3]s
delete table inet %[3]s
table inet %[3]s {
  chain input {
    type filter hook input priority filter; policy drop;
    iif "lo" accept
    meta nfproto ipv6 drop
    ct state invalid drop
    ct state established,related accept
    icmp type { destination-unreachable, time-exceeded } accept comment "path MTU discovery"
  }
  chain forward {
    type filter hook forward priority filter; policy drop;
  }
  chain output {
    type filter hook output priority filter; policy drop;
    oif "lo" accept
    meta nfproto ipv6 drop
    ct state invalid drop
    ct state established,related accept
    ip daddr %[4]s udp dport %[5]d accept comment "WireGuard, to the peers' declared addresses"
    oifname "%[6]s" ip saddr %[7]s ip daddr %[8]s tcp dport %[9]d tcp flags & (fin | syn | rst | ack) == syn ct state new accept comment "a new unlock request, inside the tunnel"
    icmp type { destination-unreachable, time-exceeded } accept comment "path MTU discovery"
  }
}
`, site.NodeID, manifest["epoch"], table, set(underlays), site.ListenPort, bootIF, site.Address, set(addresses), site.UnlockPort)
	env := fmt.Sprintf("BOOT_NIC_MAC=%s\nBOOT_ADDRESS=%s/%d\nBOOT_GATEWAY=%s\nBOOT_TUNNEL=%s\n", site.NICMAC, site.HostIPv4, site.Prefix, site.Gateway, site.Address)
	return map[string][]byte{
		"regalia.unlock-config": membership.Canonical(config),
		"regalia.wg-boot-conf":  []byte(wg),
		"regalia.boot-nft":      []byte(ruleset),
		"regalia.boot-env":      []byte(env),
	}, nil
}
