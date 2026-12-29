# Staging run: the first boot of the staging DL360 (regalia-kms-dx7.15)

This is the run sheet for the first staging run: install the TEST staging image on the staging DL360 Gen9
and prove the evidence path — boot, verity, AppArmor, per-host /etc, the persistent journal read back offline,
and the drivers after switch-root. **TEST keys and bench tokens only, never production.** The owner runs every
step at the machine; nothing here is run remotely, and nothing in this file is a secret. Host-specific identity
data (serials, addresses, PCRs, EK certificates) is recorded in the private run record only, never in this
repository.

The install set is prepared in advance by `deploy/baremetal/image/build-staging-artifacts.sh` (section 1), which
this run adds and which itself invokes only the repository's existing builders. Every command below is from the
repository's existing scripts, cited by file and line; a step whose command does not exist on main is marked
**[NOT ON MAIN]** with what stands in for it.

Each step gives the command, the expected output, a duration estimate and its STOP condition. A STOP means: stop
the run, record the exact output in the private run record, and do not continue past it.

## 0. The set you bring to the machine

From section 1, one directory (the script's `--out`), checked by its own `TEST-checksums.txt`:

| File | What it is |
|---|---|
| `TEST-manifest.json` | `"test_only": true`, the TEST certificates' subjects, the commit, the snapshot, the variant, the usrhash, the sha256 of each file of its fixed list (`build-staging-artifacts.sh:279-288` — not every file of the set: `initrd/TEST-initrd-listing.txt` is in the set, not in the list) |
| `TEST-checksums.txt` | `sha256sum -c` lines for the install inputs |
| `rootfs/TEST-usr.erofs`, `rootfs/TEST-usr.verity`, `rootfs/TEST-rootfs-build.json` | the /usr image, its hash tree, its record |
| `uki/TEST-staging.efi`, `uki/TEST-staging.signed.json` | the signed UKI and its signed record |
| `keys/TEST-secure-boot.crt` | the TEST Secure Boot certificate appended to db (section 2.6) |

**Not a production artifact.** Every artifact of the set carries `TEST-` in its file name, whatever `--name` says
(`build-staging-artifacts.sh:86-100`; only Debian's own pinned packages and the build logs do not), and
`TEST-manifest.json` says `"test_only": true` and names the TEST certificates' subjects
(`build-staging-artifacts.sh:272-278`, `297-298`). The image is always the staging variant, with
`regalia.staging=1` on its signed command line (`build-staging-artifacts.sh:175`). The names are for people: no
code reads a file's name, so the set is judged by what its files and its marker say, not by what they are
called. The marker is the set's own word on itself — what the set is, said positively by the set — and the
installer reads it (what each check reads, below). What the production path itself refuses:

- **An image the root did not approve.** Enrolment seals nothing to an image whose PCR 11 and three signing keys are
  not in the root-signed measurements (`enrol.py:2185-2195`); a peer gives no disk share for a quote outside the
  approved sets (`attest.py:614-626`); an update stops on a host running an unapproved image (`update.py:89-92`);
  and the host probe fails an unapproved usrhash (`os_probe.py:1497-1499`).
- **The TEST initrd, in a production signing.** It pins the TEST membership root, and `uki.py` refuses an initrd that
  pins another root than the `--root-key` given (`uki.py:1124-1125`, `1399-1400`). Booted, it accepts only a chain
  signed by its own root (`cmd/regalia-unlock/render.go:219`, `250`), so a production chain is refused.
- **The TEST Secure Boot signature.** The firmware refuses the UKI while the TEST certificate is not in db; that is
  the firmware's check, not this repository's. The probe requires the recorded certificate in db
  (`host_probe.py:514-517`), but does not flag an extra one: never append the TEST certificate on a production host.
- **Staging content.** A production build that holds any of it is refused (`imagevariant.py:112-123`, run by
  `build-rootfs.sh:631-632`), and a host that runs it fails `sshd_absent` (`os_probe.py:1687-1713`).

**`install-host.sh` refuses this set, on three independent grounds, before anything is written.** Its first
input is the set's marker, the manifest given as `--manifest`: a marker that says `"test_only": true` installs
only with `--staging`, the staging run's explicit word on that command line, and a marker that is missing,
unreadable or malformed is refused, never read as production (`install-host.sh:241-242`, the check runs at
`install-host.sh:260`). The marker then holds the set's five install inputs to its own sha256 digests: a marker
that is not this set's — another set's, or a one-line production word beside these files — lists none of the
five, or a different digest for one of them, and installs nothing (`install-host.sh:364-380`, the check runs at
`install-host.sh:408-410`). And the files say what they are, whatever the marker says: a production install (no
`--staging`) takes no set whose rootfs record is not the production variant (`install-host.sh:392-393`) or whose
UKI's signed command line carries `regalia.staging=1` (`install-host.sh:400-401`). Nor does `uki.py sign` sign a
TEST key onto a non-staging build: a certificate with any CN that says TEST signs only the staging variant —
`regalia.staging=1` on the measured command line, once, and `"variant": "staging"` in the /usr record — and the
signing refuses it before anything is written (`uki.py:1806-1828`, run at `uki.py:1950`, before the output
directory is made at `uki.py:1954`); on any build it still checks that the three keys differ and that the system
key is the image's (`uki.py:1928-1930`). A production set's marker comes from that same `uki.py sign`, given the two
/usr images (README section 10): it is written last (`uki.py:2027-2028`), and never for a TEST key or the staging
variant (`uki.py:1841-1865`), so `TEST-manifest.json` is the only marker this set has. What stays the
operator's is the release check: the records are signed by nothing, and the marker is signed by nothing
(`install-host.sh:80-89`), so the operator compares the printed root hash and UKI digest with the ceremony's
(`install-host.sh:424`).

Plus the clean checkout at the recorded commit (1.1): the installer makes the firmware entry through the
checkout's own `bootnext.py` (`install-host.sh:102`, `540`), so section 2.4 runs from the checkout's root, and
2.3 checks the checkout holds the recorded commit and nothing else.

Plus the per-host TEST inputs of section 1.6 (host key pair, the operator's staging host-key file,
authorized_keys line, TEST site.json and the TEST ruleset, TEST config.json and its PKI files, audit-ship
TEST inputs, the networkd and sshd drop-in files).

## 1. Before the day (on a build machine)

**1.1 Record the main commit.** Check out `origin/main` and record, in the run record, the full SHA and the
date: `git rev-parse HEAD`. The builders each refuse a checkout that is not exactly that clean commit
(`deploy/baremetal/image/build-rootfs.sh:130-135`, `repo_git_check`), and the UKI signer re-checks the initrd
record's provenance against the same checkout (`deploy/baremetal/uki.py`, #266). The pinned archive snapshot is
`20261023T210712Z` (the kernel and stub of `deploy/baremetal/boot-inputs.json`; the CI build's snapshot,
`e2e/rootfs-reproducible.sh:21`). The commit must include the fix of bead regalia-kms-srke: the KMS's
AppArmor profile grants the name the daemon uses, `/etc/regalia-kms/`, but in the image `/etc/regalia-kms`
is a link to `/var/lib/regalia-etc/regalia-kms` (`units/00-regalia-etc.tmpfiles.conf:30`), and AppArmor
checks what the link resolves to (the profile's own rule for `/etc/resolv.conf`,
`deploy/baremetal/apparmor/usr.sbin.regalia-kms:168-169`) — without the grant the bead makes for
`/var/lib/regalia-etc/regalia-kms`, the daemon, which the image loads in enforce mode at every boot
(README:306), cannot read its own config, and a build from an earlier commit fails section 2.8 on a
correctly staged host (the day-before check, section 1.5; the AppArmor case, section 2.8).
*Expected:* a 40-hex SHA. *Duration:* 2 min. *STOP:* the checkout is not clean at the recorded commit — the
builders will refuse; record and fix before building.

**1.2 The build machine.** Run as root, with network access to snapshot.debian.org and the Go module proxy.
What the builders require: `mmdebstrap git python3 gpgv curl tar` (`build-rootfs.sh:121`), `mmdebstrap git
python3 gpgv curl dpkg-deb` plus `python3-cryptography` (`build-initrd.sh:119-120`), a `go` that launches the
toolchain `go.mod` pins (`build-rootfs.sh:120`; the builders take it from your PATH before they reset their own,
or from `--go`), and for the UKI itself `ukify`, `systemd-measure`, `sbsign`, `sbverify`, `openssl`, `python3`
and `python3-cryptography` (the tool set of `deploy/baremetal/uki.py`, `uki.py:220`; the e2e loop,
`e2e/uki-build.sh:44-46`).
*Duration:* 15 min to provision. *STOP:* a required tool is missing.

**1.3 The TEST root key.** The initrd trusts a membership root (`build-initrd.sh`'s `--root-key`, its header).
For a TEST build, derive one the way the QEMU job does (`e2e/unlock-boot-qemu.sh:176-177`):

```sh
mkdir -p ~/staging-build   # the build's own files, OUTSIDE the checkout: the builders refuse a dirty tree
chmod 0700 ~/staging-build
python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1]))["root_public"]; open(sys.argv[2],"wb").write(json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode())' \
  tests/vectors/highwater-v1.json ~/staging-build/root-key.json
```

Run the derivation from the checkout's root (the input's path); the key is written outside it — any untracked
file in the checkout is a refusal for the builders (`repo-git.sh`'s `repo_git_clean`). Or take the staging TEST
root from the private run record, into `~/staging-build/root-key.json` the same way. Record only its SHA-256.
*Duration:* 2 min. *STOP:* none (a file either is canonical or the builder refuses it).

**1.4 Build the set.** From the clean checkout at the recorded commit:

```sh
sudo deploy/baremetal/image/build-staging-artifacts.sh --snapshot 20261023T210712Z \
    --root-key ~/staging-build/root-key.json --out ~/staging-build/staging-artifacts \
    --go "$(command -v go)"
```

(`build-staging-artifacts.sh:8-9`; `--name staging` is the default and makes `TEST-staging`: the prefix is always
added, and there is no variant option.) `--go` is
explicit: the command runs under sudo, whose PATH is not yours (a go in `/usr/local/go/bin` is not seen by
it), and the script's own lookup — the caller's go, taken before its PATH reset (`build-staging-artifacts.sh:61`),
refused when it finds none (`build-staging-artifacts.sh:122`) — would die. The script
refuses, before anything is built, a dirty checkout (`repo-git.sh`'s `repo_git_check` and `repo_git_clean`, as
the builders re-check) and an `--out` inside the checkout (the set must not be in the tree it is built from);
it makes `--out` when it is missing. It runs the existing builders in order — `build-rootfs.sh --variant staging` (the staging variant adds the key-only
operator sshd, systemd-networkd and a persistent journal, `deploy/baremetal/image/staging/`), `build-initrd.sh`
without `--e2e`, `bootpins.py` for the pinned kernel and stub, the TEST keys, and `uki.py build` twice then
`sign` — then refuses the set if the UKI's usrhash is not the rootfs record's root hash, and writes
`TEST-manifest.json` only if the check passes. Each builder's files get the `TEST-` prefix as soon as they are built.
*Expected:* the final lines name the usrhash, the UKI's SHA-256 and the Secure Boot certificate's SHA-256, and
`TEST-manifest.json`. *Duration:* 30-60 min. *STOP:* any builder's refusal, or `REFUSED: the UKI's usrhash … does
not match the rootfs's …`.

**1.5 Record the checksums.** Record in the run record: the SHA-256 of `TEST-manifest.json`; the usrhash, the UKI
digest and the Secure Boot certificate's SHA-256 (the script's final lines; the certificate's digest is also
`signed.secure_boot_cert_sha256` in `TEST-staging.signed.json`, and is what section 2.1 records as
`host.secure_boot_cert_sha256`, README section 2 "Our certificate in db"). On the build machine, the set
checks itself: `cd ~/staging-build/staging-artifacts && sha256sum -c TEST-checksums.txt`.
*Expected:* every line `OK`. *Duration:* 2 min. *STOP:* any line that is not OK — the set is not what was
built; rebuild.

Also before the day, the built AppArmor profile must grant the per-host config path (the bead
regalia-kms-srke fix, section 1.1): the profile ships in the built rootfs at
`/etc/apparmor.d/usr.sbin.regalia-kms` (`build-rootfs.sh:348`), and the set holds the built rootfs at
`rootfs/TEST-rootfs.tar`:

```sh
tar -xOf ~/staging-build/staging-artifacts/rootfs/TEST-rootfs.tar ./etc/apparmor.d/usr.sbin.regalia-kms \
  | grep -Fx -e '  /var/lib/regalia-etc/regalia-kms/ r,' \
             -e '  /var/lib/regalia-etc/regalia-kms/** r,' \
             -e '  audit deny /var/lib/regalia-etc/regalia-kms/** wkl,'
```

*Expected:* all three lines — the read grants of `/var/lib/regalia-etc/regalia-kms/` and
`/var/lib/regalia-etc/regalia-kms/**`, and the `audit deny` line for that path. *STOP:* any of the three
missing — the recorded commit predates the bead regalia-kms-srke fix, and the daemon, loaded in enforce
mode at every boot (README:306), would be denied its own config: back to 1.1 with a commit that includes
the fix, and rebuild.

**1.6 The per-host TEST inputs (off-box, on the build machine or the owner's laptop).** These are per-host
files the image gates on (`deploy/baremetal/image/etc-inventory.txt` [per-host], `deploy/baremetal/image/units-enabled.txt`
[per-host]), staged onto /var in section 2.5. None of them is written by a repository command: **[NOT ON MAIN]**
there is no staging per-host installer on main (the units' comments refer to one, "stage-perhost",
`deploy/baremetal/image/staging/sshd-hostkey-check.sh`), so each file is made off-box and carried to the
host. On the laptop or build machine, prepare `~/staging-build/` outside the checkout before writing
any per-host files. Restrict it to the operator even if it already exists from section 1.3.
If either command fails, STOP.

```sh
mkdir -p ~/staging-build && \
chmod 0700 ~/staging-build
```

- **The staging SSH host key**, made once off-box, per node, so the operator pins its fingerprint and no
  connection ever trusts a key on first use (`image/staging/sshd-hostkey-check.sh`: sshd never makes one):
  `ssh-keygen -t ed25519 -f ~/staging-build/ssh_host_ed25519_key` **[standard tool, not a repository
  command]**, then check the pair the way the host will: `ssh-keygen -y -P "" -f
  ~/staging-build/ssh_host_ed25519_key` equals `~/staging-build/ssh_host_ed25519_key.pub`'s algorithm and
  blob. Add the node's key to the operator's staging host-key file outside the checkout (no two staging
  nodes may share an SSH host key); section 1.5 left the shell in `~/staging-build/staging-artifacts`, so
  return to the checkout root first (`cd <the checkout at the recorded commit>`) so the script path resolves.
  Pass `--new` only when creating the file for the first staging node:
  `cd <the checkout at the recorded commit> && python3 -Es deploy/baremetal/staging_hostkeys.py add --new ~/staging-build/staging-hostkeys.txt <node> ~/staging-build/ssh_host_ed25519_key.pub`.
  For every later staging node, return to the checkout root (`cd <the checkout at the recorded commit>`) so
  the script path resolves, and omit `--new` so a missing or mistyped file is refused instead of started fresh:
  `cd <the checkout at the recorded commit> && python3 -Es deploy/baremetal/staging_hostkeys.py add ~/staging-build/staging-hostkeys.txt <node> ~/staging-build/ssh_host_ed25519_key.pub`.
  If `add` or `check` refuses, STOP and do not install the pair.
  The file `~/staging-build/staging-hostkeys.txt` lives outside the checkout (`~/staging-build/` on the build
  machine, or beside the checkout on the laptop) and travels with the per-host files to the live ISO where
  section 2.5 runs (only the key pair is installed onto `/var`; `staging-hostkeys.txt` is not copied onto `/var`).
  The pair goes in the staging directory outside the checkout
  (`~/staging-build/`, section 1.3's directory on the build machine; made beside the checkout on the
  laptop): a private key in the tree, or any untracked file in it, fails 2.3's clean check.
- **The operator's SSH public key** for `/var/lib/regalia-staging/authorized_keys` (the unit's
  `ConditionPathExists`, `image/staging/regalia-staging-sshd.service`).
- **The sshd drop-in** `/var/lib/regalia-staging/sshd_config.d/10-staging.conf`: `ListenAddress` (this host's
  static staging address) and `AllowUsers` (the staging management net) and nothing else — any other keyword, a
  `Match` block included, refuses the start (`image/staging/sshd-dropins-check.sh`). **[content is per-host]**
- **The networkd file** `/var/lib/regalia-staging/network/10-regalia-staging.network`: this host's static
  staging address (the image links `/etc/systemd/network/10-regalia-staging.network` there,
  `image/staging/regalia-staging.tmpfiles.conf`). **[content is per-host, not in the repository]**
- **The TEST site.json and the TEST ruleset**, a single-site host: `"boot_mesh": null` and
  `"service_mesh": null` (README, "Host firewall", the `site.example.json` shape), declaring this host's
  staging address (`host_ipv4`) and, in `client_cidrs`, the staging management net: the render admits the daemon's port
  from `client_cidrs` and `monitoring_cidrs` only (`firewall.py:63`, `113`), and section 2.8's health request comes from
  that net. Do not put it in `admin_cidrs` (ping only; an overlap is refused, `sitecfg.py:146-149`). Render the production base the way the README does
  it (README:491-500, the `D=…` block), the site.json at `~/staging-build/site.json`:
  `python3 -Es deploy/baremetal/firewall.py ~/staging-build/site.json > ~/staging-build/regalia-kms.nft`
  — both written OUTSIDE the checkout (section 1.3's directory on the build machine; made beside the
  checkout on the laptop): the checkout goes to the machine in sections 2.3-2.4, and an untracked file in
  it fails 2.3's clean check.
  Then give the ruleset the one opening the production render has no room for, the staging sshd: the production
  `firewall.py` admits SSH from no zone (`firewall.py:9-15`; q-20: ABSENT, `SSH.md`), and the staging host's
  firewall is its own TEST ruleset, "not the production `firewall.py` output" (`SSH.md:67-69`) — **[NOT ON
  MAIN: no staging firewall renderer; this one line is made here]** — so insert exactly one line into the
  rendered input chain, after its `ct state established,related accept` line:

  `    ip daddr <this host's staging address> tcp dport 22 ip saddr <the staging management net, CIDR> ct state new accept comment "STAGING TEST: the staging operator sshd, from the staging management net only (SSH.md)"`

  Nothing else is changed: every other line is the production render's. Validate the result before carrying it:
  `nft -c -f ~/staging-build/regalia-kms.nft` **[nft is a standard tool]**.
- **The TEST config.json** for the daemon (`deploy/systemd/regalia-kms.service:15` starts it with
  `-config /etc/regalia-kms/config.json`, which on this host is a link to
  `/var/lib/regalia-etc/regalia-kms/config.json`, `etc-inventory.txt`). Compose it with the e2e's field set
  as the e2e does (`e2e/kms-hardened-serve.sh:147-155`), from `config/daemon.example.json`: the TEST registry
  (`registry_path`), RBAC (`rbac_policy_path`) and policy (`policy_path`) files, the TEST TLS server
  certificate and key, and the TEST client CA, under the /etc names of the same directory (the e2e's own
  names, `kms-hardened-serve.sh:149-151`), and `"runtime_admission": "disabled-for-lab"` — and the
  example's fields beyond the e2e's come out: `issuer_*`, `fencing_*`, the `runtime_admission_path` and
  `runtime_admission_owner` pair, `node_id`, `boot_session_path`, `membership_chain_*`, the three operational-state
  settings (`operational_state_endpoint`, `operational_state_dir`, `session_key_dir`: refused unless runtime admission is
  `"required"`, `internal/config/config.go:563-565`; section 5 puts them back), `audit_sink_url` (no
  collector runs on this day: a host with no sink is a journal-only host, `internal/audit/reconcile.go:64-66`,
  and with a bench token a configured sink would be asked and fail the start) and
  `metrics_reader_principals`.
  This run expects day 1 to have no collector, so **send the daemon no operation request on day 1**, bench token or not. A daemon
  whose audit journal already holds events refuses to start against a collector that holds none of them
  (`AUDIT-COLLECTOR.md:139-144`, section 4.1), and section 5.1 adds the collector. With a bench token staged, every request
  writes an event, a refused one too; the health endpoints write none. The hardware
  fields are all or nothing: the configuration refuses `pkcs11_module_path` without `pin_paths`,
  `secure_channel_evidence_path` and `audit_journal_path` (`internal/config/config.go:463-473`), so the four
  go in together, only if a bench token and its sealed TEST PIN are staged (section 2.9), and out together
  otherwise. Validate it off-box before the day: the check opens the paths the config names — the registry,
  the RBAC and the policy are loaded by the same preflight the daemon runs at start
  (`cmd/regalia-kms/preflight.go:77-97`, `cmd/regalia-kms/main.go:254-258`), and the TLS certificate, key and
  client CA are loaded when the listener comes up (`cmd/regalia-kms/main.go:579-589`) — so put the TEST files
  at those /etc names on the build machine first, a local `/etc/regalia-kms/` holding the very files that go
  on the host, the e2e's own order, install then check (`kms-hardened-serve.sh:157-158, 179`), and then build
  the daemon OUTSIDE the checkout (`go build -tags piv -trimpath -o ~/staging-build/regalia-kms
  ./cmd/regalia-kms`, README "Runtime admission") and
  `~/staging-build/regalia-kms -config /etc/regalia-kms/config.json -check-config` — the checkout goes to
  the machine in sections 2.3-2.4, and an untracked file in it fails 2.3's clean check.
  **[NOT ON MAIN: no repository command writes the TEST config or the TEST registry/RBAC/policy/TLS files; the
  e2e's own runs stand in — its openssl for the client CA and the server certificate and key
  (`kms-hardened-serve.sh:105-117`), its heredocs for the registry, the RBAC, the policy and the
  secure-channel evidence (`kms-hardened-serve.sh:121-146`); the content is per-host. Three of the e2e's
  choices are made for the e2e's own single day, and a set built before the day must change them: the e2e's
  certificates last 2 days (`kms-hardened-serve.sh:108, 114`) — give the CA and every leaf a validity that
  covers the gap between when the set is made and checked and the run day, with margin (the daemon's
  preflight refuses an expired server certificate, `cmd/regalia-kms/preflight.go:211-214`); the e2e's server
  certificate names only 127.0.0.1 (`kms-hardened-serve.sh:115`) — the host's server certificate must name
  the host's staging address, the config's `listen_address`; and the e2e's secure-channel evidence expires
  the next day (`kms-hardened-serve.sh:120-123`) — its `expires_at` must be after the run day (the preflight
  refuses expired evidence, `cmd/regalia-kms/preflight.go:142-145`)]** The host gets each of
  those files in section 2.5, at its /var name, the same bytes that passed the check. Also carry
  `deploy/opensc/ignore-yubikey.conf`
  as `/var/lib/regalia-etc/regalia-kms/opensc.conf` (README, "OpenSC leaves the YubiKey to the PIV backend":
  install it on an HSM-only host too; the unit sets `OPENSC_CONF` to it).
- **The audit-ship TEST inputs** for the prune and ship instances (section 3.3):
  `/var/lib/regalia-etc/regalia/audit-ship.env` (the units' `EnvironmentFile=`,
  `units/regalia-audit-prune@.service`) and `/var/lib/regalia-etc/regalia/audit-ship/` (the TEST client
  certificate and key, the collector CA, the receipt keys; `etc-inventory.txt`). **[content is per-host]**
*Duration:* 30 min. *STOP:* `staging_hostkeys.py add` or `check` refuses (do not install the pair); or the TEST config fails `-check-config` — fix it off-box; do not carry a config the
daemon would refuse.

**1.7 Name the staging host (owner).** In the private run record, the owner writes which server is the staging host and
which disk the image goes on: the server serial number (as the BMC shows it under System Information) and the target
disk's serial and size; and, for every other disk in the server that the intake is to erase, its serial and size too.
A replacement disk goes in before this step, in the server whose serial is recorded here, and the disk it replaces is set
aside, not erased. A disk not named here is never erased. Sections 2.0 and 2.3a compare the machine against these
entries; nothing in the installer does yet (bead regalia-kms-kk0p). *Duration:* 5 min. *STOP:* any entry missing — there is nothing to
compare the machine against on the day.

**1.8 The TEST lockout authorization, made and escrowed (owner).** Section 2.7a sets a lockout authorization on the
TPM, typed from the escrow, so it must exist, and be readable there, before the day. The script takes 16-32
printable characters with no space (`tpm-lockout.sh:126-127`; README section 4, step 0). If this run's TEST secrets
were made by `testgenesis.py`, its `TEST-lockout.value` is this value (`testgenesis.py:54`, `674`): do not make a
second one; escrow that one, and check it with the second command below on its own path, without the `rm` (the
bundle's `TEST-SHA256SUMS` lists it). It sits at the top of the directory `testgenesis.py` wrote (its `--out`), which
is not the set of section 0. Otherwise make it here, 32 characters of the same alphabet (`testgenesis.py:145-146`),
into a file only the owner reads, outside the checkout and outside the set.

**The value's file is never carried to the machine**, whichever way it was made. Leave a `testgenesis.py` one where it
was made, out of whatever is copied from that directory: the README's own procedure lists `TEST-lockout.value` among
the inputs copied to the node (README:1897) and feeds it to --set from there (README:1910); this run does not, 2.7a
types the value from the escrow. From `~/staging-build`, carry the set and the files of 1.6 by name, never the whole
directory.

The command prints nothing when it succeeds, and refuses to write over an existing file:

```sh
( umask 077; set -C; python3 -I -c 'import secrets; a="ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"; print("".join(secrets.choice(a) for _ in range(32)))' > ~/staging-build/TEST-lockout.value )
```

If it fails, look at the file's size (`ls -l`), not its content. Empty (0 bytes): a failed run left it, and it blocks
the next one; remove it (`rm ~/staging-build/TEST-lockout.value`) and run the command again. Not empty: it already
holds a value; do not remove it or make another, go on with that one.

The owner copies the value into the escrow, with this run's other TEST secrets (the installer passphrase of 2.4, a
bench token's PIN), marked TEST and with this host's name. It is not shown on a terminal for this (no `cat`) and does
not go through the clipboard: an escrow that holds files is given the file itself, by its path; a paper escrow is
written by hand from the file opened in a graphical viewer, by the owner alone, and the viewer is closed after. The
newline that ends the file is not part of the value. Then the owner confirms the escrow copy can be read back,
by typing it from the escrow, not from the file; the file is removed only when the two are equal:

```sh
python3 -I -c 'import getpass,sys; v=open(sys.argv[1]).read().rstrip("\n"); sys.exit(0 if 16<=len(v)<=32 and getpass.getpass("From the escrow copy (hidden): ")==v else "the escrow copy does NOT match")' \
  ~/staging-build/TEST-lockout.value && rm ~/staging-build/TEST-lockout.value && echo "escrow copy OK"
```

**[NOT ON MAIN: no repository command makes this one value alone; both lines are standard Python.]** The value is never
printed on a terminal, given as an argument, pasted into a tool or an agent, or written in the run record: the record
says only that it was made, escrowed and read back, and when.
*Expected:* `escrow copy OK`. *Duration:* 10 min. *STOP:* the value is missing from the escrow, cannot be read back, or
does not match — do not start the day without it: 2.7a cannot be done, and a value invented at the console has no
escrowed copy. A mismatch keeps the file: correct the escrow copy from it, the same way, and read it back again.

## 2. Day 1 (at the machine)

**2.0 Confirm this is the staging host, before anything is changed (manual stop).** Before 2.1 clears the TPM,
read the server serial number in the BMC (System Information) and compare it with the one recorded
at 1.7; a second person, or an agent reading the value the operator pastes, confirms the match, and the run record
says who confirmed. *Expected:* equal, confirmed. *Duration:* 2 min. *STOP:* a difference, an empty serial, or no
second reader — this may not be the staging host; change nothing on it.

**2.1 Firmware, Secure Boot, TPM 2.0 (console and iLO).** Do the README's two commissioning halves in their
staging form, README sections 1-2: intake of the used server (update the System ROM and iLO, RBSU restore
defaults and clear the TPM, section 1) — but **erase and swap no disk here**: a replacement went in before 1.7,
and the erasure waits for 2.3a, after a second reader has checked each disk's identity; then the firmware table (section 2): boot
mode UEFI, Secure Boot **Enabled** with the **factory db kept unchanged** — the TEST certificate is appended
after the install and before the first boot (section 2.6), the README's order **install, then db, then reboot**
(README:69): a db change moves PCR 7, which the TEST seals would bind to — TPM 2.0 visible and enabled with the
SHA-256 PCR bank, AC power recovery "always on", iLO on an isolated network or disabled. The certificate file
(`keys/TEST-secure-boot.crt` from the set) goes on iLO virtual media ready for section 2.6, only once its `sha256sum`
equals its digest under `files` in a `TEST-manifest.json` whose own SHA-256 is the one recorded at 1.5 (the iLO's Redfish
SecureBoot resource only resets or clears keys, so the append is a console step — README "Our certificate in
db"). Record in the private run record: the server serial, the firmware versions, and
`host.secure_boot_cert_sha256` = the signed record's `signed.secure_boot_cert_sha256` (the script printed it;
section 1.5).
*Expected:* the menu states above; the factory db unchanged. *Duration:* 30-60 min.
*STOP:* no TPM 2.0 visible or no SHA-256 bank; Secure Boot cannot be enabled; the certificate file's digest is not the
manifest's.

**2.2 Boot the live ISO in UEFI (owner).** Boot the live medium over iLO virtual media, in UEFI mode, and
check, on the live system:

```sh
ls /sys/firmware/efi                # must exist: install-host.sh:457-458 refuses a non-UEFI live medium
for t in sfdisk wipefs losetup blockdev cryptsetup veritysetup mkfs.ext4 mkfs.vfat dd python3 lsblk blkid udevadm efibootmgr git ssh-keygen; do command -v "$t" >/dev/null || echo "MISSING: $t"; done
lsblk -o NAME,SERIAL,SIZE,MODEL
```

The second line is the installer's own tool check (`install-host.sh:141`) plus `efibootmgr`, which its
firmware-entry step needs after the disk is written (`bootnext.py:52`), `git`, which 2.3 and 2.4 run on
the checkout, and `ssh-keygen`, which 2.5 runs to check the host key pair, on this live ISO. Known gap: a live ISO may lack
`mkfs.vfat` (dosfstools) — if it is missing, STOP here and either install dosfstools into the live system's
RAM from the pinned snapshot (verifying the .deb against the signed index) or use a
live ISO that carries it. If the host's clock is far off, set the live system's clock to the current UTC
**in RAM only** (`date -u -s "…"`; never `hwclock` on the bench host) — a wrong clock makes the live system's
apt refuse the archive and the installed host boot with a wrong time. Record the install target disk **by
serial**, privately, before anything is written to it.
*Duration:* 15 min. *STOP:* no `/sys/firmware/efi`; a required tool missing with no fix; the target disk not
nameable by serial (`install-host.sh` refuses a disk that reports none).

**2.3 Copy the set and the checkout; verify both.** Bring the section-1 directory (the set: `~/staging-build/staging-artifacts` only, never all of `~/staging-build`, which also holds the root key and the TEST lockout value), the per-host TEST inputs of section 1.6 by name (including `~/staging-build/staging-hostkeys.txt`, travelling alongside the per-host files to the live ISO where section 2.5 runs), and the clean
checkout at the recorded commit over the owner's transfer path (section 0). In the set, first `sha256sum TEST-manifest.json` against the recorded value (section 1.5): STOP here if
it differs. Then every install input, the Secure Boot certificate included, and `rootfs/TEST-rootfs.tar` (not an install
input, but the source of section 2.5's group numbers), against its digest in that manifest — not against
`TEST-checksums.txt` alone, which another complete set would also pass with its own copy:

```sh
python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1]))["files"]; print("\n".join(d[f]+"  "+f for f in sys.argv[2:]))' \
  TEST-manifest.json rootfs/TEST-usr.erofs rootfs/TEST-usr.verity rootfs/TEST-rootfs-build.json \
  uki/TEST-staging.efi uki/TEST-staging.signed.json keys/TEST-secure-boot.crt rootfs/TEST-rootfs.tar | sha256sum -c
```

In the checkout:
`git rev-parse HEAD` equals the recorded commit, and `git status --porcelain --untracked-files=all` prints
nothing.
*Expected:* the manifest's recorded digest; exactly seven lines, each `OK`; the checkout at the recorded commit, clean.
*Duration:* 5 min. *STOP:* any mismatch, error or missing line —
do not install from an unverified set, and do not install from a checkout that is not the recorded commit.

**2.3a Confirm this is the staging host (manual stop).** `install-host.sh` now refuses this set without
`--staging` (see "Not a production artifact" above), but the flag says which set is installed, not which host
gets it: section 2.4's `--staging` is the staging run's word on the set, and the one guard that this machine is
the staging host, before the disk is written, is the operator's own check. At the console, read the
server's serial number (`cat /sys/class/dmi/id/product_serial`, as root) and the target disk's serial and size
(`lsblk -d -o NAME,SERIAL,SIZE,MODEL`), and compare both with the staging host and disk the owner named at 1.7 (the server serial was already
confirmed at 2.0; this second check is at the console, on the live ISO, just before the disk is written). A second person, or an agent reading the console output the operator pastes,
confirms the two pairs match before 2.4 starts, and the run record says who confirmed.

Only then the disk erasure 2.1 left out (README section 1, step 3). Save the whole `lsblk` listing in the run record; the
second reader confirms, for **each** disk to be erased, that its serial and size are ones named at 1.7. Erase only those,
by the owner's own method (the README names none), then run `lsblk` again and confirm the target's serial and size once
more. If the method leaves the live ISO, do 2.2, 2.3 and this check again before 2.4.
*Expected:* both serials equal the recorded ones, and so does each erased disk's, confirmed by a second reader before
the erasure. *Duration:* 5 min, plus the erasure. *STOP:* any
difference, a serial that reads empty, a disk to erase that 1.7 does not name, or no second reader — erase nothing and do
not run the installer; this may not be the staging host.

**2.4 Install the image (owner-typed passphrase).** From the root of the checkout (the installer makes the
firmware entry through the checkout's own `bootnext.py`, `install-host.sh:102`, `540`), the set's paths beside
it:

```sh
cd <the checkout at the recorded commit>
sudo deploy/baremetal/image/install-host.sh --disk /dev/sdX \
    --usr <set>/rootfs/TEST-usr.erofs --usr-verity <set>/rootfs/TEST-usr.verity \
    --rootfs-record <set>/rootfs/TEST-rootfs-build.json \
    --uki <set>/uki/TEST-staging.efi --uki-record <set>/uki/TEST-staging.signed.json \
    --manifest <set>/TEST-manifest.json --out <set>/install --wipe --staging
```

(the usage, `install-host.sh:5-7`; `/dev/sdX` the target by the recorded serial). `--manifest` gives the set's
marker — the file section 1.4 wrote and section 2.3 verified — and `--staging` is this run's word that the set
is the TEST set: without it the marker refuses the set before anything is read (section 0). The script checks
the marker first, then the inputs against their records — the UKI's digest against its signed record, the
images against `TEST-rootfs-build.json`, every verity block, and the UKI's `usrhash=` against the root hash
(`install-host.sh:260`, `264-327`) — then holds the five inputs to the marker's digests
(`install-host.sh:408-410`) — and only then asks, at the console: the disk serial (twice, because `--wipe`), and
the **installer passphrase for the /var volume, typed twice by the owner, at least 12 characters**
(`install-host.sh:464-469`). It is the slot the recovery key later replaces (README section 3, "The recovery
key"). The owner alone types it; no one else sees or records it.
*Expected:* `marker: the set says a TEST (test_only True), as its manifest says`, then
`binding: the set's five install inputs are the files its marker's digests name`, then
`inputs: /usr usrhash=… (…); commit …`, then `installed on /dev/sdX (SERIAL): usr-a usrhash=…, /var
LUKS … on …. Record: <set>/install/install-SERIAL.json` (the script's final lines). *Duration:* 5-10 min.
*STOP:* any refusal line — in particular `the UKI opens the /usr with root hash …, not this one`
(`install-host.sh:327`), which cannot happen after section 1.4 and means the set and the manifest disagree.
*Carry the record off before the first boot:* `install-<SERIAL>.json` lives at `<set>/install/`, on the live
system (the `--out` you gave): copy it over the transfer path, or record its SHA-256 — the live system is gone
after the reboot.

**2.5 Stage the per-host files onto /var, before the first boot (on the live ISO).** The installer leaves /var
an empty LUKS2 volume (`install-host.sh`, header step 5), and the booted host has no console login (section
2.6) and no sshd until its files are on /var (`image/staging/regalia-staging-sshd.service`). So the per-host
files of section 1.6 are written onto the fresh volume now, from the live ISO. **[NOT ON MAIN: no
`stage-perhost` script exists; these are standard `cryptsetup`/`mount`/`install` runs on the live ISO]:**

```sh
cryptsetup open /dev/sdX6 regalia-var        # the regalia-root partition (lsblk: the last one); the owner types the passphrase
mount /dev/mapper/regalia-var /mnt           # ext4, label regalia-var (install-host.sh, header step 5)
```

then the two groups the staged files name, by the image's numbers (the live ISO has no `regalia-kms` or
`regalia-audit-ship` group: take the image's, from the set's rootfs — its `/etc/group`, allocated at build,
`etc-inventory.txt`):

```sh
KMS_GID="$(tar -xOf <set>/rootfs/TEST-rootfs.tar ./etc/group | awk -F: '$1=="regalia-kms"{print $3}')"
SHIP_GID="$(tar -xOf <set>/rootfs/TEST-rootfs.tar ./etc/group | awk -F: '$1=="regalia-audit-ship"{print $3}')"
```

immediately before installing the host key pair, check the pair about to be installed against the operator's
staging host-key file (`<per-host>/staging-hostkeys.txt`, the carried copy of `~/staging-build/staging-hostkeys.txt`
brought alongside the per-host files; it is not copied onto `/var`): it derives the public key from the private
key with `ssh-keygen -y -P "" -f`, verifies the adjacent `.pub` matches it, and refuses unless the file is valid
and lists `<node>` with that exact key and no other node with it; if it refuses, STOP and do not install the pair
onto `/var`. Without removable media, run `check` on `<per-host>/ssh_host_ed25519_key`:

```sh
python3 -Es deploy/baremetal/staging_hostkeys.py check <per-host>/staging-hostkeys.txt <node> <per-host>/ssh_host_ed25519_key
```

If `<per-host>/ssh_host_ed25519_key` came from removable media (`ssh-keygen -y` refuses group/other-readable
keys), create a fresh directory in the operator's home on the live ISO. Before copying either file,
verify that the directory is real, is owned by the operator and has mode `0700`. If any command fails,
including if the directory already exists, STOP and do not install the pair. After `check` succeeds,
install that same copied pair from `$key_dir` under `/mnt/lib/` below instead of the pair on the media.

```sh
key_dir="$HOME/staging-key-copy" && \
mkdir -m 0700 "$key_dir" && \
[ -d "$key_dir" ] && [ ! -L "$key_dir" ] && \
[ "$(stat -c '%u:%a' -- "$key_dir")" = "$(id -u):700" ] && \
install -m 0600 <per-host>/ssh_host_ed25519_key "$key_dir/ssh_host_ed25519_key" && \
install -m 0644 <per-host>/ssh_host_ed25519_key.pub "$key_dir/ssh_host_ed25519_key.pub" && \
python3 -Es deploy/baremetal/staging_hostkeys.py check <per-host>/staging-hostkeys.txt <node> "$key_dir/ssh_host_ed25519_key"
```

If any step after `mkdir` fails, including a refusal by `check`, remove only the directory you just
created with `rm -rf -- "$HOME/staging-key-copy"` before retrying. Never install a pair from a failed attempt.

For removable media, install the host key pair below from `$HOME/staging-key-copy/ssh_host_ed25519_key` and
`$HOME/staging-key-copy/ssh_host_ed25519_key.pub`; once the listing below shows both on `/var`, remove the copy
with `rm -rf -- "$HOME/staging-key-copy"`.

After `check` succeeds, write the files of section 1.6 under `/mnt/lib/` at their /var names:
`regalia-staging/authorized_keys` (0600), `regalia-staging/ssh/ssh_host_ed25519_key{,.pub}` (0600/0644, root's,
the modes `image/staging/sshd-hostkey-check.sh` refuses without), `regalia-staging/sshd_config.d/10-staging.conf`
(0600), `regalia-staging/network/10-regalia-staging.network` (0644), `regalia-etc/regalia-kms/config.json`
(0640 root:$KMS_GID, as the e2e installs it root:regalia-kms, `kms-hardened-serve.sh:157-158`), the KMS's own
files the config names, each at the /var twin of the /etc name the config points to (the e2e installs the
same set at the same modes, `kms-hardened-serve.sh:157-158`): `regalia-etc/regalia-kms/manifest.json` (the
registry of `registry_path`), `rbac.json`, `policy.json`, `server.pem` and `server.key` (the TLS server
certificate and key) and `ca.pem` (the client CA) (each 0640 root:$KMS_GID); and — only if a bench token and
its sealed TEST PIN are staged (section 2.9), beside the four hardware fields the config carries for it —
`regalia-etc/regalia-kms/secure-channel.json` (0640 root:$KMS_GID). The rest is staged with or without a
bench token: `regalia-etc/regalia-kms/opensc.conf` (0644, always carried, section 1.6),
`regalia-etc/nftables.d/regalia-kms.nft` (0644, the section-1.6 render), `regalia-etc/regalia/audit-ship.env`
(0640 root:$SHIP_GID), `regalia-etc/regalia/audit-ship/client.crt` and `client.key` (0640 root:$SHIP_GID,
`etc-inventory.txt`), `regalia-etc/regalia/audit-ship/collector-ca.pem` and `collector-receipt.pub`
(0644 root:$SHIP_GID). Then, before the umount, list each file's path, owner:group and octal mode:

```sh
echo "regalia-kms=$KMS_GID regalia-audit-ship=$SHIP_GID"
find /mnt/lib -type f -printf '%p %U:%G %m\n' | sort   # numbers: the live ISO's own group names are not the image's
```

and compare every line with the list above: owner 0, the group 0 unless the list names root:$KMS_GID or
root:$SHIP_GID, and the mode the list gives (the find prints 0640 as `640`). Where the list's values come from: the
KMS files, `kms-hardened-serve.sh:157-158`; `opensc.conf`, README:445; the ruleset, README:497; `client.crt` and
`client.key`, `etc-inventory.txt`; the SSH host key pair, `image/staging/sshd-hostkey-check.sh`; the others are this
sheet's own choice. Correct a wrong owner or mode here (`chown`, `chmod`) and list again; then
`umount /mnt && cryptsetup close regalia-var`.
*Expected:* exactly the staged files, each with the owner, group and mode above.
*Duration:* 15 min. *STOP:* if the directory check fails, either copy fails, or `staging_hostkeys.py check`
refuses the host-key file or the key pair, do not install the pair onto `/var`. If a file is missing or
extra, or an owner, group or mode still differs, do not boot the host. If the LUKS volume will not open
with the passphrase (wrong disk or wrong volume), stop and do not retry passphrases at the console.

**2.6 First boot; the console on tty1.** Before the first boot, append the TEST certificate to db in RBSU, from
the file on iLO virtual media (README "Our certificate in db"; the README's order, README:69: **install, then
db, then reboot** — a db change moves PCR 7, which the TEST seals would bind to; the certificate's digest is the
`host.secure_boot_cert_sha256` section 2.1 recorded). Then boot the installed disk: the installer made the
firmware entry "regalia TEST-staging", first in BootOrder, through `bootnext.py` (`install-host.sh:540-542`); select
it in the firmware boot menu if the host does not take it by itself. The initrd cannot yet unlock the disk unattended
(no enrolment, no peer), so **the console asks for the LUKS passphrase and the owner types it** (the manual
path, README section 3 "the initrd": "with no credential on the ESP the client gives nothing, the console
asks"). Then systemd boots; the image enables a getty on the operator's console
(`deploy/baremetal/image/units-enabled.txt:34`, `getty@tty1.service`).
*What the console can and cannot do:* the getty is the console the image enables, but **no account can
authenticate at it** — the image's `/etc/shadow` has no password set: every account is locked or nologin
(`etc-inventory.txt`). **[NOT ON MAIN: there is no console-login credential path in the image];** tty1 is
therefore a read-only console (boot messages, prompts, systemd status lines), and the interactive shell of the
staging host is the staging-only sshd of section 2.7.
*Expected:* the db enrol names the certificate; the passphrase prompt, then the boot; on tty1 a login prompt
with no usable account.
*Duration:* 5-15 min (first boot runs the factory /etc copy, sysusers, AppArmor, the preset pass).
*STOP:* the console asks for the **recovery key** (the disk's header is not the one the installer
wrote: that one has a single passphrase slot and no recovery token, `install-host.sh:511-512`, so its prompt asks for the
passphrase; the unlock client is no cause, it is skipped by design on this unenrolled host — record the prompt and the
console lines before it); a kernel
panic (the image's `systemd.verity_usr_options=panic-on-corruption` — `uki.py` adds it; a corrupted /usr);
no getty and no ssh after the boot.

**2.7 Staging sshd access; first-boot unit state.** From the staging management net, with the operator's key:
`ssh root@<staging address>` — the host key's fingerprint must be the one pinned from the off-box pair
(section 1.6), never trusted on first use. The unit is refused unless the signed kernel command line carries
`regalia.staging=1` (the build's, `build-staging-artifacts.sh` step 5) and
`/var/lib/regalia-staging/authorized_keys` exists (section 2.5); a refused host key or drop-in fails it
deterministically, five starts in two minutes (`image/staging/regalia-staging-sshd.service`). Then, on the
host (the login is root; the image has no sudo, `packages.txt`, so none of these commands carries any):

```sh
systemctl is-active nftables systemd-networkd regalia-staging-sshd apparmor systemd-journald
systemctl list-units --state=failed --no-pager
```

*Expected:* nftables **active** (its ruleset was staged, so its `ConditionPathExists` gate passes,
`units/nftables.service.d/regalia.conf`), systemd-networkd active (the .network file staged), the sshd active,
apparmor active (it loaded the profiles from the factory /etc, enforce mode, README "AppArmor"), journald
active with the staging variant's `Storage=persistent` (`image/staging/journald.conf`). `regalia-kms` here is
active only if the section-1.6 TEST config satisfied the daemon; if it failed, its journal names the assert —
that is expected until section 2.8. *Duration:* 5 min.
*STOP:* nftables not active (`journalctl -u nftables --no-pager` names the ruleset's fault); the sshd unit
failed (`journalctl -u regalia-staging-sshd --no-pager` names the refused key or drop-in — fix the staged
file, reboot — the restarted host comes back to section 2.7a first — do not weaken the check).

**2.7a The TPM lockout policy, set and verified, before any further reboot (owner).** Do this as soon as the staging
sshd gives a shell, before anything reboots the host and before a PIN is sealed on it. Why now: when a protected key
was used since the last start and the TPM gets no clean shutdown, the next start counts one failed try
(`tpm-lockout.sh:10-11`); at the limit the TPM releases no PIN (README section 4, step 0). Every boot of this host
needs the passphrase typed (2.6, section 4), but that does not protect the counter: a power cut needs nobody at the
console. A lockout does not close the disk, which opens by the passphrase; it withholds what the TPM protects, the
sealed PIN. The one reboot that can come before this step is 2.7's failed sshd, where there is no shell to run it in.

The TPM was cleared at 2.1. The limits a DL360's TPM holds after that clear are **not measured**, and this sheet
claims no number: the first --status below records them, before --set changes them. The step runs on the booted host
because the image carries the script, under `/usr/lib/regalia-kms/deploy` (`build-rootfs.sh:324`), and the tpm2 tools
it requires (`image/packages.txt:44-45`). On the host (the login is root, 2.7):

```sh
cd /usr/lib/regalia-kms                          # the image's own copy of the repository
before=$(deploy/baremetal/tpm-lockout.sh --status)   # BEFORE: exit 1 is expected here; the output is kept for the check
printf '%s\n' "$before"
case "$before" in                                 # --set runs only on the NO line below; anything else stops
  *"lockout authorization set   : NO"*)
    deploy/baremetal/tpm-lockout.sh --set
    deploy/baremetal/tpm-lockout.sh --status; echo "exit $?"     # AFTER: must be exit 0
    ;;
  *)
    echo "STOP: the first --status does not say 'lockout authorization set   : NO'; --set was not run. Do not run --set or --clear with the value of 1.8; record the block and bring it to the maintainers."
    ;;
esac
```

The first --status must say `lockout authorization set   : NO`, and the block runs --set only when it does: on anything
else it prints STOP and nothing reaches the TPM. If it says `yes` and this step has
not set one yet, 2.1's clear did not take, or somebody set one since: STOP. Do NOT run --set or --clear with the value
of 1.8: nothing says it is the one this TPM holds, and a wrong attempt costs the recovery time. Record the block, and
bring it to the maintainers. Once this block has ended on the AFTER --status with exit 0, do not paste it again: a
second run finds `yes` and stops by design; to look again, run `deploy/baremetal/tpm-lockout.sh --status` alone, which
only reads the TPM. With none set, --set asks for a NEW one: the owner types the TEST lockout authorization of
section 1.8, hidden, twice — the two entries are compared before anything reaches the TPM.
It is typed from the escrow and never stored on the host (`tpm-lockout.sh:25`; README section 4, step 0). It never
reaches argv or the environment of any command (`tpm-lockout.sh:26`), and is never typed into the run record
(section 4). Once the TPM has the policy and an authorization, --set changes nothing and asks for nothing
(`tpm-lockout.sh:28`). If the settings drift later, --set gets ONE attempt at the existing authorization, and a
wrong one blocks the lockout hierarchy for its recovery time, a day under this policy: the value is read from the
escrow, never guessed (`tpm-lockout.sh:29-30`).
*Expected:* --set, then the second --status, each print the block with these lines, and `exit 0`:

```
  failed tries before lockout : 32   (policy 32)
  seconds for a try to heal   : 600   (policy 600)
  lockout-hierarchy recovery  : 86400 s   (policy 86400)
  lockout authorization set   : yes
  in lockout                  : no
```

Record the `failed tries counted now` line of both blocks. A count that is not 0 is recorded and is not a STOP by
itself: it can come from an unclean end of 2.6's boot, or from before this run (this is a used server).
*Duration:* 5 min; a wrong attempt at an existing authorization costs the recovery time, a day under this policy.
*STOP:* by what the script says. In every case the value comes from the escrow, never a guess:

- **The script refused the entry; the TPM heard nothing.** `the two entries differ; nothing was changed`
  (`tpm-lockout.sh:124`) or `the lockout authorization must be 16-32 printable characters with no space; nothing was
  changed` (`tpm-lockout.sh:127`). When an authorization is already set, --set and --clear say instead `the two entries
  differ; nothing was tried on the TPM` (`tpm-lockout.sh:98`), `no authorization given; nothing was tried on the TPM`
  (`tpm-lockout.sh:100`), or `that value has a space, a tab or a character that is not printable ASCII` …
  `Nothing was tried on the TPM` (`tpm-lockout.sh:104`). A retry is safe after any of these: no attempt was used. Fix the
  entry and run the same command again.
- **The TPM refused an EXISTING authorization.** `the TPM refused: a wrong lockout authorization (the lockout
  hierarchy is now blocked for its recovery time), or it was already blocked. Nothing was changed`
  (`tpm-lockout.sh:117`). STOP: no second try, with --set or --clear, until the recovery time has passed.
  That time is the one the prompt named (`tpm-lockout.sh:92`), 86400 s under this policy; until then even the right value is refused. Record the time of the
  refusal, and check the escrow copy before the next attempt. If the copy is in doubt, or that attempt is refused too,
  make no other: bring it to the maintainers.
- **The settings were accepted, but the authorization is still EMPTY.** `the settings are in place but the TPM refused
  the new lockout authorization: it is still EMPTY. Run --set again` (`tpm-lockout.sh:131`). Something was changed
  here. Run --set again before anything else, and never leave the host so: with an empty authorization anyone on the
  host can change the policy. If the TPM refuses again, with this message or the next one, STOP, and bring the output
  to the maintainers.
- **The TPM refused the settings with no authorization set.** `the TPM refused the settings with an empty lockout
  authorization; nothing was changed` (`tpm-lockout.sh:129`). The typed value is not the cause. STOP: record --status
  and bring it to the maintainers. The host has no authorization, and no policy either unless an earlier --set stopped
  at the case above; the --status shows which.
- **In lockout** (`in lockout : YES`, in either --status). No protected key is released. What to do goes by the
  `lockout authorization set` line of the same block:
  - `yes`, and this step set it: run `deploy/baremetal/tpm-lockout.sh --clear`, with the escrowed authorization
    (`tpm-lockout.sh:7`). It gets ONE attempt: if the TPM refuses it (`tpm-lockout.sh:143`), the rule above holds, no
    second try until the recovery time has passed. If it is accepted, run --status again; still `YES`: STOP, and bring
    the output to the maintainers.
  - `yes`, and this step did not set it: STOP, no --clear and no --set; bring it to the maintainers.
  - `NO`: the script refuses --clear while the authorization is empty (`tpm-lockout.sh:139`). Run --set first, then
    --status, and --clear only if that still says `YES`. If the TPM refuses the --set, its message is one of the two
    cases above, and what they say holds: there is no other way out here than the maintainers.
- **Anything else:** a non-zero exit from the second --status, any of the three values not 32 / 600 / 86400, the
  authorization not set, or another `FAIL` line. STOP: no further --set or --clear; bring the --status block and the
  message to the maintainers. Do not reboot the host and do not go on to 2.8.

**2.8 The TEST config and the firewall, then the KMS.** If section 2.5 did not already stage
`/var/lib/regalia-etc/regalia-kms/config.json`, the KMS's own files the config names (the registry, the RBAC
and the policy, the TLS server certificate and key, the client CA, and the secure-channel evidence when a
bench token is staged), `opensc.conf` and
`/var/lib/regalia-etc/nftables.d/regalia-kms.nft`, write them now, at their /var names (the /etc names are
links the image makes at every boot, `etc-inventory.txt`: write the /var name, never the /etc name — an mv
onto the link would replace it with a file the next boot does not have, README "Host firewall"). If the
ruleset is being rendered on the host rather than carried from section 1.6, do it the way the README does it
(README:491-500): render the production base with `firewall.py` to a temporary name in
`/var/lib/regalia-etc/nftables.d`, add the section-1.6 staging sshd line (the production render admits no SSH,
`firewall.py:9-15`), `nft -c -f` it, and only then `nft -f` it and move it over `regalia-kms.nft` — a failed
render leaves the previous working ruleset in
place. Then start what the boot skipped or the host now has files for:

```sh
systemctl start nftables.service regalia-kms.service
```

(README:534, "Loaded now, without a reboot").
*Expected:* both active; `systemctl show regalia-kms -p ExecStart --value` names
`-config /etc/regalia-kms/config.json` (`deploy/systemd/regalia-kms.service:15`); the daemon's live endpoint
answers from the staging net — from the owner's machine on the staging management net, not the host (the image
carries no curl, `image/packages.txt`), `curl --cacert <the TEST client CA, section 1.6>
https://<the TEST config's listen_address>/v1/health/live` answers 200 over the TEST firewall's admitted net,
the site.json's `client_cidrs` (section 1.6; no answer at all: check that list first)
(no token, no client certificate: `internal/auth/auth.go:148`) — not the ready endpoint: without a bench
token the daemon's token probe stays nil, so `/v1/health/ready` answers 503 by design
(`cmd/regalia-kms/main.go:345-351`, `internal/server/health.go:247-253`).
*Duration:* 10 min. *STOP:* `regalia-kms` fails to start — `journalctl -u regalia-kms --no-pager -n 40` names
the cause: the ruleset assert (`units/regalia-kms.service.d/firewall.conf`, `AssertPathExists=` and the
`ExecStartPre` that lists the table), the apparmor assert (`units/regalia-kms.service.d/apparmor.conf`), or
the configuration itself. Fix the staged file; do not weaken the unit. One named exception to stopping:
AppArmor denials. They are kernel messages, not lines under the unit — the unit's journal shows the
daemon's resulting errors, not the denials — so on any start failure run
`journalctl -k -g 'apparmor=.*profile="regalia-kms"'`, and ANY denial of the profile — not only denials on
the host's config paths (the bead regalia-kms-srke case, section 1.1; the denials this profile itself
expects are its [library] rules, `deploy/baremetal/apparmor/usr.sbin.regalia-kms:41-43`) — goes to the
complain-mode exercise of section 2.9 for diagnosis (complain logs denials and refuses nothing, so the
daemon comes up and its event list is the diagnosis): do not stop the day there — record the denial lines
in the private run record, and fix the profile in the repository afterwards the way 2.9 says.

**2.9 The complain-mode exercise, then restore enforcement.** The image loads the daemon's profile in
**enforce** mode at every boot (`apparmor.service`, README "AppArmor"); a live reload covers the complain
exercise — no separate complain image or second usrhash is needed (the profile's own header carries this
sequence, `deploy/baremetal/apparmor/usr.sbin.regalia-kms`; the same sequence, README:308-315). The profile file the host loads is the factory copy's, in `/etc/apparmor.d` (the profile itself,
`deploy/baremetal/apparmor/usr.sbin.regalia-kms`, whose header carries this sequence):

First record the mode the boot loaded, before anything changes it, and save the line in the private run record
(the journal's profile-load lines do not name the mode; section 3.5 cites this line):

```sh
grep '^regalia-kms (' /sys/kernel/security/apparmor/profiles     # expected: regalia-kms (enforce)
apparmor_parser -r -C /etc/apparmor.d/usr.sbin.regalia-kms   # complain: logs, refuses nothing
systemctl restart regalia-kms
```

Exercise the daemon while it is in complain: the restart above, which opens the bench token if one and its sealed TEST PIN
are staged (the PIN path is `deploy/seal-hsm-pin.sh`, PIN-CUSTODY.md:69,215), and the live endpoint, `/v1/health/live`. Send no
sign or other operation (section 1.6): with no collector it would be refused before the token is used, and its audit
event would block section 5.1. Then collect the events:

```sh
journalctl -k -g 'apparmor=.*profile="regalia-kms"'
```

Every line is a refused-but-logged violation; correct the profile for every legitimate allowed line in the
repository — not on the host: the profile the host loads is the factory copy at `/etc/apparmor.d/`, on the
tmpfs `/`, refreshed from `/usr/share/factory/etc` at every boot (`build-rootfs.sh:543-546`,
`units/regalia-etc-factory.service`), so a host edit does not survive a reboot. **Only then restore
enforcement**, the
same file without `-C` (the header's sequence, and README:313):

```sh
apparmor_parser -r /etc/apparmor.d/usr.sbin.regalia-kms
systemctl restart regalia-kms
```

and confirm the mode: `grep '^regalia-kms (' /sys/kernel/security/apparmor/profiles` prints
`regalia-kms (enforce)` — the profile's NAME, not the file name: it carries a name and no attachment path
(`deploy/baremetal/apparmor/usr.sbin.regalia-kms:49`; the e2e's own check, `e2e/lib/boot-guest/e2e-report:284`;
this section's journal pattern already greps the name) (the image holds the `apparmor` package, not
`apparmor-utils`, so there is no `aa-status`); the measured control is `kms_apparmor_enforced`, enforce mode
only (README:315, `os_probe.py`).
When section 2.8 sent the daemon here over profile denials, the daemon failing again after this restore is
the expected, recorded result: the host reloads the same, uncorrected profile file, in enforce, and denies
the same accesses again. That is not a fault of this run — leave the profile in enforce, record the
denials in the private run record, and go on to section 3; the fix for the profile goes to the
repository afterwards, as this section says.
*Expected:* no new DENY lines after the restore (unless the section-2.8 diversion sent a daemon this
profile still denies), the daemon active (ditto), the profile `(enforce)`.
*Duration:* 10-15 min. *STOP:* the daemon does not come back after either restart (`systemctl status
regalia-kms` plus its journal) — except the section-2.8 diversion: a daemon the profile denied in 2.8
fails again under the restored enforce as the expected, recorded result (leave the profile in enforce,
record the denials, and go on to section 3, above). Any other such failure stops the run:
restore enforce first if the host must stay up, then record; never leave the host in complain and walk
away.

## 3. Acceptance evidence to collect

Collect 3.1-3.7 on the **installed host, still running from section 2.9**, over the staging sshd (tty1 has no usable
login, section 2.6), not on the live ISO: there, the mounts, units, drivers and PCRs would be the live system's.
Save each command's terminal output in the private run record as you go, with every host-specific value: the
journal does not hold it. Only then comes 3.8, which powers the host off.

**3.1 Verity active, with the built root hash.**

```sh
findmnt -no SOURCE /
findmnt -no SOURCE /usr
findmnt -no SOURCE /var
journalctl -b -g 'verity' --no-pager
```

*[findmnt is a standard tool.]* Expected, one line each: `/` from `tmpfs`, `/usr` from `/dev/mapper/usr` (the
verity mapping the QEMU boots hold to, `tests/test_baremetal_unlock_boot.py:5320-5321`), `/var` from
`/dev/mapper/root`; the journald/veritysetup lines name the root hash, and it equals the set's usrhash
(section 1.5).
*Duration:* 2 min. *STOP:* `/usr` is not a dm-verity mapping, or the hash differs from the manifest — the
host is not running the built /usr.

**3.2 Unit state.** `systemctl list-units --state=failed --no-pager`: a good host's list holds no
`regalia-audit-ship@` instance. The staged `audit-ship.env` (section 2.5) started the eleven instances at
boot, but the unit restarts on failure (`regalia-audit-ship@.service:47-49`: `Restart=on-failure`,
`RestartSec=30s`, `RestartPreventExitStatus=3` — the 3 is a tampered trail, and no start limit is reached
at a 30-second cadence), so none sits failed. What a good host shows: the nine fixed-path shippers
(enrol, time, esp-advances, reanchor, recount, update, recovery-key, recovery-reconcile, survivor) are
**active** — each passed the `ExecStartPre` check against the staged TEST files, and the missing collector
is retried inside the process, every 30 seconds (`cmd/regalia-audit-ship/main.go`, the loop; its journal
lines say so) — and sync and admission are **activating (auto-restart)**: their `ExecStart`'s
`trails.py exec-ship` exits 2 where the trail paths come from, the missing `/etc/regalia/node.json` of an
unenrolled host (`trails.py:127-133`, `806-810`), and exit 2 is not the 3 the unit does not restart from.
Record each instance's state and its journal, not a STOP; any other failed unit is recorded with its
journal. Then `systemctl is-active` for every
`[enabled]` unit of `units-enabled.txt` (the file governs; today: regalia-mount-noexec, apparmor,
systemd-pstore, regalia-kms, chrony, prometheus-node-exporter, remote-fs.target, pcscd.socket, getty@tty1) and
for each
`[per-host]` unit whose /var file was staged. Two of the `[enabled]` units are normally INACTIVE on this host,
and that is the expected answer, not a fault: chrony waits for `/etc/chrony/regalia.conf`
(`units/chrony.service.d/regalia.conf:22`) and prometheus-node-exporter for
`/var/lib/regalia-etc/default/prometheus-node-exporter`
(`units/prometheus-node-exporter.service.d/regalia.conf:15`), and this run stages neither. The per-host units
start at every boot once their file is there, and are skipped before (`units-enabled.txt` [per-host]).
*Duration:* 5 min. *STOP:* `regalia-kms` not active after section 2.8 — the KMS is not the evidence of this
run — except the section-2.8 diversion: a daemon that 2.8 sent to 2.9 over profile denials, left in
enforce by 2.9's restore with the denials recorded, is not active here as the expected, recorded result:
record it, and section 3's acceptance as not met until a corrected image, and collect the rest of the
evidence.

**3.3 The audit prune instances, once each.** The image enables one prune instance per audit trail, gated on
the audit-ship file (`units-enabled.txt` [per-host]; the instances' directories,
`deploy/baremetal/units/regalia-audit-prune@{admission,enrol,esp-advances,reanchor,recount,recovery-key,recovery-reconcile,survivor,sync,time,update}.service.d`
— eleven of them). Run each instance once, by its full unit name, and record the result of each:

```sh
for n in admission enrol esp-advances reanchor recount recovery-key recovery-reconcile survivor sync time update; do
  systemctl start "regalia-audit-prune@$n.service"
  systemctl status "regalia-audit-prune@$n.service" --no-pager
  journalctl -u "regalia-audit-prune@$n.service" --no-pager -n 50
done
```

(the unit is a oneshot, `units/regalia-audit-prune@.service`; it reads the staged `audit-ship.env`, its
`EnvironmentFile=`, and the TEST audit-ship files, section 1.6 — without them the instance fails, which is
recorded as such, not papered over).
*Expected, on this unenrolled host with no collector: every instance is refused, exit 2, and each refusal is
the expected result, recorded for its instance:*
- the nine trails with a fixed path (enrol, time, esp-advances, reanchor, recount, update, recovery-key,
  recovery-reconcile, survivor; `trails.py`'s registry): prune opens the shipper's head file
  `/var/lib/regalia-audit-ship/<trail>.head.json` (`trails.py:697`, the unit's `ExecStart`), which only a
  collector's shipper writes — no collector has run here, so each of the nine is refused on the missing head
  file;
- **sync and admission**: refused before that — their trail paths come from `/etc/regalia/node.json`
  (`trails.py:127-133`), which an unenrolled host does not have. They cannot pass on this host while it is
  unenrolled and collector-less, whatever the image holds; their refusal here is not evidence of the audit
  fix (bead regalia-kms-facm), and no result of this run shows it passing.
*Duration:* 5 min.
*STOP:* an unexpected result — an instance that **exits 0**, or that fails for a reason other than the two
refusals above (a missing `audit-ship.env` or TEST file, a missing unit, a crash): that is the staged files or
the image wrong, not the collector's absence.

**3.4 Per-host /etc.** For every `[per-host]` row of `etc-inventory.txt`, the /etc name is a link to its /var
name and the file it names is the one staged:

```sh
readlink /etc/regalia-kms /etc/nftables.d/regalia-kms.nft /etc/regalia   # /etc/regalia is a DIRECTORY link: readlink it itself (readlink of the file under it prints nothing)
find /var/lib/regalia-etc -type f -exec sha256sum {} + | sort
ls -la /etc/systemd/system
```

Save the output of all three in the private run record before 3.8 powers the host off (the digests are this host's,
and none of it reaches the journal). Expected: every readlink points into
`/var/lib/regalia-etc/` (the directory link names `/var/lib/regalia-etc/regalia`), and `/etc/systemd/system`
is empty — nothing an operator enables under /etc survives
a boot, so none may be there (`units-enabled.txt` header). *Duration:* 5 min. *STOP:* a per-host file present
only under /etc (it will be gone at the next boot), or a staged file missing from /var.

**3.5 AppArmor.** The mode at boot (enforce, as `apparmor.service` loads it: the line recorded at the start of section 2.9, before the complain reload; the journal's load lines do not name the mode), the
complain exercise's event list (section 2.9), and the final mode after the restore
(`grep '^regalia-kms (' /sys/kernel/security/apparmor/profiles`: `regalia-kms (enforce)` — the profile's name;
`usr.sbin.regalia-kms` is the file, the name and no attachment path, `deploy/baremetal/apparmor/usr.sbin.regalia-kms:49`).
The measured control for commissioning is `kms_apparmor_enforced`, enforce only (README "AppArmor").
*Duration:* 3 min. *STOP:* the final mode is complain (section 2.9's restore did not happen).

**3.6 Storage and NIC drivers, after switch-root.** The /usr image carries **no kernel module tree**
(`build-rootfs.sh`, header limitations: "NO KERNEL OR MODULE TREE IN /usr"); everything the booted host runs
was loaded by the UKI's initrd, whose module payload is pinned in
`deploy/baremetal/initrd/initrd-inventory.txt` — for this hardware among them `hpsa.ko.xz`, `tg3.ko.xz`,
`bnx2x.ko.xz`, `ixgbe.ko.xz`, the `ahci`/`libahci` and `mpt3sas` storage modules (`initrd-inventory.txt:1178`).
On the booted host (the image has no pciutils, and its module list is the kernel's `/proc`, not a tool):

```sh
for d in /sys/bus/pci/devices/*; do
  drv="$(readlink "$d/driver")" || drv=none; mod="$(readlink "$d/driver/module")" || mod=none
  printf '%s class=%s vendor=%s device=%s driver=%s module=%s\n' "${d##*/}" "$(cat "$d/class")" "$(cat "$d/vendor")" "$(cat "$d/device")" "${drv##*/}" "${mod##*/}"
done
cat /proc/modules | awk '{print $1}' | grep -E 'hpsa|tg3|bnx2x|ixgbe|ahci|libahci|mpt'
lsblk
ip -br link
```

*[the /sys and /proc reads are the kernel's; `ip` is in the image (`packages.txt`: iproute2).]* Expected: each
PCI device whose class is a NIC (`0x020000`) or storage (`0x0104…`, `0x0108…`) names its own bound driver
(`driver=` is not `none`: a module in `/proc/modules` may be there for another device), and its `module=` is a
`<module>.ko.xz` of `initrd-inventory.txt` (compare in the checkout, not on the host); `lsblk` shows the installed layout (esp, the usr slots,
regalia-root) and the staging NIC is up with its static address (networkd, section 2.5). Record **any gap** —
a device with `driver=none`, or a module the inventory does not hold — as an open item to resolve **before
hardware acceptance** (this run records the gap; it does not fix it). *Duration:* 5 min.
*STOP:* no storage driver loaded after switch-root (it cannot be — the initrd loaded it to reach /var — but
if so, record exactly what `/proc/modules` and the inventory each say).

**3.7 PCRs.** `tpm2_pcrread sha256:11` **[the tpm2 tools, as the repository's own TPM runs use them,
`e2e/uki-build.sh:272-273`]** and compare with the signed record's `pcr11.system` (`TEST-staging.signed.json`; the
QEMU boots hold the running PCR 11 to the build record's value, `e2e/unlock-boot-qemu.sh` boot 1). Record the
values privately. *Duration:* 2 min. *STOP:* PCR 11 differs from the record — the host is not booting the
signed UKI as built.

**3.8 Last: power off, then read the persistent journal offline from the live ISO.** This is the evidence path the production
image does not have: the staging variant keeps the journal on /var (`image/staging/journald.conf`,
`Storage=persistent`; the production image keeps journald's volatile default), so a boot's units are readable
after the next boot, or offline. Only once the output of 2.7-2.9 and 3.1-3.7 is in the private run record, power the
installed host off cleanly from the staging sshd (`systemctl poweroff`), then boot the live ISO again (as in
section 2.2): from here on nothing describes the installed host but its /var. On the live ISO (the volume IS /var: what the host keeps at
`/var/lib/…` and `/var/log/…` is at `/mnt/lib/…` and `/mnt/log/…` under this mount):

```sh
lsblk                                   # the regalia-root partition, as in section 2.5
cryptsetup open /dev/sdX6 regalia-var   # the owner types the passphrase
mount /dev/mapper/regalia-var /mnt
cat /mnt/lib/dbus/machine-id            # the persistent machine ID (etc-inventory.txt [boot]: kept on /var)
journalctl --directory=/mnt/log/journal/$(cat /mnt/lib/dbus/machine-id) --no-pager
```

(`journalctl --directory` is a standard systemd command, **[not a repository script]**.) Confirm, in the
offline read, what the journal holds: the verity lines (3.1); the kernel's AppArmor lines — the profile loads and
reloads (`apparmor="STATUS"`, which do not name the mode) and the complain exercise's events; systemd's lines for
the `regalia-kms` and nftables units; and the prune instances' lines and exit codes (3.3). It does not hold what a
command printed on the terminal (`findmnt`, `systemctl`, 3.4's `readlink`, `sha256sum` and `ls`, 3.5's boot and final modes,
3.6's lists, 3.7's PCR): the evidence for those is the private run record. Then
`umount /mnt && cryptsetup close regalia-var`.
*Expected:* the boots' journals, complete to their power-off. *Duration:* 15-20 min, the shutdown and the live boot included.
*STOP:* the journal directory missing or empty (journald was not persistent: wrong variant, or /var was not
the volume the host booted) — the evidence path failed, which is the point of this section.

## 4. What the owner must bring or do — and what this run cannot prove

**The owner brings, or does by hand (nothing here is automated, and no secret passes through any tool or
record but the private run record):**

- **Physical access:** the console (serial or iLO console), the iLO with virtual-media and power control,
  and RBSU at the keyboard. The BMC (iLO) account the owner uses must allow power and virtual media on the
  staging host; what it cannot do is a console action.
- **The set:** `~/staging-build/staging-artifacts` only (never all of `~/staging-build`), with `TEST-manifest.json` and `TEST-checksums.txt`, `keys/TEST-secure-boot.crt`
  for the db enrol (section 2.6), and the clean checkout at the recorded commit (sections 0, 2.3).
- **Their own credentials, typed by them, at the console or the token prompt, never read by any tool, log or
  record:** the throwaway LUKS installer passphrase (twice at the install, `install-host.sh:464-466`, and at
  every later console unlock, sections 2.6 and 3.8); the operator's SSH private key (the staging sshd); any
  bench token's PIN (section 2.9); the TEST TPM lockout authorization (2.7a, typed from the escrow, never
  recorded). The passphrase is throwaway: it is replaced by the recovery key and wiped
  (README section 3) once the host has a peer path — on single-node staging the replacement is the exit of
  this run, not a step in it.
- **The escrow copy of the TEST TPM lockout authorization**, made, escrowed and read back at section 1.8: without it
  2.7a cannot be done. The value's own file is not brought (1.8).
- **The per-host TEST inputs of section 1.6**, made off-box: the staging SSH host key pair (with the
  fingerprint pinned from it), the operator's staging host-key file (`~/staging-build/staging-hostkeys.txt`,
  travelling alongside the per-host files to the live ISO for section 2.5's check and not installed onto `/var`),
  the operator's `authorized_keys` line, the TEST site.json and the TEST ruleset
  (`regalia-kms.nft`), the TEST config.json with its PKI and policy files (validated by `-check-config`),
  `opensc.conf`, the audit-ship TEST inputs, the networkd file and the sshd drop-in.
- **The build inputs:** the recorded main commit, the pinned snapshot, and the TEST root key (section 1.3).

**What the owner does, at the machine, in order:** naming the staging host before the day (1.7), making and
escrowing the TEST lockout authorization, also before the day (1.8), the host
check with a second reader (2.0), the firmware (2.1), the live-ISO preflight (2.2), the copy and verify (2.3),
the host and disk check with a second reader, then the disk erasure (2.3a), the install (2.4, passphrase typed), the /var staging (2.5), the db enrol and first boot
(2.6, passphrase typed), the staging sshd access and first-boot unit state (2.7), the TPM lockout policy
set and verified before any further reboot (2.7a, the TEST lockout authorization typed from the
escrow, never recorded), the evidence of sections 2.8-2.9 and 3.1-3.7 on the installed host, its
output saved, then the power-off and the offline journal read from the live ISO (3.8, passphrase typed), and the private recording of every
host-specific value (serials, addresses, PCRs, the machine ID, the digests of section 3.4).

**What this run cannot prove without the real machine — and, with it, what stays out of scope:**

- **The firmware's own Secure Boot verification.** The firmware verifies the UKI's signature at boot; the
  run only observes that the boot happened with the TEST certificate in db (README section 2: "This checks
  the signer's identity only; the firmware verifies the signature at boot"). A refusal would be a failed
  boot, not a reading.
- **Unattended unlock.** Single-node staging has no peer: the disk opens by the passphrase typed at the
  console (section 2.6). The TPM-plus-peer unattended path, the peers' refusal of a retired image, and the
  recovery-key ceremony are proven on QEMU with a software TPM (`e2e/unlock-boot-qemu.sh`) and on production
  commissioning (README section 3), not here.
- **Production sshd.** The staging sshd is a staging-only deviation, recorded as such (the variant is
  refused out of the production image by `deploy/baremetal/imagevariant.py`; `image/staging/packages.txt`).
  The production question is decided, not open: q-20 is **ABSENT** (`deploy/baremetal/SSH.md`) — a production
  image holds no sshd and the production firewall admits none; this run's sshd is the staging variant's own,
  on the staging host only.
- **Commissioning evidence.** `host_probe.py --evidence` (README section 5) needs the attested firmware
  evidence and the signed seals of a ceremony; this run exercises the paths it measures (AppArmor enforce,
  the ruleset loaded, the per-host /etc) without signing evidence, and the import-key certification
  (README section 4, `deploy/seal-hsm-pin.sh --init-import-key`, PIN-CUSTODY.md:215) is a separate staging
  item (regalia-kms-dx7.14), optional in this run.
- **Drivers on other hosts.** Section 3.6 proves the modules the initrd carries cover this host's storage
  and NICs after switch-root; a gap found is recorded for resolution before hardware acceptance, and other
  Gen9 hosts' inventories are not established by one host.
- **The hand-run recount.** Per `MEMBERSHIP-RECOVERY.md`, the recount may be run by hand on a DL360:
  run as root it takes the sync's heartbeat-counter lock and gives it back itself, except when the
  give-back fails — it then says the lock could not be given back and prints what to do (`recount.py:80-88`);
  the operator stops the sync, runs it, and — before regalia-sync starts again — checks the owner of
  `/var/lib/regalia-sync/heartbeat-counter.lock` (the sync's state directory, `regalia-sync.service:29`;
  the lock the counter takes, `node.py:765`; the e2e's own unit writes the same path,
  `e2e/node-units-systemd.py:505`) and its nature: a regular file, not a link, with one name
  (`membership.py:368-373`, the check the give-back itself makes); an absent lock is acceptable — the
  sync's own take of it (`membership.py:396`) makes it, owned by the sync. The check is made however the
  recount ended, a killed or abnormally ended run included: the plan takes the lock (`recount.py:191`,
  `heartbeat.py:247`) and gives it back before the phrase is asked for (`recount.py:194`), and the run
  gives it back again at the end, whatever the outcome of the replacement (`recount.py:268`) — a run
  killed in the few reads before its first give-back can still leave a root-owned lock. *STOP* if the
  owner is not the sync's user (`regalia-sync`, `regalia-sync.service:21`) or if the recount says the
  lock could not be given back: do not start regalia-sync, do not reboot (a boot starts it,
  `regalia-sync.service:57`), do not chown the lock by hand — including the chown the recount itself
  prints (`recount.py:85-86`), which `MEMBERSHIP-RECOVERY.md:345-347` tells you to run on exit 4: this
  sheet's ban wins on this run — and bring the `ls -l` of the lock and the recount's output, the printed
  command among it, to the maintainers.
- **Behaviour the run does not exercise:** power-cut and TPM lockout behaviour (README section 4, #57; the
  policy itself is set and verified at 2.7a, and the DL360's own behaviour under real power cuts is the
  PoC the README names), kernel updates on the A/B slots (KERNEL-UPDATE.md), and the audit collector's
  receipts (the prune instances judge against staged TEST inputs, section 3.3).

**Commands this run sheet names that are not on main** (each marked **[NOT ON MAIN]** above): the staging
per-host installer (the /var staging of 2.5 — "stage-perhost" is referenced by the staging units' comments,
absent from main); the TEST firewall ruleset (1.6: the production `firewall.py` render plus the one staging
sshd line — the staging host's own TEST ruleset, `SSH.md`, not the production output); the TEST config.json
writer (1.6: composed from `config/daemon.example.json` and the e2e's configuration, validated by the daemon's
`-check-config`); a console-login credential for tty1 (2.6: the image's accounts are all locked,
`etc-inventory.txt`, so tty1 is read-only and the staging sshd is the interactive path); the per-host content
of the networkd file and the sshd drop-in (1.6: per-host, not in the repository); and the standard-tool steps,
which are the operating system's, not this repository's: `journalctl --directory` (3.8), `nft` (1.6),
`ssh-keygen` (1.6, 2.5), the two Python lines of 1.8, `ip` (3.6 — the device and module lists there are the kernel's `/sys` and `/proc`, not
tools), `tpm2_pcrread` (3.7), `date -u -s` (2.2).

## 5. After enrolment: etcd, the operational state and the first lease

Not part of day 1: sections 0 to 4 run on a host that is not enrolled. Do this section once the staging host's
`enrol commit --bootstrap` has succeeded and its epoch-2 measurements are delivered (README, section 9), before the first
owner-assisted boot. The configuration of 5.1 is written before that boot, and the reboot of 5.2 is that boot, as in the
README, section 9a, which also says why each step is needed. Everything in this section is TEST material.

**5.1 The TEST config of an enrolled host.** Compose it off-box from the config of section 1.6, whose TEST files stay as
they are. These fields go in, with the values of `config/daemon.example.json` unless said otherwise:

- `runtime_admission`: `"required"`, in place of `"disabled-for-lab"`.
- `runtime_admission_path`, `runtime_admission_owner` and `boot_session_path`.
- `node_id`: this host's, the `NODE` given to `enrol init`.
- `membership_chain_path` and `membership_chain_owner`, always with the next three: never one group without the other.
- `operational_state_endpoint`, `operational_state_dir` and `session_key_dir` (all three or none,
  `internal/config/config.go:560-565`).
- `audit_sink_url`: the TEST collector's, if one runs. Without it the host gets its lease but refuses every operation: each
  allowed one waits for the collector to confirm it (`internal/operations/coordinator.go:462`, `internal/audit/audit.go:429-431`).
  With a bench token staged, set it before the daemon's first start on this config, and have the collector running and
  reachable from the host. If it does not answer, the daemon does not start, and it tries again every 5 seconds. Do not take
  the field out to get past that: the first operation request writes an event to the daemon's audit journal, and so can the
  first `/v1/health/ready` check, which records the node's admission. The daemon would then refuse to start against the collector until the owner lifts that refusal (`AUDIT-COLLECTOR.md` section 4.3).

With a bench token staged, first check on the host that the audit journal is still empty (the path is the config's
`audit_journal_path`):

```sh
stat -c '%s %n' /var/lib/regalia-kms/audit.jsonl
```

It must print size 0, or say that there is no such file. A daemon whose journal already holds events refuses to start against a
collector that holds none of them: `collector holds nothing for this stream` (`AUDIT-COLLECTOR.md:139-144`, section 4.1). This
run expects an empty journal here, because day 1 sends no operation request (section 1.6).

All three `fencing_*` fields stay out: nothing on a single node writes the site lease, and with them the daemon is never
ready (`internal/fencing/standby.go:45-49`). Check the file with `-check-config` as in section 1.6, then put it on the host at
its /var name, `/var/lib/regalia-etc/regalia-kms/config.json`. **[NOT ON MAIN: no repository command writes the TEST config;
section 1.6 says what stands in]**
*Expected:* the journal is empty or absent, and `-check-config` passes on the build machine. *Duration:* 10 min. *STOP:*

- `-check-config` fails: fix the file off-box.
- The journal is not empty, or the daemon later refuses to start with `collector holds nothing for this stream`
  (`journalctl -u regalia-kms`): stop the run. The way out is the owner's step in `AUDIT-COLLECTOR.md` section 4.3, which this run does not exercise: raise it with the maintainers. Do not
  delete, move or edit the journal, and do not take `audit_sink_url` out.

**5.2 Start on enrolment's files.** First confirm that the commit made all four, on the host:

```sh
ls -l /etc/credstore.encrypted/regalia-etcd-peer.key /etc/regalia/etcd/peer.crt /etc/regalia/etcd/peers.pem /etc/regalia/etcd.conf.yml
```

If the host was enrolled by an older image, whose commit made none of them, make them now:

```sh
(cd /usr/lib/regalia-kms && python3 -Es -m deploy.baremetal.enrol etcd)
```

Then reboot, with the owner's listener ready (README, section 9, "Bring up the owner's boot tunnel and listener"). The reboot is
needed: systemd reads a unit's conditions only when it starts the unit, so the etcd and node units that were skipped at the last
boot stay skipped, and restarting the daemon alone starts none of them.
*Expected:* the four files, the key 0600 and the others 0644, all root's; then a boot that the owner unlocks.
*Duration:* 10 min. *STOP:* a file is missing after `enrol etcd`, or it refuses: record its message, and write none of the
files by hand.

**5.3 etcd, the daemon's group, the applied revision and the lease.** Allow a minute after the boot, then:

```sh
systemctl is-active regalia-etcd.service regalia-sync.service regalia-admission.service regalia-kms.service
getent group regalia-etcd-client
grep '^Groups:' "/proc/$(systemctl show regalia-kms.service -p MainPID --value)/status"
date; stat -c '%y %U %n' /run/regalia-state/applied.json /run/regalia-kms/session-key.json
(cd /usr/lib/regalia-kms && python3 -Es -m deploy.baremetal.admission)
```

*Expected:*

- `active` four times.
- The group's number is among the daemon's `Groups:` (`units/regalia-kms.service.d/etcd.conf`).
- Both files are `regalia-kms`'s, and `applied.json` is at most 10 s old: the daemon writes it again every 5 s
  (`cmd/regalia-kms/main.go:932`), and a lease request refuses an older one (`lease.py:226-228`).
- The admission has `"mode": "single"` and ends with `admitted for … more seconds (single-node, under its own lease)`.
- Run the last command again after a minute: it is still admitted, so the lease renews.

With a bench token staged and the TEST collector set, `/v1/health/ready` answers 200 from the owner's machine (section 2.8
says how to ask).
*Duration:* 5 min. *STOP:* any of these is not so. Record `journalctl -b --no-pager -n 60` of `regalia-etcd`, `regalia-kms`
and `regalia-admission` (`-u` for each). What the usual failures mean:

- `regalia-etcd` is `inactive`: it was skipped. `systemctl status regalia-etcd` names the condition that was not met.
- `regalia-etcd` fails with `243/CREDENTIALS`: the sealed peer key does not open on this boot. Go to 5.4.
- `NOT ADMITTED`: the reason it prints says what the node lacks.

**5.4 The peer key, only when it no longer opens or must be replaced.** The key is sealed to PCR 7, so enrolling other Secure Boot
keys makes it unreadable, as it does a sealed PIN (`PIN-CUSTODY.md:118-119`). On the host, booted on the approved image:

```sh
(cd /usr/lib/regalia-kms && python3 -Es -m deploy.baremetal.enrol etcd --renew) && systemctl restart regalia-etcd.service
```

*Expected:* the `ETCD:` line, then 5.3's results again. *Duration:* 5 min. *STOP:* the command refuses, or etcd still does not
start: record both messages. ETCD.md, "Replacing the peer key", says when else to do this.
