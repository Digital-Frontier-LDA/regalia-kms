package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/askpass"
	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/bootcfg"
)

const testRootUUID = "01234567-89ab-4cde-8f01-23456789abcd"
const testRootDevice = "/dev/disk/by-uuid/" + testRootUUID
const testLabelDevice = "/dev/disk/by-label/regalia-root"
const testLabelDeviceUnit = `dev-disk-by\x2dlabel-regalia\x2droot.device`
const testRootDeviceUnit = `dev-disk-by\x2duuid-01234567\x2d89ab\x2d4cde\x2d8f01\x2d23456789abcd.device`

func TestStrictRootDeviceValidationC1(t *testing.T) {
	if !bootcfg.ValidRootDevice(testRootDevice) {
		t.Fatalf("canonical lowercase by-uuid path refused: %s", testRootDevice)
	}
	bad := []string{
		"",
		"/dev/disk/by-partlabel/regalia-root",
		"/dev/disk/by-label/regalia-root",
		"/dev/disk/by-partuuid/" + testRootUUID,
		"/dev/disk/by-uuid/" + strings.ToUpper(testRootUUID),
		"/dev/disk/by-uuid/01234567-89ab-4cde-8f01-23456789abc",   // short
		"/dev/disk/by-uuid/01234567-89ab-4cde-8f01-23456789abcde", // long
		"/dev/disk/by-uuid/01234567-89ab-4cde-8f01-23456789abcg",  // non-hex
		"/dev/disk/by-uuid/" + testRootUUID + "/",
		"/dev/disk/by-uuid/" + testRootUUID + "\n",
		"/dev/sda2",
		"UUID=" + testRootUUID,
		"PARTLABEL=regalia-root",
	}
	for _, dev := range bad {
		if bootcfg.ValidRootDevice(dev) {
			t.Errorf("C1 violation: accepted non-canonical device %q", dev)
		}
	}
	if got, want := askpass.RequestID(testRootDevice), "cryptsetup:"+testRootDevice; got != want {
		t.Fatalf("askpass.RequestID(%q) = %q, want %q", testRootDevice, got, want)
	}
}

func TestConfigRejectsNonUUIDDeviceC1(t *testing.T) {
	peer := newFakePeer(t, "birch")
	for _, dev := range []string{
		"/dev/disk/by-partlabel/regalia-root",
		"/dev/disk/by-label/regalia-root",
		"/dev/disk/by-uuid/" + strings.ToUpper(testRootUUID),
		"/dev/sda2",
	} {
		cfg := configFor(peer)
		cfg.Device = dev
		if err := cfg.validate(); err == nil {
			t.Errorf("C1 violation: v1 bootConfig accepted device %q", dev)
		}
	}
	cfg := configFor(peer)
	cfg.Device = testRootDevice
	if err := cfg.validate(); err != nil {
		t.Fatalf("v1 bootConfig refused canonical UUID device: %v", err)
	}
}

func testGeneratorSite(device string) []byte {
	raw := siteFor("n1")
	var doc map[string]any
	_ = json.Unmarshal(raw, &doc)
	doc["device"] = device
	// Re-encode canonically (siteFor already produces sorted compact JSON for these keys).
	out, _ := json.Marshal(doc)
	return out
}

const testBakedCmdline = "quiet systemd.import_credentials=no init_on_free=1 init_on_alloc=1 rd.shell=0 rd.emergency=reboot root=tmpfs systemd.mount-extra=/dev/mapper/root:/var:ext4:x-initrd.mount,x-systemd.device-timeout=0,nodev,nosuid"

func newTestGeneratorEnv(t *testing.T, stubDir string, stderr io.Writer) generatorEnv {
	t.Helper()
	dir := t.TempDir()
	bakedPath := filepath.Join(dir, "baked-cmdline")
	procPath := filepath.Join(dir, "proc-cmdline")
	if err := os.WriteFile(bakedPath, []byte(testBakedCmdline), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(procPath, []byte(testBakedCmdline+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env := realGeneratorEnv(stubDir, stderr)
	env.cmdlinePath = procPath
	env.bakedCmdlinePath = bakedPath
	env.fstabPath = filepath.Join(dir, "fstab") // absent by default, matching shipped initrd (etc/fstab.empty)
	return env
}

func TestGeneratorValidSiteWritesUUIDUnitInEarlyDirC1C2(t *testing.T) {
	root := t.TempDir()
	stubDir := filepath.Join(root, "global_credentials")
	if err := os.MkdirAll(stubDir, 0o700); err != nil {
		t.Fatal(err)
	}
	sitePath := filepath.Join(stubDir, "regalia.site.cred")
	if err := os.WriteFile(sitePath, testGeneratorSite(testRootDevice), 0o600); err != nil {
		t.Fatal(err)
	}
	normalDir := filepath.Join(root, "generator")
	earlyDir := filepath.Join(root, "generator.early")
	lateDir := filepath.Join(root, "generator.late")
	for _, d := range []string{normalDir, earlyDir, lateDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	var errBuf bytes.Buffer
	env := newTestGeneratorEnv(t, stubDir, &errBuf)
	if err := generateCryptsetup(earlyDir, env); err != nil {
		t.Fatalf("generateCryptsetup failed: %v (%s)", err, errBuf.String())
	}
	unitPath := filepath.Join(earlyDir, "systemd-cryptsetup@root.service")
	raw, err := os.ReadFile(unitPath)
	if err != nil {
		t.Fatalf("missing generated unit in early-dir: %v", err)
	}
	unit := string(raw)
	for _, want := range []string{
		"BindsTo=" + testRootDeviceUnit,
		"Requires=" + pinRootDeviceUnitName,
		"After=" + testRootDeviceUnit + " " + pinRootDeviceUnitName,
		"OnFailure=emergency.target",
		"ExecStart=/usr/bin/regalia-unlock -cryptsetup-attach '" + testRootDevice + "'",
		"ExecStop=/usr/lib/systemd/systemd-cryptsetup detach 'root'",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("generated unit missing %q:\n%s", want, unit)
		}
	}
	if strings.Contains(unit, "by-label") || strings.Contains(unit, "by-partlabel") {
		t.Errorf("enrolled unit must not reference label or partlabel:\n%s", unit)
	}
	// Pinning helper unit (MUST 3): resolves /dev/disk/by-uuid/<uuid> once to a stable block identity.
	pinUnitRaw, err := os.ReadFile(filepath.Join(earlyDir, pinRootDeviceUnitName))
	if err != nil {
		t.Fatalf("missing root device pin unit in early-dir: %v", err)
	}
	pinUnit := string(pinUnitRaw)
	for _, want := range []string{
		"BindsTo=" + testRootDeviceUnit,
		"After=" + testRootDeviceUnit,
		"OnFailure=emergency.target",
		"ExecStart=/usr/bin/regalia-unlock -pin-root-device '" + testRootDevice + "'",
	} {
		if !strings.Contains(pinUnit, want) {
			t.Errorf("pin unit missing %q:\n%s", want, pinUnit)
		}
	}
	// Agent ordering drop-in (MUST 2): regalia-unlock.service waits for the validated root device and pin unit.
	agentDropinRaw, err := os.ReadFile(filepath.Join(earlyDir, "regalia-unlock.service.d", "50-root-device.conf"))
	if err != nil {
		t.Fatalf("missing regalia-unlock.service device ordering drop-in: %v", err)
	}
	agentDropin := string(agentDropinRaw)
	for _, want := range []string{
		"Wants=" + testRootDeviceUnit + "\n",
		"Requires=" + pinRootDeviceUnitName + "\n",
		"After=" + testRootDeviceUnit + " " + pinRootDeviceUnitName + "\n",
		"Environment=" + rootDevicePinEnvVar + "=" + rootDevicePinPath,
	} {
		if !strings.Contains(agentDropin, want) {
			t.Errorf("agent drop-in missing %q:\n%s", want, agentDropin)
		}
	}
	// Device timeout drop-in for x-systemd.device-timeout=0
	dropin, err := os.ReadFile(filepath.Join(earlyDir, testRootDeviceUnit+".d", "50-job-timeout-sec-0.conf"))
	if err != nil {
		t.Fatalf("missing device timeout drop-in: %v", err)
	}
	if !strings.Contains(string(dropin), "JobTimeoutSec=infinity") {
		t.Errorf("unexpected drop-in content:\n%s", string(dropin))
	}
	// Symlink in cryptsetup.target.requires
	target, err := os.Readlink(filepath.Join(earlyDir, "cryptsetup.target.requires", "systemd-cryptsetup@root.service"))
	if err != nil || target != "../systemd-cryptsetup@root.service" {
		t.Errorf("cryptsetup.target.requires link = %q, %v", target, err)
	}
	// Post-attach verification unit (G1 & G2): runs after cryptsetup attach, fails to emergency.target,
	// and is required by every mount of /dev/mapper/root.
	verifyRaw, err := os.ReadFile(filepath.Join(earlyDir, verifyRootUnitName))
	if err != nil {
		t.Fatalf("missing root verify unit in early-dir: %v", err)
	}
	verifyUnit := string(verifyRaw)
	for _, want := range []string{
		"Requires=" + cryptsetupRootUnitName,
		"After=" + cryptsetupRootUnitName,
		"Before=cryptsetup.target blockdev@dev-mapper-root.target sysroot-var.mount var.mount",
		"OnFailure=emergency.target",
		"ExecStart=/usr/bin/regalia-unlock -verify-root-device '" + testRootDevice + "'",
	} {
		if !strings.Contains(verifyUnit, want) {
			t.Errorf("verify unit missing %q:\n%s", want, verifyUnit)
		}
	}
	verifyLink, err := os.Readlink(filepath.Join(earlyDir, "cryptsetup.target.requires", verifyRootUnitName))
	if err != nil || verifyLink != "../"+verifyRootUnitName {
		t.Errorf("cryptsetup.target.requires verify link = %q, %v", verifyLink, err)
	}
	for _, mountUnit := range []string{"sysroot-var.mount", "var.mount"} {
		mountDropin, err := os.ReadFile(filepath.Join(earlyDir, mountUnit+".d", "50-regalia-root-verify.conf"))
		if err != nil {
			t.Fatalf("missing verify drop-in for %s: %v", mountUnit, err)
		}
		for _, want := range []string{
			"Requires=" + verifyRootUnitName,
			"After=" + verifyRootUnitName,
		} {
			if !strings.Contains(string(mountDropin), want) {
				t.Errorf("%s drop-in missing %q:\n%s", mountUnit, want, string(mountDropin))
			}
		}
	}
}

// unitValues is every word a unit file gives for one key, over all its lines.
func unitValues(t *testing.T, earlyDir, name, key string) []string {
	t.Helper()
	return sectionValues(t, earlyDir, name, "", key)
}

// sectionValues is unitValues for the lines under one heading, such as "[Unit]": systemd ignores a key under another. With
// no heading it takes every line.
func sectionValues(t *testing.T, earlyDir, name, section, key string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(earlyDir, name))
	if err != nil {
		t.Fatalf("missing generated file: %v", err)
	}
	var values []string
	heading := ""
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.HasPrefix(line, "[") {
			heading = line
		}
		if value, found := strings.CutPrefix(line, key+"="); found && (section == "" || heading == section) {
			values = append(values, strings.Fields(value)...)
		}
	}
	return values
}

// Attach and the client use the header copy that the pin unit checked. If that unit refuses, neither may start: with
// Wants= the client did, and could ask a peer for a disk that was about to be refused.
func TestAttachAndTheClientRequireTheUnitThatChecksTheHeader(t *testing.T) {
	earlyDir := t.TempDir()
	if err := writeAttachUnit(earlyDir, newTestGeneratorEnv(t, t.TempDir(), ioDiscardWriter{}), testRootDevice, false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"systemd-cryptsetup@root.service", "regalia-unlock.service.d/50-root-device.conf"} {
		for _, key := range []string{"Requires", "After"} {
			if values := unitValues(t, earlyDir, name, key); !slices.Contains(values, "regalia-root-device.service") {
				t.Errorf("%s: %s=%v does not name the unit that checks the header", name, key, values)
			}
		}
	}
}

// An isolate stops every unit that it neither pulls in nor finds marked, and systemd carries a stop along Requires=. The
// attach and the verification are marked; without the mark on the pin unit, which they require, theirs would be worth
// nothing.
func TestAnIsolateStopsNeitherTheAttachNorThePinItRequires(t *testing.T) {
	for _, device := range []string{testRootDevice, testLabelDevice} {
		t.Run(device, func(t *testing.T) {
			earlyDir := t.TempDir()
			if err := writeAttachUnit(earlyDir, newTestGeneratorEnv(t, t.TempDir(), ioDiscardWriter{}), device, device == testLabelDevice); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{pinRootDeviceUnitName, cryptsetupRootUnitName, verifyRootUnitName} {
				if got := unitValues(t, earlyDir, name, "IgnoreOnIsolate"); !slices.Equal(got, []string{"true"}) {
					t.Errorf("%s: IgnoreOnIsolate=%v, want true", name, got)
				}
			}
		})
	}
}

// The header copy holds the keyslots, so it must be gone before the root filesystem takes over. Its unit is stopped for
// that. systemd carries a stop along Requires=, and the mount of /var requires the verification, which requires the
// attach, which requires the pin: so nothing there may require the copy's unit, or be stopped with it, or switch-root
// would unmount /var and close the volume.
func TestTheHeaderCopyIsKeptForTheInitrdAndEndsBeforeSwitchRoot(t *testing.T) {
	const keeper = "regalia-root-header.service"
	if path := realPinEnv(rootDevicePinPath, ioDiscardWriter{}, ioDiscardWriter{}).headerPath; filepath.Dir(path) != "/run/regalia-root-header" {
		t.Errorf("the copy is %s, outside its unit's directory", path)
	}
	for _, device := range []string{testRootDevice, testLabelDevice} {
		t.Run(device, func(t *testing.T) {
			earlyDir := t.TempDir()
			if err := writeAttachUnit(earlyDir, newTestGeneratorEnv(t, t.TempDir(), ioDiscardWriter{}), device, device == testLabelDevice); err != nil {
				t.Fatal(err)
			}
			for key, want := range map[string]string{
				"Type":                 "oneshot",
				"RemainAfterExit":      "yes",
				"RuntimeDirectory":     "regalia-root-header",
				"RuntimeDirectoryMode": "0700",
				"Conflicts":            "initrd-switch-root.target shutdown.target",
				"Before":               "initrd-switch-root.target shutdown.target",
			} {
				if got := strings.Join(unitValues(t, earlyDir, keeper, key), " "); got != want {
					t.Errorf("%s: %s=%s, want %s", keeper, key, got, want)
				}
			}
			for _, key := range []string{"Wants", "After"} {
				if values := unitValues(t, earlyDir, pinRootDeviceUnitName, key); !slices.Contains(values, keeper) {
					t.Errorf("the pin unit's %s=%v does not name %s", key, values, keeper)
				}
			}
			chain := []string{pinRootDeviceUnitName, cryptsetupRootUnitName, verifyRootUnitName,
				"sysroot-var.mount.d/50-regalia-root-verify.conf", "var.mount.d/50-regalia-root-verify.conf"}
			for _, name := range chain {
				for _, key := range []string{"Requires", "Requisite", "BindsTo", "PartOf"} {
					if slices.Contains(unitValues(t, earlyDir, name, key), keeper) {
						t.Errorf("%s would be stopped with the header copy (%s=)", name, key)
					}
				}
				if slices.Contains(unitValues(t, earlyDir, name, "Conflicts"), "initrd-switch-root.target") {
					t.Errorf("%s is stopped at switch-root, and /var with it", name)
				}
			}
		})
	}
}

// Switch-root isolates initrd-switch-root.target. That start pulls in initrd-fs.target, /var's mount and the units it
// requires down to the pin unit, whose Wants= asks for a start of the header copy's unit, in the transaction that is to
// stop it. With Conflicts= in the copy's unit alone systemd is bound to neither job, and drops one by which of the two
// units, the copy's or the target, it comes to first in a hash table with a random key: in some boots the copy's unit, and
// the keyslots in its directory, stayed. With Conflicts= in the target the stop is binding and always wins.
func TestSwitchRootItselfStopsTheHeaderCopysUnit(t *testing.T) {
	const dropin = "initrd-switch-root.target.d/50-regalia-root-header.conf"
	for _, device := range []string{testRootDevice, testLabelDevice} {
		t.Run(device, func(t *testing.T) {
			earlyDir := t.TempDir()
			if err := writeAttachUnit(earlyDir, newTestGeneratorEnv(t, t.TempDir(), ioDiscardWriter{}), device, device == testLabelDevice); err != nil {
				t.Fatal(err)
			}
			for _, key := range []string{"Conflicts", "After"} {
				if got := sectionValues(t, earlyDir, dropin, "[Unit]", key); !slices.Equal(got, []string{"regalia-root-header.service"}) {
					t.Errorf("%s: [Unit] %s=%v, want the header copy's unit alone", dropin, key, got)
				}
			}
		})
	}
}

// Whatever became of the copy's unit, the service that switches root removes the directory first. A removal that fails
// does not stop the boot: only root can read the copy, and root with access to the disk can read the disk's own header.
func TestTheHeaderCopyIsRemovedJustBeforeSwitchRoot(t *testing.T) {
	const dropin = "initrd-switch-root.service.d/50-regalia-root-header.conf"
	dir := filepath.Dir(realPinEnv(rootDevicePinPath, ioDiscardWriter{}, ioDiscardWriter{}).headerPath)
	want := []string{"-/usr/bin/rm", "-rf", "--", dir}
	for _, device := range []string{testRootDevice, testLabelDevice} {
		t.Run(device, func(t *testing.T) {
			earlyDir := t.TempDir()
			if err := writeAttachUnit(earlyDir, newTestGeneratorEnv(t, t.TempDir(), ioDiscardWriter{}), device, device == testLabelDevice); err != nil {
				t.Fatal(err)
			}
			if got := sectionValues(t, earlyDir, dropin, "[Service]", "ExecStartPre"); !slices.Equal(got, want) {
				t.Errorf("%s: [Service] ExecStartPre=%v, want %v", dropin, got, want)
			}
		})
	}
}

func TestGeneratorCmdlineAndFstabByConstructionG1(t *testing.T) {
	realEnv := realGeneratorEnv(stubCredentials, ioDiscardWriter{})
	if realEnv.cmdlinePath != "/proc/cmdline" || realEnv.bakedCmdlinePath != "/usr/lib/regalia/cmdline" || realEnv.fstabPath != "/etc/fstab" {
		t.Fatalf("unexpected realGeneratorEnv paths: cmdline=%q baked=%q fstab=%q",
			realEnv.cmdlinePath, realEnv.bakedCmdlinePath, realEnv.fstabPath)
	}

	assertRefusedBeforeAttach := func(t *testing.T, earlyDir, wantReasonArg string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(earlyDir, cryptsetupRootUnitName))
		if err != nil {
			t.Fatalf("missing refusing unit in early-dir: %v", err)
		}
		unit := string(raw)
		for _, want := range []string{
			"OnFailure=emergency.target",
			"Before=cryptsetup-pre.target",
			"ExecStart=/usr/bin/regalia-unlock -cryptsetup-refuse " + wantReasonArg,
		} {
			if !strings.Contains(unit, want) {
				t.Errorf("refusing unit missing %q:\n%s", want, unit)
			}
		}
		if strings.Contains(unit, "systemd-cryptsetup attach") || strings.Contains(unit, "-cryptsetup-attach") {
			t.Errorf("G1 violation: refused boot still invokes attach:\n%s", unit)
		}
		for _, absent := range []string{pinRootDeviceUnitName, verifyRootUnitName} {
			if _, err := os.Stat(filepath.Join(earlyDir, absent)); !os.IsNotExist(err) {
				t.Errorf("G1 violation: refused boot still wrote %s (err=%v)", absent, err)
			}
		}
	}

	setupEnrolled := func(t *testing.T) (string, string, generatorEnv) {
		t.Helper()
		root := t.TempDir()
		stubDir := filepath.Join(root, "global_credentials")
		earlyDir := filepath.Join(root, "generator.early")
		_ = os.MkdirAll(stubDir, 0o700)
		_ = os.MkdirAll(earlyDir, 0o755)
		_ = os.WriteFile(filepath.Join(stubDir, "regalia.site.cred"), testGeneratorSite(testRootDevice), 0o600)
		return root, earlyDir, newTestGeneratorEnv(t, stubDir, ioDiscardWriter{})
	}

	t.Run("byte-identical cmdline with single trailing newline passes", func(t *testing.T) {
		_, earlyDir, env := setupEnrolled(t)
		if err := generateCryptsetup(earlyDir, env); err != nil {
			t.Fatalf("generateCryptsetup failed: %v", err)
		}
		verifyRaw, err := os.ReadFile(filepath.Join(earlyDir, verifyRootUnitName))
		if err != nil {
			t.Fatalf("missing verify unit: %v", err)
		}
		if !strings.Contains(string(verifyRaw), "Before=cryptsetup.target blockdev@dev-mapper-root.target sysroot-var.mount var.mount\n") {
			t.Fatalf("unexpected verify unit Before= line:\n%s", string(verifyRaw))
		}
		for _, mountUnit := range []string{"sysroot-var.mount", "var.mount"} {
			if _, err := os.Stat(filepath.Join(earlyDir, mountUnit+".d", "50-regalia-root-verify.conf")); err != nil {
				t.Errorf("missing verify drop-in for %s: %v", mountUnit, err)
			}
		}
	})

	t.Run("byte-identical cmdline without trailing newline passes", func(t *testing.T) {
		_, earlyDir, env := setupEnrolled(t)
		if err := os.WriteFile(env.cmdlinePath, []byte(testBakedCmdline), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := generateCryptsetup(earlyDir, env); err != nil {
			t.Fatalf("generateCryptsetup failed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(earlyDir, verifyRootUnitName)); err != nil {
			t.Fatalf("expected attach/verify units on exact cmdline match: %v", err)
		}
	})

	t.Run("comment-only fstab passes", func(t *testing.T) {
		_, earlyDir, env := setupEnrolled(t)
		if err := os.WriteFile(env.fstabPath, []byte("# comment\n\n  # indented comment\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := generateCryptsetup(earlyDir, env); err != nil {
			t.Fatalf("generateCryptsetup failed: %v", err)
		}
		if _, err := os.Stat(filepath.Join(earlyDir, verifyRootUnitName)); err != nil {
			t.Fatalf("expected attach/verify units on comment-only fstab: %v", err)
		}
	})

	t.Run("SMBIOS extra systemd.mount-extra refuses before attach", func(t *testing.T) {
		_, earlyDir, env := setupEnrolled(t)
		extra := testBakedCmdline + " systemd.mount-extra=/dev/mapper/root:/mnt/extra:ext4:x-initrd.mount\n"
		if err := os.WriteFile(env.cmdlinePath, []byte(extra), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := generateCryptsetup(earlyDir, env); err != nil {
			t.Fatalf("generator must emit refusing unit, got err: %v", err)
		}
		assertRefusedBeforeAttach(t, earlyDir, "cmdline-mismatch")
	})

	t.Run("double trailing newline refuses before attach", func(t *testing.T) {
		_, earlyDir, env := setupEnrolled(t)
		if err := os.WriteFile(env.cmdlinePath, []byte(testBakedCmdline+"\n\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := generateCryptsetup(earlyDir, env); err != nil {
			t.Fatalf("generator must emit refusing unit, got err: %v", err)
		}
		assertRefusedBeforeAttach(t, earlyDir, "cmdline-mismatch")
	})

	t.Run("missing baked cmdline refuses before attach", func(t *testing.T) {
		_, earlyDir, env := setupEnrolled(t)
		_ = os.Remove(env.bakedCmdlinePath)
		if err := generateCryptsetup(earlyDir, env); err != nil {
			t.Fatalf("generator must emit refusing unit, got err: %v", err)
		}
		assertRefusedBeforeAttach(t, earlyDir, "cmdline-mismatch")
	})

	t.Run("symlink baked cmdline refuses before attach", func(t *testing.T) {
		_, earlyDir, env := setupEnrolled(t)
		_ = os.Remove(env.bakedCmdlinePath)
		if err := os.Symlink(env.cmdlinePath, env.bakedCmdlinePath); err != nil {
			t.Fatal(err)
		}
		if err := generateCryptsetup(earlyDir, env); err != nil {
			t.Fatalf("generator must emit refusing unit, got err: %v", err)
		}
		assertRefusedBeforeAttach(t, earlyDir, "cmdline-mismatch")
	})

	t.Run("empty baked cmdline refuses before attach", func(t *testing.T) {
		_, earlyDir, env := setupEnrolled(t)
		if err := os.WriteFile(env.bakedCmdlinePath, []byte("\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(env.cmdlinePath, []byte("\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := generateCryptsetup(earlyDir, env); err != nil {
			t.Fatalf("generator must emit refusing unit, got err: %v", err)
		}
		assertRefusedBeforeAttach(t, earlyDir, "cmdline-mismatch")
	})

	t.Run("non-empty fstab refuses before attach", func(t *testing.T) {
		_, earlyDir, env := setupEnrolled(t)
		if err := os.WriteFile(env.fstabPath, []byte("# comment\n/dev/mapper/root /mnt ext4 defaults 0 0\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := generateCryptsetup(earlyDir, env); err != nil {
			t.Fatalf("generator must emit refusing unit, got err: %v", err)
		}
		assertRefusedBeforeAttach(t, earlyDir, "non-empty-fstab")
	})

	t.Run("symlink fstab refuses before attach", func(t *testing.T) {
		_, earlyDir, env := setupEnrolled(t)
		if err := os.Symlink("/nonexistent", env.fstabPath); err != nil {
			t.Fatal(err)
		}
		if err := generateCryptsetup(earlyDir, env); err != nil {
			t.Fatalf("generator must emit refusing unit, got err: %v", err)
		}
		assertRefusedBeforeAttach(t, earlyDir, "non-empty-fstab")
	})
}

func TestRefuseAndMappingStatusLogsInInitrd(t *testing.T) {
	var diag bytes.Buffer
	if code := runCryptsetupRefuse([]string{"-cryptsetup-refuse", "cmdline-mismatch"}, &diag); code != 1 {
		t.Fatalf("runCryptsetupRefuse cmdline-mismatch code = %d, want 1", code)
	}
	if !strings.Contains(diag.String(), "kernel command line mismatch") || !strings.Contains(diag.String(), "regalia-unlock: root mapping /dev/mapper/root=") {
		t.Fatalf("unexpected cmdline-mismatch diagnostics: %q", diag.String())
	}

	diag.Reset()
	if code := runCryptsetupRefuse([]string{"-cryptsetup-refuse", "non-empty-fstab"}, &diag); code != 1 {
		t.Fatalf("runCryptsetupRefuse non-empty-fstab code = %d, want 1", code)
	}
	if !strings.Contains(diag.String(), "non-empty /etc/fstab") || !strings.Contains(diag.String(), "regalia-unlock: root mapping /dev/mapper/root=") {
		t.Fatalf("unexpected non-empty-fstab diagnostics: %q", diag.String())
	}

	diag.Reset()
	logRootMappingStatusWith("/dev/mapper/root", func(string) (os.FileInfo, error) { return nil, os.ErrNotExist }, &diag)
	if got := strings.TrimSpace(diag.String()); got != "regalia-unlock: root mapping /dev/mapper/root=absent" {
		t.Fatalf("logRootMappingStatusWith absent = %q", got)
	}
	diag.Reset()
	logRootMappingStatusWith("/dev/mapper/root", func(string) (os.FileInfo, error) { return staticFileInfo{name: "root"}, nil }, &diag)
	if got := strings.TrimSpace(diag.String()); got != "regalia-unlock: root mapping /dev/mapper/root=present" {
		t.Fatalf("logRootMappingStatusWith present = %q", got)
	}
}

func TestGeneratorPresentInvalidOrUnreadableSiteRefusesNoFallbackC3(t *testing.T) {
	cases := []struct {
		name  string
		setup func(t *testing.T, stubDir string) generatorEnv
	}{
		{
			name: "invalid json",
			setup: func(t *testing.T, stubDir string) generatorEnv {
				_ = os.WriteFile(filepath.Join(stubDir, "regalia.site.cred"), []byte("{"), 0o600)
				return newTestGeneratorEnv(t, stubDir, ioDiscardWriter{})
			},
		},
		{
			name: "partlabel device",
			setup: func(t *testing.T, stubDir string) generatorEnv {
				_ = os.WriteFile(filepath.Join(stubDir, "regalia.site.cred"), testGeneratorSite("/dev/disk/by-partlabel/regalia-root"), 0o600)
				return newTestGeneratorEnv(t, stubDir, ioDiscardWriter{})
			},
		},
		{
			name: "label device",
			setup: func(t *testing.T, stubDir string) generatorEnv {
				_ = os.WriteFile(filepath.Join(stubDir, "regalia.site.cred"), testGeneratorSite("/dev/disk/by-label/regalia-root"), 0o600)
				return newTestGeneratorEnv(t, stubDir, ioDiscardWriter{})
			},
		},
		{
			name: "uppercase uuid",
			setup: func(t *testing.T, stubDir string) generatorEnv {
				_ = os.WriteFile(filepath.Join(stubDir, "regalia.site.cred"), testGeneratorSite("/dev/disk/by-uuid/"+strings.ToUpper(testRootUUID)), 0o600)
				return newTestGeneratorEnv(t, stubDir, ioDiscardWriter{})
			},
		},
		{
			name: "symlink site.cred",
			setup: func(t *testing.T, stubDir string) generatorEnv {
				_ = os.Symlink("/nonexistent", filepath.Join(stubDir, "regalia.site.cred"))
				return newTestGeneratorEnv(t, stubDir, ioDiscardWriter{})
			},
		},
		{
			name: "unreadable site.cred",
			setup: func(t *testing.T, stubDir string) generatorEnv {
				sitePath := filepath.Join(stubDir, "regalia.site.cred")
				_ = os.WriteFile(sitePath, testGeneratorSite(testRootDevice), 0o600)
				env := newTestGeneratorEnv(t, stubDir, ioDiscardWriter{})
				origRead := env.readFile
				env.readFile = func(p string) ([]byte, error) {
					if p == sitePath {
						return nil, errors.New("EIO")
					}
					return origRead(p)
				}
				return env
			},
		},
		{
			name: "missing site.cred but other stub credential present",
			setup: func(t *testing.T, stubDir string) generatorEnv {
				_ = os.WriteFile(filepath.Join(stubDir, "regalia.unlock-local.cred"), []byte("sealed"), 0o600)
				return newTestGeneratorEnv(t, stubDir, ioDiscardWriter{})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			stubDir := filepath.Join(root, "global_credentials")
			earlyDir := filepath.Join(root, "generator.early")
			_ = os.MkdirAll(stubDir, 0o700)
			_ = os.MkdirAll(earlyDir, 0o755)
			env := tc.setup(t, stubDir)
			if err := generateCryptsetup(earlyDir, env); err != nil {
				t.Fatalf("generator must still write refusing unit to shadow crypttab, got err: %v", err)
			}
			raw, err := os.ReadFile(filepath.Join(earlyDir, "systemd-cryptsetup@root.service"))
			if err != nil {
				t.Fatalf("missing refusing unit in early-dir: %v", err)
			}
			unit := string(raw)
			if !strings.Contains(unit, "ExecStart=/usr/bin/regalia-unlock -cryptsetup-refuse") {
				t.Errorf("expected refusing ExecStart, got:\n%s", unit)
			}
			if strings.Contains(unit, "systemd-cryptsetup attach") || strings.Contains(unit, "by-label") || strings.Contains(unit, "by-partlabel") {
				t.Errorf("C3 violation: refusing unit fell back to cryptsetup/label:\n%s", unit)
			}
		})
	}
}

func TestGeneratorPreGenesisFallbackRequiresProvenMarkerC3(t *testing.T) {
	root := t.TempDir()
	stubDir := filepath.Join(root, "absent_global_credentials")
	earlyDir := filepath.Join(root, "generator.early")
	_ = os.MkdirAll(earlyDir, 0o755)

	var errBuf bytes.Buffer
	env := newTestGeneratorEnv(t, stubDir, &errBuf)
	if err := generateCryptsetup(earlyDir, env); err != nil {
		t.Fatalf("generateCryptsetup pre-genesis failed: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(earlyDir, "systemd-cryptsetup@root.service"))
	if err != nil {
		t.Fatalf("missing pre-genesis unit: %v", err)
	}
	unit := string(raw)
	for _, want := range []string{
		"After=regalia-boot-render.service",
		"OnFailure=emergency.target", // a refused check ends the boot
		"TimeoutSec=infinity",        // a person at the console has no time limit
		"ExecStartPre=/usr/bin/regalia-unlock -pregenesis-check",
		"Requires=" + pinRootDeviceUnitName,
		"After=" + testLabelDeviceUnit + " " + pinRootDeviceUnitName,
		"StandardError=journal+console", // a refused header says why where the operator is
		"ExecStart=/usr/bin/regalia-unlock -cryptsetup-attach '" + testLabelDevice + "'\n",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("pre-genesis unit missing %q:\n%s", want, unit)
		}
	}
	// The label is on the disk for anyone to write: nothing may attach by it without the pin and the header check.
	if strings.Contains(unit, "systemd-cryptsetup attach") {
		t.Errorf("the pre-genesis unit attaches an unchecked header:\n%s", unit)
	}
	for name, wants := range map[string][]string{
		pinRootDeviceUnitName: {
			"BindsTo=" + testLabelDeviceUnit, "After=" + testLabelDeviceUnit, "OnFailure=emergency.target",
			"ExecStart=/usr/bin/regalia-unlock -pin-root-device '" + testLabelDevice + "'\n",
		},
		verifyRootUnitName: {
			"Requires=" + cryptsetupRootUnitName, "After=" + cryptsetupRootUnitName, "OnFailure=emergency.target",
			"ExecStart=/usr/bin/regalia-unlock -verify-root-device '" + testLabelDevice + "'\n",
		},
		"sysroot-var.mount.d/50-regalia-root-verify.conf": {"Requires=" + verifyRootUnitName, "After=" + verifyRootUnitName},
		"var.mount.d/50-regalia-root-verify.conf":         {"Requires=" + verifyRootUnitName, "After=" + verifyRootUnitName},
	} {
		raw, err := os.ReadFile(filepath.Join(earlyDir, name))
		if err != nil {
			t.Errorf("pre-genesis: missing %s: %v", name, err)
			continue
		}
		for _, want := range wants {
			if !strings.Contains(string(raw), want) {
				t.Errorf("pre-genesis %s missing %q:\n%s", name, want, raw)
			}
		}
		if strings.Contains(string(raw), "SourcePath=") {
			t.Errorf("pre-genesis %s names a site credential that does not exist:\n%s", name, raw)
		}
	}

	// -pregenesis-check refuses when /run/regalia-pre-genesis is absent, and succeeds only when present with 0600 empty owned by euid.
	saved := preGenesisMarker
	defer func() { preGenesisMarker = saved }()
	preGenesisMarker = filepath.Join(root, "regalia-pre-genesis")

	var diag bytes.Buffer
	if code := run([]string{"-pregenesis-check"}, &diag); code == 0 {
		t.Fatalf("C3 violation: -pregenesis-check succeeded with absent marker")
	}
	if err := os.WriteFile(preGenesisMarker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"-pregenesis-check"}, &diag); code == 0 {
		t.Fatalf("C3 violation: -pregenesis-check succeeded with non-empty marker")
	}
	_ = os.Remove(preGenesisMarker)
	if err := os.WriteFile(preGenesisMarker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"-pregenesis-check"}, &diag); code != 0 {
		t.Fatalf("-pregenesis-check failed with valid proven marker: code=%d diag=%s", code, diag.String())
	}
}

func TestGeneratorAttachFailureCleansUpPartialUnit(t *testing.T) {
	root := t.TempDir()
	stubDir := filepath.Join(root, "global_credentials")
	earlyDir := filepath.Join(root, "generator.early")
	_ = os.MkdirAll(stubDir, 0o700)
	_ = os.MkdirAll(earlyDir, 0o755)
	_ = os.WriteFile(filepath.Join(stubDir, "regalia.site.cred"), testGeneratorSite(testRootDevice), 0o600)

	env := newTestGeneratorEnv(t, stubDir, ioDiscardWriter{})
	origWrite := env.writeFile
	env.writeFile = func(name string, data []byte, perm os.FileMode) error {
		if strings.HasSuffix(name, "50-job-timeout-sec-0.conf") {
			return errors.New("ENOSPC")
		}
		return origWrite(name, data, perm)
	}
	if err := generateCryptsetup(earlyDir, env); err == nil {
		t.Fatal("expected error when drop-in write fails")
	}
	if _, err := os.Stat(filepath.Join(earlyDir, cryptsetupRootUnitName)); !os.IsNotExist(err) {
		t.Fatalf("partial attach unit left behind on failure: %v", err)
	}
}

func TestPinnedRootDeviceIdentitySharedBetweenCryptsetupAndAgent(t *testing.T) {
	root := t.TempDir()
	realDisk := filepath.Join(root, "real.img")
	plantedDisk := filepath.Join(root, "planted.img")
	writeRootDisk(t, realDisk, rootImage(rootMetadata(t)))
	if err := os.WriteFile(plantedDisk, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(root, "regalia-root-device")
	sysfsRoot := filepath.Join(root, "sys")
	realInfo, err := os.Stat(realDisk)
	if err != nil {
		t.Fatal(err)
	}
	realRdev, err := devMajorMinor(realInfo, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sysfsRoot, "dev", "block", realRdev), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysfsRoot, "dev", "block", realRdev, "diskseq"), []byte("11\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	var out, diag bytes.Buffer
	env := realPinEnv(pinPath, &out, &diag)
	keepHeaderDir(t, env)
	env.requireBlock = false
	env.sysfsRoot = sysfsRoot
	env.evalSymlinks = func(path string) (string, error) {
		if path != testRootDevice {
			return "", errors.New("unexpected path")
		}
		return realDisk, nil
	}

	pin, err := pinRootDevice(testRootDevice, env)
	if err != nil {
		t.Fatalf("pinRootDevice failed: %v", err)
	}
	if pin.Device != testRootDevice || pin.Realpath != realDisk || pin.Rdev == "" || pin.Diskseq != "11" || pin.LUKSUUID != testRootUUID {
		t.Fatalf("unexpected pin: %+v", pin)
	}
	if !strings.Contains(out.String(), "pinned root device "+testRootDevice+" -> "+realDisk) {
		t.Fatalf("missing pin log line: %s", out.String())
	}

	// Set up a fake sysfs dm-0 mapping whose slave matches the pinned identity.
	slaveDir := filepath.Join(sysfsRoot, "block", "dm-0", "slaves", "real")
	if err := os.MkdirAll(slaveDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(slaveDir, "dev"), []byte(pin.Rdev+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(slaveDir, "diskseq"), []byte("11\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	env.mapperPath = "/dev/mapper/root"
	origEval := env.evalSymlinks
	env.evalSymlinks = func(path string) (string, error) {
		if path == "/dev/mapper/root" {
			return "/dev/dm-0", nil
		}
		return origEval(path)
	}

	// Cryptsetup attach executes with the exact pinned device path (never the by-uuid symlink).
	var cmdArgs []string
	env.runCmd = func(args ...string) error {
		cmdArgs = append([]string(nil), args...)
		return nil
	}
	if err := attachPinnedRootDevice(testRootDevice, env); err != nil {
		t.Fatalf("attachPinnedRootDevice failed: %v", err)
	}
	if len(cmdArgs) < 3 || cmdArgs[0] != "attach" || cmdArgs[1] != "root" || cmdArgs[2] != realDisk {
		t.Fatalf("unexpected runCmd: %v", cmdArgs)
	}
	if cmdArgs[2] == testRootDevice {
		t.Fatalf("attach passed by-uuid symlink %s instead of pinned device", cmdArgs[2])
	}
	if !strings.Contains(diag.String(), "attaching root from "+realDisk) {
		t.Fatalf("missing attach diagnostic: %s", diag.String())
	}

	// Agent is given the pinned disk's checked header and derives its request ID from the same disk.
	f, effective, err := openRootDeviceForAgent(testRootDevice, pinPath, env)
	if err != nil {
		t.Fatalf("openRootDeviceForAgent failed: %v", err)
	}
	f.Close()
	if effective != realDisk {
		t.Fatalf("effective device = %q, want %q", effective, realDisk)
	}

	// If the pinned realpath is swapped to a different backing file/device identity, BOTH attach and agent MUST refuse.
	if err := os.Rename(plantedDisk, realDisk); err != nil {
		t.Fatal(err)
	}
	if err := attachPinnedRootDevice(testRootDevice, env); err == nil {
		t.Fatal("attachPinnedRootDevice accepted a swapped backing disk")
	}
	if f2, _, err := openRootDeviceForAgent(testRootDevice, pinPath, env); err == nil {
		f2.Close()
		t.Fatal("openRootDeviceForAgent accepted a swapped backing disk")
	}

	// Missing pin file when pinPath is configured MUST fail closed.
	if f3, _, err := openRootDeviceForAgent(testRootDevice, filepath.Join(root, "missing-pin"), env); err == nil {
		f3.Close()
		t.Fatal("openRootDeviceForAgent accepted a missing pin file")
	}
}

func TestAttachPinnedRootDeviceUsesDevBlockAndRefusesSlaveMismatch(t *testing.T) {
	root := t.TempDir()
	pinPath := filepath.Join(root, "regalia-root-device")
	sysfsRoot := filepath.Join(root, "sys")
	slaveDir := filepath.Join(sysfsRoot, "block", "dm-0", "slaves", "vda6")
	if err := os.MkdirAll(slaveDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(slaveDir, "dev"), []byte("254:6\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(slaveDir, "diskseq"), []byte("7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sysfsRoot, "dev", "block", "254:6"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysfsRoot, "dev", "block", "254:6", "diskseq"), []byte("7\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	realNode := filepath.Join(root, "vda6.node")
	writeRootDisk(t, realNode, rootImage(rootMetadata(t)))
	realBlockInfo := blockFileInfo{name: "vda6", stat: syscall.Stat_t{Rdev: (254 << 8) | 6}}

	var out, diag bytes.Buffer
	env := realPinEnv(pinPath, &out, &diag)
	keepHeaderDir(t, env)
	env.sysfsRoot = sysfsRoot
	env.evalSymlinks = func(path string) (string, error) {
		switch path {
		case testRootDevice:
			return "/dev/vda6", nil
		case "/dev/mapper/root":
			return "/dev/dm-0", nil
		default:
			return "", errors.New("unexpected evalSymlinks: " + path)
		}
	}
	env.stat = func(path string) (os.FileInfo, error) {
		if path == "/dev/vda6" || path == "/dev/block/254:6" {
			return realBlockInfo, nil
		}
		return nil, os.ErrNotExist
	}
	var openedPaths []string
	env.open = func(path string) (*os.File, error) {
		openedPaths = append(openedPaths, path)
		if path == "/dev/block/254:6" {
			return os.Open(realNode)
		}
		return nil, os.ErrNotExist
	}
	env.statFD = func(*os.File) (os.FileInfo, error) {
		return realBlockInfo, nil
	}

	pin, err := pinRootDevice(testRootDevice, env)
	if err != nil {
		t.Fatalf("pinRootDevice failed: %v", err)
	}
	if pin.Rdev != "254:6" {
		t.Fatalf("pin.Rdev = %q, want 254:6", pin.Rdev)
	}

	// cryptsetup receives /dev/block/254:6 (never the by-uuid symlink).
	var cmds [][]string
	env.runCmd = func(args ...string) error {
		cmds = append(cmds, append([]string(nil), args...))
		return nil
	}
	if err := attachPinnedRootDevice(testRootDevice, env); err != nil {
		t.Fatalf("attachPinnedRootDevice failed on matching slave: %v", err)
	}
	if len(cmds) != 1 || len(cmds[0]) < 3 || cmds[0][0] != "attach" || cmds[0][1] != "root" || cmds[0][2] != "/dev/block/254:6" {
		t.Fatalf("expected cryptsetup attach on /dev/block/254:6, got %v", cmds)
	}

	// The agent opens no disk: it reads the checked copy, and derives its ask-password request ID from /dev/block/254:6.
	openedPaths = nil
	f, effective, err := openRootDeviceForAgent(testRootDevice, pinPath, env)
	if err != nil {
		t.Fatalf("openRootDeviceForAgent failed: %v", err)
	}
	f.Close()
	if effective != "/dev/block/254:6" {
		t.Fatalf("effective = %q, want /dev/block/254:6", effective)
	}
	if len(openedPaths) != 0 {
		t.Fatalf("agent opened %v, want no disk", openedPaths)
	}
	if got := askpass.RequestID(effective); got != "cryptsetup:/dev/block/254:6" {
		t.Fatalf("askpass.RequestID = %q, want cryptsetup:/dev/block/254:6", got)
	}

	// When the dm mapping's slave major:minor does NOT match the pin,
	// attachPinnedRootDevice MUST close the mapping (detach root) and refuse.
	if err := os.RemoveAll(filepath.Join(sysfsRoot, "block", "dm-0", "slaves")); err != nil {
		t.Fatal(err)
	}
	wrongSlaveDir := filepath.Join(sysfsRoot, "block", "dm-0", "slaves", "vdb")
	if err := os.MkdirAll(wrongSlaveDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wrongSlaveDir, "dev"), []byte("254:16\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cmds = nil
	err = attachPinnedRootDevice(testRootDevice, env)
	if err == nil {
		t.Fatal("attachPinnedRootDevice accepted a mismatched dm slave 254:16 != 254:6")
	}
	if !strings.Contains(err.Error(), "254:16") || !strings.Contains(err.Error(), "254:6") {
		t.Fatalf("unexpected mismatch error: %v", err)
	}
	if len(cmds) != 2 || cmds[0][0] != "attach" || len(cmds[1]) < 2 || cmds[1][0] != "detach" || cmds[1][1] != "root" {
		t.Fatalf("expected attach followed by detach root on slave mismatch, got %v", cmds)
	}
}

func TestAttachPinnedRootDeviceRefusesDiskAppearingBetweenCheckAndAttach(t *testing.T) {
	root := t.TempDir()
	pinPath := filepath.Join(root, "regalia-root-device")
	sysfsRoot := filepath.Join(root, "sys")
	if err := os.MkdirAll(filepath.Join(sysfsRoot, "dev", "block", "254:6"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysfsRoot, "dev", "block", "254:6", "diskseq"), []byte("7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	realNode := filepath.Join(root, "vda6.node")
	writeRootDisk(t, realNode, rootImage(rootMetadata(t)))
	realBlockInfo := blockFileInfo{name: "vda6", stat: syscall.Stat_t{Rdev: (254 << 8) | 6}}
	plantedBlockInfo := blockFileInfo{name: "vdb", stat: syscall.Stat_t{Rdev: (254 << 8) | 16}}

	symlinkTarget := "/dev/vda6"
	var out, diag bytes.Buffer
	env := realPinEnv(pinPath, &out, &diag)
	keepHeaderDir(t, env)
	env.sysfsRoot = sysfsRoot
	env.evalSymlinks = func(path string) (string, error) {
		switch path {
		case testRootDevice:
			return symlinkTarget, nil
		case "/dev/mapper/root":
			return "/dev/dm-0", nil
		default:
			return "", errors.New("unexpected evalSymlinks: " + path)
		}
	}
	env.stat = func(path string) (os.FileInfo, error) {
		switch path {
		case "/dev/vda6", "/dev/block/254:6":
			return realBlockInfo, nil
		case "/dev/vdb", "/dev/block/254:16":
			return plantedBlockInfo, nil
		default:
			return nil, os.ErrNotExist
		}
	}
	env.open = func(path string) (*os.File, error) {
		if path == "/dev/block/254:6" {
			return os.Open(realNode)
		}
		return nil, os.ErrNotExist
	}
	env.statFD = func(*os.File) (os.FileInfo, error) {
		return realBlockInfo, nil
	}

	if _, err := pinRootDevice(testRootDevice, env); err != nil {
		t.Fatalf("pinRootDevice failed: %v", err)
	}

	// Case 1: same-UUID disk appears before attach and re-points /dev/disk/by-uuid/<uuid> -> /dev/vdb.
	// attachPinnedRootDevice MUST refuse before invoking systemd-cryptsetup attach.
	symlinkTarget = "/dev/vdb"
	var cmds [][]string
	env.runCmd = func(args ...string) error {
		cmds = append(cmds, append([]string(nil), args...))
		return nil
	}
	if err := attachPinnedRootDevice(testRootDevice, env); err == nil {
		t.Fatal("attachPinnedRootDevice did not refuse when by-uuid symlink moved to planted disk")
	}
	if len(cmds) != 0 {
		t.Fatalf("expected zero cryptsetup invocations on pre-attach collision, got %v", cmds)
	}

	// Case 2: collision appears AFTER the pre-attach check (via beforeAttach hook) so the resulting
	// dm mapping is backed by the planted disk (254:16). Must close the mapping and refuse.
	symlinkTarget = "/dev/vda6"
	env.beforeAttach = func() error {
		wrongSlaveDir := filepath.Join(sysfsRoot, "block", "dm-0", "slaves", "vdb")
		if err := os.MkdirAll(wrongSlaveDir, 0o755); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(wrongSlaveDir, "dev"), []byte("254:16\n"), 0o644)
	}
	cmds = nil
	if err := attachPinnedRootDevice(testRootDevice, env); err == nil {
		t.Fatal("attachPinnedRootDevice did not refuse when planted disk appeared between check and attach")
	}
	if len(cmds) != 2 || cmds[0][0] != "attach" || len(cmds[1]) < 2 || cmds[1][0] != "detach" || cmds[1][1] != "root" {
		t.Fatalf("expected attach then detach root on check-to-attach race, got %v", cmds)
	}
}

func TestAttachAndVerifyFatalDetachOnFailure(t *testing.T) {
	root := t.TempDir()
	pinPath := filepath.Join(root, "regalia-root-device")
	sysfsRoot := filepath.Join(root, "sys")
	wrongSlaveDir := filepath.Join(sysfsRoot, "block", "dm-0", "slaves", "vdb")
	if err := os.MkdirAll(wrongSlaveDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wrongSlaveDir, "dev"), []byte("254:16\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(sysfsRoot, "dev", "block", "254:6"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sysfsRoot, "dev", "block", "254:6", "diskseq"), []byte("7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	realNode := filepath.Join(root, "vda6.node")
	writeRootDisk(t, realNode, rootImage(rootMetadata(t)))
	realBlockInfo := blockFileInfo{name: "vda6", stat: syscall.Stat_t{Rdev: (254 << 8) | 6}}

	var out, diag bytes.Buffer
	env := realPinEnv(pinPath, &out, &diag)
	keepHeaderDir(t, env)
	env.sysfsRoot = sysfsRoot
	env.evalSymlinks = func(path string) (string, error) {
		switch path {
		case testRootDevice:
			return "/dev/vda6", nil
		case "/dev/mapper/root":
			return "/dev/dm-0", nil
		default:
			return "", errors.New("unexpected evalSymlinks: " + path)
		}
	}
	env.stat = func(path string) (os.FileInfo, error) {
		if path == "/dev/vda6" || path == "/dev/block/254:6" {
			return realBlockInfo, nil
		}
		return nil, os.ErrNotExist
	}
	env.open = func(path string) (*os.File, error) {
		if path == "/dev/block/254:6" {
			return os.Open(realNode)
		}
		return nil, os.ErrNotExist
	}
	env.statFD = func(*os.File) (os.FileInfo, error) { return realBlockInfo, nil }
	if _, err := pinRootDevice(testRootDevice, env); err != nil {
		t.Fatalf("pinRootDevice failed: %v", err)
	}

	env.runCmd = func(args ...string) error {
		if len(args) >= 1 && args[0] == "detach" {
			return errors.New("EBUSY")
		}
		return nil
	}
	err := attachPinnedRootDevice(testRootDevice, env)
	if err == nil {
		t.Fatal("expected error on slave mismatch + failed detach")
	}
	if !strings.Contains(err.Error(), "FATAL") || !strings.Contains(err.Error(), "EBUSY") || !strings.Contains(err.Error(), "254:16") {
		t.Fatalf("attachPinnedRootDevice discarded or obscured detach failure: %v", err)
	}

	err = verifyPinnedRootDevice(testRootDevice, env)
	if err == nil {
		t.Fatal("expected error from verifyPinnedRootDevice on slave mismatch + failed detach")
	}
	if !strings.Contains(err.Error(), "FATAL") || !strings.Contains(err.Error(), "EBUSY") || !strings.Contains(err.Error(), "254:16") {
		t.Fatalf("verifyPinnedRootDevice discarded or obscured detach failure: %v", err)
	}
}

func TestVerifyPinnedRootDeviceG2MissingUnreadableMalformedPinStillDetaches(t *testing.T) {
	setupEnv := func(t *testing.T) (string, pinEnv, *[][]string) {
		t.Helper()
		root := t.TempDir()
		pinPath := filepath.Join(root, "regalia-root-device")
		sysfsRoot := filepath.Join(root, "sys")
		slaveDir := filepath.Join(sysfsRoot, "block", "dm-0", "slaves", "vda6")
		if err := os.MkdirAll(slaveDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(slaveDir, "dev"), []byte("254:6\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(slaveDir, "diskseq"), []byte("7\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(sysfsRoot, "dev", "block", "254:6"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(sysfsRoot, "dev", "block", "254:6", "diskseq"), []byte("7\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		realNode := filepath.Join(root, "vda6.node")
		writeRootDisk(t, realNode, rootImage(rootMetadata(t)))
		realBlockInfo := blockFileInfo{name: "vda6", stat: syscall.Stat_t{Rdev: (254 << 8) | 6}}
		var out, diag bytes.Buffer
		env := realPinEnv(pinPath, &out, &diag)
		keepHeaderDir(t, env)
		env.sysfsRoot = sysfsRoot
		env.evalSymlinks = func(path string) (string, error) {
			switch path {
			case testRootDevice:
				return "/dev/vda6", nil
			case "/dev/mapper/root":
				return "/dev/dm-0", nil
			default:
				return "", errors.New("unexpected evalSymlinks: " + path)
			}
		}
		env.stat = func(path string) (os.FileInfo, error) {
			if path == "/dev/vda6" || path == "/dev/block/254:6" {
				return realBlockInfo, nil
			}
			return nil, os.ErrNotExist
		}
		env.open = func(path string) (*os.File, error) {
			if path == "/dev/block/254:6" {
				return os.Open(realNode)
			}
			return nil, os.ErrNotExist
		}
		env.statFD = func(*os.File) (os.FileInfo, error) { return realBlockInfo, nil }
		if _, err := pinRootDevice(testRootDevice, env); err != nil {
			t.Fatalf("pinRootDevice failed: %v", err)
		}
		var cmds [][]string
		env.runCmd = func(args ...string) error {
			cmds = append(cmds, append([]string(nil), args...))
			return nil
		}
		return pinPath, env, &cmds
	}

	t.Run("matching pin and slave succeeds", func(t *testing.T) {
		_, env, cmds := setupEnv(t)
		if err := verifyPinnedRootDevice(testRootDevice, env); err != nil {
			t.Fatalf("verifyPinnedRootDevice failed on matching pin and slave: %v", err)
		}
		if len(*cmds) != 0 {
			t.Fatalf("expected no detach on matching slave, got %v", *cmds)
		}
	})

	t.Run("missing pin detaches and refuses", func(t *testing.T) {
		pinPath, env, cmds := setupEnv(t)
		if err := os.Remove(pinPath); err != nil {
			t.Fatal(err)
		}
		if err := verifyPinnedRootDevice(testRootDevice, env); err == nil {
			t.Fatal("G2 violation: verifyPinnedRootDevice succeeded with missing pin")
		}
		if len(*cmds) != 1 || len((*cmds)[0]) < 2 || (*cmds)[0][0] != "detach" || (*cmds)[0][1] != "root" {
			t.Fatalf("G2 violation: missing pin skipped detach, cmds=%v", *cmds)
		}
	})

	t.Run("unreadable pin detaches and refuses", func(t *testing.T) {
		_, env, cmds := setupEnv(t)
		env.readFile = func(path string) ([]byte, error) {
			if path == env.pinPath {
				return nil, errors.New("EACCES")
			}
			return os.ReadFile(path)
		}
		if err := verifyPinnedRootDevice(testRootDevice, env); err == nil {
			t.Fatal("G2 violation: verifyPinnedRootDevice succeeded with unreadable pin")
		}
		if len(*cmds) != 1 || len((*cmds)[0]) < 2 || (*cmds)[0][0] != "detach" || (*cmds)[0][1] != "root" {
			t.Fatalf("G2 violation: unreadable pin skipped detach, cmds=%v", *cmds)
		}
	})

	t.Run("malformed pin detaches and refuses", func(t *testing.T) {
		pinPath, env, cmds := setupEnv(t)
		if err := os.WriteFile(pinPath, []byte("garbage\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := verifyPinnedRootDevice(testRootDevice, env); err == nil {
			t.Fatal("G2 violation: verifyPinnedRootDevice succeeded with malformed pin")
		}
		if len(*cmds) != 1 || len((*cmds)[0]) < 2 || (*cmds)[0][0] != "detach" || (*cmds)[0][1] != "root" {
			t.Fatalf("G2 violation: malformed pin skipped detach, cmds=%v", *cmds)
		}
	})

	t.Run("unreadable pin with failed detach is FATAL", func(t *testing.T) {
		_, env, _ := setupEnv(t)
		env.readFile = func(path string) ([]byte, error) {
			if path == env.pinPath {
				return nil, errors.New("EIO")
			}
			return os.ReadFile(path)
		}
		env.runCmd = func(args ...string) error {
			return errors.New("EBUSY")
		}
		err := verifyPinnedRootDevice(testRootDevice, env)
		if err == nil || !strings.Contains(err.Error(), "FATAL") || !strings.Contains(err.Error(), "EIO") || !strings.Contains(err.Error(), "EBUSY") {
			t.Fatalf("expected FATAL error wrapping both pin read and detach errors, got %v", err)
		}
	})
}

type blockFileInfo struct {
	name string
	stat syscall.Stat_t
}

func (b blockFileInfo) Name() string       { return b.name }
func (b blockFileInfo) Size() int64        { return 0 }
func (b blockFileInfo) Mode() fs.FileMode  { return os.ModeDevice | 0o660 }
func (b blockFileInfo) ModTime() time.Time { return time.Time{} }
func (b blockFileInfo) IsDir() bool        { return false }
func (b blockFileInfo) Sys() any           { st := b.stat; return &st }

type ioDiscardWriter struct{}

func (ioDiscardWriter) Write(p []byte) (int, error) { return len(p), nil }

// fakeFileInfo satisfies fs.FileInfo for readability tests if needed.
var _ fs.FileInfo = (*staticFileInfo)(nil)

type staticFileInfo struct {
	name string
	mode fs.FileMode
}

func (s staticFileInfo) Name() string       { return s.name }
func (s staticFileInfo) Size() int64        { return 0 }
func (s staticFileInfo) Mode() fs.FileMode  { return s.mode }
func (s staticFileInfo) ModTime() time.Time { return time.Time{} }
func (s staticFileInfo) IsDir() bool        { return s.mode.IsDir() }
func (s staticFileInfo) Sys() any           { return nil }
