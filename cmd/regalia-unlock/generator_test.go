package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/askpass"
	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/bootcfg"
)

const testRootUUID = "01234567-89ab-4cde-8f01-23456789abcd"
const testRootDevice = "/dev/disk/by-uuid/" + testRootUUID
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
	env := realGeneratorEnv(stubDir, &errBuf)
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
		"Wants=" + testRootDeviceUnit + " " + pinRootDeviceUnitName,
		"After=" + testRootDeviceUnit + " " + pinRootDeviceUnitName,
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
				return realGeneratorEnv(stubDir, ioDiscardWriter{})
			},
		},
		{
			name: "partlabel device",
			setup: func(t *testing.T, stubDir string) generatorEnv {
				_ = os.WriteFile(filepath.Join(stubDir, "regalia.site.cred"), testGeneratorSite("/dev/disk/by-partlabel/regalia-root"), 0o600)
				return realGeneratorEnv(stubDir, ioDiscardWriter{})
			},
		},
		{
			name: "label device",
			setup: func(t *testing.T, stubDir string) generatorEnv {
				_ = os.WriteFile(filepath.Join(stubDir, "regalia.site.cred"), testGeneratorSite("/dev/disk/by-label/regalia-root"), 0o600)
				return realGeneratorEnv(stubDir, ioDiscardWriter{})
			},
		},
		{
			name: "uppercase uuid",
			setup: func(t *testing.T, stubDir string) generatorEnv {
				_ = os.WriteFile(filepath.Join(stubDir, "regalia.site.cred"), testGeneratorSite("/dev/disk/by-uuid/"+strings.ToUpper(testRootUUID)), 0o600)
				return realGeneratorEnv(stubDir, ioDiscardWriter{})
			},
		},
		{
			name: "symlink site.cred",
			setup: func(t *testing.T, stubDir string) generatorEnv {
				_ = os.Symlink("/nonexistent", filepath.Join(stubDir, "regalia.site.cred"))
				return realGeneratorEnv(stubDir, ioDiscardWriter{})
			},
		},
		{
			name: "unreadable site.cred",
			setup: func(t *testing.T, stubDir string) generatorEnv {
				_ = os.WriteFile(filepath.Join(stubDir, "regalia.site.cred"), testGeneratorSite(testRootDevice), 0o600)
				env := realGeneratorEnv(stubDir, ioDiscardWriter{})
				env.readFile = func(string) ([]byte, error) { return nil, errors.New("EIO") }
				return env
			},
		},
		{
			name: "missing site.cred but other stub credential present",
			setup: func(t *testing.T, stubDir string) generatorEnv {
				_ = os.WriteFile(filepath.Join(stubDir, "regalia.unlock-local.cred"), []byte("sealed"), 0o600)
				return realGeneratorEnv(stubDir, ioDiscardWriter{})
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
	env := realGeneratorEnv(stubDir, &errBuf)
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
		"ExecStartPre=/usr/bin/regalia-unlock -pregenesis-check",
		"ExecStart=/usr/lib/systemd/systemd-cryptsetup attach 'root' '/dev/disk/by-label/regalia-root' 'none' 'luks,x-initrd.attach,tries=0,timeout=0,x-systemd.device-timeout=0'",
	} {
		if !strings.Contains(unit, want) {
			t.Errorf("pre-genesis unit missing %q:\n%s", want, unit)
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

	env := realGeneratorEnv(stubDir, ioDiscardWriter{})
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
	if err := os.WriteFile(realDisk, []byte("real"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(plantedDisk, []byte("planted"), 0o600); err != nil {
		t.Fatal(err)
	}
	pinPath := filepath.Join(root, "regalia-root-device")

	var out, diag bytes.Buffer
	env := realPinEnv(pinPath, &out, &diag)
	env.requireBlock = false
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
	if pin.Device != testRootDevice || pin.Realpath != realDisk || pin.Rdev == "" {
		t.Fatalf("unexpected pin: %+v", pin)
	}
	if !strings.Contains(out.String(), "pinned root device "+testRootDevice+" -> "+realDisk) {
		t.Fatalf("missing pin log line: %s", out.String())
	}

	// Cryptsetup attach executes with the exact pinned realpath.
	var execPath string
	var execArgs []string
	env.execve = func(argv0 string, argv []string, envv []string) error {
		execPath = argv0
		execArgs = append([]string(nil), argv...)
		return nil
	}
	if err := attachPinnedRootDevice(testRootDevice, env); err != nil {
		t.Fatalf("attachPinnedRootDevice failed: %v", err)
	}
	if execPath != cryptsetupBinary || len(execArgs) < 4 || execArgs[1] != "attach" || execArgs[2] != "root" || execArgs[3] != realDisk {
		t.Fatalf("unexpected execve: %s %v", execPath, execArgs)
	}
	if !strings.Contains(diag.String(), "attaching root from "+realDisk) || !strings.Contains(diag.String(), stubSiteCredential) {
		t.Fatalf("missing attach diagnostic: %s", diag.String())
	}

	// Agent opens the exact same pinned backing disk and derives its request ID from it.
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
