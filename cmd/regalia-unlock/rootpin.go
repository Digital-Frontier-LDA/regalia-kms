package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/bootcfg"
)

// rootDevicePin is the single-resolution identity captured once by regalia-root-device.service
// when /dev/disk/by-uuid/<uuid> appears, so both systemd-cryptsetup and regalia-unlock operate
// on the exact same backing block device (realpath + major:minor) and never diverge across a
// udev symlink race.
type rootDevicePin struct {
	Device   string
	Realpath string
	Rdev     string
}

type pinEnv struct {
	pinPath      string
	evalSymlinks func(string) (string, error)
	stat         func(string) (os.FileInfo, error)
	lstat        func(string) (os.FileInfo, error)
	readFile     func(string) ([]byte, error)
	writeAtomic  func(dir, name, content string) error
	open         func(string) (*os.File, error)
	statFD       func(*os.File) (os.FileInfo, error)
	execve       func(argv0 string, argv []string, envv []string) error
	euid         func() int
	requireBlock bool
	stdout       io.Writer
	stderr       io.Writer
}

func realPinEnv(pinPath string, stdout, stderr io.Writer) pinEnv {
	return pinEnv{
		pinPath:      pinPath,
		evalSymlinks: filepath.EvalSymlinks,
		stat:         os.Stat,
		lstat:        os.Lstat,
		readFile:     os.ReadFile,
		writeAtomic:  writeFile,
		open:         os.Open,
		statFD:       func(f *os.File) (os.FileInfo, error) { return f.Stat() },
		execve:       syscall.Exec,
		euid:         os.Geteuid,
		requireBlock: true,
		stdout:       stdout,
		stderr:       stderr,
	}
}

func devMajor(rdev uint64) uint32 {
	major := uint32((rdev & 0x00000000000fff00) >> 8)
	major |= uint32((rdev & 0xfffff00000000000) >> 32)
	return major
}

func devMinor(rdev uint64) uint32 {
	minor := uint32((rdev & 0x00000000000000ff) >> 0)
	minor |= uint32((rdev & 0x00000ffffff00000) >> 12)
	return minor
}

func devMajorMinor(info os.FileInfo, requireBlock bool) (string, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("cannot inspect device identity")
	}
	isBlock := info.Mode()&os.ModeDevice != 0 && info.Mode()&os.ModeCharDevice == 0
	if requireBlock && !isBlock {
		return "", errors.New("resolved root device is not a block device")
	}
	if isBlock {
		rdev := uint64(st.Rdev)
		return fmt.Sprintf("%d:%d", devMajor(rdev), devMinor(rdev)), nil
	}
	return fmt.Sprintf("file:%d:%d", uint64(st.Dev), uint64(st.Ino)), nil
}

func validPinnedRealpath(path string, requireBlock bool) bool {
	if path == "" || strings.ContainsAny(path, " \t\r\n") {
		return false
	}
	if requireBlock && !strings.HasPrefix(path, "/dev/") {
		return false
	}
	return filepath.IsAbs(path)
}

// pinRootDevice resolves /dev/disk/by-uuid/<uuid> once to its realpath and major:minor identity
// and records that pin atomically in env.pinPath.
func pinRootDevice(device string, env pinEnv) (*rootDevicePin, error) {
	if !bootcfg.ValidRootDevice(device) {
		return nil, errors.New("device must be /dev/disk/by-uuid/<canonical lowercase uuid>")
	}
	resolved, err := env.evalSymlinks(device)
	if err != nil {
		return nil, fmt.Errorf("cannot resolve %s: %w", device, err)
	}
	if !validPinnedRealpath(resolved, env.requireBlock) {
		return nil, fmt.Errorf("invalid resolved root device path %q", resolved)
	}
	info, err := env.stat(resolved)
	if err != nil {
		return nil, fmt.Errorf("cannot stat %s: %w", resolved, err)
	}
	rdev, err := devMajorMinor(info, env.requireBlock)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", resolved, err)
	}
	content := fmt.Sprintf("device=%s\nrealpath=%s\nrdev=%s\n", device, resolved, rdev)
	if err := env.writeAtomic(filepath.Dir(env.pinPath), filepath.Base(env.pinPath), content); err != nil {
		return nil, err
	}
	fmt.Fprintf(env.stdout, "regalia-unlock: pinned root device %s -> %s (%s)\n", device, resolved, rdev)
	return &rootDevicePin{Device: device, Realpath: resolved, Rdev: rdev}, nil
}

func readRootDevicePin(expectedDevice string, env pinEnv) (*rootDevicePin, error) {
	if !bootcfg.ValidRootDevice(expectedDevice) {
		return nil, errors.New("device must be /dev/disk/by-uuid/<canonical lowercase uuid>")
	}
	info, err := env.lstat(env.pinPath)
	if err != nil {
		return nil, fmt.Errorf("cannot stat root device pin %s: %w", env.pinPath, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 || st.Uid != uint32(env.euid()) {
		return nil, fmt.Errorf("invalid root device pin %s", env.pinPath)
	}
	raw, err := env.readFile(env.pinPath)
	if err != nil {
		return nil, fmt.Errorf("cannot read root device pin %s: %w", env.pinPath, err)
	}
	var pin rootDevicePin
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" {
			return nil, fmt.Errorf("malformed root device pin %s", env.pinPath)
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || v == "" || seen[k] {
			return nil, fmt.Errorf("malformed root device pin %s", env.pinPath)
		}
		seen[k] = true
		switch k {
		case "device":
			pin.Device = v
		case "realpath":
			pin.Realpath = v
		case "rdev":
			pin.Rdev = v
		default:
			return nil, fmt.Errorf("unexpected field %q in root device pin %s", k, env.pinPath)
		}
	}
	if len(seen) != 3 || pin.Device != expectedDevice || !validPinnedRealpath(pin.Realpath, env.requireBlock) || pin.Rdev == "" {
		return nil, fmt.Errorf("root device pin %s does not match %s", env.pinPath, expectedDevice)
	}
	return &pin, nil
}

// attachPinnedRootDevice verifies the pinned backing block device still has the recorded major:minor
// and replaces this process with systemd-cryptsetup attach on that exact backing device node.
func attachPinnedRootDevice(device string, env pinEnv) error {
	pin, err := readRootDevicePin(device, env)
	if err != nil {
		return err
	}
	info, err := env.stat(pin.Realpath)
	if err != nil {
		return fmt.Errorf("cannot stat pinned root device %s: %w", pin.Realpath, err)
	}
	rdev, err := devMajorMinor(info, env.requireBlock)
	if err != nil {
		return fmt.Errorf("%s: %w", pin.Realpath, err)
	}
	if rdev != pin.Rdev {
		return fmt.Errorf("pinned root device %s identity changed: got %s, want %s", pin.Realpath, rdev, pin.Rdev)
	}
	fmt.Fprintf(env.stderr, "regalia-unlock: attaching root from %s (%s) via %s\n", pin.Realpath, pin.Rdev, stubSiteCredential)
	return env.execve(cryptsetupBinary, []string{cryptsetupBinary, "attach", "root", pin.Realpath, "none", cryptsetupOptions}, os.Environ())
}

// openRootDeviceForAgent opens the root volume for LUKS2 header inspection. When pinPath is set
// (the initrd service path via REGALIA_ROOT_DEVICE_PIN), it opens the exact backing device pinned
// for cryptsetup and verifies the opened file descriptor's major:minor matches, refusing any mismatch.
func openRootDeviceForAgent(expectedDevice, pinPath string, env pinEnv) (*os.File, string, error) {
	if pinPath == "" {
		f, err := env.open(expectedDevice)
		if err != nil {
			return nil, "", errors.New("cannot open " + expectedDevice)
		}
		return f, expectedDevice, nil
	}
	env.pinPath = pinPath
	pin, err := readRootDevicePin(expectedDevice, env)
	if err != nil {
		return nil, "", err
	}
	f, err := env.open(pin.Realpath)
	if err != nil {
		return nil, "", errors.New("cannot open " + pin.Realpath)
	}
	info, err := env.statFD(f)
	if err != nil {
		f.Close()
		return nil, "", fmt.Errorf("cannot stat opened %s: %w", pin.Realpath, err)
	}
	rdev, err := devMajorMinor(info, env.requireBlock)
	if err != nil {
		f.Close()
		return nil, "", fmt.Errorf("%s: %w", pin.Realpath, err)
	}
	if rdev != pin.Rdev {
		f.Close()
		return nil, "", fmt.Errorf("opened root device %s identity mismatch: got %s, want %s", pin.Realpath, rdev, pin.Rdev)
	}
	return f, pin.Realpath, nil
}

func runPinRootDevice(arguments []string, out, diagnostics io.Writer) int {
	if len(arguments) != 2 || arguments[1] == "" {
		fmt.Fprintln(diagnostics, "regalia-unlock: usage: -pin-root-device DEVICE")
		return 1
	}
	if _, err := pinRootDevice(arguments[1], realPinEnv(rootDevicePinPath, out, diagnostics)); err != nil {
		fmt.Fprintf(diagnostics, "regalia-unlock: %v\n", err)
		return 1
	}
	return 0
}

func runCryptsetupAttach(arguments []string, out, diagnostics io.Writer) int {
	if len(arguments) != 2 || arguments[1] == "" {
		fmt.Fprintln(diagnostics, "regalia-unlock: usage: -cryptsetup-attach DEVICE")
		return 1
	}
	if err := attachPinnedRootDevice(arguments[1], realPinEnv(rootDevicePinPath, out, diagnostics)); err != nil {
		fmt.Fprintf(diagnostics, "regalia-unlock: %v\n", err)
		return 1
	}
	return 0
}
