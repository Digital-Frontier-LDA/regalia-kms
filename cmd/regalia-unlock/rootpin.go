package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/bootcfg"
)

// rootDevicePin is the single-resolution identity captured once by regalia-root-device.service
// when /dev/disk/by-uuid/<uuid> appears (before genesis, the label's link), so both systemd-cryptsetup
// and regalia-unlock operate on the exact same backing block device (realpath + major:minor + kernel
// diskseq + LUKS2 header UUID) and never diverge across a udev symlink race or device-number reuse.
type rootDevicePin struct {
	Device   string
	Realpath string
	Rdev     string
	Diskseq  string
	LUKSUUID string
}

var (
	errDiskseqUnavailable   = errors.New("root device diskseq unavailable")
	errRootDiskseqMismatch  = errors.New("root device diskseq mismatch")
	errRootLUKSUUIDMismatch = errors.New("root device LUKS2 UUID mismatch")
	errInvalidRootDevicePin = errors.New("invalid root device pin")
)

type pinEnv struct {
	pinPath      string
	headerPath   string
	devBlockDir  string
	mapperPath   string
	sysfsRoot    string
	evalSymlinks func(string) (string, error)
	stat         func(string) (os.FileInfo, error)
	lstat        func(string) (os.FileInfo, error)
	readFile     func(string) ([]byte, error)
	readDir      func(string) ([]os.DirEntry, error)
	writeAtomic  func(dir, name, content string) error
	open         func(string) (*os.File, error)
	statFD       func(*os.File) (os.FileInfo, error)
	runCmd       func(args ...string) error
	beforeAttach func() error
	euid         func() int
	requireBlock bool
	stdout       io.Writer
	stderr       io.Writer
}

func realPinEnv(pinPath string, stdout, stderr io.Writer) pinEnv {
	return pinEnv{
		pinPath:      pinPath,
		headerPath:   filepath.Join(filepath.Dir(pinPath), rootHeaderName),
		devBlockDir:  "/dev/block",
		mapperPath:   "/dev/mapper/root",
		sysfsRoot:    "/sys",
		evalSymlinks: filepath.EvalSymlinks,
		stat:         os.Stat,
		lstat:        os.Lstat,
		readFile:     os.ReadFile,
		readDir:      os.ReadDir,
		writeAtomic:  writeFile,
		open:         os.Open,
		statFD:       func(f *os.File) (os.FileInfo, error) { return f.Stat() },
		runCmd: func(args ...string) error {
			cmd := exec.Command(cryptsetupBinary, args...)
			cmd.Stdin = os.Stdin
			cmd.Stdout = stdout
			cmd.Stderr = stderr
			return cmd.Run()
		},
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

func validMajorMinor(rdev string) bool {
	maj, min, ok := strings.Cut(rdev, ":")
	if !ok || maj == "" || min == "" {
		return false
	}
	for _, part := range []string{maj, min} {
		for i := 0; i < len(part); i++ {
			if part[i] < '0' || part[i] > '9' {
				return false
			}
		}
	}
	return true
}

func pinnedDevicePath(pin *rootDevicePin, env pinEnv) (string, error) {
	if validMajorMinor(pin.Rdev) {
		dir := env.devBlockDir
		if dir == "" {
			dir = "/dev/block"
		}
		return filepath.Join(dir, pin.Rdev), nil
	}
	if !env.requireBlock && strings.HasPrefix(pin.Rdev, "file:") {
		return pin.Realpath, nil
	}
	return "", fmt.Errorf("invalid pinned root device rdev %q", pin.Rdev)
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

// checkRootDeviceName accepts the UUID link, and the label's, which only the generator's pre-genesis units name. The site
// document's device is held to the UUID link by bootcfg, so an enrolled host cannot come here with the label.
func checkRootDeviceName(device string) error {
	if device != preGenesisLabelDevice && !bootcfg.ValidRootDevice(device) {
		return errors.New("device must be /dev/disk/by-uuid/<canonical lowercase uuid>, or before genesis " + preGenesisLabelDevice)
	}
	return nil
}

func effectiveSysfsRoot(env pinEnv) string {
	if env.sysfsRoot != "" {
		return env.sysfsRoot
	}
	return "/sys"
}

func validDiskseq(s string) bool {
	if s == "" || s[0] == '0' {
		return false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return err == nil && v > 0 && strconv.FormatUint(v, 10) == s
}

func validLUKS2UUID(uuid string) bool {
	return bootcfg.ValidRootDevice("/dev/disk/by-uuid/" + uuid)
}

func readBlockDiskseq(devDir string, env pinEnv) (string, error) {
	raw, err := env.readFile(filepath.Join(devDir, "diskseq"))
	if err != nil {
		if !os.IsNotExist(err) {
			return "", fmt.Errorf("%w: cannot read %s/diskseq: %v", errDiskseqUnavailable, devDir, err)
		}
		if _, partErr := env.readFile(filepath.Join(devDir, "partition")); partErr != nil {
			return "", fmt.Errorf("%w: missing %s/diskseq", errDiskseqUnavailable, devDir)
		}
		resolved, resErr := env.evalSymlinks(devDir)
		if resErr != nil {
			return "", fmt.Errorf("%w: cannot resolve partition %s: %v", errDiskseqUnavailable, devDir, resErr)
		}
		parent := filepath.Dir(resolved)
		if parent == resolved {
			return "", fmt.Errorf("%w: partition %s has no parent disk", errDiskseqUnavailable, resolved)
		}
		raw, err = env.readFile(filepath.Join(parent, "diskseq"))
		if err != nil {
			return "", fmt.Errorf("%w: cannot read parent %s/diskseq: %v", errDiskseqUnavailable, parent, err)
		}
	}
	diskseq := strings.TrimSpace(string(raw))
	if !validDiskseq(diskseq) {
		return "", fmt.Errorf("%w: invalid diskseq %q for %s", errDiskseqUnavailable, diskseq, devDir)
	}
	return diskseq, nil
}

func readRdevDiskseq(rdev string, env pinEnv) (string, error) {
	return readBlockDiskseq(filepath.Join(effectiveSysfsRoot(env), "dev", "block", rdev), env)
}

func readLUKS2HeaderUUID(device io.ReaderAt) (string, error) {
	var uuid string
	for _, place := range []struct {
		offset int64
		magic  string
	}{{0, "LUKS\xba\xbe"}, {luksMinHeader, "SKUL\xba\xbe"}} {
		found, err := readLUKSHeader(device, place.offset, place.magic)
		if errors.Is(err, errLUKSMagic) || errors.Is(err, errLUKSChecksum) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("%w: %v", errRootLUKSUUIDMismatch, err)
		}
		if found.size != luksMinHeader {
			return "", fmt.Errorf("%w: header size is not 16 KiB", errRootLUKSUUIDMismatch)
		}
		if !validLUKS2UUID(found.uuid) {
			return "", fmt.Errorf("%w: invalid header UUID %q", errRootLUKSUUIDMismatch, found.uuid)
		}
		if uuid != "" && found.uuid != uuid {
			return "", fmt.Errorf("%w: header copies disagree (%s vs %s)", errRootLUKSUUIDMismatch, uuid, found.uuid)
		}
		uuid = found.uuid
	}
	if uuid == "" {
		return "", fmt.Errorf("%w: no valid LUKS2 header copy", errRootLUKSUUIDMismatch)
	}
	return uuid, nil
}

func readPinnedDeviceUUID(pinnedPath, expectedRdev, expectedDiskseq string, env pinEnv) (string, error) {
	f, err := env.open(pinnedPath)
	if err != nil {
		return "", fmt.Errorf("cannot open pinned root device %s: %w", pinnedPath, err)
	}
	defer f.Close()
	info, err := env.statFD(f)
	if err != nil {
		return "", fmt.Errorf("cannot stat pinned root device %s: %w", pinnedPath, err)
	}
	rdev, err := devMajorMinor(info, env.requireBlock)
	if err != nil {
		return "", fmt.Errorf("%s: %w", pinnedPath, err)
	}
	if rdev != expectedRdev {
		return "", fmt.Errorf("pinned root device %s identity changed: got %s, want %s", pinnedPath, rdev, expectedRdev)
	}
	uuid, err := readLUKS2HeaderUUID(f)
	if err != nil {
		return "", err
	}
	afterDiskseq, err := readRdevDiskseq(expectedRdev, env)
	if err != nil {
		return "", err
	}
	if afterDiskseq != expectedDiskseq {
		return "", fmt.Errorf("%w: %s changed from diskseq %s to %s while reading LUKS2 UUID", errRootDiskseqMismatch, pinnedPath, expectedDiskseq, afterDiskseq)
	}
	return uuid, nil
}

// refuseSharedRootLabel refuses when a disk other than the pinned one also claims the root volume's label: udev keeps one
// link per label, so which disk it leads to says nothing of the other. sysfs lists the disks and each one's own header
// is read, not udev's record of it. It sees the disks present now; one that appears later cannot move the pin.
func refuseSharedRootLabel(pinned string, env pinEnv) error {
	blocks := filepath.Join(effectiveSysfsRoot(env), "class", "block")
	entries, err := env.readDir(blocks)
	if err != nil {
		return fmt.Errorf("cannot list the block devices: %w", err)
	}
	for _, entry := range entries {
		raw, err := env.readFile(filepath.Join(blocks, entry.Name(), "dev"))
		if os.IsNotExist(err) {
			continue // a hidden disk (one path of a multipath NVMe) or one just removed: nothing can open it
		}
		if err != nil {
			return fmt.Errorf("cannot read the device number of %s: %w", entry.Name(), err)
		}
		rdev := strings.TrimSpace(string(raw))
		if rdev == pinned {
			continue
		}
		if size, err := env.readFile(filepath.Join(blocks, entry.Name(), "size")); err == nil && strings.TrimSpace(string(size)) == "0" {
			continue // an empty drive or an unused loop device
		}
		claims, err := claimsRootLabel(filepath.Join(env.devBlockDir, rdev), env)
		if err != nil {
			// Not a refusal: a broken disk or a console's virtual drive must not stop a host from being enrolled.
			fmt.Fprintf(env.stderr, "regalia-unlock: cannot read %s (%s), so not whether it carries the root volume's label: %v\n", entry.Name(), rdev, err)
			continue
		}
		if claims {
			return fmt.Errorf("root volume unlock refused: %s and %s both carry the label %s; remove the disk that is not this host's", pinned, rdev, rootLabel)
		}
	}
	return nil
}

func claimsRootLabel(path string, env pinEnv) (bool, error) {
	f, err := env.open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	return hasRootLabel(f)
}

// pinRootDevice resolves the root device's link (checkRootDeviceName) once to its realpath, major:minor,
// kernel diskseq, and LUKS2 header UUID identity and records that pin atomically in env.pinPath.
func pinRootDevice(device string, env pinEnv) (*rootDevicePin, error) {
	if err := checkRootDeviceName(device); err != nil {
		return nil, err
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
	diskseq, err := readRdevDiskseq(rdev, env)
	if err != nil {
		return nil, err
	}
	pinnedPath, err := pinnedDevicePath(&rootDevicePin{Device: device, Realpath: resolved, Rdev: rdev}, env)
	if err != nil {
		return nil, err
	}
	luksUUID, err := readPinnedDeviceUUID(pinnedPath, rdev, diskseq, env)
	if err != nil {
		return nil, err
	}
	if device != preGenesisLabelDevice {
		expectedUUID := strings.TrimPrefix(device, "/dev/disk/by-uuid/")
		if luksUUID != expectedUUID {
			return nil, fmt.Errorf("%w: %s header UUID is %s, want %s", errRootLUKSUUIDMismatch, device, luksUUID, expectedUUID)
		}
	}
	if device == preGenesisLabelDevice {
		if err := refuseSharedRootLabel(rdev, env); err != nil {
			return nil, err
		}
	}
	content := fmt.Sprintf("device=%s\nrealpath=%s\nrdev=%s\ndiskseq=%s\nluks_uuid=%s\n", device, resolved, rdev, diskseq, luksUUID)
	if err := env.writeAtomic(filepath.Dir(env.pinPath), filepath.Base(env.pinPath), content); err != nil {
		return nil, err
	}
	fmt.Fprintf(env.stdout, "regalia-unlock: pinned root device %s -> %s (%s) diskseq=%s luks_uuid=%s\n", device, resolved, rdev, diskseq, luksUUID)
	return &rootDevicePin{Device: device, Realpath: resolved, Rdev: rdev, Diskseq: diskseq, LUKSUUID: luksUUID}, nil
}

func readRootDevicePin(expectedDevice string, env pinEnv) (*rootDevicePin, error) {
	if err := checkRootDeviceName(expectedDevice); err != nil {
		return nil, err
	}
	info, err := env.lstat(env.pinPath)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot stat %s: %v", errInvalidRootDevicePin, env.pinPath, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || !info.Mode().IsRegular() || info.Mode().Perm() != 0o644 || st.Uid != uint32(env.euid()) {
		return nil, fmt.Errorf("%w: %s", errInvalidRootDevicePin, env.pinPath)
	}
	raw, err := env.readFile(env.pinPath)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot read %s: %v", errInvalidRootDevicePin, env.pinPath, err)
	}
	var pin rootDevicePin
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" {
			return nil, fmt.Errorf("%w: malformed %s", errInvalidRootDevicePin, env.pinPath)
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || v == "" || seen[k] {
			return nil, fmt.Errorf("%w: malformed %s", errInvalidRootDevicePin, env.pinPath)
		}
		seen[k] = true
		switch k {
		case "device":
			pin.Device = v
		case "realpath":
			pin.Realpath = v
		case "rdev":
			pin.Rdev = v
		case "diskseq":
			pin.Diskseq = v
		case "luks_uuid":
			pin.LUKSUUID = v
		default:
			return nil, fmt.Errorf("%w: unexpected field %q in %s", errInvalidRootDevicePin, k, env.pinPath)
		}
	}
	if len(seen) != 5 || pin.Device != expectedDevice || !validPinnedRealpath(pin.Realpath, env.requireBlock) || pin.Rdev == "" {
		return nil, fmt.Errorf("%w: %s does not match %s", errInvalidRootDevicePin, env.pinPath, expectedDevice)
	}
	if env.requireBlock && !validMajorMinor(pin.Rdev) {
		return nil, fmt.Errorf("%w: %s has invalid rdev %q", errInvalidRootDevicePin, env.pinPath, pin.Rdev)
	}
	if !validDiskseq(pin.Diskseq) {
		return nil, fmt.Errorf("%w: %s has invalid diskseq %q", errInvalidRootDevicePin, env.pinPath, pin.Diskseq)
	}
	if !validLUKS2UUID(pin.LUKSUUID) {
		return nil, fmt.Errorf("%w: %s has invalid luks_uuid %q", errInvalidRootDevicePin, env.pinPath, pin.LUKSUUID)
	}
	if expectedDevice != preGenesisLabelDevice {
		expectedUUID := strings.TrimPrefix(expectedDevice, "/dev/disk/by-uuid/")
		if pin.LUKSUUID != expectedUUID {
			return nil, fmt.Errorf("%w: pin luks_uuid is %s, want %s", errRootLUKSUUIDMismatch, pin.LUKSUUID, expectedUUID)
		}
	}
	return &pin, nil
}

func logRootMappingStatusWith(volume string, lstat func(string) (os.FileInfo, error), diagnostics io.Writer) {
	if volume == "" || diagnostics == nil {
		return
	}
	if lstat == nil {
		lstat = os.Lstat
	}
	_, err := lstat(volume)
	switch {
	case os.IsNotExist(err):
		fmt.Fprintf(diagnostics, "regalia-unlock: root mapping %s=absent\n", volume)
	case err == nil:
		fmt.Fprintf(diagnostics, "regalia-unlock: root mapping %s=present\n", volume)
	default:
		fmt.Fprintf(diagnostics, "regalia-unlock: root mapping %s=error(%v)\n", volume, err)
	}
}

func logRootMappingStatus(volume string, diagnostics io.Writer) {
	logRootMappingStatusWith(volume, os.Lstat, diagnostics)
}

func detachRootOnVerifyFailure(cause error, env pinEnv) error {
	if detachErr := env.runCmd("detach", "root"); detachErr != nil {
		return fmt.Errorf("FATAL: %w; failed to detach root mapping: %w", cause, detachErr)
	}
	return cause
}

// verifyMappingSlave inspects sysfs for the opened dm mapping's backing slave and requires that
// it has exactly one slave whose major:minor and kernel diskseq equal the pinned device identity.
func verifyMappingSlave(pin *rootDevicePin, env pinEnv) error {
	mapperPath := env.mapperPath
	if mapperPath == "" {
		mapperPath = "/dev/mapper/root"
	}
	sysfsRoot := effectiveSysfsRoot(env)
	resolved, err := env.evalSymlinks(mapperPath)
	if err != nil {
		return fmt.Errorf("cannot resolve mapped root %s: %w", mapperPath, err)
	}
	var slavesDir string
	if base := filepath.Base(resolved); strings.HasPrefix(base, "dm-") {
		slavesDir = filepath.Join(sysfsRoot, "block", base, "slaves")
	} else {
		info, err := env.stat(resolved)
		if err != nil {
			return fmt.Errorf("cannot stat mapped root %s: %w", resolved, err)
		}
		dmRdev, err := devMajorMinor(info, env.requireBlock)
		if err != nil {
			return fmt.Errorf("mapped root %s: %w", resolved, err)
		}
		slavesDir = filepath.Join(sysfsRoot, "dev", "block", dmRdev, "slaves")
	}
	entries, err := env.readDir(slavesDir)
	if err != nil {
		return fmt.Errorf("cannot read slaves of %s: %w", mapperPath, err)
	}
	if len(entries) != 1 {
		return fmt.Errorf("mapped root %s expected 1 backing slave, got %d", mapperPath, len(entries))
	}
	slavePath := filepath.Join(slavesDir, entries[0].Name())
	devRaw, err := env.readFile(filepath.Join(slavePath, "dev"))
	if err != nil {
		return fmt.Errorf("cannot read backing slave identity for %s: %w", mapperPath, err)
	}
	slaveRdev := strings.TrimSpace(string(devRaw))
	if slaveRdev != pin.Rdev {
		return fmt.Errorf("mapped root %s backing device mismatch: got %s, want %s", mapperPath, slaveRdev, pin.Rdev)
	}
	slaveDiskseq, err := readBlockDiskseq(slavePath, env)
	if err != nil {
		return err
	}
	if slaveDiskseq != pin.Diskseq {
		return fmt.Errorf("%w: mapped root %s backing slave %s has diskseq %s, want %s", errRootDiskseqMismatch, mapperPath, entries[0].Name(), slaveDiskseq, pin.Diskseq)
	}
	return nil
}

// readPinnedRootHeader checks the pinned device's diskseq, opens the pinned device, requires the recorded
// major:minor of the open descriptor, reads and checks the LUKS2 header shape and UUID through that same
// descriptor, and re-checks diskseq before returning. It is closed again before the prompt, which may wait for hours.
func readPinnedRootHeader(pinnedPath string, pin *rootDevicePin, env pinEnv) ([]byte, error) {
	curDiskseq, err := readRdevDiskseq(pin.Rdev, env)
	if err != nil {
		return nil, err
	}
	if curDiskseq != pin.Diskseq {
		return nil, fmt.Errorf("%w: %s has diskseq %s, want %s", errRootDiskseqMismatch, pinnedPath, curDiskseq, pin.Diskseq)
	}
	f, err := env.open(pinnedPath)
	if err != nil {
		return nil, fmt.Errorf("cannot open pinned root device %s: %w", pinnedPath, err)
	}
	defer f.Close()
	info, err := env.statFD(f)
	if err != nil {
		return nil, fmt.Errorf("cannot stat pinned root device %s: %w", pinnedPath, err)
	}
	rdev, err := devMajorMinor(info, env.requireBlock)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", pinnedPath, err)
	}
	if rdev != pin.Rdev {
		return nil, fmt.Errorf("pinned root device %s identity changed: got %s, want %s", pinnedPath, rdev, pin.Rdev)
	}
	header, err := readRootHeader(f)
	if err != nil {
		return nil, err
	}
	hdrUUID, err := readLUKS2HeaderUUID(bytes.NewReader(header))
	if err != nil {
		return nil, err
	}
	if hdrUUID != pin.LUKSUUID {
		return nil, fmt.Errorf("%w: %s header UUID is %s, want %s", errRootLUKSUUIDMismatch, pinnedPath, hdrUUID, pin.LUKSUUID)
	}
	afterDiskseq, err := readRdevDiskseq(pin.Rdev, env)
	if err != nil {
		return nil, err
	}
	if afterDiskseq != pin.Diskseq {
		return nil, fmt.Errorf("%w: %s changed from diskseq %s to %s while reading header", errRootDiskseqMismatch, pinnedPath, pin.Diskseq, afterDiskseq)
	}
	return header, nil
}

// attachPinnedRootDevice verifies the pinned backing block device still has the recorded major:minor,
// kernel diskseq, and LUKS2 header UUID, and that its LUKS2 header has the one shape the image creates
// (rootheader.go), before anything prompts, hands systemd-cryptsetup the non-repointable /dev/block/<maj>:<min>
// path (never the by-uuid or by-label symlink) with the checked copy of the header, so that it reads no header
// from the disk, and verifies after attach that the resulting dm mapping's slave equals the pinned major:minor
// and kernel diskseq (closing the mapping and refusing on any mismatch).
func attachPinnedRootDevice(device string, env pinEnv) error {
	pin, err := readRootDevicePin(device, env)
	if err != nil {
		return err
	}
	pinnedPath, err := pinnedDevicePath(pin, env)
	if err != nil {
		return err
	}
	header, err := readPinnedRootHeader(pinnedPath, pin, env)
	if err != nil {
		return err
	}
	resolved, err := env.evalSymlinks(device)
	if err != nil {
		return fmt.Errorf("cannot resolve %s: %w", device, err)
	}
	curInfo, err := env.stat(resolved)
	if err != nil {
		return fmt.Errorf("cannot stat %s: %w", resolved, err)
	}
	curRdev, err := devMajorMinor(curInfo, env.requireBlock)
	if err != nil {
		return fmt.Errorf("%s: %w", resolved, err)
	}
	if curRdev != pin.Rdev {
		return fmt.Errorf("root device %s changed from pinned %s to %s", device, pin.Rdev, curRdev)
	}
	curDiskseq, err := readRdevDiskseq(curRdev, env)
	if err != nil {
		return err
	}
	if curDiskseq != pin.Diskseq {
		return fmt.Errorf("%w: %s has diskseq %s, want %s", errRootDiskseqMismatch, device, curDiskseq, pin.Diskseq)
	}
	if device == preGenesisLabelDevice { // again: the pin was made when the first disk with the label appeared
		if err := refuseSharedRootLabel(pin.Rdev, env); err != nil {
			return err
		}
	}
	if env.beforeAttach != nil {
		if err := env.beforeAttach(); err != nil {
			return err
		}
	}
	if err := writeRootHeader(env.headerPath, header); err != nil {
		return err
	}
	defer os.Remove(env.headerPath) // the mapping does not need it once it exists
	fmt.Fprintf(env.stderr, "regalia-unlock: attaching root from %s (%s)\n", pinnedPath, pin.Rdev)
	if err := env.runCmd("attach", "root", pinnedPath, "none", cryptsetupOptions+",header="+env.headerPath); err != nil {
		return err
	}
	if err := verifyMappingSlave(pin, env); err != nil {
		return detachRootOnVerifyFailure(err, env)
	}
	return nil
}

// verifyPinnedRootDevice runs in regalia-root-verify.service (G1 & G2), ordered After=
// systemd-cryptsetup@root.service and Before= cryptsetup.target and every mount of /dev/mapper/root.
// Any failure — including a missing, unreadable, or malformed pin after attach, or a backing-device
// mismatch — closes the mapping and refuses the boot; a failed detach is FATAL.
func verifyPinnedRootDevice(device string, env pinEnv) error {
	pin, err := readRootDevicePin(device, env)
	if err != nil {
		return detachRootOnVerifyFailure(err, env)
	}
	if err := verifyMappingSlave(pin, env); err != nil {
		return detachRootOnVerifyFailure(err, env)
	}
	mapperPath := env.mapperPath
	if mapperPath == "" {
		mapperPath = "/dev/mapper/root"
	}
	fmt.Fprintf(env.stdout, "regalia-unlock: verified root mapping %s -> %s (diskseq=%s)\n", mapperPath, pin.Rdev, pin.Diskseq)
	return nil
}

// openRootDeviceForAgent opens the root volume for LUKS2 header inspection. When pinPath is set
// (the initrd service path via REGALIA_ROOT_DEVICE_PIN), it opens the exact /dev/block/<maj>:<min>
// device pinned for cryptsetup and verifies its major:minor, kernel diskseq, and LUKS2 header UUID
// match the pin, refusing any mismatch.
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
	pinnedPath, err := pinnedDevicePath(pin, env)
	if err != nil {
		return nil, "", err
	}
	curDiskseq, err := readRdevDiskseq(pin.Rdev, env)
	if err != nil {
		return nil, "", err
	}
	if curDiskseq != pin.Diskseq {
		return nil, "", fmt.Errorf("%w: %s has diskseq %s, want %s", errRootDiskseqMismatch, pinnedPath, curDiskseq, pin.Diskseq)
	}
	f, err := env.open(pinnedPath)
	if err != nil {
		return nil, "", errors.New("cannot open " + pinnedPath)
	}
	info, err := env.statFD(f)
	if err != nil {
		f.Close()
		return nil, "", fmt.Errorf("cannot stat opened %s: %w", pinnedPath, err)
	}
	rdev, err := devMajorMinor(info, env.requireBlock)
	if err != nil {
		f.Close()
		return nil, "", fmt.Errorf("%s: %w", pinnedPath, err)
	}
	if rdev != pin.Rdev {
		f.Close()
		return nil, "", fmt.Errorf("opened root device %s identity mismatch: got %s, want %s", pinnedPath, rdev, pin.Rdev)
	}
	afterDiskseq, err := readRdevDiskseq(pin.Rdev, env)
	if err != nil {
		f.Close()
		return nil, "", err
	}
	if afterDiskseq != pin.Diskseq {
		f.Close()
		return nil, "", fmt.Errorf("%w: %s changed from diskseq %s to %s while opening", errRootDiskseqMismatch, pinnedPath, pin.Diskseq, afterDiskseq)
	}
	hdrUUID, err := readLUKS2HeaderUUID(f)
	if err != nil {
		f.Close()
		return nil, "", err
	}
	if hdrUUID != pin.LUKSUUID {
		f.Close()
		return nil, "", fmt.Errorf("%w: %s header UUID is %s, want %s", errRootLUKSUUIDMismatch, pinnedPath, hdrUUID, pin.LUKSUUID)
	}
	return f, pinnedPath, nil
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
		logRootMappingStatus("/dev/mapper/root", diagnostics)
		return 1
	}
	return 0
}

func runVerifyRootDevice(arguments []string, out, diagnostics io.Writer) int {
	if len(arguments) != 2 || arguments[1] == "" {
		fmt.Fprintln(diagnostics, "regalia-unlock: usage: -verify-root-device DEVICE")
		return 1
	}
	if err := verifyPinnedRootDevice(arguments[1], realPinEnv(rootDevicePinPath, out, diagnostics)); err != nil {
		fmt.Fprintf(diagnostics, "regalia-unlock: %v\n", err)
		logRootMappingStatus("/dev/mapper/root", diagnostics)
		return 1
	}
	return 0
}
