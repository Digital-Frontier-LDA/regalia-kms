package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/bootcfg"
)

const (
	cryptsetupBinary       = "/usr/lib/systemd/systemd-cryptsetup"
	cryptsetupOptions      = "luks,x-initrd.attach,tries=0,timeout=0,x-systemd.device-timeout=0"
	rootLabel              = "regalia-root" // install-host.sh writes it
	preGenesisLabelDevice  = "/dev/disk/by-label/" + rootLabel
	cryptsetupRootUnitName = "systemd-cryptsetup@root.service"
	pinRootDeviceUnitName  = "regalia-root-device.service"
	verifyRootUnitName     = "regalia-root-verify.service"
	rootDevicePinPath      = "/run/regalia-root-device"
	rootHeaderUnitName     = "regalia-root-header.service"
	rootHeaderDirName      = "regalia-root-header" // beside the pin: that unit's directory, for the checked header
	rootDevicePinEnvVar    = "REGALIA_ROOT_DEVICE_PIN"
	bakedCmdlinePath       = "/usr/lib/regalia/cmdline"
	initrdFstabPath        = "/etc/fstab"
)

var varMountUnits = []string{"sysroot-var.mount", "var.mount"}

type generatorEnv struct {
	stubDir          string
	cmdlinePath      string
	bakedCmdlinePath string
	fstabPath        string
	lstat            func(string) (os.FileInfo, error)
	readFile         func(string) ([]byte, error)
	readDir          func(string) ([]os.DirEntry, error)
	mkdirAll         func(string, os.FileMode) error
	writeFile        func(string, []byte, os.FileMode) error
	symlink          func(string, string) error
	remove           func(string) error
	stderr           io.Writer
}

func realGeneratorEnv(stubDir string, stderr io.Writer) generatorEnv {
	return generatorEnv{
		stubDir:          stubDir,
		cmdlinePath:      "/proc/cmdline",
		bakedCmdlinePath: bakedCmdlinePath,
		fstabPath:        initrdFstabPath,
		lstat:            os.Lstat,
		readFile:         os.ReadFile,
		readDir:          os.ReadDir,
		mkdirAll:         os.MkdirAll,
		writeFile:        os.WriteFile,
		symlink:          os.Symlink,
		remove:           os.Remove,
		stderr:           stderr,
	}
}

// runCryptsetupGenerator is invoked by systemd in the initrd via the symlink
// /usr/lib/systemd/system-generators/regalia-cryptsetup-generator -> /usr/bin/regalia-unlock.
// systemd passes: normal-dir early-dir late-dir. We ALWAYS write to early-dir so our unit
// strictly shadows systemd-cryptsetup-generator's etc/crypttab unit in normal-dir (C2).
func runCryptsetupGenerator(arguments []string, diagnostics io.Writer) int {
	var targetDir string
	switch {
	case len(arguments) >= 2 && arguments[1] != "":
		targetDir = arguments[1]
	case len(arguments) >= 1 && arguments[0] != "":
		targetDir = arguments[0]
	default:
		fmt.Fprintln(diagnostics, "regalia-cryptsetup-generator: usage: regalia-cryptsetup-generator normal-dir [early-dir [late-dir]]")
		return 1
	}
	if err := generateCryptsetup(targetDir, realGeneratorEnv(stubCredentials, diagnostics)); err != nil {
		fmt.Fprintf(diagnostics, "regalia-cryptsetup-generator: %v\n", err)
		return 1
	}
	return 0
}

// systemdEscapePath implements systemd's unit_name_from_path escaping:
// clean and strip leading/trailing '/', escape bytes outside [a-zA-Z0-9:_.]
// (and a leading '.') as \xNN, and map '/' to '-'.
func systemdEscapePath(path string) string {
	cleaned := filepath.Clean(path)
	trimmed := strings.Trim(cleaned, "/")
	if trimmed == "" {
		return "-"
	}
	var b strings.Builder
	for i := 0; i < len(trimmed); i++ {
		c := trimmed[i]
		switch {
		case c == '/':
			b.WriteByte('-')
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == ':' || c == '_' || (c == '.' && i > 0):
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, `\x%02x`, c)
		}
	}
	return b.String()
}

// cmdlineMatchesBaked reports whether /proc/cmdline equals the UKI's baked cmdline copy
// byte for byte, allowing at most a single trailing newline difference. An empty baked copy
// is always refused.
func cmdlineMatchesBaked(procRaw, bakedRaw []byte) bool {
	if len(bytes.TrimSuffix(bakedRaw, []byte("\n"))) == 0 {
		return false
	}
	if bytes.Equal(procRaw, bakedRaw) {
		return true
	}
	if len(procRaw) == len(bakedRaw)+1 && procRaw[len(procRaw)-1] == '\n' && bytes.Equal(procRaw[:len(bakedRaw)], bakedRaw) {
		return true
	}
	if len(bakedRaw) == len(procRaw)+1 && bakedRaw[len(bakedRaw)-1] == '\n' && bytes.Equal(bakedRaw[:len(procRaw)], procRaw) {
		return true
	}
	return false
}

func checkCmdlineMatchesBaked(env generatorEnv) error {
	info, err := env.lstat(env.bakedCmdlinePath)
	if err != nil {
		return fmt.Errorf("cannot stat baked cmdline %s: %w", env.bakedCmdlinePath, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("baked cmdline %s is not a regular file", env.bakedCmdlinePath)
	}
	bakedRaw, err := env.readFile(env.bakedCmdlinePath)
	if err != nil {
		return fmt.Errorf("cannot read baked cmdline %s: %w", env.bakedCmdlinePath, err)
	}
	procRaw, err := env.readFile(env.cmdlinePath)
	if err != nil {
		return fmt.Errorf("cannot read kernel cmdline %s: %w", env.cmdlinePath, err)
	}
	if !cmdlineMatchesBaked(procRaw, bakedRaw) {
		return errors.New("kernel command line does not match baked UKI cmdline")
	}
	return nil
}

func checkFstabEmpty(env generatorEnv) error {
	info, err := env.lstat(env.fstabPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot stat %s: %w", env.fstabPath, err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", env.fstabPath)
	}
	raw, err := env.readFile(env.fstabPath)
	if err != nil {
		return fmt.Errorf("cannot read %s: %w", env.fstabPath, err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			return fmt.Errorf("%s contains non-comment entry", env.fstabPath)
		}
	}
	return nil
}

// generateCryptsetup writes systemd-cryptsetup@root.service into earlyDir (C1, C2, C3, G1):
//   - G1 by construction: before any root attach, require /proc/cmdline to equal the UKI's baked
//     /usr/lib/regalia/cmdline byte for byte (at most one trailing newline) and /etc/fstab to have
//     no non-comment lines; otherwise refuse the boot (emergency.target, no attach).
//   - If regalia.site.cred exists: validate strictly as /dev/disk/by-uuid/<canonical lowercase uuid>
//     (C1) and attach that exact device; if unreadable, non-regular, or invalid, write a refusing unit
//     and NEVER fall back to LABEL=regalia-root (C3).
//   - If regalia.site.cred is absent: allow the LABEL=regalia-root fallback ONLY when /.extra/global_credentials
//     has no entries AND gated by ExecStartPre=/usr/bin/regalia-unlock -pregenesis-check after
//     regalia-boot-render.service has proven pre-genesis (pregenesis.go:44-60, C3). The label's device is pinned,
//     its header checked and the mapping verified by the same units as the UUID's.
func generateCryptsetup(earlyDir string, env generatorEnv) error {
	if err := checkCmdlineMatchesBaked(env); err != nil {
		fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: %v; refusing boot before root attach\n", err)
		return writeRefuseUnit(earlyDir, env, "cmdline-mismatch")
	}
	if err := checkFstabEmpty(env); err != nil {
		fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: %v; refusing boot before root attach\n", err)
		return writeRefuseUnit(earlyDir, env, "non-empty-fstab")
	}
	sitePath := filepath.Join(env.stubDir, "regalia.site.cred")
	info, err := env.lstat(sitePath)
	if err == nil {
		if !info.Mode().IsRegular() {
			fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: %s is not a regular file; refusing root unlock (no label fallback)\n", sitePath)
			return writeRefuseUnit(earlyDir, env, "")
		}
		raw, readErr := env.readFile(sitePath)
		if readErr != nil {
			fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: cannot read %s: %v; refusing root unlock (no label fallback)\n", sitePath, readErr)
			return writeRefuseUnit(earlyDir, env, "")
		}
		site, parseErr := bootcfg.ReadSite(raw)
		if parseErr != nil || !bootcfg.ValidRootDevice(site.Device) {
			fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: invalid %s: %v; refusing root unlock (no label fallback)\n", sitePath, parseErr)
			return writeRefuseUnit(earlyDir, env, "")
		}
		return writeAttachUnit(earlyDir, env, site.Device, false)
	}
	if !os.IsNotExist(err) {
		fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: cannot stat %s: %v; refusing root unlock (no label fallback)\n", sitePath, err)
		return writeRefuseUnit(earlyDir, env, "")
	}

	// regalia.site.cred is absent: check whether any other stub credentials exist.
	dirInfo, dirErr := env.lstat(env.stubDir)
	if dirErr != nil && !os.IsNotExist(dirErr) {
		fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: cannot stat %s: %v; refusing root unlock (no label fallback)\n", env.stubDir, dirErr)
		return writeRefuseUnit(earlyDir, env, "")
	}
	if dirErr == nil {
		if !dirInfo.IsDir() {
			fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: %s is not a directory; refusing root unlock (no label fallback)\n", env.stubDir)
			return writeRefuseUnit(earlyDir, env, "")
		}
		entries, readDirErr := env.readDir(env.stubDir)
		if readDirErr != nil || len(entries) > 0 {
			fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: stub enrolment state present without regalia.site.cred; refusing root unlock (no label fallback)\n")
			return writeRefuseUnit(earlyDir, env, "")
		}
	}

	return writeAttachUnit(earlyDir, env, preGenesisLabelDevice, true)
}

func writeAttachUnit(earlyDir string, env generatorEnv, device string, preGenesis bool) error {
	deviceUnit := systemdEscapePath(device) + ".device"
	unitPath := filepath.Join(earlyDir, cryptsetupRootUnitName)
	headerUnitPath := filepath.Join(earlyDir, rootHeaderUnitName)
	pinUnitPath := filepath.Join(earlyDir, pinRootDeviceUnitName)
	verifyUnitPath := filepath.Join(earlyDir, verifyRootUnitName)
	cleanup := func() {
		if env.remove != nil {
			_ = env.remove(unitPath)
			_ = env.remove(headerUnitPath)
			_ = env.remove(pinUnitPath)
			_ = env.remove(verifyUnitPath)
		}
	}

	sourcePath := "SourcePath=" + stubSiteCredential + "\n"
	if preGenesis {
		sourcePath = "" // there is no site credential to name
	}

	// The directory of the checked header, for the whole initrd. The header holds the keyslots, so the directory ends
	// before the root filesystem takes over. It is a unit of its own because of that end: systemd carries a stop along
	// Requires=, and /var's mount requires the verification, which requires the attach, which requires the pin unit. Were
	// the directory the pin unit's, or this unit required by any of them, switch-root would unmount /var and close the
	// volume. So it is only wanted, and the pin unit refuses without its directory (rootheader.go).
	header := "# Automatically generated by regalia-cryptsetup-generator\n\n" +
		"[Unit]\n" +
		"Description=Keep the checked LUKS2 header of the root device during the initrd\n" +
		"DefaultDependencies=no\n" +
		"Conflicts=initrd-switch-root.target shutdown.target\n" +
		"Before=initrd-switch-root.target shutdown.target\n\n" +
		"[Service]\n" +
		"Type=oneshot\n" +
		"RemainAfterExit=yes\n" +
		"RuntimeDirectory=" + rootHeaderDirName + "\n" +
		"RuntimeDirectoryMode=0700\n" +
		"ExecStart=/usr/bin/true\n" // systemd makes the directory when it runs a command
	if err := env.writeFile(headerUnitPath, []byte(header), 0o644); err != nil {
		cleanup()
		return err
	}
	// That unit's own Conflicts= does not end it in every boot. Switch-root isolates initrd-switch-root.target, which pulls
	// in initrd-fs.target, /var's mount and so the pin unit, whose Wants= asks for a start of this unit in the transaction
	// that is to stop it. Seen from the target neither job is binding, and systemd 257 drops one by which unit it comes to
	// first in a hash table with a random key: at this unit it drops the stop, at the target the start
	// (src/core/transaction.c, delete_one_unmergeable_job). Conflicts= in the target makes the stop binding, so it wins.
	// The service that then switches root removes the directory whatever became of the unit; if that fails the boot goes on,
	// as only root can read the copy, and root with access to the disk can read the disk's own header.
	for _, dropin := range []struct{ unit, text string }{
		{"initrd-switch-root.target", "[Unit]\nConflicts=" + rootHeaderUnitName + "\nAfter=" + rootHeaderUnitName + "\n"},
		{"initrd-switch-root.service", "[Service]\nExecStartPre=-/usr/bin/rm -rf -- /run/" + rootHeaderDirName + "\n"},
	} {
		dir := filepath.Join(earlyDir, dropin.unit+".d")
		if err := env.mkdirAll(dir, 0o755); err != nil {
			cleanup()
			return err
		}
		if err := env.writeFile(filepath.Join(dir, "50-regalia-root-header.conf"), []byte(dropin.text), 0o644); err != nil {
			cleanup()
			return err
		}
	}

	var pin strings.Builder
	pin.WriteString("# Automatically generated by regalia-cryptsetup-generator\n\n")
	pin.WriteString("[Unit]\n")
	pin.WriteString("Description=Pin resolved root block device\n")
	pin.WriteString(sourcePath)
	pin.WriteString("DefaultDependencies=no\n")
	pin.WriteString("BindsTo=" + deviceUnit + "\n")
	pin.WriteString("After=" + deviceUnit + "\n")
	pin.WriteString("Wants=" + rootHeaderUnitName + "\n") // never Requires=: see above
	pin.WriteString("After=" + rootHeaderUnitName + "\n")
	pin.WriteString("Conflicts=umount.target\n")
	pin.WriteString("OnFailure=emergency.target\n")
	// As the attach and the verification: they require this unit, so an isolate that stopped it would stop them.
	pin.WriteString("IgnoreOnIsolate=true\n")
	pin.WriteString("Before=umount.target\n\n")
	pin.WriteString("[Service]\n")
	pin.WriteString("Type=oneshot\n")
	pin.WriteString("RemainAfterExit=yes\n")
	pin.WriteString("StandardOutput=journal+console\n")
	pin.WriteString("StandardError=journal+console\n")
	pin.WriteString(fmt.Sprintf("ExecStart=/usr/bin/regalia-unlock -pin-root-device '%s'\n", device))
	if err := env.writeFile(pinUnitPath, []byte(pin.String()), 0o644); err != nil {
		cleanup()
		return err
	}

	var b strings.Builder
	b.WriteString("# Automatically generated by regalia-cryptsetup-generator\n\n")
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Cryptography Setup for root\n")
	b.WriteString("Documentation=man:crypttab(5) man:systemd-cryptsetup-generator(8) man:systemd-cryptsetup@.service(8)\n")
	b.WriteString(sourcePath)
	b.WriteString("DefaultDependencies=no\n")
	b.WriteString("After=cryptsetup-pre.target systemd-udevd-kernel.socket systemd-tpm2-setup-early.service\n")
	if preGenesis {
		b.WriteString("Wants=regalia-boot-render.service\n")
		b.WriteString("After=regalia-boot-render.service\n")
	}
	b.WriteString("Before=blockdev@dev-mapper-root.target\n")
	b.WriteString("Wants=blockdev@dev-mapper-root.target\n")
	b.WriteString("Before=cryptsetup.target\n")
	b.WriteString("BindsTo=" + deviceUnit + "\n")
	b.WriteString("Requires=" + pinRootDeviceUnitName + "\n")
	b.WriteString("After=" + deviceUnit + " " + pinRootDeviceUnitName + "\n")
	// A refused or failed attach ends the boot (rd.emergency=reboot). Without this, a label fallback that the
	// pre-genesis check refuses would leave the mount of /dev/mapper/root waiting without end.
	b.WriteString("OnFailure=emergency.target\n")
	b.WriteString("IgnoreOnIsolate=true\n")
	b.WriteString("Conflicts=umount.target\n")
	b.WriteString("Before=umount.target\n\n")
	b.WriteString("[Service]\n")
	b.WriteString("Type=oneshot\n")
	b.WriteString("RemainAfterExit=yes\n")
	b.WriteString("TimeoutSec=infinity\n")
	b.WriteString("KeyringMode=shared\n")
	b.WriteString("OOMScoreAdjust=500\n")
	if preGenesis {
		b.WriteString("ExecStartPre=/usr/bin/regalia-unlock -pregenesis-check\n")
	}
	b.WriteString("StandardError=journal+console\n")
	b.WriteString(fmt.Sprintf("ExecStart=/usr/bin/regalia-unlock -cryptsetup-attach '%s'\n", device))
	b.WriteString(fmt.Sprintf("ExecStop=%s detach 'root'\n", cryptsetupBinary))

	if err := env.writeFile(unitPath, []byte(b.String()), 0o644); err != nil {
		cleanup()
		return err
	}
	// Match x-systemd.device-timeout=0 so the .device unit never times out at the 90 s default.
	dropinDir := filepath.Join(earlyDir, deviceUnit+".d")
	if err := env.mkdirAll(dropinDir, 0o755); err != nil {
		cleanup()
		return err
	}
	dropin := "[Unit]\nJobRunningTimeoutSec=infinity\nJobTimeoutSec=infinity\n"
	if err := env.writeFile(filepath.Join(dropinDir, "50-job-timeout-sec-0.conf"), []byte(dropin), 0o644); err != nil {
		cleanup()
		return err
	}
	if !preGenesis {
		// Order regalia-unlock.service after the validated root device and pin unit so the agent
		// never starts before udev publishes the UUID symlink and always answers for the exact same disk
		// as systemd-cryptsetup (MUST 2 & MUST 3). It requires the pin unit: that unit keeps the checked header
		// the agent reads its tokens from, and when it refuses the disk no peer is asked.
		agentDropinDir := filepath.Join(earlyDir, "regalia-unlock.service.d")
		if err := env.mkdirAll(agentDropinDir, 0o755); err != nil {
			cleanup()
			return err
		}
		agentDropin := fmt.Sprintf("[Unit]\nWants=%s\nRequires=%s\nAfter=%s %s\n\n[Service]\nEnvironment=%s=%s\n",
			deviceUnit, pinRootDeviceUnitName, deviceUnit, pinRootDeviceUnitName, rootDevicePinEnvVar, rootDevicePinPath)
		if err := env.writeFile(filepath.Join(agentDropinDir, "50-root-device.conf"), []byte(agentDropin), 0o644); err != nil {
			cleanup()
			return err
		}
	}
	// Post-attach verification unit (G1 & G2): runs After= systemd-cryptsetup@root.service and
	// Before= cryptsetup.target, blockdev@dev-mapper-root.target, sysroot-var.mount, and var.mount,
	// with drop-ins making sysroot-var.mount and var.mount Require= and run After= it, and OnFailure=emergency.target.
	var verify strings.Builder
	verify.WriteString("# Automatically generated by regalia-cryptsetup-generator\n\n")
	verify.WriteString("[Unit]\n")
	verify.WriteString("Description=Verify pinned root backing device\n")
	verify.WriteString(sourcePath)
	verify.WriteString("DefaultDependencies=no\n")
	verify.WriteString("Requires=" + cryptsetupRootUnitName + "\n")
	verify.WriteString("After=" + cryptsetupRootUnitName + "\n")
	verify.WriteString("Before=cryptsetup.target blockdev@dev-mapper-root.target " + strings.Join(varMountUnits, " ") + "\n")
	verify.WriteString("OnFailure=emergency.target\n")
	verify.WriteString("IgnoreOnIsolate=true\n")
	verify.WriteString("Conflicts=umount.target\n")
	verify.WriteString("Before=umount.target\n\n")
	verify.WriteString("[Service]\n")
	verify.WriteString("Type=oneshot\n")
	verify.WriteString("RemainAfterExit=yes\n")
	verify.WriteString("StandardOutput=journal+console\n")
	verify.WriteString("StandardError=journal+console\n")
	verify.WriteString(fmt.Sprintf("ExecStart=/usr/bin/regalia-unlock -verify-root-device '%s'\n", device))
	if err := env.writeFile(verifyUnitPath, []byte(verify.String()), 0o644); err != nil {
		cleanup()
		return err
	}
	verifyReqDir := filepath.Join(earlyDir, "cryptsetup.target.requires")
	if err := env.mkdirAll(verifyReqDir, 0o755); err != nil {
		cleanup()
		return err
	}
	if err := env.symlink("../"+verifyRootUnitName, filepath.Join(verifyReqDir, verifyRootUnitName)); err != nil && !os.IsExist(err) {
		cleanup()
		return err
	}
	mountDropin := fmt.Sprintf("[Unit]\nRequires=%s\nAfter=%s\n", verifyRootUnitName, verifyRootUnitName)
	for _, mountUnit := range varMountUnits {
		mountDropinDir := filepath.Join(earlyDir, mountUnit+".d")
		if err := env.mkdirAll(mountDropinDir, 0o755); err != nil {
			cleanup()
			return err
		}
		if err := env.writeFile(filepath.Join(mountDropinDir, "50-regalia-root-verify.conf"), []byte(mountDropin), 0o644); err != nil {
			cleanup()
			return err
		}
	}
	if err := linkCryptsetupUnit(earlyDir, env); err != nil {
		cleanup()
		return err
	}
	return nil
}

func writeRefuseUnit(earlyDir string, env generatorEnv, reason string) error {
	execStart := "ExecStart=/usr/bin/regalia-unlock -cryptsetup-refuse\n"
	if reason != "" {
		execStart = fmt.Sprintf("ExecStart=/usr/bin/regalia-unlock -cryptsetup-refuse %s\n", reason)
	}
	unit := "# Automatically generated by regalia-cryptsetup-generator (REFUSED)\n\n" +
		"[Unit]\n" +
		"Description=Cryptography Setup for root (REFUSED)\n" +
		"DefaultDependencies=no\n" +
		"Conflicts=umount.target\n" +
		"Before=cryptsetup-pre.target cryptsetup.target local-fs-pre.target initrd-root-fs.target initrd-fs.target umount.target\n" +
		"OnFailure=emergency.target\n\n" +
		"[Service]\n" +
		"Type=oneshot\n" +
		"RemainAfterExit=yes\n" +
		"StandardOutput=journal+console\n" +
		"StandardError=journal+console\n" +
		execStart
	if err := env.writeFile(filepath.Join(earlyDir, cryptsetupRootUnitName), []byte(unit), 0o644); err != nil {
		return err
	}
	return linkCryptsetupUnit(earlyDir, env)
}

func linkCryptsetupUnit(earlyDir string, env generatorEnv) error {
	for _, dir := range []string{"cryptsetup.target.requires", "blockdev@dev-mapper-root.target.wants"} {
		fullDir := filepath.Join(earlyDir, dir)
		if err := env.mkdirAll(fullDir, 0o755); err != nil {
			return err
		}
		linkPath := filepath.Join(fullDir, cryptsetupRootUnitName)
		if err := env.symlink("../"+cryptsetupRootUnitName, linkPath); err != nil && !os.IsExist(err) {
			return err
		}
	}
	return nil
}
