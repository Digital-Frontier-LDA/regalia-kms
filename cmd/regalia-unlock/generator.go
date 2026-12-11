package main

import (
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
	preGenesisLabelDevice  = "/dev/disk/by-label/regalia-root"
	cryptsetupRootUnitName = "systemd-cryptsetup@root.service"
	pinRootDeviceUnitName  = "regalia-root-device.service"
	verifyRootUnitName     = "regalia-root-verify.service"
	rootDevicePinPath      = "/run/regalia-root-device"
	rootDevicePinEnvVar    = "REGALIA_ROOT_DEVICE_PIN"
)

type generatorEnv struct {
	stubDir     string
	cmdlinePath string
	lstat       func(string) (os.FileInfo, error)
	readFile    func(string) ([]byte, error)
	readDir     func(string) ([]os.DirEntry, error)
	mkdirAll    func(string, os.FileMode) error
	writeFile   func(string, []byte, os.FileMode) error
	symlink     func(string, string) error
	remove      func(string) error
	stderr      io.Writer
}

func realGeneratorEnv(stubDir string, stderr io.Writer) generatorEnv {
	return generatorEnv{
		stubDir:     stubDir,
		cmdlinePath: "/proc/cmdline",
		lstat:       os.Lstat,
		readFile:    os.ReadFile,
		readDir:     os.ReadDir,
		mkdirAll:    os.MkdirAll,
		writeFile:   os.WriteFile,
		symlink:     os.Symlink,
		remove:      os.Remove,
		stderr:      stderr,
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

// parseCmdlineWords splits a kernel command line using systemd's EXTRACT_UNQUOTE | EXTRACT_RELAX
// rules: whitespace separates words outside quotes, single and double quotes strip their delimiters
// and preserve inner whitespace, and backslashes escape the following byte.
func parseCmdlineWords(raw string) []string {
	var words []string
	var cur strings.Builder
	inWord := false
	var quote byte
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if quote == 0 {
			switch c {
			case ' ', '\t', '\n', '\r':
				if inWord {
					words = append(words, cur.String())
					cur.Reset()
					inWord = false
				}
			case '"', '\'':
				quote = c
				inWord = true
			case '\\':
				inWord = true
				if i+1 < len(raw) {
					i++
					cur.WriteByte(raw[i])
				} else {
					cur.WriteByte(c)
				}
			default:
				inWord = true
				cur.WriteByte(c)
			}
		} else {
			switch c {
			case quote:
				quote = 0
			case '\\':
				if i+1 < len(raw) {
					i++
					cur.WriteByte(raw[i])
				} else {
					cur.WriteByte(c)
				}
			default:
				cur.WriteByte(c)
			}
		}
	}
	if inWord {
		words = append(words, cur.String())
	}
	return words
}

// rootMapperMountUnits returns every mount unit that mounts /dev/mapper/root (G1):
// always sysroot-var.mount and var.mount (uki.py VAR_MOUNT), plus any additional mount of
// /dev/mapper/root declared on the kernel command line (quoted or unquoted root=, mount.usr=,
// or systemd.mount-extra=/dev/mapper/root:<where>:...).
func rootMapperMountUnits(env generatorEnv) []string {
	mounts := []string{"sysroot-var.mount", "var.mount"}
	seen := map[string]bool{
		"sysroot-var.mount": true,
		"var.mount":         true,
	}
	add := func(unit string) {
		if unit != "" && !seen[unit] {
			seen[unit] = true
			mounts = append(mounts, unit)
		}
	}
	if env.cmdlinePath == "" || env.readFile == nil {
		return mounts
	}
	raw, err := env.readFile(env.cmdlinePath)
	if err != nil {
		return mounts
	}
	for _, word := range parseCmdlineWords(string(raw)) {
		key, val, ok := strings.Cut(word, "=")
		if !ok {
			continue
		}
		normKey := strings.TrimPrefix(strings.ReplaceAll(key, "-", "_"), "rd.")
		switch normKey {
		case "root":
			if filepath.Clean(val) == "/dev/mapper/root" {
				add("sysroot.mount")
			}
		case "mount.usr", "mount_usr":
			if filepath.Clean(val) == "/dev/mapper/root" {
				add("sysusr-usr.mount")
				add("usr.mount")
			}
		case "systemd.mount_extra":
			parts := strings.SplitN(val, ":", 4)
			if len(parts) < 2 || filepath.Clean(parts[0]) != "/dev/mapper/root" || !strings.HasPrefix(parts[1], "/") {
				continue
			}
			cleaned := filepath.Clean(parts[1])
			if cleaned == "/" {
				add("sysroot.mount")
				continue
			}
			escaped := systemdEscapePath(cleaned)
			if escaped == "" {
				continue
			}
			add("sysroot-" + escaped + ".mount")
			add(escaped + ".mount")
		}
	}
	return mounts
}

// generateCryptsetup writes systemd-cryptsetup@root.service into earlyDir (C1, C2, C3):
//   - If regalia.site.cred exists: validate strictly as /dev/disk/by-uuid/<canonical lowercase uuid>
//     (C1) and attach that exact device; if unreadable, non-regular, or invalid, write a refusing unit
//     and NEVER fall back to LABEL=regalia-root (C3).
//   - If regalia.site.cred is absent: allow the LABEL=regalia-root fallback ONLY when /.extra/global_credentials
//     has no entries AND gated by ExecStartPre=/usr/bin/regalia-unlock -pregenesis-check after
//     regalia-boot-render.service has proven pre-genesis (pregenesis.go:44-60, C3).
func generateCryptsetup(earlyDir string, env generatorEnv) error {
	sitePath := filepath.Join(env.stubDir, "regalia.site.cred")
	info, err := env.lstat(sitePath)
	if err == nil {
		if !info.Mode().IsRegular() {
			fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: %s is not a regular file; refusing root unlock (no label fallback)\n", sitePath)
			return writeRefuseUnit(earlyDir, env)
		}
		raw, readErr := env.readFile(sitePath)
		if readErr != nil {
			fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: cannot read %s: %v; refusing root unlock (no label fallback)\n", sitePath, readErr)
			return writeRefuseUnit(earlyDir, env)
		}
		site, parseErr := bootcfg.ReadSite(raw)
		if parseErr != nil || !bootcfg.ValidRootDevice(site.Device) {
			fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: invalid %s: %v; refusing root unlock (no label fallback)\n", sitePath, parseErr)
			return writeRefuseUnit(earlyDir, env)
		}
		return writeAttachUnit(earlyDir, env, site.Device, false)
	}
	if !os.IsNotExist(err) {
		fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: cannot stat %s: %v; refusing root unlock (no label fallback)\n", sitePath, err)
		return writeRefuseUnit(earlyDir, env)
	}

	// regalia.site.cred is absent: check whether any other stub credentials exist.
	dirInfo, dirErr := env.lstat(env.stubDir)
	if dirErr != nil && !os.IsNotExist(dirErr) {
		fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: cannot stat %s: %v; refusing root unlock (no label fallback)\n", env.stubDir, dirErr)
		return writeRefuseUnit(earlyDir, env)
	}
	if dirErr == nil {
		if !dirInfo.IsDir() {
			fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: %s is not a directory; refusing root unlock (no label fallback)\n", env.stubDir)
			return writeRefuseUnit(earlyDir, env)
		}
		entries, readDirErr := env.readDir(env.stubDir)
		if readDirErr != nil || len(entries) > 0 {
			fmt.Fprintf(env.stderr, "regalia-cryptsetup-generator: stub enrolment state present without regalia.site.cred; refusing root unlock (no label fallback)\n")
			return writeRefuseUnit(earlyDir, env)
		}
	}

	return writeAttachUnit(earlyDir, env, preGenesisLabelDevice, true)
}

func writeAttachUnit(earlyDir string, env generatorEnv, device string, preGenesis bool) error {
	deviceUnit := systemdEscapePath(device) + ".device"
	unitPath := filepath.Join(earlyDir, cryptsetupRootUnitName)
	pinUnitPath := filepath.Join(earlyDir, pinRootDeviceUnitName)
	verifyUnitPath := filepath.Join(earlyDir, verifyRootUnitName)
	cleanup := func() {
		if env.remove != nil {
			_ = env.remove(unitPath)
			_ = env.remove(pinUnitPath)
			_ = env.remove(verifyUnitPath)
		}
	}

	if !preGenesis {
		var pin strings.Builder
		pin.WriteString("# Automatically generated by regalia-cryptsetup-generator\n\n")
		pin.WriteString("[Unit]\n")
		pin.WriteString("Description=Pin resolved root block device\n")
		pin.WriteString("SourcePath=" + stubSiteCredential + "\n")
		pin.WriteString("DefaultDependencies=no\n")
		pin.WriteString("BindsTo=" + deviceUnit + "\n")
		pin.WriteString("After=" + deviceUnit + "\n")
		pin.WriteString("Conflicts=umount.target\n")
		pin.WriteString("Before=umount.target\n\n")
		pin.WriteString("[Service]\n")
		pin.WriteString("Type=oneshot\n")
		pin.WriteString("RemainAfterExit=yes\n")
		pin.WriteString("StandardOutput=journal+console\n")
		pin.WriteString("StandardError=journal+console\n")
		pin.WriteString(fmt.Sprintf("ExecStart=/usr/bin/regalia-unlock -pin-root-device '%s'\n", device))
		if err := env.writeFile(pinUnitPath, []byte(pin.String()), 0o644); err != nil {
			return err
		}
	}

	var b strings.Builder
	b.WriteString("# Automatically generated by regalia-cryptsetup-generator\n\n")
	b.WriteString("[Unit]\n")
	b.WriteString("Description=Cryptography Setup for root\n")
	b.WriteString("Documentation=man:crypttab(5) man:systemd-cryptsetup-generator(8) man:systemd-cryptsetup@.service(8)\n")
	if !preGenesis {
		b.WriteString("SourcePath=" + stubSiteCredential + "\n")
	}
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
	if !preGenesis {
		b.WriteString("Requires=" + pinRootDeviceUnitName + "\n")
		b.WriteString("After=" + deviceUnit + " " + pinRootDeviceUnitName + "\n")
		b.WriteString("OnFailure=emergency.target\n")
	} else {
		b.WriteString("After=" + deviceUnit + "\n")
	}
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
		b.WriteString(fmt.Sprintf("ExecStart=%s attach 'root' '%s' 'none' '%s'\n", cryptsetupBinary, device, cryptsetupOptions))
	} else {
		b.WriteString("StandardError=journal+console\n")
		b.WriteString(fmt.Sprintf("ExecStart=/usr/bin/regalia-unlock -cryptsetup-attach '%s'\n", device))
	}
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
		// never starts before udev publishes the UUID symlink and always opens the exact same disk
		// as systemd-cryptsetup (MUST 2 & MUST 3).
		agentDropinDir := filepath.Join(earlyDir, "regalia-unlock.service.d")
		if err := env.mkdirAll(agentDropinDir, 0o755); err != nil {
			cleanup()
			return err
		}
		agentDropin := fmt.Sprintf("[Unit]\nWants=%s %s\nAfter=%s %s\n\n[Service]\nEnvironment=%s=%s\n",
			deviceUnit, pinRootDeviceUnitName, deviceUnit, pinRootDeviceUnitName, rootDevicePinEnvVar, rootDevicePinPath)
		if err := env.writeFile(filepath.Join(agentDropinDir, "50-root-device.conf"), []byte(agentDropin), 0o644); err != nil {
			cleanup()
			return err
		}
		// Post-attach verification unit (G1 & G2): runs After= systemd-cryptsetup@root.service and
		// Before= cryptsetup.target, blockdev@dev-mapper-root.target, and every mount of /dev/mapper/root,
		// with drop-ins making every such mount Require= and run After= it, and OnFailure=emergency.target.
		mountUnits := rootMapperMountUnits(env)
		var verify strings.Builder
		verify.WriteString("# Automatically generated by regalia-cryptsetup-generator\n\n")
		verify.WriteString("[Unit]\n")
		verify.WriteString("Description=Verify pinned root backing device\n")
		verify.WriteString("SourcePath=" + stubSiteCredential + "\n")
		verify.WriteString("DefaultDependencies=no\n")
		verify.WriteString("Requires=" + cryptsetupRootUnitName + "\n")
		verify.WriteString("After=" + cryptsetupRootUnitName + "\n")
		verify.WriteString("Before=cryptsetup.target blockdev@dev-mapper-root.target " + strings.Join(mountUnits, " ") + "\n")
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
		for _, mountUnit := range mountUnits {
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
	}
	if err := linkCryptsetupUnit(earlyDir, env); err != nil {
		cleanup()
		return err
	}
	return nil
}

func writeRefuseUnit(earlyDir string, env generatorEnv) error {
	unit := "# Automatically generated by regalia-cryptsetup-generator (REFUSED)\n\n" +
		"[Unit]\n" +
		"Description=Cryptography Setup for root (REFUSED)\n" +
		"DefaultDependencies=no\n" +
		"Conflicts=umount.target\n" +
		"Before=cryptsetup.target umount.target\n\n" +
		"[Service]\n" +
		"Type=oneshot\n" +
		"RemainAfterExit=yes\n" +
		"StandardOutput=journal+console\n" +
		"StandardError=journal+console\n" +
		"ExecStart=/usr/bin/regalia-unlock -cryptsetup-refuse\n"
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
