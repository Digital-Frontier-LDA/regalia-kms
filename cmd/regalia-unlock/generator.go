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
)

type generatorEnv struct {
	stubDir   string
	lstat     func(string) (os.FileInfo, error)
	readFile  func(string) ([]byte, error)
	readDir   func(string) ([]os.DirEntry, error)
	mkdirAll  func(string, os.FileMode) error
	writeFile func(string, []byte, os.FileMode) error
	symlink   func(string, string) error
	stderr    io.Writer
}

func realGeneratorEnv(stubDir string, stderr io.Writer) generatorEnv {
	return generatorEnv{
		stubDir:   stubDir,
		lstat:     os.Lstat,
		readFile:  os.ReadFile,
		readDir:   os.ReadDir,
		mkdirAll:  os.MkdirAll,
		writeFile: os.WriteFile,
		symlink:   os.Symlink,
		stderr:    stderr,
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

// systemdEscapePath implements systemd's unit_name_from_path escaping for /dev/disk/by-uuid/...
// and /dev/disk/by-label/regalia-root: strip leading '/', escape '-' as \x2d, then '/' as '-'.
func systemdEscapePath(path string) string {
	trimmed := strings.TrimPrefix(path, "/")
	escaped := strings.ReplaceAll(trimmed, "-", `\x2d`)
	return strings.ReplaceAll(escaped, "/", "-")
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
	b.WriteString("After=" + deviceUnit + "\n")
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
	b.WriteString(fmt.Sprintf("ExecStart=%s attach 'root' '%s' 'none' '%s'\n", cryptsetupBinary, device, cryptsetupOptions))
	b.WriteString(fmt.Sprintf("ExecStop=%s detach 'root'\n", cryptsetupBinary))

	if err := env.writeFile(filepath.Join(earlyDir, cryptsetupRootUnitName), []byte(b.String()), 0o644); err != nil {
		return err
	}
	// Match x-systemd.device-timeout=0 so the .device unit never times out at the 90 s default.
	dropinDir := filepath.Join(earlyDir, deviceUnit+".d")
	if err := env.mkdirAll(dropinDir, 0o755); err != nil {
		return err
	}
	dropin := "[Unit]\nJobRunningTimeoutSec=infinity\nJobTimeoutSec=infinity\n"
	if err := env.writeFile(filepath.Join(dropinDir, "50-job-timeout-sec-0.conf"), []byte(dropin), 0o644); err != nil {
		return err
	}
	return linkCryptsetupUnit(earlyDir, env)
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
