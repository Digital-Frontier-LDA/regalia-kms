package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// notRootVolumes are the lines that name a format command and make no volume the initrd ever sees, each with the reason.
// The whole line must match, so an exception ends when its line changes, and one that matches nothing fails the test.
var notRootVolumes = []struct{ file, line, note string }{
	{
		file: "lab/recovery/matrix.py",
		line: "cs(executable,['luksFormat','--type','luks2','--batch-mode',*fast,str(base)],values['installer'])",
		note: "an image file for the recovery-key script's fault matrix, never booted; it gets a systemd-tpm2 token, which the guard refuses in any case",
	},
	{
		file: "lab/recovery/matrix.py",
		line: "WRITES = {'luksAddKey', 'luksKillSlot', 'luksRemoveKey', 'luksChangeKey', 'token', 'config', 'luksFormat'}",
		note: "a list of names, not a command",
	},
	{
		file: "lab/recovery/reconcile_matrix.py",
		line: "observer.cs(executable,['luksFormat','--type','luks2','--batch-mode','--pbkdf','pbkdf2','--pbkdf-force-iterations','1000',str(base)],keys['installer'])",
		note: "an image file for the reconciler's fault matrix, opened by cryptsetup alone, never booted",
	},
	{
		file: "tests/test_baremetal_recovery_key.py",
		line: "keep every subtest's 32 MiB image until the test ends, and a full /tmp then fails luksFormat",
		note: "prose, not a command",
	},
}

// formatCommand finds both spellings, also through the fixtures' helpers (cs, self.cs, observer.cs), once the quoting is gone.
// Not veritysetup's format: it makes a hash tree.
var formatCommand = regexp.MustCompile(`luksFormat|\b(?:cryptsetup|cs)(?:\s[^|;&]*)?\sformat(?:\s|$)`)

// A volume made with other flags than the constants in rootheader.go would be refused at its first boot, so the
// installer and every fixture that stands for a root volume must state them, on the command's first two lines.
func TestEveryRootVolumeIsFormattedWithTheShapeTheInitrdAccepts(t *testing.T) {
	keyBytes, err := strconv.Atoi(string(rootKeyBytes))
	if err != nil {
		t.Fatal(err)
	}
	if rootDataStart != strconv.Itoa(rootDataOffset) || rootDataOffset%512 != 0 {
		t.Fatalf("the data offset is stated twice and differs, or is not whole sectors: %s, %d", rootDataStart, rootDataOffset)
	}
	flags := map[string]string{
		"--type":        "luks2",
		"--cipher":      rootCipher,
		"--key-size":    strconv.Itoa(8 * keyBytes),
		"--sector-size": string(rootSectorSize),
		"--offset":      strconv.Itoa(rootDataOffset / 512),
	}
	const installer = "deploy/baremetal/image/install-host.sh"
	const thisFile = "cmd/regalia-unlock/rootformat_test.go"
	quoting := strings.NewReplacer(`"`, " ", "'", " ", "`", " ", ",", " ", "[", " ", "]", " ", "(", " ", ")", " ")
	for _, spelling := range []string{
		"cryptsetup luksFormat --type luks2 /dev/x", "cryptsetup format --type luks2 /dev/x", "cryptsetup --type luks2 -q format /dev/x",
		`sh("cryptsetup", "format", "--type", "luks2", device)`, "cs(executable,['format','--type','luks2',str(base)])",
	} {
		if !formatCommand.MatchString(quoting.Replace(spelling)) {
			t.Errorf("the scan would pass over %q", spelling)
		}
	}
	if formatCommand.MatchString("veritysetup format /dev/x /dev/y") {
		t.Error("the scan takes a hash tree for a volume")
	}

	root := filepath.Join("..", "..")
	found, excused := map[string]int{}, make([]int, len(notRootVolumes))
	err = filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			// .git and other tools' state are not the tree; the workflows are
			if hidden := strings.HasPrefix(entry.Name(), ".") && entry.Name() != ".github"; path != root && (hidden || entry.Name() == "__pycache__") {
				return filepath.SkipDir
			}
			return nil
		}
		name, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		name = filepath.ToSlash(name)
		if !entry.Type().IsRegular() || name == thisFile {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		lines := strings.Split(string(raw), "\n")
		for i, line := range lines {
			match := formatCommand.FindStringIndex(quoting.Replace(line))
			if match == nil {
				continue
			}
			exception := slices.IndexFunc(notRootVolumes, func(e struct{ file, line, note string }) bool {
				return e.file == name && e.line == strings.TrimSpace(line)
			})
			if exception >= 0 {
				excused[exception]++
				continue
			}
			found[name]++
			command := line[match[0]:]
			if i+1 < len(lines) {
				command += " " + lines[i+1]
			}
			words := strings.Fields(quoting.Replace(command))
			for flag, want := range flags {
				var values []string
				for j, word := range words {
					if word == flag && j+1 < len(words) {
						values = append(values, words[j+1])
					} else if strings.HasPrefix(word, flag+"=") {
						values = append(values, strings.TrimPrefix(word, flag+"="))
					}
				}
				if len(values) != 1 || values[0] != want {
					t.Errorf("%s:%d: %s is %q, the initrd accepts only %s", name, i+1, flag, values, want)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if found[installer] != 1 {
		t.Errorf("%s creates the root volume %d times, want once", installer, found[installer])
	}
	if len(found) < 2 {
		t.Error("no fixture was found: the scan reads the wrong directories")
	}
	for i, exception := range notRootVolumes {
		if exception.note == "" || excused[i] != 1 {
			t.Errorf("the exception for %s, %q (%q), matches %d lines, want one, with a reason", exception.file, exception.line, exception.note, excused[i])
		}
	}
}
