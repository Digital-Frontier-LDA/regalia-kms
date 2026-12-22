package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// A volume made with other flags than the constants in rootheader.go would be refused at its first enrolled boot, so
// the installer and every fixture that stands for a root volume must state them, on the command's first two lines.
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
	const prose = "keep every subtest's 32 MiB image until the test ends, and a full /tmp then fails luksFormat"
	quoting := strings.NewReplacer(`"`, " ", "'", " ", ",", " ", "[", " ", "]", " ", "(", " ", ")", " ")
	root := filepath.Join("..", "..")
	found := map[string]int{}
	for _, directory := range []string{"deploy", "e2e", "tests"} {
		err := filepath.WalkDir(filepath.Join(root, directory), func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if entry.IsDir() && entry.Name() == "__pycache__" {
				return filepath.SkipDir
			}
			if !entry.Type().IsRegular() {
				return nil
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			name, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			name = filepath.ToSlash(name)
			lines := strings.Split(string(raw), "\n")
			for i, line := range lines {
				start := strings.Index(line, "luksFormat")
				if start < 0 || strings.TrimSpace(line) == prose {
					continue
				}
				found[name]++
				command := line[start:]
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
	}
	if found[installer] != 1 {
		t.Errorf("%s creates the root volume %d times, want once", installer, found[installer])
	}
	if len(found) < 2 {
		t.Error("no fixture was found: the scan reads the wrong directories")
	}
}
