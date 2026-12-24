package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// labelledHost is a host before its genesis: the by-label link leads to /dev/vda6 (254:6), which holds image, and sysfs
// lists every disk that plug adds. Cryptsetup is a fake that fails the test unless a test replaces it.
type labelledHost struct {
	t     *testing.T
	root  string
	env   pinEnv
	diag  *bytes.Buffer
	nodes map[string]string // /dev/block/<maj>:<min> -> the file that stands for the disk
}

func newLabelledHost(t *testing.T, image []byte) *labelledHost {
	t.Helper()
	root := t.TempDir()
	h := &labelledHost{t: t, root: root, diag: &bytes.Buffer{}, nodes: map[string]string{}}
	var out bytes.Buffer
	h.env = realPinEnv(filepath.Join(root, "regalia-root-device"), &out, h.diag)
	h.env.sysfsRoot = filepath.Join(root, "sys")
	h.env.evalSymlinks = func(path string) (string, error) {
		switch path {
		case testLabelDevice:
			return "/dev/vda6", nil
		case "/dev/mapper/root":
			return "/dev/dm-0", nil
		}
		return "", errors.New("unexpected evalSymlinks: " + path)
	}
	pinned := blockFileInfo{name: "vda6", stat: syscall.Stat_t{Rdev: (254 << 8) | 6}}
	h.env.stat = func(path string) (os.FileInfo, error) {
		if path == "/dev/vda6" {
			return pinned, nil
		}
		return nil, os.ErrNotExist
	}
	h.env.open = func(path string) (*os.File, error) {
		if node, found := h.nodes[path]; found {
			return os.Open(node)
		}
		return nil, os.ErrNotExist
	}
	h.env.statFD = func(*os.File) (os.FileInfo, error) { return pinned, nil } // asked of the pinned disk only
	h.env.runCmd = func(args ...string) error {
		t.Errorf("cryptsetup, which prompts, was called: %v", args)
		return nil
	}
	h.plug("vda6", 6, image)
	slave := filepath.Join(h.env.sysfsRoot, "block", "dm-0", "slaves", "vda6")
	h.write(filepath.Join(slave, "dev"), "254:6\n")
	h.write(filepath.Join(slave, "diskseq"), "6\n")
	return h
}

func (h *labelledHost) write(path, content string) {
	h.t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		h.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *labelledHost) plug(name string, minor int, image []byte) {
	h.t.Helper()
	node := filepath.Join(h.root, name+".node")
	writeRootDisk(h.t, node, image)
	h.nodes[fmt.Sprintf("/dev/block/254:%d", minor)] = node
	h.write(filepath.Join(h.env.sysfsRoot, "class", "block", name, "dev"), fmt.Sprintf("254:%d\n", minor))
	h.write(filepath.Join(h.env.sysfsRoot, "class", "block", name, "size"), "32768\n")
	h.write(filepath.Join(h.env.sysfsRoot, "dev", "block", fmt.Sprintf("254:%d", minor), "diskseq"), fmt.Sprintf("%d\n", minor))
}

// withLabel writes label into both header copies, where the specification puts it: 48 bytes at offset 24. The checksums
// no longer match, and need not: what is counted is who claims the label, not who holds a good header.
func withLabel(image []byte, label string) []byte {
	image = bytes.Clone(image)
	for _, start := range []int{0, luksMinHeader} {
		copy(image[start+24:start+72], append([]byte(label), make([]byte, 48-len(label))...))
	}
	return image
}

func TestThePreGenesisLabelIsRefusedBeforeAttachForAHeaderOfAnotherShape(t *testing.T) {
	null := rootMetadata(t)
	at(null, "segments", "0")["encryption"] = "cipher_null-ecb"
	h := newLabelledHost(t, rootImage(null))
	if _, err := pinRootDevice(testLabelDevice, h.env); err != nil {
		t.Fatalf("the label could not be pinned: %v", err)
	}
	err := attachPinnedRootDevice(testLabelDevice, h.env)
	if err == nil || !strings.Contains(err.Error(), "root volume unlock refused: LUKS2 header shape: segment cipher") {
		t.Fatalf("a null-cipher volume with the label was not refused by its cipher: %v", err)
	}
}

func TestThePreGenesisLabelIsAttachedByItsPinFromTheCheckedCopy(t *testing.T) {
	image := rootImage(rootMetadata(t))
	h := newLabelledHost(t, image)
	// another label is no claim to this one
	h.plug("vdb", 16, withLabel(image, "regalia-root-old"))
	// a disk that cannot be opened is named, not counted
	h.plug("vdc", 32, make([]byte, luksMinHeader))
	delete(h.nodes, "/dev/block/254:32")
	// an empty drive, and a hidden disk, which has no device number
	h.write(filepath.Join(h.env.sysfsRoot, "class", "block", "sr0", "dev"), "11:0\n")
	h.write(filepath.Join(h.env.sysfsRoot, "class", "block", "sr0", "size"), "0\n")
	h.write(filepath.Join(h.env.sysfsRoot, "class", "block", "nvme0c0n1", "size"), "32768\n")
	if _, err := pinRootDevice(testLabelDevice, h.env); err != nil {
		t.Fatal(err)
	}
	attached := 0
	h.env.runCmd = func(args ...string) error {
		attached++
		want := []string{"attach", "root", "/dev/block/254:6", "none", cryptsetupOptions + ",header=" + h.env.headerPath}
		if strings.Join(args, " ") != strings.Join(want, " ") {
			t.Errorf("cryptsetup was called with %q, want %q", args, want)
		}
		if got, err := os.ReadFile(h.env.headerPath); err != nil || !bytes.HasPrefix(got, image) || len(got) != testHeaderArea {
			t.Errorf("the header copy is not the header that was checked (%v)", err)
		}
		return nil
	}
	if err := attachPinnedRootDevice(testLabelDevice, h.env); err != nil {
		t.Fatal(err)
	}
	if attached != 1 {
		t.Fatalf("cryptsetup was called %d times", attached)
	}
	if err := verifyPinnedRootDevice(testLabelDevice, h.env); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(h.diag.String(), "254:32") || strings.Contains(h.diag.String(), "11:0") {
		t.Errorf("only the disk that could not be read is to be named: %q", h.diag)
	}
}

func TestThePreGenesisLabelOnTwoDisksIsRefused(t *testing.T) {
	good := rootImage(rootMetadata(t))
	labelled := withLabel(good, "regalia-root")
	secondOnly := bytes.Clone(labelled)
	copy(secondOnly, make([]byte, luksMinHeader)) // udev reads the label from the second copy when the first is gone
	for name, other := range map[string][]byte{"both copies": labelled, "the second copy only": secondOnly} {
		t.Run(name, func(t *testing.T) {
			h := newLabelledHost(t, good)
			h.plug("vdb", 16, other)
			if _, err := pinRootDevice(testLabelDevice, h.env); err == nil || !strings.Contains(err.Error(), "254:6") || !strings.Contains(err.Error(), "254:16") {
				t.Fatalf("a second disk with the label was not refused by its number: %v", err)
			}
			if _, err := os.Lstat(h.env.pinPath); !os.IsNotExist(err) {
				t.Errorf("a refused label left a pin (%v)", err)
			}
		})
	}
	t.Run("appears after the pin", func(t *testing.T) {
		h := newLabelledHost(t, good)
		if _, err := pinRootDevice(testLabelDevice, h.env); err != nil {
			t.Fatal(err)
		}
		h.plug("vdb", 16, labelled)
		if err := attachPinnedRootDevice(testLabelDevice, h.env); err == nil || !strings.Contains(err.Error(), "254:16") {
			t.Fatalf("a second disk with the label was not refused before the attach: %v", err)
		}
	})
	t.Run("sysfs cannot be listed", func(t *testing.T) {
		h := newLabelledHost(t, good)
		if err := os.RemoveAll(filepath.Join(h.env.sysfsRoot, "class")); err != nil {
			t.Fatal(err)
		}
		if _, err := pinRootDevice(testLabelDevice, h.env); err == nil {
			t.Fatal("the label was pinned without knowing how many disks carry it")
		}
	})
}
