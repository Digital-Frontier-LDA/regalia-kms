package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const testOtherUUID = "11111111-2222-4333-8444-555555555555"

func writeSysfsFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func rootImageWithUUIDs(t *testing.T, primaryUUID, secondaryUUID string) []byte {
	t.Helper()
	raw, err := json.Marshal(rootMetadata(t))
	if err != nil {
		t.Fatal(err)
	}
	return append(
		luksCopyWithUUID("LUKS\xba\xbe", 0, 5, primaryUUID, raw),
		luksCopyWithUUID("SKUL\xba\xbe", luksMinHeader, 6, secondaryUUID, raw)...,
	)
}

func newBlockPinFixture(t *testing.T, image []byte, diskseq string, partition bool) (string, string, pinEnv, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	root := t.TempDir()
	pinPath := filepath.Join(root, "regalia-root-device")
	sysfsRoot := filepath.Join(root, "sys")
	realNode := filepath.Join(root, "vda6.node")
	writeRootDisk(t, realNode, image)

	if partition {
		diskDir := filepath.Join(sysfsRoot, "devices", "pci0", "virtio0", "block", "vda")
		partDir := filepath.Join(diskDir, "vda6")
		writeSysfsFile(t, filepath.Join(partDir, "dev"), "254:6\n")
		writeSysfsFile(t, filepath.Join(partDir, "partition"), "6\n")
		if diskseq != "" {
			writeSysfsFile(t, filepath.Join(diskDir, "diskseq"), diskseq+"\n")
		}
		devLink := filepath.Join(sysfsRoot, "dev", "block", "254:6")
		if err := os.MkdirAll(filepath.Dir(devLink), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../devices/pci0/virtio0/block/vda/vda6", devLink); err != nil {
			t.Fatal(err)
		}
		slaveLink := filepath.Join(sysfsRoot, "block", "dm-0", "slaves", "vda6")
		if err := os.MkdirAll(filepath.Dir(slaveLink), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("../../../devices/pci0/virtio0/block/vda/vda6", slaveLink); err != nil {
			t.Fatal(err)
		}
	} else {
		devDir := filepath.Join(sysfsRoot, "dev", "block", "254:6")
		if err := os.MkdirAll(devDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if diskseq != "" {
			writeSysfsFile(t, filepath.Join(devDir, "diskseq"), diskseq+"\n")
		}
		slaveDir := filepath.Join(sysfsRoot, "block", "dm-0", "slaves", "vda6")
		writeSysfsFile(t, filepath.Join(slaveDir, "dev"), "254:6\n")
		if diskseq != "" {
			writeSysfsFile(t, filepath.Join(slaveDir, "diskseq"), diskseq+"\n")
		}
	}

	writeSysfsFile(t, filepath.Join(sysfsRoot, "class", "block", "vda6", "dev"), "254:6\n")
	writeSysfsFile(t, filepath.Join(sysfsRoot, "class", "block", "vda6", "size"), "32768\n")

	realBlockInfo := blockFileInfo{name: "vda6", stat: syscall.Stat_t{Rdev: (254 << 8) | 6}}
	var out, diag bytes.Buffer
	env := realPinEnv(pinPath, &out, &diag)
	env.sysfsRoot = sysfsRoot
	env.evalSymlinks = func(path string) (string, error) {
		switch path {
		case testRootDevice, testLabelDevice:
			return "/dev/vda6", nil
		case "/dev/mapper/root":
			return "/dev/dm-0", nil
		default:
			if strings.HasPrefix(path, "/dev/") {
				return "", errors.New("unexpected evalSymlinks: " + path)
			}
			return filepath.EvalSymlinks(path)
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
	env.statFD = func(*os.File) (os.FileInfo, error) {
		return realBlockInfo, nil
	}
	return root, realNode, env, &out, &diag
}

func TestPinRootDeviceRecordsDiskseqAndLUKSUUID(t *testing.T) {
	t.Run("whole disk", func(t *testing.T) {
		_, _, env, out, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "42", false)
		pin, err := pinRootDevice(testRootDevice, env)
		if err != nil {
			t.Fatalf("pinRootDevice failed: %v", err)
		}
		if pin.Diskseq != "42" {
			t.Fatalf("pin.Diskseq = %q, want 42", pin.Diskseq)
		}
		if pin.LUKSUUID != testRootUUID {
			t.Fatalf("pin.LUKSUUID = %q, want %q", pin.LUKSUUID, testRootUUID)
		}
		raw, err := os.ReadFile(env.pinPath)
		if err != nil {
			t.Fatal(err)
		}
		content := string(raw)
		for _, want := range []string{
			"device=" + testRootDevice + "\n",
			"realpath=/dev/vda6\n",
			"rdev=254:6\n",
			"diskseq=42\n",
			"luks_uuid=" + testRootUUID + "\n",
		} {
			if !strings.Contains(content, want) {
				t.Errorf("pin file missing %q: %q", want, content)
			}
		}
		logLine := out.String()
		for _, want := range []string{
			"pinned root device " + testRootDevice + " -> /dev/vda6 (254:6)",
			"diskseq=42",
			"luks_uuid=" + testRootUUID,
		} {
			if !strings.Contains(logLine, want) {
				t.Errorf("stdout missing %q: %q", want, logLine)
			}
		}
	})

	t.Run("partition reads parent gendisk diskseq", func(t *testing.T) {
		_, _, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "42", true)
		env.runCmd = func(args ...string) error { return nil }

		pin, err := pinRootDevice(testRootDevice, env)
		if err != nil {
			t.Fatalf("pinRootDevice failed on partition layout: %v", err)
		}
		if pin.Diskseq != "42" || pin.LUKSUUID != testRootUUID {
			t.Fatalf("unexpected partition pin: %+v", pin)
		}
		if err := attachPinnedRootDevice(testRootDevice, env); err != nil {
			t.Fatalf("attachPinnedRootDevice failed on partition layout: %v", err)
		}
		if err := verifyPinnedRootDevice(testRootDevice, env); err != nil {
			t.Fatalf("verifyPinnedRootDevice failed on partition layout: %v", err)
		}
		f, effective, err := openRootDeviceForAgent(testRootDevice, env.pinPath, env)
		if err != nil {
			t.Fatalf("openRootDeviceForAgent failed on partition layout: %v", err)
		}
		f.Close()
		if effective != "/dev/block/254:6" {
			t.Fatalf("effective = %q, want /dev/block/254:6", effective)
		}
	})

	torn := func(pos int) []byte {
		img := rootImage(rootMetadata(t))
		img[pos] ^= 1
		return img
	}
	for name, img := range map[string][]byte{
		"torn primary copy":   torn(luksBinaryHeader + 10),
		"torn secondary copy": torn(luksMinHeader + luksBinaryHeader + 10),
		"erased primary copy": append(make([]byte, luksMinHeader), rootImage(rootMetadata(t))[luksMinHeader:]...),
	} {
		t.Run(name, func(t *testing.T) {
			_, _, env, _, _ := newBlockPinFixture(t, img, "42", false)
			pin, err := pinRootDevice(testRootDevice, env)
			if err != nil {
				t.Fatalf("pinRootDevice failed for %s: %v", name, err)
			}
			if pin.LUKSUUID != testRootUUID || pin.Diskseq != "42" {
				t.Fatalf("unexpected pin for %s: %+v", name, pin)
			}
		})
	}

	t.Run("pre-genesis label records diskseq and header UUID", func(t *testing.T) {
		_, _, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "9", false)
		pin, err := pinRootDevice(testLabelDevice, env)
		if err != nil {
			t.Fatalf("pinRootDevice failed for label device: %v", err)
		}
		if pin.Device != testLabelDevice || pin.Diskseq != "9" || pin.LUKSUUID != testRootUUID {
			t.Fatalf("unexpected label pin: %+v", pin)
		}
	})
}

func TestAttachPinnedRootDeviceRefusesSameRdevNewDiskseqBetweenCheckAndAttach(t *testing.T) {
	t.Run("whole disk replaced between check and attach", func(t *testing.T) {
		_, _, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "7", false)
		if _, err := pinRootDevice(testRootDevice, env); err != nil {
			t.Fatalf("pinRootDevice failed: %v", err)
		}

		// Same major:minor (254:6), new diskseq (8) appears between check and attach.
		env.beforeAttach = func() error {
			slaveDir := filepath.Join(env.sysfsRoot, "block", "dm-0", "slaves", "vda6")
			if err := os.WriteFile(filepath.Join(slaveDir, "dev"), []byte("254:6\n"), 0o644); err != nil {
				return err
			}
			return os.WriteFile(filepath.Join(slaveDir, "diskseq"), []byte("8\n"), 0o644)
		}
		var cmds [][]string
		env.runCmd = func(args ...string) error {
			cmds = append(cmds, append([]string(nil), args...))
			return nil
		}

		err := attachPinnedRootDevice(testRootDevice, env)
		if !errors.Is(err, errRootDiskseqMismatch) {
			t.Fatalf("expected errRootDiskseqMismatch, got %v", err)
		}
		if !strings.Contains(err.Error(), "8") || !strings.Contains(err.Error(), "7") {
			t.Fatalf("error does not name both diskseq values: %v", err)
		}
		if len(cmds) != 2 || cmds[0][0] != "attach" || len(cmds[1]) < 2 || cmds[1][0] != "detach" || cmds[1][1] != "root" {
			t.Fatalf("expected attach followed by detach root, got %v", cmds)
		}
	})

	t.Run("partition parent disk replaced between check and attach", func(t *testing.T) {
		_, _, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "7", true)
		if _, err := pinRootDevice(testRootDevice, env); err != nil {
			t.Fatalf("pinRootDevice failed: %v", err)
		}

		env.beforeAttach = func() error {
			diskSeqPath := filepath.Join(env.sysfsRoot, "devices", "pci0", "virtio0", "block", "vda", "diskseq")
			return os.WriteFile(diskSeqPath, []byte("8\n"), 0o644)
		}
		var cmds [][]string
		env.runCmd = func(args ...string) error {
			cmds = append(cmds, append([]string(nil), args...))
			return nil
		}

		err := attachPinnedRootDevice(testRootDevice, env)
		if !errors.Is(err, errRootDiskseqMismatch) {
			t.Fatalf("expected errRootDiskseqMismatch on partition swap, got %v", err)
		}
		if len(cmds) != 2 || cmds[0][0] != "attach" || len(cmds[1]) < 2 || cmds[1][0] != "detach" || cmds[1][1] != "root" {
			t.Fatalf("expected attach followed by detach root on partition swap, got %v", cmds)
		}
	})

	t.Run("verify detaches on same rdev new diskseq", func(t *testing.T) {
		_, _, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "7", false)
		if _, err := pinRootDevice(testRootDevice, env); err != nil {
			t.Fatalf("pinRootDevice failed: %v", err)
		}
		writeSysfsFile(t, filepath.Join(env.sysfsRoot, "block", "dm-0", "slaves", "vda6", "diskseq"), "8\n")

		var cmds [][]string
		env.runCmd = func(args ...string) error {
			cmds = append(cmds, append([]string(nil), args...))
			return nil
		}
		err := verifyPinnedRootDevice(testRootDevice, env)
		if !errors.Is(err, errRootDiskseqMismatch) {
			t.Fatalf("expected errRootDiskseqMismatch from verifyPinnedRootDevice, got %v", err)
		}
		if len(cmds) != 1 || len(cmds[0]) < 2 || cmds[0][0] != "detach" || cmds[0][1] != "root" {
			t.Fatalf("expected detach root on verify diskseq mismatch, got %v", cmds)
		}

		env.runCmd = func(args ...string) error {
			return errors.New("EBUSY")
		}
		err = verifyPinnedRootDevice(testRootDevice, env)
		if !errors.Is(err, errRootDiskseqMismatch) || !strings.Contains(err.Error(), "FATAL") || !strings.Contains(err.Error(), "EBUSY") {
			t.Fatalf("expected FATAL error wrapping errRootDiskseqMismatch and EBUSY, got %v", err)
		}
	})

	t.Run("diskseq changed before attach refuses without calling cryptsetup", func(t *testing.T) {
		_, _, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "7", false)
		if _, err := pinRootDevice(testRootDevice, env); err != nil {
			t.Fatalf("pinRootDevice failed: %v", err)
		}
		writeSysfsFile(t, filepath.Join(env.sysfsRoot, "dev", "block", "254:6", "diskseq"), "8\n")

		var cmds [][]string
		env.runCmd = func(args ...string) error {
			cmds = append(cmds, append([]string(nil), args...))
			return nil
		}
		err := attachPinnedRootDevice(testRootDevice, env)
		if !errors.Is(err, errRootDiskseqMismatch) {
			t.Fatalf("expected errRootDiskseqMismatch before attach, got %v", err)
		}
		if len(cmds) != 0 {
			t.Fatalf("expected zero cryptsetup invocations, got %v", cmds)
		}
	})
}

func TestRootPinFailsClosedWhenDiskseqUnavailable(t *testing.T) {
	t.Run("whole disk missing diskseq", func(t *testing.T) {
		_, _, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "", false)
		if _, err := pinRootDevice(testRootDevice, env); !errors.Is(err, errDiskseqUnavailable) {
			t.Fatalf("expected errDiskseqUnavailable, got %v", err)
		}
		if _, err := os.Lstat(env.pinPath); !os.IsNotExist(err) {
			t.Fatalf("pin file must not be written when diskseq is missing: %v", err)
		}
	})

	t.Run("partition missing parent diskseq", func(t *testing.T) {
		_, _, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "", true)
		if _, err := pinRootDevice(testRootDevice, env); !errors.Is(err, errDiskseqUnavailable) {
			t.Fatalf("expected errDiskseqUnavailable on partition without parent diskseq, got %v", err)
		}
		if _, err := os.Lstat(env.pinPath); !os.IsNotExist(err) {
			t.Fatalf("pin file must not be written when parent diskseq is missing: %v", err)
		}
	})

	for _, bad := range []string{"", "0", "01", "-1", "abc"} {
		t.Run("invalid diskseq "+bad, func(t *testing.T) {
			_, _, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "7", false)
			writeSysfsFile(t, filepath.Join(env.sysfsRoot, "dev", "block", "254:6", "diskseq"), bad+"\n")
			if _, err := pinRootDevice(testRootDevice, env); !errors.Is(err, errDiskseqUnavailable) {
				t.Fatalf("expected errDiskseqUnavailable for %q, got %v", bad, err)
			}
		})
	}

	t.Run("missing slave diskseq after attach and on verify detaches", func(t *testing.T) {
		_, _, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "7", false)
		if _, err := pinRootDevice(testRootDevice, env); err != nil {
			t.Fatalf("pinRootDevice failed: %v", err)
		}
		if err := os.Remove(filepath.Join(env.sysfsRoot, "block", "dm-0", "slaves", "vda6", "diskseq")); err != nil {
			t.Fatal(err)
		}

		var cmds [][]string
		env.runCmd = func(args ...string) error {
			cmds = append(cmds, append([]string(nil), args...))
			return nil
		}
		if err := attachPinnedRootDevice(testRootDevice, env); !errors.Is(err, errDiskseqUnavailable) {
			t.Fatalf("expected errDiskseqUnavailable from attach, got %v", err)
		}
		if len(cmds) != 2 || cmds[0][0] != "attach" || len(cmds[1]) < 2 || cmds[1][0] != "detach" || cmds[1][1] != "root" {
			t.Fatalf("expected attach then detach root on missing slave diskseq, got %v", cmds)
		}

		cmds = nil
		if err := verifyPinnedRootDevice(testRootDevice, env); !errors.Is(err, errDiskseqUnavailable) {
			t.Fatalf("expected errDiskseqUnavailable from verify, got %v", err)
		}
		if len(cmds) != 1 || len(cmds[0]) < 2 || cmds[0][0] != "detach" || cmds[0][1] != "root" {
			t.Fatalf("expected detach root on verify missing slave diskseq, got %v", cmds)
		}
	})
}

func TestReadRootDevicePinRejectsLegacyOrMalformedPin(t *testing.T) {
	t.Run("legacy 3-field pin fails closed everywhere", func(t *testing.T) {
		_, _, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "7", false)
		legacy := "device=" + testRootDevice + "\nrealpath=/dev/vda6\nrdev=254:6\n"
		if err := os.WriteFile(env.pinPath, []byte(legacy), 0o644); err != nil {
			t.Fatal(err)
		}

		if _, err := readRootDevicePin(testRootDevice, env); !errors.Is(err, errInvalidRootDevicePin) {
			t.Fatalf("expected errInvalidRootDevicePin from readRootDevicePin, got %v", err)
		}
		var cmds [][]string
		env.runCmd = func(args ...string) error {
			cmds = append(cmds, append([]string(nil), args...))
			return nil
		}
		if err := attachPinnedRootDevice(testRootDevice, env); !errors.Is(err, errInvalidRootDevicePin) {
			t.Fatalf("expected errInvalidRootDevicePin from attachPinnedRootDevice, got %v", err)
		}
		if len(cmds) != 0 {
			t.Fatalf("attach must not invoke cryptsetup on legacy pin, got %v", cmds)
		}
		if err := verifyPinnedRootDevice(testRootDevice, env); !errors.Is(err, errInvalidRootDevicePin) {
			t.Fatalf("expected errInvalidRootDevicePin from verifyPinnedRootDevice, got %v", err)
		}
		if len(cmds) != 1 || len(cmds[0]) < 2 || cmds[0][0] != "detach" || cmds[0][1] != "root" {
			t.Fatalf("verify must detach root on legacy pin, got %v", cmds)
		}
		if f, _, err := openRootDeviceForAgent(testRootDevice, env.pinPath, env); !errors.Is(err, errInvalidRootDevicePin) {
			if f != nil {
				f.Close()
			}
			t.Fatalf("expected errInvalidRootDevicePin from openRootDeviceForAgent, got %v", err)
		}
	})

	cases := map[string]string{
		"4-field missing diskseq":   "device=" + testRootDevice + "\nrealpath=/dev/vda6\nrdev=254:6\nluks_uuid=" + testRootUUID + "\n",
		"4-field missing luks_uuid": "device=" + testRootDevice + "\nrealpath=/dev/vda6\nrdev=254:6\ndiskseq=7\n",
		"diskseq zero":              "device=" + testRootDevice + "\nrealpath=/dev/vda6\nrdev=254:6\ndiskseq=0\nluks_uuid=" + testRootUUID + "\n",
		"diskseq leading zero":      "device=" + testRootDevice + "\nrealpath=/dev/vda6\nrdev=254:6\ndiskseq=01\nluks_uuid=" + testRootUUID + "\n",
		"diskseq alpha":             "device=" + testRootDevice + "\nrealpath=/dev/vda6\nrdev=254:6\ndiskseq=abc\nluks_uuid=" + testRootUUID + "\n",
		"invalid luks_uuid":         "device=" + testRootDevice + "\nrealpath=/dev/vda6\nrdev=254:6\ndiskseq=7\nluks_uuid=not-a-uuid\n",
		"uppercase luks_uuid":       "device=" + testRootDevice + "\nrealpath=/dev/vda6\nrdev=254:6\ndiskseq=7\nluks_uuid=" + strings.ToUpper(testRootUUID) + "\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "7", false)
			if err := os.WriteFile(env.pinPath, []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := readRootDevicePin(testRootDevice, env); !errors.Is(err, errInvalidRootDevicePin) {
				t.Fatalf("expected errInvalidRootDevicePin for %s, got %v", name, err)
			}
		})
	}

	t.Run("luks_uuid disagrees with expected device", func(t *testing.T) {
		_, _, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "7", false)
		content := "device=" + testRootDevice + "\nrealpath=/dev/vda6\nrdev=254:6\ndiskseq=7\nluks_uuid=" + testOtherUUID + "\n"
		if err := os.WriteFile(env.pinPath, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := readRootDevicePin(testRootDevice, env); !errors.Is(err, errRootLUKSUUIDMismatch) {
			t.Fatalf("expected errRootLUKSUUIDMismatch, got %v", err)
		}
	})
}

func TestRootPinRefusesLUKS2HeaderUUIDMismatch(t *testing.T) {
	t.Run("header UUID differs from device UUID", func(t *testing.T) {
		img := rootImageWithUUIDs(t, testOtherUUID, testOtherUUID)
		_, _, env, _, _ := newBlockPinFixture(t, img, "7", false)
		if _, err := pinRootDevice(testRootDevice, env); !errors.Is(err, errRootLUKSUUIDMismatch) {
			t.Fatalf("expected errRootLUKSUUIDMismatch, got %v", err)
		}
		if _, err := os.Lstat(env.pinPath); !os.IsNotExist(err) {
			t.Fatalf("pin file must not be written on UUID mismatch: %v", err)
		}
	})

	t.Run("header copies disagree on UUID", func(t *testing.T) {
		img := rootImageWithUUIDs(t, testRootUUID, testOtherUUID)
		_, _, env, _, _ := newBlockPinFixture(t, img, "7", false)
		if _, err := pinRootDevice(testRootDevice, env); !errors.Is(err, errRootLUKSUUIDMismatch) {
			t.Fatalf("expected errRootLUKSUUIDMismatch when copies disagree, got %v", err)
		}
		if _, err := os.Lstat(env.pinPath); !os.IsNotExist(err) {
			t.Fatalf("pin file must not be written when header copies disagree: %v", err)
		}
	})

	t.Run("no valid LUKS2 header", func(t *testing.T) {
		bothTorn := rootImage(rootMetadata(t))
		bothTorn[luksBinaryHeader+10] ^= 1
		bothTorn[luksMinHeader+luksBinaryHeader+10] ^= 1
		for name, img := range map[string][]byte{
			"all zeros":      make([]byte, 2*luksMinHeader),
			"both corrupted": bothTorn,
		} {
			t.Run(name, func(t *testing.T) {
				_, _, env, _, _ := newBlockPinFixture(t, img, "7", false)
				if _, err := pinRootDevice(testRootDevice, env); err == nil {
					t.Fatalf("expected pinRootDevice to refuse %s", name)
				}
				if _, err := os.Lstat(env.pinPath); !os.IsNotExist(err) {
					t.Fatalf("pin file must not be written for %s: %v", name, err)
				}
			})
		}
	})

	t.Run("header UUID changes after pin before attach", func(t *testing.T) {
		_, realNode, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "7", false)
		if _, err := pinRootDevice(testRootDevice, env); err != nil {
			t.Fatalf("pinRootDevice failed: %v", err)
		}
		writeRootDisk(t, realNode, rootImageWithUUIDs(t, testOtherUUID, testOtherUUID))

		var cmds [][]string
		env.runCmd = func(args ...string) error {
			cmds = append(cmds, append([]string(nil), args...))
			return nil
		}
		if err := attachPinnedRootDevice(testRootDevice, env); !errors.Is(err, errRootLUKSUUIDMismatch) {
			t.Fatalf("expected errRootLUKSUUIDMismatch before attach, got %v", err)
		}
		if len(cmds) != 0 {
			t.Fatalf("expected zero cryptsetup invocations on UUID mismatch, got %v", cmds)
		}
	})

	t.Run("openRootDeviceForAgent refuses diskseq change and UUID mismatch", func(t *testing.T) {
		_, realNode, env, _, _ := newBlockPinFixture(t, rootImage(rootMetadata(t)), "7", false)
		if _, err := pinRootDevice(testRootDevice, env); err != nil {
			t.Fatalf("pinRootDevice failed: %v", err)
		}

		// Diskseq changed.
		writeSysfsFile(t, filepath.Join(env.sysfsRoot, "dev", "block", "254:6", "diskseq"), "8\n")
		if f, _, err := openRootDeviceForAgent(testRootDevice, env.pinPath, env); !errors.Is(err, errRootDiskseqMismatch) || f != nil {
			if f != nil {
				f.Close()
			}
			t.Fatalf("expected nil file and errRootDiskseqMismatch, got f=%v err=%v", f, err)
		}

		// Restore diskseq, swap header UUID.
		writeSysfsFile(t, filepath.Join(env.sysfsRoot, "dev", "block", "254:6", "diskseq"), "7\n")
		writeRootDisk(t, realNode, rootImageWithUUIDs(t, testOtherUUID, testOtherUUID))
		if f, _, err := openRootDeviceForAgent(testRootDevice, env.pinPath, env); !errors.Is(err, errRootLUKSUUIDMismatch) || f != nil {
			if f != nil {
				f.Close()
			}
			t.Fatalf("expected nil file and errRootLUKSUUIDMismatch, got f=%v err=%v", f, err)
		}
	})
}
