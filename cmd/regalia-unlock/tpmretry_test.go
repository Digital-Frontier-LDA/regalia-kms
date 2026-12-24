package main

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/membership"
)

// flakyTPM is the fixture's TPM with faults in front of it. fail gives the error of the n-th request the render makes
// of it (from 1; call is "open", "Defined", "Public" or "Read"), nil where the TPM answers. A failing request takes cost.
type flakyTPM struct {
	f                 *renderFixture
	fail              func(n int, call string) error
	cost              time.Duration
	n, opened, closed int
}

func flaky(f *renderFixture, fail func(n int, call string) error) (*flakyTPM, renderEnv) {
	x := &flakyTPM{f: f, fail: fail}
	env := f.env()
	env.nv = x.open
	return x, env
}

func (x *flakyTPM) ask(call string) error {
	x.n++
	err := x.fail(x.n, call)
	if err != nil {
		x.f.spent += x.cost
	}
	return err
}

func (x *flakyTPM) open() (membership.NV, func(), error) {
	if err := x.ask("open"); err != nil {
		return nil, nil, err
	}
	x.opened++
	return &flakyHandle{x: x}, func() { x.closed++ }, nil
}

// flakyHandle is one open of the device. After a request that failed in the kernel it is busy for good, as
// /dev/tpmrm0 is while a response waits that nobody read: only another open is answered.
type flakyHandle struct {
	x     *flakyTPM
	stuck bool
}

func (h *flakyHandle) ask(call string) error {
	if h.stuck {
		h.x.n++
		return deviceError(syscall.EBUSY)
	}
	err := h.x.ask(call)
	var errno syscall.Errno
	h.stuck = errors.As(err, &errno)
	return err
}

func (h *flakyHandle) Defined() (map[uint32]bool, error) {
	if err := h.ask("Defined"); err != nil {
		return nil, err
	}
	return h.x.f.tpm.Defined()
}

func (h *flakyHandle) Public(index uint32) (uint32, int, []byte, error) {
	if err := h.ask("Public"); err != nil {
		return 0, 0, nil, err
	}
	return h.x.f.tpm.Public(index)
}

func (h *flakyHandle) Read(index uint32, size int) ([]byte, error) {
	if err := h.ask("Read"); err != nil {
		return nil, err
	}
	return h.x.f.tpm.Read(index, size)
}

// deviceError is an error of the kernel's TPM device, as os.File gives it.
func deviceError(errno syscall.Errno) error {
	return &os.PathError{Op: "read", Path: "/dev/tpmrm0", Err: errno}
}

// A TPM that is busy, or that did not answer, once: the render asks again, on a new handle, and gives the boot
// configuration, whichever of its requests met the fault.
func TestATransientTPMErrorIsAskedAgainAndTheBootConfigurationRendered(t *testing.T) {
	healthy, env := flaky(newFixture(t), func(int, string) error { return nil })
	if _, err := render("/run/regalia-boot", env); err != nil {
		t.Fatal(err)
	}
	if healthy.n < 10 {
		t.Fatalf("the render made %d requests of a TPM that answers: the anchor's read is not what this test is for", healthy.n)
	}
	for _, fault := range []error{tpm2.TPMRCRetry, tpm2.TPMRCYielded, tpm2.TPMRCTesting, syscall.EINTR,
		deviceError(syscall.EBUSY), deviceError(syscall.EAGAIN), deviceError(syscall.EINTR), deviceError(syscall.ETIME),
		deviceError(syscall.ECANCELED), deviceError(syscall.EIO)} {
		t.Run(fault.Error(), func(t *testing.T) {
			for at := 1; at <= healthy.n; at++ {
				f := newFixture(t)
				x, env := flaky(f, func(n int, _ string) error {
					if n == at {
						return fault
					}
					return nil
				})
				if _, err := render("/run/regalia-boot", env); err != nil || len(f.writes) != 4 {
					t.Fatalf("one fault, at request %d of %d: %v, %d files", at, healthy.n, err, len(f.writes))
				}
				if f.slept == 0 {
					t.Fatalf("request %d was made again with no pause", at)
				}
				if x.opened != x.closed {
					t.Fatalf("a fault at request %d: the TPM was opened %d times and closed %d", at, x.opened, x.closed)
				}
			}
		})
	}
}

// A TPM that stays busy is refused in the end, in the words a single failed read always had, and nothing is written.
func TestTransientTPMErrorsPastTheBoundRefuseInTheSameWords(t *testing.T) {
	fault := tpm2.TPMRCTesting
	for name, c := range map[string]struct {
		fails  func(call string) bool
		reason string
	}{
		"the device does not open": {func(call string) bool { return call == "open" }, "the TPM does not answer: " + fault.Error()},
		"no request is answered": {func(call string) bool { return call != "open" },
			"the TPM does not answer (tpm2_getcap handles-nv-index failed): the high-water anchor is unavailable (fail closed)"},
		"no public area is given": {func(call string) bool { return call == "Public" },
			"cannot read NV index 0x1500016: the high-water anchor is unavailable (fail closed): the TPM lists it and did not give it"},
		"no index is read": {func(call string) bool { return call == "Read" },
			"cannot read 8 bytes from NV index 0x1500017 (TPM: " + fault.Error() + ")"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			x, env := flaky(f, func(n int, call string) error {
				if n > 1000 {
					t.Fatal("the TPM is asked without end")
				}
				if c.fails(call) {
					return fault
				}
				return nil
			})
			_, err := render("/run/regalia-boot", env)
			if err == nil || err.Error() != c.reason {
				t.Errorf("%v, not the refusal %q", err, c.reason)
			}
			if f.slept == 0 {
				t.Error("refused at the first fault: the TPM was not asked again")
			}
			if len(f.writes) != 0 || x.opened != x.closed {
				t.Errorf("%d files written; the TPM opened %d times and closed %d", len(f.writes), x.opened, x.closed)
			}
		})
	}
}

// Any other error is the TPM's answer, and ends the render at once: alone, and after a transient one, whose retries it
// ends. The TPM would answer the next request in every case here, so one retry too many renders.
func TestAnErrorThatIsNotTransientRefusesAtOnce(t *testing.T) {
	for _, final := range []error{
		tpm2.TPMRC(0x18b), // TPM_RC_HANDLE, the first handle: no such index
		tpm2.TPMRC(0x98e), // TPM_RC_AUTH_FAIL, the first session
		tpm2.TPMRC(0x9a2), // TPM_RC_BAD_AUTH, the first session
		tpm2.TPMRC(0x99d), // TPM_RC_POLICY_FAIL, the first session
		tpm2.TPMRCNVAuthorization, tpm2.TPMRCNVLocked, tpm2.TPMRCNVUninitialized, tpm2.TPMRCNVRange,
		tpm2.TPMRCFailure, tpm2.TPMRCInitialize, tpm2.TPMRCLockout, tpm2.TPMRCSessionMemory, tpm2.TPMRCCanceled,
		deviceError(syscall.ENOENT), deviceError(syscall.EPIPE), deviceError(syscall.EFAULT),
		errors.New("NV index 0x1500017 holds 4 bytes, not 8"),
	} {
		for _, transients := range []int{0, 1} {
			t.Run(strconv.Itoa(transients)+" transient, then "+final.Error(), func(t *testing.T) {
				f := newFixture(t)
				reads := 0
				_, env := flaky(f, func(_ int, call string) error {
					if call != "Read" {
						return nil
					}
					reads++
					switch {
					case reads <= transients:
						return tpm2.TPMRCTesting
					case reads == transients+1:
						return final
					}
					return nil
				})
				_, err := render("/run/regalia-boot", env)
				if want := "cannot read 8 bytes from NV index 0x1500017 (TPM: " + final.Error() + ")"; err == nil || err.Error() != want {
					t.Errorf("%v, not the refusal %q", err, want)
				}
				if reads != transients+1 || len(f.writes) != 0 {
					t.Errorf("%d reads, not %d; %d files written", reads, transients+1, len(f.writes))
				}
				if transients == 0 && f.slept != 0 {
					t.Errorf("waited %s before refusing", f.slept)
				}
			})
		}
	}
	// what a TPM that answers holds is judged once, however wrong it is
	for name, reason := range map[string]string{
		"anchored at 5, the chain at 3: a restored disk": "ROLLBACK",
		"the counter is gone":                            "not defined",
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.tpm = tpmCase(t, f.vector, name)
			x, env := flaky(f, func(int, string) error { return nil })
			_, err := render("/run/regalia-boot", env)
			if err == nil || !strings.Contains(err.Error(), reason) || f.slept != 0 || x.opened != 1 || len(f.writes) != 0 {
				t.Errorf("%v, not a refusal naming %q at the first read: waited %s, opened the TPM %d times, %d files written",
					err, reason, f.slept, x.opened, len(f.writes))
			}
		})
	}
}

// unitTimeout is the TimeoutStartSec= of the unit that runs the render, in seconds.
func unitTimeout(t *testing.T) time.Duration {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "deploy", "baremetal", "initrd", "regalia-boot-render.service"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if value, ok := strings.CutPrefix(line, "TimeoutStartSec="); ok {
			seconds, err := strconv.Atoi(value)
			if err != nil {
				t.Fatal(err)
			}
			return time.Duration(seconds) * time.Second
		}
	}
	t.Fatal("the unit has no TimeoutStartSec=")
	return 0
}

// The render says why it refuses before systemd stops it: with the ESP's device at the very end of its own wait, and
// a TPM that never leaves its self-test, each request held by the kernel for its own 2.54 s of retries.
func TestTheTPMRetriesEndInsideTheUnitsTimeout(t *testing.T) {
	refused := func(cost time.Duration) *renderFixture {
		f := newFixture(t)
		x, env := flaky(f, func(_ int, call string) error {
			if call == "open" {
				return nil
			}
			return tpm2.TPMRCTesting
		})
		x.cost = cost
		env.exists = func(string) bool { return f.slept >= espWait }
		if _, err := render("/run/regalia-boot", env); err == nil {
			t.Fatal("rendered from a TPM that never answered")
		}
		if total, limit := f.slept+f.spent, unitTimeout(t); total >= limit {
			t.Errorf("requests of %s: refused after %s, and the unit's start ends at %s", cost, total, limit)
		}
		return f
	}
	if f := refused(2540 * time.Millisecond); f.slept <= espWait {
		t.Error("refused at the first fault: the TPM was not asked again")
	}
	// the bound is on the time, not only on the number of requests: after one this slow there is no other
	if f := refused(15 * time.Second); f.slept != espWait {
		t.Errorf("waited %s for another request after one of 15 s", f.slept-espWait)
	}
}

// A sleep can end later than asked. No request is made again after the window, even when the pause that came before
// it was allowed: the time is looked at again once the pause has ended. What may follow the window is the one
// inventory that chooses the refusal's words (an open of the device, then Defined), as before there were retries.
func TestNoRequestStartsAfterTheWindowWhenAPauseOverruns(t *testing.T) {
	f := newFixture(t)
	var late []string
	_, env := flaky(f, func(_ int, call string) error {
		if at := f.slept + f.spent; at > tpmRetryWindow {
			late = append(late, call)
		}
		if call == "open" {
			return nil
		}
		return tpm2.TPMRCTesting
	})
	env.sleep = func(d time.Duration) { f.slept += d + 3*time.Second }
	if _, err := render("/run/regalia-boot", env); err == nil {
		t.Fatal("rendered from a TPM that never answered")
	}
	if strings.Join(late, " ") != "open Defined" && len(late) != 0 {
		t.Errorf("requests made after the %s window: %v; only the inventory behind the refusal may be", tpmRetryWindow, late)
	}
	if f.slept == 0 {
		t.Error("refused at the first fault: the TPM was not asked again")
	}
}

// The NV inventory is asked for only to choose the words of a refusal, once a public area was refused for good. It is
// asked once, with no pause: whatever it answers, the render refuses.
func TestTheInventoryBehindARefusalIsAskedOnce(t *testing.T) {
	f := newFixture(t)
	inventories := 0
	_, env := flaky(f, func(_ int, call string) error {
		switch call {
		case "Public":
			return tpm2.TPMRC(0x18b) // TPM_RC_HANDLE, the first handle: not transient
		case "Defined":
			inventories++
			return tpm2.TPMRCTesting
		}
		return nil
	})
	_, err := render("/run/regalia-boot", env)
	want := "the TPM does not answer (tpm2_getcap handles-nv-index failed): the high-water anchor is unavailable (fail closed)"
	if err == nil || err.Error() != want {
		t.Errorf("%v, not the refusal %q", err, want)
	}
	if inventories != 1 || f.slept != 0 || len(f.writes) != 0 {
		t.Errorf("the inventory asked %d times, waited %s, %d files written", inventories, f.slept, len(f.writes))
	}
}

// rawTPM answers every command with the same bytes, or the same error.
type rawTPM struct {
	response []byte
	err      error
}

func (r rawTPM) Send([]byte) ([]byte, error) { return r.response, r.err }

// The faults above are the test's own errors; these come through go-tpm, as the render meets them.
func TestAFaultIsToldApartAsGoTPMGivesIt(t *testing.T) {
	header := func(code tpm2.TPMRC) rawTPM {
		return rawTPM{response: binary.BigEndian.AppendUint32([]byte{0x80, 0x01, 0, 0, 0, 10}, uint32(code))}
	}
	for name, c := range map[string]struct {
		tpm       rawTPM
		transient bool
	}{
		"TPM_RC_TESTING":                      {header(tpm2.TPMRCTesting), true},
		"TPM_RC_YIELDED":                      {header(tpm2.TPMRCYielded), true},
		"the kernel's time ran out":           {rawTPM{err: deviceError(syscall.ETIME)}, true},
		"TPM_RC_HANDLE, the first handle":     {header(0x18b), false},
		"TPM_RC_LOCKOUT":                      {header(tpm2.TPMRCLockout), false},
		"an answer cut short in its header":   {rawTPM{response: []byte{0x80, 0x01, 0, 0, 0, 10}}, false},
		"no bytes: go-tpm's retries are over": {rawTPM{}, false}, // on /dev/tpmrm0 after about 32 s, past the bound anyway
	} {
		t.Run(name, func(t *testing.T) {
			nv := tpmNV{c.tpm}
			if _, err := nv.Defined(); err == nil || transientTPM(err) != c.transient {
				t.Errorf("the list of indices: %v, transient %t", err, !c.transient)
			}
			if _, _, _, err := nv.Public(membership.HighWaterIndex); err == nil || transientTPM(err) != c.transient {
				t.Errorf("a public area: %v, transient %t", err, !c.transient)
			}
		})
	}
}
