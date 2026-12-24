package main

import (
	"errors"
	"syscall"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/membership"
)

// The render's reads of the TPM are asked again when the TPM was busy or did not answer (regalia-kms-163p): without
// that, one such error at boot means no boot tunnel, and a recovery key typed at the console. Only the request is
// repeated, never a decision: whatever the TPM does answer (a value, an index it does not have, a refused
// authorization or policy) goes to membership.Anchored at once, and is judged there once.
//
// The bound is one for the whole render, not one per request: at most tpmRetries more requests, after pauses of 0.25,
// 0.5, 1, 2 and 4 s, and none that would start later than tpmRetryWindow after the TPM was first opened. With the 30 s
// the ESP's device may take (espWait) that is 40 s of the unit's 90 (TimeoutStartSec=), so the render still says itself
// why it refuses. What is left over is for the last request: the kernel holds one for 2.5 s while the TPM answers
// TPM_RC_RETRY or TPM_RC_TESTING, and go-tpm sends the command again up to 11 times on TPM_RC_RETRY, which comes to
// about 32 s. A request the kernel holds longer still is ended by the unit's timeout: nothing here can interrupt it.
const (
	tpmRetries     = 5
	tpmRetryFirst  = 250 * time.Millisecond // doubled after each
	tpmRetryWindow = 10 * time.Second
)

// transientTPMErrors is every error that says the request was not carried out, or that nobody answered it. Any other
// error is final: TPM_RC_LOCKOUT, TPM_RC_SESSION_MEMORY and TPM_RC_FAILURE among them (waiting mends none of them), a
// device that is not there (ENOENT; the unit starts after tpm2.target) or is gone (EPIPE), and an answer that is cut short.
var transientTPMErrors = []error{
	tpm2.TPMRCRetry,   // the TPM could not start the command
	tpm2.TPMRCYielded, // it suspended the command, which may be sent again
	tpm2.TPMRCTesting, // it is still testing itself
	syscall.EBUSY,     // the device, or this handle: a response waits that nobody read
	syscall.EAGAIN,    // the driver's own retries of a transfer ran out
	syscall.EINTR,     // a signal ended the wait for the response
	syscall.ETIME,     // the kernel's time for the command ran out
	syscall.ECANCELED, // the driver saw the command canceled
	syscall.EIO,       // the transfer to or from the TPM failed
}

func transientTPM(err error) bool {
	for _, transient := range transientTPMErrors {
		if errors.Is(err, transient) {
			return true
		}
	}
	return false
}

// bootTPM is membership.NV over the environment's TPM, with those retries. Each opens the TPM again: a handle whose
// response was never read (EINTR) answers EBUSY to every later command.
type bootTPM struct {
	env     renderEnv
	started time.Time
	retries int
	nv      membership.NV // nil: not open
	closeNV func()
}

// openBootTPM gives the TPM open; an error is the last one met.
func openBootTPM(env renderEnv) (*bootTPM, error) {
	b := &bootTPM{env: env, started: env.now()}
	if err := b.ask(func(membership.NV) error { return nil }); err != nil {
		return nil, err
	}
	return b, nil
}

// ask makes one request, opening the TPM first if it is not open, and makes it again while the error is transient and
// the bound allows. The error it gives is the last request's own, unchanged: the refusal reads as it does without retries.
func (b *bootTPM) ask(request func(membership.NV) error) error {
	for {
		err := b.open()
		if err == nil {
			err = request(b.nv)
		}
		if err == nil || !transientTPM(err) {
			return err
		}
		b.close()
		pause := tpmRetryFirst << b.retries
		if b.retries >= tpmRetries || b.env.now().Sub(b.started)+pause > tpmRetryWindow {
			return err
		}
		b.env.sleep(pause)
		if b.env.now().Sub(b.started) > tpmRetryWindow { // a sleep can end later than asked
			return err
		}
		b.retries++
	}
}

func (b *bootTPM) open() error {
	if b.nv != nil {
		return nil
	}
	nv, closeNV, err := b.env.nv()
	if err != nil {
		return err
	}
	b.nv, b.closeNV = nv, closeNV
	return nil
}

func (b *bootTPM) close() {
	if b.nv != nil {
		b.closeNV()
		b.nv = nil
	}
}

// Defined is asked once, with no retry. The render asks for the inventory only to choose the words of a refusal, once a
// public area was refused for good (membership's highWater.public): whatever it answers, the render refuses.
func (b *bootTPM) Defined() (map[uint32]bool, error) {
	if err := b.open(); err != nil {
		return nil, err
	}
	return b.nv.Defined()
}

func (b *bootTPM) Public(index uint32) (uint32, int, []byte, error) {
	var attributes uint32
	var size int
	var authPolicy []byte
	err := b.ask(func(nv membership.NV) (err error) {
		attributes, size, authPolicy, err = nv.Public(index)
		return err
	})
	return attributes, size, authPolicy, err
}

func (b *bootTPM) Read(index uint32, size int) ([]byte, error) {
	var data []byte
	err := b.ask(func(nv membership.NV) (err error) {
		data, err = nv.Read(index, size)
		return err
	})
	return data, err
}
