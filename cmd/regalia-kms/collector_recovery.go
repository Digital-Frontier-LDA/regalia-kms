package main

import (
	"context"
	"errors"
	"io"
	"os"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/config"
)

// THE OWNER STEP FOR AN AUDIT COLLECTOR THAT IS EMPTY, OR LOST WHAT IT HAD CONFIRMED (regalia-kms-l7kx,
// docs/design/journal-collector-recovery.md). Not implemented yet: only what its tests need to compile.

var errCollectorRecoveryUnfinished = errors.New("the recovery is authorized and recorded, but not finished: run the same command again with the same file")

var errCollectorRecoveryNotImplemented = errors.New("the collector recovery is not implemented")

// effectiveUID is os.Geteuid; a variable so a test can be another user.
var effectiveUID = os.Geteuid

var recoveryStatementFields []string

func requestCollectorRecovery(context.Context, config.Config, string, io.Writer) error {
	return errCollectorRecoveryNotImplemented
}

func recoverCollector(context.Context, config.Config, string, audit.RecordDigests, func() time.Time, io.Writer) error {
	return errCollectorRecoveryNotImplemented
}

func exactObject(any, []string, string) (map[string]any, error) {
	return nil, errCollectorRecoveryNotImplemented
}

func recoveryMessage(map[string]any) []byte { return nil }
