package main

import (
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/approval"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/executor"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/operations"
)

// servingPath is what an operation is served through: the runner that asks for admission while it runs, and the
// admission the coordinator and readiness ask before it starts (nil when none is required). Only gateOnState makes
// one, so the two always stand on the same gate.
type servingPath struct {
	runner    operations.Runner
	admission servingAdmission
}

// newCoordinator is to build the coordinator run serves with. It joins nothing yet, and run does not call it yet.
func newCoordinator(serving servingPath, authorizer operations.Authorizer, router operations.Router, semantic operations.Policy,
	recorder operations.Auditor, hardware operations.Hardware, policyDigest string, approvers *approval.KeySet, collectorConfigured bool) (*operations.Coordinator, error) {
	return operations.New(authorizer, router, semantic, recorder, executor.New(1, time.Minute), hardware, policyDigest, approvers, time.Now)
}
