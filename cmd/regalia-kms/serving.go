package main

import (
	"time"

	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/approval"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/operations"
)

// servingPath is what an operation is served through: the runner that asks for admission while it runs, and the
// admission the coordinator and readiness ask before it starts (nil when none is required). Only gateOnState makes
// one, so the two always stand on the same gate.
type servingPath struct {
	runner    operations.Runner
	admission servingAdmission
}

// newCoordinator is the coordinator run serves with. It takes the servingPath whole, so the plain runner and the plain
// admission gate, which know nothing of the operational state, are not here to be used by mistake.
//
// Callable for the reason fenceRunner is: a wiring step nothing can call is one nothing notices missing.
func newCoordinator(serving servingPath, authorizer operations.Authorizer, router operations.Router, semantic operations.Policy,
	recorder operations.Auditor, hardware operations.Hardware, policyDigest string, approvers *approval.KeySet, collectorConfigured bool) (*operations.Coordinator, error) {
	coordinator, err := operations.New(authorizer, router, semantic, recorder, serving.runner, hardware, policyDigest, approvers, time.Now)
	if err != nil {
		return nil, err
	}
	if serving.admission != nil {
		coordinator.RequireAdmission(serving.admission)
		// A SINGLE NODE'S STATEFUL OPERATIONS ARE REFUSED BEFORE POLICY WHEN NO COLLECTOR IS
		// CONFIGURED (regalia-kms-dx7.9, PA decision D2): under the self-issued single lease, so that
		// the refusal spends no policy state. It is the earlier of two refusals. Every allowed
		// operation, stateless ones included and in every mode, also needs the collector to
		// acknowledge its authorized record before the token is used, so with no collector, or with
		// one that is configured but unreachable, it is refused there
		// (internal/operations/collector_outage_test.go).
		//
		// The mode is the gate's LIVE answer, read on every request: the lease service writes the
		// admission file after this daemon opened (run opens the gate before the file exists), so a
		// startup reading of the mode would be "" for a single node that starts unadmitted, and its
		// stateful operations would spend policy state before being refused, for the life of the
		// process. The sink's presence is the configured one run built (auditSinkFor), already
		// validated.
		coordinator.SetSingleNodeCollectorRequirement(serving.admission, collectorConfigured)
		coordinator.SetStatelessOperations(api.StatelessOperations()...)
	}
	return coordinator, nil
}
