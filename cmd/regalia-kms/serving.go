package main

import (
	"time"

	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/approval"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/fencing"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/operations"
)

// servingPath is what an operation is served through: the runner that asks for admission while it runs, the
// admission the coordinator and readiness ask before it starts (nil when none is required), and the site's lease
// when the deployment is fenced (fenceServing, nil otherwise). Only gateOnState makes one, so the admission and
// the runner always stand on the same gate.
type servingPath struct {
	runner    operations.Runner
	admission servingAdmission
	fencing   operations.LeaseHolder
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
	if serving.fencing != nil {
		// THE FINAL READINESS CHECK ASKS THE SITE'S LEASE TOO, NOT ONLY THE RUNTIME ADMISSION: the runner asks
		// it while an operation runs, and this one after the success record is acknowledged, before the output
		// is handed back.
		coordinator.RequireFencing(serving.fencing)
	}
	return coordinator, nil
}

// fenceServing gives the serving path the site's lease holder when fencing is configured: the
// runner asks it while an operation runs, and the coordinator's final readiness check asks it
// before the output is handed back. The concrete standby is taken rather than a lease holder, so
// a deployment with no fencing — a nil standby — leaves the path as it was, never a nil holder
// in an interface that is not.
//
// Callable for the reason fenceRunner is: a wiring step nothing can call is one nothing notices
// missing.
func fenceServing(serving servingPath, standby *fencing.Standby) servingPath {
	if standby != nil {
		serving.fencing = standby
	}
	return serving
}
