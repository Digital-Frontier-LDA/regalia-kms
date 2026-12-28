package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	clientv3 "go.etcd.io/etcd/client/v3"
	"go.uber.org/zap"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/membership"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/admission"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/audit"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/backend"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/backend/nitrokey"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/backend/pcscwatch"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/backend/reauth"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/certs"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/controlplane"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/executor"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/fencing"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/operations"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/opstate"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/pin"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/secrets"
	"io"
	"log/slog"
	"net"
	"net/url"
	"os"
	"os/signal"
	"os/user"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	api "github.com/Digital-Frontier-LDA/regalia-kms/internal/api"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/auth"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/config"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/policy"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/registry"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/server"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/telemetry"
)

var version = "development"

func main() {
	if err := run(); err != nil {
		// A failure that already wrote its operator line must not get a second, differently-shaped
		// one: doc/RUNBOOK-KMS-OPERATOR.md and doc/RUNBOOK-DISASTER-RECOVERY.md quote those lines
		// verbatim in fenced blocks and tell the reader to "read the last line, not the exit code
		// alone". A slog line appended after it would become the last line and make that wrong.
		if !errors.Is(err, errAlreadyReported) {
			slog.Error("KMS stopped", "error", err)
		}
		os.Exit(1)
	}
}

// errAlreadyReported marks a failure run() has already written to stderr in the operator-facing form
// the runbooks quote. It exists so those paths can RETURN instead of calling os.Exit(1).
//
// WHY RETURNING MATTERS (#384). os.Exit(1) inside run() kills the TEST BINARY mid-test. `go test`
// then reports the package as failed and names nothing — measured on main.go:100 and main.go:147,
// a mutation there produced "package FAIL, 0 named failures". That is distinct from a panic, which
// at least prints a stack naming the test and the line: os.Exit leaves nothing, so a harness
// reading "exit code non-zero" as a kill records a detection that does not exist. Fourteen operands
// of the #237 sweep sit behind these paths.
var errAlreadyReported = errors.New("already reported to stderr")

// reported writes the operator line exactly as before and returns the failure instead of exiting.
// The label carries the runbook-visible text, so the string an operator greps for stays on the line
// that prints it rather than moving into main().
func reported(label string, err error) error {
	fmt.Fprintln(os.Stderr, label+":", err)
	return fmt.Errorf("%w: %s: %w", errAlreadyReported, label, err)
}

func run() error {
	configPath := flag.String("config", "", "path to strict JSON configuration")
	listen := flag.String("listen", "", "override loopback listen address")
	showVersion := flag.Bool("version", false, "print version and exit")
	verifyAudit := flag.String("verify-audit", "", "verify an audit journal's integrity and exit")
	verifyPolicyState := flag.String("verify-policy-state", "", "verify a policy state journal's integrity and exit")
	checkConfig := flag.Bool("check-config", false, "run every startup check that does not need the token, then exit")
	exportControlPlane := flag.String("export-control-plane", "", "export the durable control-plane state as a sealed envelope and exit (#49)")
	exportRecipientPEM := flag.String("export-recipient-pem", "", "custody authority P-256 public key (PEM) the export is sealed to")
	exportVersionFile := flag.String("export-version-file", "/etc/regalia-kms/deployment-version", "provenance file carried in the export; a missing file travels as an explicit absent marker, and an empty one is refused")
	inspectExport := flag.String("inspect-export", "", "open and fully verify a sealed control-plane export and exit")
	restoreExport := flag.String("restore-export", "", "verify a sealed control-plane export for -expect-site and place its journals under -restore-root, then exit")
	restoreRoot := flag.String("restore-root", "", "the directory the export's host paths are restored under (\"/\" on the rebuilt host itself)")
	expectSite := flag.String("expect-site", "", "bind an inspected export to the site it is being restored as; a file naming any other site is refused")
	authorityKeyPEM := flag.String("authority-key-pem", "", "custody authority P-256 private key (PEM) that opens an export")
	scanTree := flag.String("scan-tree", "", "scan a restored directory tree for secret shapes and exit")
	// THE COSMOS SEQUENCE RECOVERY (regalia-kms-47g, COSMOS-SUPPORT.md). The numbers are strings so
	// an absent flag is not read as 0, which is a real account number and a real sequence.
	recoverSequence := flag.String("recover-cosmos-sequence", "", "with the daemon stopped, move this Cosmos object's account back to the next sequence a trusted chain observation reports, audited, then exit")
	recoveryFlags := sequenceRecoveryFlags{}
	flag.StringVar(&recoveryFlags.chainID, "chain-id", "", "-recover-cosmos-sequence: the chain ID")
	flag.StringVar(&recoveryFlags.accountNumber, "account-number", "", "-recover-cosmos-sequence: the account number")
	flag.StringVar(&recoveryFlags.observedNext, "observed-next-sequence", "", "-recover-cosmos-sequence: the account's sequence on chain, from the account query")
	flag.StringVar(&recoveryFlags.observedHeight, "observed-height", "", "-recover-cosmos-sequence: the block height the account was queried at")
	flag.StringVar(&recoveryFlags.source, "observation-source", "", "-recover-cosmos-sequence: where the sequence came from; only account-query is accepted")
	flag.StringVar(&recoveryFlags.operator, "operator", "", "-recover-cosmos-sequence: the name of the operator running the recovery")
	flag.StringVar(&recoveryFlags.failedRequestID, "failed-request-id", "", "-recover-cosmos-sequence: the request id of the signature that did not land")
	flag.BoolVar(&recoveryFlags.acknowledgeOrphans, "acknowledge-orphaned-signatures", false, "-recover-cosmos-sequence: proceed although signatures were issued above the observed sequence; they stay live, and their intents must never be re-requested at another sequence")
	flag.BoolVar(&recoveryFlags.acknowledgeBelowFirstReservation, "acknowledge-below-first-reservation", false, "-recover-cosmos-sequence: re-anchor the account below the first sequence this journal reserved for it, which is the case of an account whose first request carried a sequence above the chain's; give it only for that case, never for a stale or mistyped observation, which it does not make right; it moves the sequence only back and still requires -acknowledge-orphaned-signatures")
	flag.BoolVar(&recoveryFlags.acknowledgeOrphanedSlotsExecuted, "acknowledge-orphaned-slots-executed", false, "-recover-cosmos-sequence: proceed although the observed sequence is ahead of the journal's, when every sequence it skips is one this journal signed before a below-first-reservation re-anchor, so those slots were spent on chain; it moves the account forward across the orphaned slots and across nothing else")
	// AN AUDIT COLLECTOR THAT IS EMPTY OR LOST EVENTS (regalia-kms-l7kx, deploy/baremetal/AUDIT-COLLECTOR.md 4.3).
	collectorRequest := flag.String("collector-recovery-request", "", "with the daemon stopped, write to this new file what the owner must sign before a collector that is empty, or lost events it had confirmed, is sent the journal again, then exit; it sends nothing")
	recoverCollectorWith := flag.String("recover-collector", "", "with the daemon stopped, check this owner-signed statement, record it in the audit journal, send the collector every event it lacks, then exit")
	flag.Parse()

	// AN AUDIT TRAIL NOBODY CAN CHECK IS TAMPER-EVIDENT ONLY IN PRINCIPLE.
	//
	// audit.VerifyIntegrity existed with no caller outside its own package tests, and internal/
	// packages cannot be imported from outside the module — so the KMS wrote a hash-chained,
	// truncation-detecting journal that an operator had no way to verify. The evidence was
	// unreachable by the people the evidence is for.
	//
	// This runs read-only and takes no configuration, so it works on a journal copied off the host
	// onto a machine that has nothing else from this deployment.
	if *verifyAudit != "" {
		if err := verifyAuditJournal(*verifyAudit, os.Stdout); err != nil {
			return reported("audit verification FAILED", err)
		}
		return nil
	}
	// The policy state journal records spent quota and consumed nonces, so shortening it restores
	// both. It had no verification path at all, and OpenFileState takes an exclusive lock for the
	// process lifetime — so checking it meant stopping the daemon. This takes no lock.
	if *verifyPolicyState != "" {
		if err := verifyPolicyStateJournal(*verifyPolicyState, os.Stdout); err != nil {
			return reported("policy state verification FAILED", err)
		}
		return nil
	}

	// THE RESTORE SIDE OF #49. These run on the ceremony host, against an export file or a
	// rebuilt host's tree, with nothing else from the deployment — the same reachability
	// rule as the journal verifiers above: a recovery control nobody can run at the point of
	// use is a control that does not exist.
	if *inspectExport != "" {
		if *authorityKeyPEM == "" {
			return errors.New("-inspect-export requires -authority-key-pem")
		}
		if err := inspectControlPlaneExport(*inspectExport, *authorityKeyPEM, *expectSite); err != nil {
			return reported("export inspection FAILED", err)
		}
		return nil
	}
	if *restoreExport != "" {
		// A restore names its site and its root explicitly: both are the operator's statement of
		// WHICH site is being rebuilt and WHERE, and neither has a safe default.
		if *authorityKeyPEM == "" || *expectSite == "" || *restoreRoot == "" {
			return errors.New("-restore-export requires -authority-key-pem, -expect-site and -restore-root")
		}
		if err := restoreControlPlaneExport(*restoreExport, *authorityKeyPEM, *expectSite, *restoreRoot); err != nil {
			return reported("control-plane restore REFUSED", err)
		}
		return nil
	}
	if *scanTree != "" {
		findings, err := controlplane.ScanTree(*scanTree)
		if err != nil {
			return reported("tree scan FAILED", err)
		}
		if len(findings) > 0 {
			for _, finding := range findings {
				fmt.Fprintln(os.Stderr, "secret-shaped content:", finding)
			}
			// The per-finding lines above ARE the operator output, so this adds no stderr of its
			// own; it carries the count so a caller can assert the scan refused and with how many.
			return fmt.Errorf("%w: %d secret-shaped finding(s) in %s", errAlreadyReported, len(findings), *scanTree)
		}
		fmt.Println("tree clean — and the same pass caught its own planted canary, so the clean verdict is armed")
		return nil
	}

	if *showVersion {
		fmt.Println(version)
		return nil
	}
	if *checkConfig && *configPath == "" {
		return errors.New("-check-config requires -config")
	}
	settings := config.Default()
	var err error
	if *configPath != "" {
		settings, err = config.Load(*configPath)
		if err != nil {
			return err
		}
	}
	if *listen != "" {
		settings.ListenAddress = *listen
	}
	if *recoverSequence != "" {
		if *configPath == "" {
			return errors.New("-recover-cosmos-sequence requires -config")
		}
		recoveryFlags.objectID = *recoverSequence
		input, err := parseSequenceRecoveryFlags(recoveryFlags)
		if err != nil {
			return err
		}
		if err := runSequenceRecovery(settings, input, os.Stdout); err != nil {
			return reported(recoveryLabel(err), err)
		}
		return nil
	}
	if *collectorRequest != "" || *recoverCollectorWith != "" {
		if *collectorRequest != "" && *recoverCollectorWith != "" {
			return errors.New("-collector-recovery-request and -recover-collector are given one at a time: the owner signs in between")
		}
		if *configPath == "" {
			return errors.New("-collector-recovery-request and -recover-collector require -config")
		}
		if err := runCollectorRecovery(settings, *collectorRequest, *recoverCollectorWith, os.Stdout); err != nil {
			return reported(collectorRecoveryLabel(err), err)
		}
		return nil
	}
	// THE EXPORT SIDE OF #49: the durable, reconstructable control plane leaves the host as
	// a sealed envelope for the custody procedure — never as a machine image. Runs as the kms
	// user against the live journals; every chain is verified before anything is sealed.
	if *exportControlPlane != "" {
		if *exportRecipientPEM == "" {
			return errors.New("-export-control-plane requires -export-recipient-pem")
		}
		if err := exportControlPlaneState(settings, *exportControlPlane, *exportRecipientPEM, *exportVersionFile); err != nil {
			return reported("control-plane export FAILED", err)
		}
		return nil
	}
	if err := settings.Validate(); err != nil {
		return err
	}
	mutualTLS := settings.TLSCertificatePath != ""
	if err := requireLoopbackUnlessMutualTLS(settings.ListenAddress, mutualTLS); err != nil {
		return err
	}

	// PREFLIGHT IS THE SAME CODE THE DAEMON RUNS, not a second validator beside it. Two validators
	// for one document is the defect this repository spent a day removing; a preflight that
	// re-implemented these checks would be the next instance, and the worst one, because it is the
	// check people trust before deploying.
	keyRegistryFromPreflight, rbacFromPreflight, engineFromPreflight, approverKeys, report, preflightErr := preflight(settings)
	if *checkConfig {
		writePreflight(report, os.Stdout)
		if preflightErr != nil {
			return reported("preflight FAILED", preflightErr)
		}
		fmt.Fprintln(os.Stdout, "preflight passed: the checks above hold; the UNCHECKED items were not attempted")
		return nil
	}
	if preflightErr != nil {
		return preflightErr
	}
	keyRegistry := keyRegistryFromPreflight
	// THE SAME POINTER IS NIL-CHECKED HERE AND DEREFERENCED UNCONDITIONALLY BY fenceRunner, which
	// takes keyRegistry.Digest(). A bare `regalia-kms` — no flags at all — reaches that call with
	// nil and the process dies with a SIGSEGV stack trace and exit 2, which is the worst
	// possible answer to the simplest possible invocation: the operator learns nothing, and a crash
	// on startup reads as a broken build rather than a missing argument.
	//
	// Refusing here rather than guarding Digest() with a nil receiver, because a Digest() that
	// returns "" for a nil registry would let the daemon proceed to serve with no custody manifest
	// — a plausible value standing in for a missing one, which is worse than the panic. Nothing is
	// lost by refusing: any nil reaching the fenceRunner call below already panicked, so no
	// working configuration is affected. The wording mirrors `-check-config requires -config`
	// above, because it is the same class of mistake and the operator should recognise it as one.
	//
	// Naming fenceRunner rather than a line number is deliberate: review caught an earlier draft
	// of this comment citing the call site by line, in the same session its author had been
	// correcting other people's stale line references. A name is greppable and survives an edit
	// above it; a number silently starts pointing at something else. The number is described
	// rather than reproduced here, for the same reason .gitleaksignore describes its offenders:
	// a note that quotes the bad form is still findable by anything hunting for it.
	if keyRegistry == nil {
		return errors.New("no custody manifest is configured: the daemon cannot serve without one — pass -config, or set registry_path and site in the configuration file")
	}
	slog.Info("KMS registry loaded", "digest", keyRegistry.Digest(), "site", settings.Site)
	// Reuse what preflight already loaded and cross-checked. Loading it a second time would give
	// the daemon a different object than the one the checks were run against, which is a small
	// version of exactly the divergence those checks exist to catch.
	rbacPolicy := rbacFromPreflight
	if rbacPolicy != nil {
		slog.Info("KMS RBAC policy loaded", "digest", rbacPolicy.Digest())
	}
	_ = engineFromPreflight
	var policyEngine *policy.Engine
	var policyState *policy.FileState
	// The purpose-policy digest has to outlive this block: it identifies the ruleset every audit
	// event was decided under, and it used to be logged here and then dropped while the coordinator
	// was handed the REGISTRY digest under the name PolicyDigest.
	var purposePolicyDigest string
	if settings.PolicyPath != "" {
		// The engine IS rebuilt rather than reused: preflight compiles it against a discarding
		// state because it must not take the journal's exclusive lock, and the daemon needs the
		// real FileState. Same policies, same digest — only the state differs, which is the one
		// thing preflight deliberately cannot hold.
		policies, digest, loadErr := policy.LoadFile(settings.PolicyPath)
		if loadErr != nil {
			return loadErr
		}
		policyState, err = policy.OpenFileState(settings.PolicyStatePath)
		if err != nil {
			return err
		}
		defer policyState.Close()
		policyEngine, err = policy.New(policies, policyState, time.Now)
		if err != nil {
			return err
		}
		purposePolicyDigest = digest
		slog.Info("KMS purpose policy loaded", "digest", digest)
	}
	listener, err := net.Listen("tcp", settings.ListenAddress)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	defer listener.Close()
	if mutualTLS {
		tlsConfig, tlsErr := mutualTLSConfig(settings)
		if tlsErr != nil {
			return tlsErr
		}
		listener = tls.NewListener(listener, tlsConfig)
		slog.Info("KMS mutual TLS enabled", "client_roots", settings.TLSClientCAPath)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// HARDWARE, WHEN IT IS CONFIGURED. Without it the daemon serves health and refuses every
	// authenticated operation with DEPENDENCY_UNAVAILABLE, which is the right posture for an
	// unconfigured host — not an error, and not a permissive fallback.
	// READINESS PROBES. NewRequired treats a nil probe as not-ready, so leaving these nil made
	// /v1/health/ready return 503 unconditionally — even on a fully configured host, where the
	// service was in fact able to serve. A readiness endpoint that is always false is not
	// fail-closed, it is uninformative: nothing can distinguish "not configured" from "broken".
	var auditProbe server.ReadinessProbe
	var tokenProbe server.ReadinessProbe
	var fencingProbe server.ReadinessProbe
	// The observability seams: the concrete components, hoisted so the metrics
	// handler can read them after the block narrows them to probe interfaces.
	var recorder *audit.Recorder
	var tokenObserver *nitrokey.Provider
	// ACTIVE/PASSIVE FENCING. internal/fencing existed with no caller at all: the package was
	// tested, the daemon never opened a lease, and ADR-0001 §8 — never two simultaneous signers —
	// was enforced by nothing at runtime. Two hosts pointed at the same key would both have signed.
	//
	// The lease is checked twice per operation, and that is deliberate. Once before admission, so a
	// passive site refuses work; once inside the operation, so a site that LOSES the lease mid-flight
	// stops rather than finishing the signature it had already started.
	fencedRunner, standby, fencingErr := fenceRunner(settings, keyRegistry.Digest(),
		executor.New(settings.MaxConcurrentOperations, settings.OperationTimeout))
	if fencingErr != nil {
		return fencingErr
	}
	if standby != nil {
		fencingProbe = standby
		// THE SPEND JOURNAL LEARNS THE LEASE EPOCH HERE (#428). Every policy reservation
		// is stamped with the epoch this site holds NOW — read per reservation, because
		// failover changes the epoch under a running daemon — so a stale leader's
		// reservations are refused by the journal's monotonic-epoch rule even in the
		// window before its own lease check notices the promotion. The quota is one
		// global budget on one journal; the epoch rule is what stops a replaced site
		// from still spending out of it. An unheld or unreadable lease stamps 0, which
		// the journal refuses outright once any fenced reservation exists: fail closed.
		if policyEngine != nil {
			policyEngine.SetEpochSource(epochSourceFor(standby))
		}
		slog.Info("KMS fencing enabled", "site", settings.Site, "lease", settings.FencingLeasePath)
	}

	var coordinator *operations.Coordinator
	var coordErr error
	// RUNTIME ADMISSION (regalia-kms#74). The node serves key operations only while it holds a
	// runtime trust lease, which deploy/baremetal/admission.py keeps and reports in the admission
	// file. The gate wraps the fenced runner, so an operation needs BOTH: the fencing lease says this
	// site may sign, the runtime lease says a peer still vouches for this node. Neither stands in for
	// the other. The gate is opened without the file having to exist: until the lease service has
	// written it, the node is not admitted, which is an answer and not a missing configuration.
	admittedRunner, admissionGate, admissionErr := admitRunner(settings, fencedRunner, func(status admission.Status) {
		reportAdmission(ctx, settings.NodeID, status, coordinator)
	})
	if admissionErr != nil {
		return admissionErr
	}
	// THE OPERATIONAL STATE (D32): watched from here on, judged against the chain the admission is judged by. Its gate
	// joins the runtime admission: a lease serves only on the state it names (cluster, state epoch, revision) and for
	// this daemon's session key.
	stateCache, sessionKey, stopState, stateErr := watchOperationalState(ctx, settings, admissionGate.Chain)
	if stateErr != nil {
		return stateErr
	}
	defer stopState()
	serving, joinErr := gateOnState(admissionGate, stateCache, sessionKey, admittedRunner, slog.Default())
	if joinErr != nil {
		return joinErr
	}
	// THE FINAL READINESS CHECK ASKS THE SITE'S LEASE TOO, WHEN FENCING IS CONFIGURED: the runner
	// asks it while an operation runs, and the coordinator asks it once the success record is
	// acknowledged, before the output is handed back.
	serving = fenceServing(serving, standby)
	var admissionProbe server.ReadinessProbe
	if serving.admission != nil {
		admissionProbe = serving.admission
		slog.Info("KMS runtime admission required", "node", settings.NodeID, "file", settings.RuntimeAdmissionPath)
	} else if settings.RuntimeAdmission == config.RuntimeAdmissionDisabledForLab {
		slog.Warn("KMS runtime admission is DISABLED FOR LAB: this daemon serves with no runtime lease; never on a production host")
	}
	if tokenConfigured(settings) {
		hardware, manager, observer, closer, buildErr := buildHardware(settings, keyRegistry)
		if buildErr != nil {
			return buildErr
		}
		defer closer()
		if bindErr := bindBackendToRegistry(keyRegistry, manager); bindErr != nil {
			return bindErr
		}
		// requireDeclaredPoliciesAreEnforced and requireGrantsReferenceRealObjects already ran in
		// preflight, against the same documents. Repeating them here would be a second call site
		// that could drift from the one an operator runs before deploying.
		tokenProbe = manager
		tokenObserver = observer
		// A TOKEN THAT WAS GONE WAITS FOR A FRESH LEASE (regalia-kms#72 PoC 12.4). Only where runtime
		// admission is required: without a lease service there is no lease to wait for.
		// A TOKEN AWAY BETWEEN TWO OPERATIONS is seen by the PC/SC reader watcher (#72, G2), which runs for the
		// daemon's life. In a build without PC/SC (no -tags piv) it never runs, and no removable token is served
		// where admission is required.
		var readers reauth.Readers
		if err := requirePCSCWatch(manager, admissionGate, pcscwatch.Built()); err != nil {
			return err
		}
		if admissionGate != nil {
			readers = pcscwatch.Start(ctx, pcscwatch.System(), func(err error) {
				slog.Warn("KMS reader watcher lost PC/SC: removable tokens are refused until it runs again, then wait for a fresh lease", "error", err)
			})
		}
		if err := requireReauthorization(manager, admissionGate, admission.ProcessStart, readers); err != nil {
			return err
		}

		var auditSink audit.Sink
		var auditErr error
		recorder, auditSink, auditErr = startAudit(ctx, settings, policyState, recordDigests(keyRegistry.Digest(), purposePolicyDigest, rbacPolicy))
		if auditErr != nil {
			return auditErr
		}
		defer recorder.Close()
		auditProbe = recorder
		// The daemon re-verifies its own journal on an interval: -verify-audit
		// answers when an operator asks, and between asks nothing else is watching.
		recorder.StartVerifier(ctx, audit.DefaultVerifyInterval)

		stateEpochSource := stateEpochSourceFor(admissionGate)
		if stateEpochSource != nil && policyEngine != nil {
			// THE ENTRY'S STATE EPOCH IS THE RESERVATION'S, NOT THE WRITE'S: the policy
			// engine captures it at the read immediately before the reservation's
			// commit, beside the fencing epoch, from this source — never read at the
			// store's write, where a lease that lapsed mid-run would stamp zero and
			// one that renewed would stamp the new epoch, both at the wrong moment
			// for an entry that records the facts of the commit. The source reads
			// the same lease facts the state gate judges — leaseFacts, the gate's
			// own Check — and an unadmitted status carries no lease state: zero,
			// the way a node without operational state stamps.
			policyEngine.SetStateEpochSource(stateEpochSource)
		}
		serving.stateEpoch = stateEpochReaderFor(admissionGate)
		coordinator, coordErr = newCoordinator(serving, rbacPolicy, keyRegistry, policyEngine, recorder, hardware,
			purposePolicyDigest, approverKeys, auditSink != nil)
		if coordErr != nil {
			return coordErr
		}
		if policyState != nil {
			coordinator.SetPolicyHead(policyState.Head)
			// THE VERIFIED RESULT GOES BESIDE THE SPEND IT STANDS ON: the store is the
			// journal's own FileState, so an entry and the reservation it keys are on one
			// disk, under one lock, and a lost disk loses them together. The write is a
			// required durability step: a failure or an ambiguous one refuses the
			// operation with the result zeroed (the design's P16).
			// A PATH THE STORE WOULD REFUSE IS REFUSED HERE, AT STARTUP: otherwise every
			// verified result eligible for storage would commit its spend and then be refused at its write.
			if err := policyState.CheckResultStorePath(); err != nil {
				return fmt.Errorf("policy_state_path: %w", err)
			}
			coordinator.SetResultStore(policyState)
		}
		coordinator.SetNodeID(settings.NodeID) // the one signer approvals are verified for (#432 G3)
		slog.Info("KMS hardware backend ready", "module", settings.PKCS11ModulePath)
	}

	healthHandler := server.NewRequired(server.Dependencies{
		Policy:    server.RequireAll(rbacPolicy, policyEngine),
		Registry:  keyRegistry,
		Audit:     auditProbe,
		Token:     tokenProbe,
		Fencing:   fencingProbe,
		Admission: admissionProbe,
	})
	// THE METRICS SURFACE. The collector counts what only the request path can see
	// (router decisions, per-route outcomes, authentication rejections); the sources
	// pull what the components already know (audit backlog, lease state, quarantine,
	// PIN budget, quota rejections, readiness history). A source stays nil when its
	// component is not configured, so "not configured" never reads as healthy-zero.
	collector := telemetry.NewCollector(api.OperationPaths())
	sources := telemetry.Sources{Now: time.Now, Readiness: healthHandler.ReadinessStats}
	if recorder != nil {
		sources.AuditShipping = func() (bool, int, time.Time, uint64) {
			state := recorder.ShippingState()
			return state.Configured, state.Backlog, state.OldestUnshipped, state.ShippedSequence
		}
		sources.AuditVerify = func() (string, time.Time) {
			state := recorder.VerifyState()
			return string(state.Outcome), state.At
		}
	}
	if standby != nil {
		// Snapshot's ok means a gate has ever been acquired, which is exactly the condition
		// under which there is an evaluation to report -- so it is what the metrics surface
		// calls "evaluated". The translation is named here rather than left implicit: if the
		// two ever come apart, this is the line that has to change, and a metric that says
		// the lease was evaluated when it was not would report a passive site as lease-lost.
		sources.Fencing = func() (evaluated, held bool, epoch uint64, checkedAt time.Time) {
			held, epoch, checked, acquiredAGate := standby.Snapshot()
			return acquiredAGate, held, epoch, checked
		}
	}
	if tokenObserver != nil {
		sources.Quarantined = tokenObserver.Quarantined
		sources.PINRetries = func() map[string]telemetry.PINReading {
			readings := make(map[string]telemetry.PINReading)
			for device, reading := range tokenObserver.PINRetriesReadings() {
				readings[device] = telemetry.PINReading{Retries: reading.Retries, At: reading.At}
			}
			return readings
		}
	}
	if policyEngine != nil {
		sources.QuotaRejections = policyEngine.QuotaRejections
	}
	if coordinator != nil {
		// Nil when the coordinator is not configured, per the rule above: a zero drop count
		// from a daemon that has no coordinator would read as "the audit sink is healthy".
		sources.AuditDroppedRecords = coordinator.DroppedAuditRecords
	}
	handler := server.Routes(healthHandler, collector.InstrumentOperations(api.NewHandler(coordinator)),
		telemetry.NewHandler(collector, sources, settings.MetricsReaderPrincipals), collector)
	// REVOCATION LIST. The list caches the parsed file behind a stat+ModTime guard, so an
	// entry the operator appends at runtime takes effect on the next request — within one
	// stat cycle, no daemon restart, no signal. An empty RevokedSerialsPath returns a no-op
	// list whose Check returns (false, nil) without touching the filesystem; the
	// authenticator still calls Check, the check just does no I/O.
	revocation, err := auth.NewRevocationList(settings.RevokedSerialsPath)
	if err != nil {
		return err
	}
	authenticator := auth.NewAuthenticator("spiffe://regalia/", revocation, time.Now, auth.DefaultClockSkew)
	authenticator.OnUnauthorized(collector.RecordUnauthenticated)
	handler = authenticator.Middleware(handler)
	slog.Info("KMS skeleton listening", "address", listener.Addr().String(), "ready", false)
	return server.Serve(ctx, listener, handler, server.Options{
		ShutdownTimeout:  settings.ShutdownTimeout,
		OperationTimeout: settings.OperationTimeout,
	})
}

// requireLoopbackUnlessMutualTLS permits a routable listener only when the transport
// authenticates the caller. Loopback without TLS remains available for development.
//
// This previously refused every non-loopback address unconditionally, because the listener was
// plain TCP: auth.Authenticator reads the verified chain from request.TLS, which is nil over
// plaintext, so every authenticated route failed closed and binding anywhere routable would have
// exposed only the unauthenticated health endpoints. The TLS material now decides instead.
func requireLoopbackUnlessMutualTLS(address string, mutualTLS bool) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return fmt.Errorf("invalid listen address: %w", err)
	}
	if host == "localhost" {
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil || !ip.IsLoopback() {
		if !mutualTLS {
			return fmt.Errorf("refusing non-loopback listener without mutual TLS")
		}
	}
	return nil
}

// mutualTLSConfig loads the server identity and the client trust roots. Every failure here is
// fatal: a daemon that starts without the trust roots it was configured with would accept callers
// it cannot authenticate.
func mutualTLSConfig(settings config.Config) (*tls.Config, error) {
	certificate, err := tls.LoadX509KeyPair(settings.TLSCertificatePath, settings.TLSPrivateKeyPath)
	if err != nil {
		return nil, fmt.Errorf("load server TLS keypair: %w", err)
	}
	pemBytes, err := os.ReadFile(settings.TLSClientCAPath)
	if err != nil {
		return nil, fmt.Errorf("read client trust roots: %w", err)
	}
	clientRoots := x509.NewCertPool()
	if !clientRoots.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("client trust roots contain no usable certificate: %s", settings.TLSClientCAPath)
	}
	return auth.ServerTLSConfig(certificate, clientRoots)
}

// buildHardware assembles the token stack from configuration. Every step is fatal on failure: a
// daemon that starts with a partially built backend would answer some requests and fail others in
// ways the operator did not choose.
// buildHardware returns the concrete provider alongside the manager: the manager serves the
// operations path, and the provider carries the quarantine and PIN-budget state the metrics
// surface reads. Narrowing to the backend.Provider interface here would hide both.
func buildHardware(settings config.Config, keyRegistry *registry.Registry) (*certs.Issuer, *backend.Manager, *nitrokey.Provider, func(), error) {
	pins, err := pin.NewLockedFileSource(settings.PINPaths)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	providers := make(map[string]backend.Provider)
	var observer *nitrokey.Provider
	var closers []func()
	// enumerate makes the PKCS#11 module look at the readers; nil when there is no module.
	var enumerate func(context.Context) bool
	if settings.PKCS11ModulePath != "" {
		channel, channelErr := nitrokey.LoadSecureChannelEvidence(settings.SecureChannelEvidence, time.Now)
		if channelErr != nil {
			return nil, nil, nil, nil, channelErr
		}
		driver, driverErr := nitrokey.NewPKCS11DriverWithProbes(settings.PKCS11ModulePath, channel)
		if driverErr != nil {
			return nil, nil, nil, nil, driverErr
		}
		provider, providerErr := nitrokey.New(driver, pins)
		if providerErr != nil {
			_ = driver.Close()
			return nil, nil, nil, nil, providerErr
		}
		providers["nitrokey-pkcs11"] = provider
		observer = provider
		enumerate = driver.Ready
		closers = append(closers, func() { _ = driver.Close() })
		// A YUBIKEY'S OPENPGP APPLET IS A SECOND KIND OF TOKEN BEHIND THE SAME MODULE. It is served
		// only when the evidence carries a local-usb attestation: that is the operator saying such
		// a token exists on this host, and without it the driver refuses every applet binding. One
		// provider answers for both backend names, so quarantine and PIN-budget state stay in the
		// one place the metrics surface reads.
		if local := channel.LocalTokens(); local != nil {
			if err := requireOpenPGPAppletBindingsAreServable(keyRegistry, local); err != nil {
				_ = driver.Close()
				return nil, nil, nil, nil, err
			}
			if err := driver.ServeLocalTokens(local); err != nil {
				_ = driver.Close()
				return nil, nil, nil, nil, err
			}
			providers[nitrokey.OpenPGPAppletBackend] = provider
		}
		// With every token this host serves now openable: does each one offer what its objects
		// declare? Asked of the token itself, without a login. No deadline: one that expired would
		// leave the remaining tokens unchecked, and it could not interrupt a PKCS#11 call anyway.
		unchecked, mechanismErr := requireTokensOfferBoundMechanisms(context.Background(), driver, keyRegistry)
		if mechanismErr != nil {
			_ = driver.Close()
			return nil, nil, nil, nil, mechanismErr
		}
		if len(unchecked) > 0 {
			slog.Warn("KMS could not ask these tokens which mechanisms they offer: an object they cannot serve will fail per operation, unnamed",
				"tokens", strings.Join(unchecked, ", "))
		}
	}
	if len(settings.YubiKeyDevices) > 0 {
		provider, providerErr := newYubiKeyBackend(settings.YubiKeyDevices, pins)
		if providerErr != nil {
			for _, close := range closers {
				close()
			}
			return nil, nil, nil, nil, providerErr
		}
		// Both a PKCS#11 module and PIV cards: the module must leave the cards alone.
		if cards, ok := provider.(pivReach); ok {
			if err := requirePIVCardsOpenBesidePKCS11(context.Background(), enumerate, cards); err != nil {
				for _, close := range closers {
					close()
				}
				return nil, nil, nil, nil, err
			}
		}
		providers["yubikey-piv"] = provider
	}
	closer := func() {
		for _, close := range closers {
			close()
		}
	}
	manager, err := backend.New(providers)
	if err != nil {
		closer()
		return nil, nil, nil, nil, err
	}
	// release-secret is always available once hardware is: the registry already advertises it as a
	// capability, and a capability the matrix promises but nothing serves is worse than none.
	releaser, err := secrets.NewReleaser(manager)
	if err != nil {
		closer()
		return nil, nil, nil, nil, err
	}
	if settings.IssuerCertificatePath == "" {
		// No issuer configured: certificate-sign simply has no route, and the manager answers the
		// rest. Wrapping is skipped rather than defaulted to a permissive profile.
		issuer, wrapErr := certs.NewPassthrough(releaser)
		if wrapErr != nil {
			closer()
			return nil, nil, nil, nil, wrapErr
		}
		return issuer, manager, observer, closer, nil
	}
	caCertificate, err := loadIssuerCertificate(settings.IssuerCertificatePath)
	if err != nil {
		closer()
		return nil, nil, nil, nil, err
	}
	issuer, err := certs.NewIssuer(releaser, caCertificate, certs.Profile{
		AllowedDNSSuffixes: settings.IssuerDNSSuffixes,
		Validity:           settings.IssuerValidity,
		KeyUsage:           x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:        []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, time.Now)
	if err != nil {
		closer()
		return nil, nil, nil, nil, err
	}
	return issuer, manager, observer, closer, nil
}

func loadIssuerCertificate(path string) (*x509.Certificate, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read issuer certificate: %w", err)
	}
	block, _ := pem.Decode(contents)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("issuer certificate is not a PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

// auditSinkFor builds the configured sink once: startup reconciliation asks it for the
// collector's committed position BEFORE the recorder opens, and the recorder then ships to
// the same authenticated client. A journal-only host (no sink) gets nil, and reconciliation
// has nothing to reconcile against — stated, not hidden. Such a host starts, but is never ready
// and refuses every allowed operation: nothing can acknowledge its records.
func auditSinkFor(settings config.Config) (audit.Sink, error) {
	if settings.AuditSinkURL == "" {
		return nil, nil
	}
	{
		// THE AUDIT SINK IS AUTHENTICATED, PINNED AND PROXY-FREE.
		//
		// This used http.DefaultClient, which contradicts AUDIT.md: no client identity, system
		// trust roots, and whatever HTTP_PROXY the environment happens to carry. The audit trail is
		// the record of every key use, so shipping it to a host proved only by the ambient CA set,
		// through a proxy nobody declared, is the wrong place to be relaxed. The mTLS material is
		// the same the listener uses: a sink that cannot be authenticated is not configured.
		if settings.TLSCertificatePath == "" {
			return nil, errors.New("audit_sink_url requires mutual TLS material: the audit trail must not ship over an unauthenticated client")
		}
		certificate, err := tls.LoadX509KeyPair(settings.TLSCertificatePath, settings.TLSPrivateKeyPath)
		if err != nil {
			return nil, fmt.Errorf("load audit client keypair: %w", err)
		}
		pemBytes, err := os.ReadFile(settings.TLSClientCAPath)
		if err != nil {
			return nil, fmt.Errorf("read audit trust roots: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pemBytes) {
			return nil, errors.New("audit trust roots contain no usable certificate")
		}
		serverName, err := sinkServerName(settings.AuditSinkURL)
		if err != nil {
			return nil, err
		}
		client, err := audit.NewMTLSHTTPClient(certificate, roots, serverName)
		if err != nil {
			return nil, err
		}
		httpSink, err := audit.NewHTTPSink(settings.AuditSinkURL, client, 10*time.Second, settings.Site)
		if err != nil {
			return nil, err
		}
		return httpSink, nil
	}
}

// startAudit is the daemon's audit startup: the sink, the two checks against the collector's
// memory, then the recorder. The caller closes the recorder; the sink is nil on a journal-only host.
func startAudit(ctx context.Context, settings config.Config, policyState *policy.FileState, digests audit.RecordDigests) (*audit.Recorder, audit.Sink, error) {
	// COLLECTOR RECONCILIATION before the recorder opens: the off-host copy's committed
	// position is the only value a host-level attacker cannot rewrite, so the journal is
	// refused the moment it disagrees with what this site already shipped (#220 rows 2/4).
	auditSink, err := auditSinkFor(settings)
	if err != nil {
		return nil, nil, err
	}
	// The signal-aware startup context, not Background: reconciliation is a network
	// call, and a startup cancellation or deadline must reach it the same way it
	// reaches every other startup operation.
	if err := audit.ReconcileContinuity(ctx, settings.AuditJournalPath, auditSink, settings.Site); err != nil {
		return nil, nil, err
	}
	// THE POLICY SPEND JOURNAL AGAINST THE SAME OFF-HOST MEMORY (epic #40 gap .1.2, T09): a journal
	// restored together with its high-water mark passes every local check, and is refused here when
	// the collector acknowledged an operation authorized past the restored head.
	if policyState != nil {
		if err := operations.ReconcilePolicyState(ctx, policyState, settings.AuditJournalPath, auditSink, settings.Site); err != nil {
			return nil, nil, err
		}
	}
	// A COLLECTOR BEHIND THE JOURNAL that lost nothing it confirmed (regalia-kms-l7kx): recorded only now, so a
	// start refused above adds nothing, and before the recorder's shipper sends the rest.
	behind, err := audit.RecordCatchUp(ctx, settings.AuditJournalPath, auditSink, settings.Site, digests)
	if err != nil {
		return nil, nil, err
	}
	if behind.Held < behind.Journal {
		slog.Warn(fmt.Sprintf("collector is behind: holds %d of %d, sending the rest", behind.Held, behind.Journal))
	}
	recorder, err := openAudit(settings, auditSink)
	if err != nil {
		return nil, nil, err
	}
	return recorder, auditSink, nil
}

// recordDigests are what the daemon's own audit records carry; a document that is not configured is said to be so.
func recordDigests(registryDigest, policyDigest string, rbacPolicy *auth.Policy) audit.RecordDigests {
	digests := audit.RecordDigests{Registry: registryDigest, Policy: policyDigest, RBAC: "unconfigured"}
	if policyDigest == "" {
		digests.Policy = "unconfigured"
	}
	if rbacPolicy != nil {
		digests.RBAC = rbacPolicy.Digest()
	}
	return digests
}

// openAudit opens the recorder on the already-built sink. Reconciliation has already run
// against this sink before this call — the order is the guarantee.
func openAudit(settings config.Config, sink audit.Sink) (*audit.Recorder, error) {
	return audit.Open(settings.AuditJournalPath, sink)
}

func sinkServerName(rawURL string) (string, error) {
	parsed, err := url.Parse(rawURL)
	if err != nil || parsed.Hostname() == "" {
		return "", fmt.Errorf("audit_sink_url is not a usable URL: %q", rawURL)
	}
	if parsed.Scheme != "https" {
		return "", errors.New("audit_sink_url must be https")
	}
	return parsed.Hostname(), nil
}

// epochSourceFor names the fencing epoch stamped into every policy reservation: the epoch
// this site holds NOW, read per reservation, and 0 — which the journal refuses outright once
// any fenced reservation exists — when the lease is unheld or cannot be read. Both
// not-holding states therefore fail closed at the reservation rather than after it.
func epochSourceFor(standby *fencing.Standby) func() uint64 {
	return func() uint64 {
		held, epoch, _, ok := standby.Snapshot()
		if !ok || !held {
			return 0
		}
		return epoch
	}
}

// stateEpochReaderFor reads the serving lease's operational-state epoch and
// reports whether the lease is currently admitted, without triggering
// OnTransition side effects while output bytes may be held. Returns nil when
// runtime admission is not configured.
func stateEpochReaderFor(gate *admission.Gate) func(context.Context) (int64, bool) {
	if gate == nil {
		return nil
	}
	return func(ctx context.Context) (int64, bool) {
		facts := leaseFacts(gate.Peek(ctx))
		if !facts.Admitted {
			return 0, false
		}
		return facts.StateEpoch, true
	}
}

// stateEpochSourceFor reads the serving lease's operational-state epoch, or 0
// when unadmitted, using the ordinary audited Check so admission transitions
// during policy reservation are recorded. Returns nil when runtime admission
// is not configured.
func stateEpochSourceFor(gate *admission.Gate) func(context.Context) int64 {
	if gate == nil {
		return nil
	}
	return func(ctx context.Context) int64 {
		facts := leaseFacts(gate.Check(ctx))
		if !facts.Admitted {
			return 0
		}
		return facts.StateEpoch
	}
}

// releaseLeaseFor supplies the standby gate (untyped nil when unfenced) and
// admission-aware live (fencing, state) epoch reader for stored-result releases.
func releaseLeaseFor(standby *fencing.Standby, stateEpoch func(context.Context) (int64, bool)) (operations.Admission, func(context.Context) (uint64, int64, bool)) {
	var releaseStandby operations.Admission
	if standby != nil {
		releaseStandby = standby
	}
	return releaseStandby, func(ctx context.Context) (uint64, int64, bool) {
		var fence uint64
		if standby != nil {
			held, epoch, _, ok := standby.Snapshot()
			if !ok || !held {
				return 0, 0, false
			}
			fence = epoch
		}
		var state int64
		if stateEpoch != nil {
			epoch, admitted := stateEpoch(ctx)
			if !admitted {
				return 0, 0, false
			}
			state = epoch
		}
		return fence, state, true
	}
}

// loadFencingKey reads the ed25519 public key a site lease must be signed by.
//
// The key is the whole basis for trusting a lease, so an unreadable or wrong-sized file is a
// startup error rather than a site that quietly never becomes ready — the two look identical from
// outside, and only one of them is a configuration mistake someone can fix.
func loadFencingKey(path string) (ed25519.PublicKey, error) {
	contents, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read fencing public key: %w", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(contents)))
	if err != nil {
		return nil, errors.New("fencing public key must be base64-encoded")
	}
	if len(decoded) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("fencing public key must be %d bytes, got %d", ed25519.PublicKeySize, len(decoded))
	}
	return ed25519.PublicKey(decoded), nil
}

// fenceRunner wraps the operation runner in the site lease when fencing is configured.
//
// It is a named function rather than inline setup because it IS the control: internal/fencing was
// fully implemented and fully tested and had no non-test importer at all, so the lease was never
// taken and ADR-0001 §8 held only on paper. A wiring step that nothing can call is a wiring step
// nothing notices the absence of, so this one is callable, and
// TestFenceRunnerRefusesWorkUntilTheSiteHoldsTheLease exercises it.
//
// The concrete Standby is returned rather than the probe interface: the readiness probe and the
// metrics snapshot are the same object, and narrowing it here would hide the lease's state from
// the metrics surface.
//
// Returns the runner unchanged and a nil standby when fencing is not configured — an unfenced
// single-site deployment stays supported, and readiness does not gain a dependency it has no way
// to satisfy.
func fenceRunner(settings config.Config, registryDigest string, base operations.Runner) (operations.Runner, *fencing.Standby, error) {
	if settings.FencingLeasePath == "" {
		return base, nil, nil
	}
	publicKey, err := loadFencingKey(settings.FencingPublicKeyPath)
	if err != nil {
		return nil, nil, err
	}
	standby, err := fencing.NewStandby(settings.FencingLeasePath, settings.FencingStatePath,
		settings.Site, registryDigest, publicKey, time.Now)
	if err != nil {
		return nil, nil, err
	}
	return fencing.NewRunner(standby, base), standby, nil
}

// OPERATIONAL STATE (ADR-0002 D32, #432). Timing derived from the 30 s serving lease: the cache asks for a
// progress notification every stateProgressEvery, so a quiet store still confirms itself well inside a lease.
const (
	stateProgressEvery = 5 * time.Second
	statePublishEvery  = stateProgressEvery / 2 // shorter, so a confirmation that comes a little early is written too
	stateRetry         = time.Second
	stateDialTimeout   = 5 * time.Second
	// stateMaxStale is one serving lease: a confirmation older than that is a stalled watch, not a quiet store.
	stateMaxStale = 30 * time.Second
)

// watchOperationalState starts the watch of the operational state through the local etcd member's unix
// socket, publishes the revision it applies (applied.json) for admission's lease request and sync's revision
// floor, and makes and publishes this daemon instance's session key. Nothing when it is not configured.
// It returns the cache, the key and a function that stops the watch and closes the client.
//
// Callable for the reason fenceRunner is: a wiring step nothing can call is one nothing notices missing.
func watchOperationalState(ctx context.Context, settings config.Config, chain func() ([]map[string]any, error)) (*opstate.Cache, *opstate.SessionKey, func(), error) {
	if settings.OperationalStateEndpoint == "" {
		return nil, nil, func() {}, nil
	}
	bootID, err := admission.KernelBootID()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("operational state: the kernel's boot ID: %w", err)
	}
	started, err := admission.ProcessStart()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("operational state: this process's start time: %w", err)
	}
	key, err := opstate.NewSessionKey(bootID, started)
	if err != nil {
		return nil, nil, nil, err
	}
	if err := key.Publish(settings.SessionKeyDir); err != nil {
		return nil, nil, nil, fmt.Errorf("operational state: %w", err)
	}
	publisher, err := opstate.NewPublisher(settings.OperationalStateDir, bootID, statePublishEvery)
	if err != nil {
		return nil, nil, nil, err
	}
	publisher.Err = func(err error) {
		slog.Warn("KMS operational state: the applied revision could not be published", "error", err)
	}
	client, err := clientv3.New(clientv3.Config{Endpoints: []string{"unix://" + settings.OperationalStateEndpoint},
		DialTimeout: stateDialTimeout, Logger: zap.NewNop()})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("operational state: the etcd client: %w", err)
	}
	source, err := opstate.NewEtcdSource(client)
	if err != nil {
		client.Close()
		return nil, nil, nil, err
	}
	cache, err := judgedCache(source, publisher, chain, func(live bool, reason string) {
		if live {
			slog.Info("KMS operational state watched", "endpoint", settings.OperationalStateEndpoint)
		} else {
			slog.Warn("KMS operational state not watched: this server serves on no state newer than its last confirmation", "reason", reason)
		}
	})
	if err != nil {
		client.Close()
		return nil, nil, nil, err
	}
	watch, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { cache.Run(watch); close(done) }()
	return cache, key, func() { cancel(); <-done; client.Close() }, nil
}

// judgedCache is the daemon's cache of the operational state over `source`, its confirmations published by `publisher`.
// Every entry is judged (opstate.Judge), the state epoch against `chain`, and a key's state or the state epoch, once
// seen, may never be absent (KeyStateTombstone).
//
// The daemon has no sessions resolver and no approver sets for the store yet, so the resolvers know none: an entry a
// node or an approver set signed is refused, and nothing here reads one. They are never nil: Judge calls them, and a
// nil one would let whoever writes to etcd stop the daemon.
func judgedCache(source opstate.Source, publisher *opstate.Publisher, chain func() ([]map[string]any, error), onState func(live bool, reason string)) (*opstate.Cache, error) {
	noSessions := func(nodeID, bootID, key, at string) bool { return false }
	noApproverSets := func() map[string]opstate.ApproverSet { return nil }
	return opstate.New(opstate.Options{Source: source, Prefix: opstate.Prefix, Boottime: opstate.KernelBoottime,
		Verify: opstate.Judge(noSessions, noApproverSets, chain), Tombstone: opstate.KeyStateTombstone,
		ProgressEvery: stateProgressEvery, Retry: stateRetry, OnApplied: publisher.Applied, OnState: onState})
}

// servingAdmission is what the coordinator and the readiness probe ask. It names every question the coordinator asks
// of an admission: RefusesObject is found there by a type assertion, so a wrapper without it would switch the
// survivor's directives off without a word, and QuietAdmission keeps final checks free of transition audits.
type servingAdmission interface {
	operations.ModeAdmission
	operations.ObjectAdmission
	operations.QuietAdmission
}

// stateAdmission is the runtime admission with the state gate joined: Ready is the state gate's answer, which holds
// only while the lease does (leaseFacts); Mode and RefusesObject stay the admission gate's own.
type stateAdmission struct {
	*admission.Gate
	state *opstate.StateGate
}

func (joined stateAdmission) Ready(ctx context.Context) bool      { return joined.state.Ready(ctx) }
func (joined stateAdmission) ReadyQuiet(ctx context.Context) bool { return joined.state.ReadyQuiet(ctx) }

// leaseFacts is what the held lease says of the state it was granted at.
func leaseFacts(status admission.Status) opstate.LeaseFacts {
	cluster, err := strconv.ParseUint(status.State.ClusterID, 16, 64)
	return opstate.LeaseFacts{Admitted: status.Admitted && err == nil, ClusterID: cluster, StateEpoch: int64(status.State.StateEpoch),
		StateRevision: status.State.StateRevision, SessionKey: status.State.SessionKey}
}

// gateOnState joins the state gate to the runtime admission, for the runner and for the coordinator (which refuses
// before any policy state is spent), and for readiness. With no operational state (no session key) both are as they
// were, and the admission is nil when there is no gate.
//
// The runner is an ADMISSION runner, not a fencing one: its refusal is admission.ErrNotAdmitted, which the coordinator
// audits as not-admitted; fencing's would be audited as the token's failure.
//
// Callable for the reason fenceRunner is: a wiring step nothing can call is one nothing notices missing.
func gateOnState(gate *admission.Gate, cache interface{ Snapshot() opstate.Snapshot }, key *opstate.SessionKey, base operations.Runner, logger *slog.Logger) (servingPath, error) {
	if key == nil {
		if gate == nil {
			return servingPath{runner: base}, nil // the admission is nil itself, not a nil gate in an interface
		}
		return servingPath{runner: base, admission: gate, stateEpoch: stateEpochReaderFor(gate)}, nil
	}
	if gate == nil {
		return servingPath{}, errors.New("the operational state needs runtime admission: the lease that names its revision is admission's")
	}
	state, err := opstate.NewStateGate(opstate.StateGateOptions{
		Lease:      func(ctx context.Context) opstate.LeaseFacts { return leaseFacts(gate.Check(ctx)) },
		QuietLease: func(ctx context.Context) opstate.LeaseFacts { return leaseFacts(gate.Peek(ctx)) },
		Cache:      cache, Key: key, Boottime: opstate.KernelBoottime, MaxStale: stateMaxStale,
		OnTransition: func(ready bool, reason string) {
			if ready {
				logger.Info("KMS state gate open: this server serves on the state its lease names")
			} else {
				logger.Warn("KMS state gate closed: key operations are refused", "reason", reason)
			}
		},
	})
	if err != nil {
		return servingPath{}, err
	}
	joined := stateAdmission{Gate: gate, state: state}
	return servingPath{runner: admission.NewRunner(joined, base), admission: joined, stateEpoch: stateEpochReaderFor(gate)}, nil
}

// tokenConfigured reports whether the daemon gets a cryptographic backend, and with it a
// coordinator. Without one there is nothing to route a key operation to and every one of them is
// refused (api.Handler answers DEPENDENCY_UNAVAILABLE).
//
// It is a function so that one thing can be tested: config.Validate lets a configuration leave
// runtime_admission out only when no token is configured. That exemption is safe exactly as long as
// "no token" there and "no coordinator" here are the same condition; if a backend were ever built
// from a setting config does not count as a token, a daemon could serve keys with no runtime lease
// and no statement about it. TestNoTokenMeansNoKeyOperation holds the two together.
func tokenConfigured(settings config.Config) bool {
	return settings.PKCS11ModulePath != "" || len(settings.YubiKeyDevices) > 0
}

// admitRunner puts the runtime-admission gate in front of a runner, when the configuration requires
// one. It returns the runner unchanged and a nil gate for "disabled-for-lab" and for a host with no
// token (config.Validate has already refused a token with the setting left out), so readiness does
// not gain a dependency such a host has no lease service to satisfy.
//
// Callable for the same reason fenceRunner is: a wiring step nothing can call is one nothing
// notices the absence of.
func admitRunner(settings config.Config, base operations.Runner, onTransition func(admission.Status)) (operations.Runner, *admission.Gate, error) {
	if settings.RuntimeAdmission != config.RuntimeAdmissionRequired {
		return base, nil, nil
	}
	// The lease service's user, by name (regalia-kms#191). Resolved here, once: a name that does not
	// resolve is a startup refusal, never root by default.
	owner, err := lookupAdmissionOwner(settings.RuntimeAdmissionOwner)
	if err != nil {
		return nil, nil, fmt.Errorf("runtime admission: %w", err)
	}
	options := admission.Options{
		Path: settings.RuntimeAdmissionPath, NodeID: settings.NodeID, SessionPath: settings.BootSessionPath,
		OwnerUID: owner, OnTransition: onTransition,
		// a lone survivor refuses the keys the owner's directives disabled, and every key when it cannot read them
		DirectivesPath: admission.DirectivesPath,
	}
	// AN ADMISSION IS GOOD ONLY FOR THE EPOCH IT WAS JUDGED UNDER (#432): judged against the published chain
	if settings.MembershipChainPath != "" {
		chainOwner, err := lookupAdmissionOwner(settings.MembershipChainOwner)
		if err != nil {
			return nil, nil, fmt.Errorf("membership chain: %w", err)
		}
		rootPath := settings.MembershipRootKeyPath
		if rootPath == "" {
			rootPath = membership.RootKeyPath
		}
		root, _, err := membership.LoadRoot(os.ReadFile, rootPath)
		if err != nil {
			return nil, nil, fmt.Errorf("membership chain: %w", err)
		}
		options.ChainPath, options.ChainOwnerUID, options.Root = settings.MembershipChainPath, chainOwner, root
	}
	gate, err := admission.Open(options)
	if err != nil {
		return nil, nil, fmt.Errorf("runtime admission: %w", err)
	}
	return admission.NewRunner(gate, base), gate, nil
}

// lookupAdmissionOwner resolves runtime_admission_owner to a uid. A variable so a test can resolve a
// name without the host's user database.
var lookupAdmissionOwner = func(name string) (uint32, error) {
	if name == "" {
		return 0, errors.New("runtime_admission_owner is not set: the lease service's user must be named")
	}
	account, err := user.Lookup(name)
	if err != nil {
		return 0, fmt.Errorf("runtime_admission_owner %q is not a user on this host", name)
	}
	uid, err := strconv.ParseUint(account.Uid, 10, 32)
	if err != nil {
		return 0, fmt.Errorf("runtime_admission_owner %q has no numeric uid", name)
	}
	return uint32(uid), nil
}

// awaitingReauthorization names the backends whose provider does not yet make a returned token wait
// for a fresh lease. It exists so that the gap is written down and shrinks: a provider that is not a
// reauth.Provider and is not named here stops the daemon, and a test fails when a provider named here
// has gained the hook, so the line is deleted with the change that makes it unnecessary.
//
// It is empty: the PKCS#11 provider (the HSM and the OpenPGP applet) and the PIV provider all wait.
var awaitingReauthorization = map[string]string{}

// requirePCSCWatch refuses to start a daemon that could not see a token pulled between two operations
// (regalia-kms#72, G2): runtime admission required, a token configured, and a build without PC/SC (no
// -tags piv). Such a daemon would refuse every removable token on every operation and look broken; it is
// stopped here, at start, with the reason. The production build is the piv build.
func requirePCSCWatch(manager *backend.Manager, gate *admission.Gate, built bool) error {
	if manager == nil || gate == nil || built || len(manager.Providers()) == 0 {
		return nil
	}
	return errors.New("runtime admission is required and a token is configured, but this daemon was built without PC/SC " +
		"(-tags piv): it could not see a token pulled and put back between two operations, and would refuse every " +
		"removable token. Build it with -tags piv, the production build (regalia-kms#72)")
}

// requireReauthorization makes EVERY key provider wait, after a token's absence and after a start of
// this daemon, for a runtime lease asked for since (regalia-kms#72, PoC 12.4). The rule is for every
// key the daemon serves, so the providers are walked, not named: one that can execute a key
// operation and has no such hook stops the daemon, unless awaitingReauthorization names it. A nil
// gate (admission not required) or no manager (no token) changes nothing.
//
// The lease must have been asked for after THIS PROCESS STARTED, as the kernel dates it: the lease
// service reads that same time for the daemon's PID and asks at once, so a restart of the daemon
// costs one renewal and not the wait for the next scheduled one. If the start time cannot be read,
// "now" stands in: later, so never weaker, and the cost is that wait.
//
// Every such provider also takes the PC/SC reader watcher (reauth.Watched; regalia-kms#72, G2), so that a
// token pulled and put back between two operations, which no operation saw, waits for a fresh lease too.
// One that cannot take it stops the daemon. A nil watcher (a build without PC/SC) is given as it is:
// the providers then refuse every removable token.
func requireReauthorization(manager *backend.Manager, gate *admission.Gate, processStart func() (int64, error), readers reauth.Readers) error {
	if manager == nil || gate == nil {
		return nil
	}
	now, err := admission.Boottime()
	if err != nil {
		return fmt.Errorf("token reauthorization: %w", err)
	}
	since, err := processStart()
	if err != nil {
		slog.Warn("KMS process start time unavailable; token reauthorization dates from now, and waits for the lease service's next scheduled renewal", "error", err)
		since = now
	}
	// The start time is the tick after the true start, so in the first 10 ms of a process it is ahead
	// of the clock. Then "now" is the baseline: still not before the start, and a lease can be asked
	// for after it. A start time far in the future is not a clock this daemon can reason about.
	if since > now && since-now <= 10 {
		since = now
	}
	providers := manager.Providers()
	names := make([]string, 0, len(providers))
	for name := range providers {
		names = append(names, name)
	}
	sort.Strings(names)
	// One provider may answer for two backend names (the PKCS#11 provider serves the OpenPGP applet
	// too): it is told once, because being told again would forget what it has seen. "The same
	// provider" is asked of a map, so a provider must be something a map can hold as a key: a pointer,
	// as both are today. A type that is not comparable would panic there; it is refused here instead.
	told := make(map[reauth.Provider]bool)
	for _, name := range names {
		if !reflect.TypeOf(providers[name]).Comparable() {
			return fmt.Errorf("token reauthorization: the %s backend's provider cannot be told apart from another (it must be a pointer)", name)
		}
		provider, gated := providers[name].(reauth.Provider)
		if !gated {
			reason, named := awaitingReauthorization[name]
			if !named {
				return fmt.Errorf("token reauthorization: the %s backend serves keys and cannot make a returned token wait for a fresh lease", name)
			}
			slog.Warn("KMS token reauthorization does NOT cover this backend: a token pulled and put back serves on the lease already held", "backend", name, "reason", reason)
			continue
		}
		if told[provider] {
			continue
		}
		told[provider] = true
		// and every one sees the reader watcher: a token away between two operations is seen too (#72, G2)
		watched, watches := provider.(reauth.Watched)
		if !watches {
			return fmt.Errorf("token reauthorization: the %s backend cannot be told when a token is away between two operations", name)
		}
		if err := provider.RequireReauthorization(gate, admission.Boottime, since); err != nil {
			return fmt.Errorf("token reauthorization (%s): %w", name, err)
		}
		watched.WatchReaders(readers)
	}
	slog.Info("KMS token reauthorization required: a token that was absent serves again only under a runtime lease asked for after its return")
	return nil
}

// reportAdmission logs a change in this node's admission and writes its audit event. The
// coordinator is nil on a host with no token: there is then no audit journal, and the log line is
// the record.
func reportAdmission(ctx context.Context, nodeID string, status admission.Status, coordinator *operations.Coordinator) {
	if status.Admitted {
		slog.Info("KMS node admitted: it holds a runtime lease", "node", nodeID, "epoch", status.Epoch)
	} else {
		slog.Warn("KMS node NOT admitted: key operations are refused", "node", nodeID, "epoch", status.Epoch, "reason", status.Reason)
	}
	if coordinator == nil {
		return
	}
	// Not the request's context: a transition seen while serving a cancelled request is still a
	// transition, and its record must not be dropped with that request.
	if err := coordinator.RecordAdmission(context.WithoutCancel(ctx), nodeID, status.Admitted, status.Epoch); err != nil {
		slog.Error("KMS admission transition could not be audited", "node", nodeID, "admitted", status.Admitted, "error", err.Error())
	}
}

// bindBackendToRegistry refuses a key registry that routes to a backend the daemon cannot serve.
//
// The registry accepts bindings to yubikey-piv and yubikey-openpgp — it has capability entries for
// both and will route to them — while buildHardware serves each only when this host is configured
// for it: yubikey-piv with devices in a piv-tagged build, yubikey-openpgp with a local-usb
// attestation in the evidence. Nothing connected the two, so an operator could bind a key to a
// YubiKey, watch the custody manifest validate and the daemon start clean, and then have every
// operation on that key fail at signing time as DEPENDENCY_UNAVAILABLE. Fail-closed, but discovered
// one request at a time, at the moment someone needed the key.
//
// A backend the routing table names and the daemon cannot reach is a configuration error, and a
// configuration error belongs at startup where somebody is watching.
func bindBackendToRegistry(keyRegistry *registry.Registry, manager *backend.Manager) error {
	// ATTACH THE HEALTH PROBE. The registry is loaded before the manager exists, so it starts with
	// none — and Route denies every object while that is true. The daemon therefore served nothing
	// and was never ready, with no error anywhere: an unattached probe is indistinguishable from
	// hardware that is down. Attaching and checking servability are one step because doing either
	// without the other leaves the same silence.
	keyRegistry.SetBackendHealth(manager)
	if !keyRegistry.HasBackendHealth() {
		return errors.New("key registry has no backend health probe: every operation would fail as DEPENDENCY_UNAVAILABLE and readiness would never be true")
	}
	var missing []string
	for _, name := range keyRegistry.RequiredBackends() {
		if !manager.Serves(name) {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("key registry routes to backends this daemon cannot serve: %s — every operation on those objects would fail at signing time",
			strings.Join(missing, ", "))
	}
	return nil
}

// requireDeclaredPoliciesAreEnforced refuses a manifest whose stated policy is not the one applied.
//
// Every object in a custody manifest carries a policy_id, and the loader refuses an object without
// one, so an operator reasonably reads it as the binding between object and policy. It is not. The
// policy engine looks a policy up by (object_id, operation) and never consults that field — so
// whatever policy happens to name the object governs it, whatever the manifest says, and nothing
// reports the difference.
//
// The two ways that goes wrong are both silent. A manifest naming a policy that does not exist
// leaves the object denied at every request with "unknown-object", which reads as a routing problem
// rather than a missing policy. A manifest naming one policy while a differently-named policy
// governs the same object means the enforced rules are not the reviewed ones — and the review
// happened against the manifest.
//
// Neither is a runtime condition worth discovering per request, so both are startup errors.
func requireDeclaredPoliciesAreEnforced(keyRegistry *registry.Registry, engine *policy.Engine) error {
	var problems []string
	for _, declared := range keyRegistry.DeclaredPolicies() {
		for _, operation := range declared.Operations {
			governing, exists := engine.GoverningPolicyID(declared.ObjectID, operation)
			switch {
			case !exists:
				problems = append(problems, fmt.Sprintf("%s/%s declares policy %q but no policy governs it: every request would be denied as unknown-object",
					declared.ObjectID, operation, declared.PolicyID))
			case governing != declared.PolicyID:
				problems = append(problems, fmt.Sprintf("%s/%s declares policy %q but %q is what actually governs it: the enforced rules are not the reviewed ones",
					declared.ObjectID, operation, declared.PolicyID, governing))
			}
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("custody manifest and policy document disagree:\n  %s", strings.Join(problems, "\n  "))
	}
	return nil
}

// requireGrantsReferenceRealObjects refuses an RBAC document that grants access to something the
// key registry does not have.
//
// auth.LoadPolicy never sees the registry, so a grant naming an object that does not exist — a
// typo, a key that was retired, a manifest that was split — is accepted in silence. The daemon
// starts clean and the operator believes that principal is authorized. It is not: every request
// denies at RBAC. That is fail-closed, and it is still wrong, because the failure is invisible
// until someone needs the access and the configuration says they already have it.
//
// The same applies to an operation the object does not declare: a grant for an operation outside
// the object's manifest entry can never be exercised.
//
// An object with NO grant is not an error. That is an object nobody is authorized for yet, which
// is a legitimate state and the correct default for a key that has just been commissioned.
func requireGrantsReferenceRealObjects(keyRegistry *registry.Registry, rbacPolicy *auth.Policy) error {
	known := map[string]map[string]struct{}{}
	for _, declared := range keyRegistry.DeclaredPolicies() {
		operations := make(map[string]struct{}, len(declared.Operations))
		for _, operation := range declared.Operations {
			operations[operation] = struct{}{}
		}
		known[declared.ObjectID] = operations
	}

	var problems []string
	for _, granted := range rbacPolicy.GrantedObjects() {
		operations, exists := known[granted.ObjectID]
		if !exists {
			problems = append(problems, fmt.Sprintf("%s is granted %s on %q, which the key registry does not contain",
				granted.Principal, granted.Operation, granted.ObjectID))
			continue
		}
		if _, allowed := operations[granted.Operation]; !allowed {
			problems = append(problems, fmt.Sprintf("%s is granted %s on %q, which the manifest does not list among that object's operations",
				granted.Principal, granted.Operation, granted.ObjectID))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("RBAC policy grants access that can never be exercised:\n  %s", strings.Join(problems, "\n  "))
	}
	return nil
}

// exportControlPlaneState seals the site's durable control plane to the custody authority's
// public key (#49). The envelope is written 0600: it is the one artifact this host produces
// that is MEANT to leave, and it is unreadable on this host by construction.
func exportControlPlaneState(settings config.Config, outputPath, recipientPath, versionFile string) error {
	recipientPEM, err := os.ReadFile(recipientPath)
	if err != nil {
		return fmt.Errorf("read recipient key: %w", err)
	}
	recipient, err := controlplane.ParseRecipient(recipientPEM)
	if err != nil {
		return err
	}
	sources := controlplane.Sources{
		AuditJournal: settings.AuditJournalPath,
		PolicyState:  settings.PolicyStatePath,
		FencingState: settings.FencingStatePath,
		SiteVersion:  versionFile,
	}
	export, err := controlplane.Build(sources, settings.Site, time.Now())
	if err != nil {
		return err
	}
	payload, err := json.Marshal(export)
	if err != nil {
		return err
	}
	envelope, err := controlplane.Seal(payload, recipient.PublicKey)
	if err != nil {
		return err
	}
	if err := os.WriteFile(outputPath, envelope, 0o600); err != nil {
		return fmt.Errorf("write export: %w", err)
	}
	for _, line := range controlplane.SummaryLines(export) {
		fmt.Println(line)
	}
	fmt.Printf("sealed to custody authority key sha256:%s\n", recipient.Digest)
	fmt.Printf("envelope: %s (%d bytes, mode 0600)\n", outputPath, len(envelope))
	fmt.Println("The authority signs this FILE after carry-out; the host holds no signing key.")
	return nil
}

// inspectControlPlaneExport is the offline verdict over a carried-out export: decrypt with the
// authority key, re-verify every digest and journal chain, and secret-scan with the canary in
// the same pass. Run it from the trusted ceremony checkout before any restore.
// restoreControlPlaneExport is the restore half of #49's carry-out procedure: the same full
// inspection as -inspect-export, bound to the site, and then controlplane.Restore, which writes
// nothing unless every target is absent and every journal travels with its mark.
func restoreControlPlaneExport(envelopePath, authorityKeyPath, expectedSite, root string) error {
	keyPEM, err := os.ReadFile(authorityKeyPath)
	if err != nil {
		return fmt.Errorf("read authority key: %w", err)
	}
	key, err := controlplane.ParseAuthorityKey(keyPEM)
	if err != nil {
		return err
	}
	encoded, err := os.ReadFile(envelopePath)
	if err != nil {
		return fmt.Errorf("read export: %w", err)
	}
	export, err := controlplane.InspectForSite(encoded, key, expectedSite)
	if err != nil {
		return err
	}
	report, err := controlplane.Restore(export, root)
	if err != nil {
		return err
	}
	for _, r := range report {
		if r.Path != "" {
			fmt.Printf("restored %s -> %s sha256:%s\n", r.Label, r.Path, r.SHA256)
		} else {
			fmt.Printf("skipped  %s: %s\n", r.Label, r.Note)
		}
	}
	fmt.Printf("control plane of site %s restored under %s; run -verify-audit and -verify-policy-state on the placed journals before accepting the site\n", expectedSite, root)
	return nil
}

func inspectControlPlaneExport(envelopePath, authorityKeyPath, expectedSite string) error {
	keyPEM, err := os.ReadFile(authorityKeyPath)
	if err != nil {
		return fmt.Errorf("read authority key: %w", err)
	}
	key, err := controlplane.ParseAuthorityKey(keyPEM)
	if err != nil {
		return err
	}
	encoded, err := os.ReadFile(envelopePath)
	if err != nil {
		return fmt.Errorf("read export: %w", err)
	}
	export, err := controlplane.InspectForSite(encoded, key, expectedSite)
	if err != nil {
		return err
	}
	for _, line := range controlplane.SummaryLines(export) {
		fmt.Println(line)
	}
	fmt.Println("export verified: envelope opened, digests and journal chains intact, no secret-shaped content")
	if expectedSite != "" {
		fmt.Printf("recovery point bound to site %s\n", expectedSite)
	}
	return nil
}

// verifyAuditJournal reports what an operator needs to act: how much of the trail is intact, and
// the head it ends at, so two copies of the same journal can be compared without reading them.
func verifyAuditJournal(path string, out io.Writer) error {
	// A MISSING JOURNAL IS A VERIFICATION FAILURE, even though it is fine for Open.
	//
	// VerifyIntegrity tolerates os.ErrNotExist because the daemon creates the journal on first
	// start. Verification is the opposite situation: the operator is asking about a trail that is
	// supposed to exist, so "no such file" answered "intact and empty" — a green result for a
	// deleted journal, or for a typo in the path. That is the fail-open version of the control this
	// command exists to provide, and the first thing running it revealed.
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("cannot verify %s: %w", path, err)
	}
	events, err := audit.VerifyIntegrity(path)
	if err != nil {
		return err
	}
	if len(events) == 0 {
		fmt.Fprintf(out, "audit journal %s is intact and empty\n", path)
		return nil
	}
	head := events[len(events)-1]
	fmt.Fprintf(out, "audit journal %s is intact: %d events, head sequence %d, head hash %s\n",
		path, len(events), head.Sequence, head.Hash)
	fmt.Fprintf(out, "first event %s, last event %s\n",
		events[0].Timestamp.UTC().Format(time.RFC3339), head.Timestamp.UTC().Format(time.RFC3339))
	return nil
}

func verifyPolicyStateJournal(path string, out io.Writer) error {
	summary, err := policy.VerifyState(path)
	if err != nil {
		return err
	}
	if summary.Reservations == 0 {
		fmt.Fprintf(out, "policy state journal %s is intact and empty\n", path)
		return nil
	}
	fmt.Fprintf(out, "policy state journal %s is intact: %d reservations, head sequence %d, head hash %s\n",
		path, summary.Reservations, summary.HeadSequence, summary.HeadHash)
	if summary.SequenceRecoveries > 0 {
		fmt.Fprintf(out, "it records %d Cosmos sequence recoveries (COSMOS-SUPPORT.md, Procedure: Cosmos sequence recovery)\n", summary.SequenceRecoveries)
	}
	return nil
}
