// Package config loads and validates the daemon's non-secret runtime settings.
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const maxConfigBytes = 32 << 10

// The two values runtime_admission takes. There is no third and, with a token configured, no default.
const (
	RuntimeAdmissionRequired       = "required"
	RuntimeAdmissionDisabledForLab = "disabled-for-lab"
)

var nodeIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// userNamePattern is a system user name as sysusers.d and useradd accept it (no leading digit or dash).
var userNamePattern = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Config contains operational limits only. Credentials, PINs and key material
// are deliberately not representable in this format.
type Config struct {
	ListenAddress  string
	RegistryPath   string
	RBACPolicyPath string
	PolicyPath     string
	// ApproverKeysPath is optional. Left empty, no approver keys load, nothing is ever
	// counted as an approver, and any policy with required_approvals > 0 denies -- which
	// is the posture every deployment already has. Dual control is opt-in by configuring
	// it, never by default, because a key set that appeared implicitly would be a key set
	// nobody reviewed.
	ApproverKeysPath        string
	PolicyStatePath         string
	Site                    string
	OperationTimeout        time.Duration
	ShutdownTimeout         time.Duration
	MaxConcurrentOperations int

	// Mutual TLS. Paths only: no key material is representable here, and the
	// private key is read from a file the service account can open, never
	// from this document.
	TLSCertificatePath string
	TLSPrivateKeyPath  string
	TLSClientCAPath    string

	// Certificate issuing. Paths and constraints only: what a certificate may say is a server
	// decision, so the namespace and lifetime live here rather than in a request.
	IssuerCertificatePath string
	IssuerDNSSuffixes     []string
	IssuerValidity        time.Duration

	// Hardware. Without these the daemon runs with no cryptographic backend and readiness stays
	// false — it serves health and nothing else, which is the correct posture for an unconfigured
	// host rather than an error.
	PKCS11ModulePath      string
	YubiKeyDevices        map[string]string
	SecureChannelEvidence string
	PINPaths              map[string]string
	AuditJournalPath      string
	AuditSinkURL          string

	// Active/passive fencing. A site signs only while it holds an externally granted lease. The
	// fencing triple is paths: the lease document, the epoch journal that stops an old active
	// from coming back, and the ed25519 public key the lease must be signed by. The commissioning
	// record rides this block because it is verified by the same authority key — it is #220's
	// provenance, not fencing itself.
	FencingLeasePath        string
	FencingStatePath        string
	CommissioningRecordPath string
	FencingPublicKeyPath    string

	// Runtime admission (regalia-kms#74). A node serves key operations only while it holds a runtime
	// trust lease, which a root service on the host keeps and reports in the admission file.
	// RuntimeAdmission has NO DEFAULT where a token is configured: "required" (with the three settings
	// below) or "disabled-for-lab" must be written, so a production host cannot end up serving with no
	// lease because a block was left out. NodeID is this node as the membership manifest spells it;
	// BootSessionPath is the root-owned file holding this boot's attested session.
	// RuntimeAdmissionOwner is the user the lease service runs as (regalia-kms#191): the admission
	// file and its directory must be that user's or root's. It is a user name, resolved when the daemon
	// starts; there is no default, so the daemon never falls back to root without being told to.
	RuntimeAdmission      string
	RuntimeAdmissionPath  string
	RuntimeAdmissionOwner string
	NodeID                string
	BootSessionPath       string
	// MembershipChainPath is the chain regalia-sync publishes (chain.json), owned by MembershipChainOwner (a user
	// name, resolved at start). With them set, an admission is good only for the epoch it was judged under: the
	// chain, verified from the pinned root (MembershipRootKeyPath, the image's by default), must have the
	// admission's epoch and manifest digest as its tip (#432). Both or neither, with runtime admission "required".
	MembershipChainPath   string
	MembershipChainOwner  string
	MembershipRootKeyPath string

	// The operational state (ADR-0002 D32, #432): key state, spent approvals and high-water marks, which
	// etcd replicates across the three servers. The daemon watches it through the local member's unix
	// socket (OperationalStateEndpoint, etcd's own name for it, e.g. /run/regalia-etcd/client.sock:0),
	// publishes the revision it has applied (OperationalStateDir/applied.json) and its per-start session
	// key (SessionKeyDir/session-key.json), for the lease request. The three go together, and only with
	// runtime admission "required": the serving lease that names the revision and the key is admission's.
	OperationalStateEndpoint string
	OperationalStateDir      string
	SessionKeyDir            string

	// Revocation list. One serial per line; the file is cached behind a
	// stat+ModTime guard, so an entry added at runtime is observed on the next
	// Check call without a restart. Empty / unset returns a no-op list whose
	// Check returns (false, nil) without filesystem access — the authenticator
	// still calls Check, the check just does no I/O.
	RevokedSerialsPath string

	// Metrics reader principals: the SPIFFE identities allowed to scrape
	// /v1/metrics. Metrics are authorized per identity rather than merely
	// authenticated, because aggregate per-route rates still reveal the business
	// rhythm of what is being signed. Empty refuses everyone.
	MetricsReaderPrincipals []string
}

type document struct {
	ListenAddress            *string            `json:"listen_address"`
	RegistryPath             *string            `json:"registry_path"`
	RBACPolicyPath           *string            `json:"rbac_policy_path"`
	PolicyPath               *string            `json:"policy_path"`
	ApproverKeysPath         *string            `json:"approver_keys_path"`
	PolicyStatePath          *string            `json:"policy_state_path"`
	Site                     *string            `json:"site"`
	OperationTimeout         *string            `json:"operation_timeout"`
	ShutdownTimeout          *string            `json:"shutdown_timeout"`
	MaxConcurrentOperations  *int               `json:"max_concurrent_operations"`
	TLSCertificatePath       *string            `json:"tls_certificate_path"`
	TLSPrivateKeyPath        *string            `json:"tls_private_key_path"`
	TLSClientCAPath          *string            `json:"tls_client_ca_path"`
	IssuerCertificatePath    *string            `json:"issuer_certificate_path"`
	IssuerDNSSuffixes        *[]string          `json:"issuer_dns_suffixes"`
	IssuerValidity           *string            `json:"issuer_validity"`
	PKCS11ModulePath         *string            `json:"pkcs11_module_path"`
	YubiKeyDevices           *map[string]string `json:"yubikey_devices"`
	SecureChannelEvidence    *string            `json:"secure_channel_evidence_path"`
	PINPaths                 *map[string]string `json:"pin_paths"`
	AuditJournalPath         *string            `json:"audit_journal_path"`
	AuditSinkURL             *string            `json:"audit_sink_url"`
	FencingLeasePath         *string            `json:"fencing_lease_path"`
	FencingStatePath         *string            `json:"fencing_state_path"`
	CommissioningRecordPath  *string            `json:"commissioning_record_path"`
	FencingPublicKeyPath     *string            `json:"fencing_public_key_path"`
	RevokedSerialsPath       *string            `json:"revoked_serials_path"`
	RuntimeAdmission         *string            `json:"runtime_admission"`
	RuntimeAdmissionPath     *string            `json:"runtime_admission_path"`
	RuntimeAdmissionOwner    *string            `json:"runtime_admission_owner"`
	NodeID                   *string            `json:"node_id"`
	BootSessionPath          *string            `json:"boot_session_path"`
	MembershipChainPath      *string            `json:"membership_chain_path"`
	MembershipChainOwner     *string            `json:"membership_chain_owner"`
	MembershipRootKeyPath    *string            `json:"membership_root_key_path"`
	OperationalStateEndpoint *string            `json:"operational_state_endpoint"`
	OperationalStateDir      *string            `json:"operational_state_dir"`
	SessionKeyDir            *string            `json:"session_key_dir"`
	MetricsReaderPrincipals  *[]string          `json:"metrics_reader_principals"`
}

func Default() Config {
	return Config{
		ListenAddress:           "127.0.0.1:8443",
		OperationTimeout:        15 * time.Second,
		ShutdownTimeout:         10 * time.Second,
		MaxConcurrentOperations: 4,
	}
}

// Load reads a configuration from a regular file that is not writable by the
// service account's group or by other users.
func Load(path string) (Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return Config{}, fmt.Errorf("open configuration: %w", err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return Config{}, fmt.Errorf("stat configuration: %w", err)
	}
	if !info.Mode().IsRegular() {
		return Config{}, errors.New("configuration must be a regular file")
	}
	if info.Mode().Perm()&0o022 != 0 {
		return Config{}, errors.New("configuration must not be group- or world-writable")
	}
	return Decode(file)
}

// Decode reads one strict JSON document and applies safe defaults to omitted fields.
func Decode(reader io.Reader) (Config, error) {
	contents, err := io.ReadAll(io.LimitReader(reader, maxConfigBytes+1))
	if err != nil {
		return Config{}, fmt.Errorf("read configuration: %w", err)
	}
	if len(contents) > maxConfigBytes {
		return Config{}, errors.New("configuration exceeds 32 KiB")
	}

	var input document
	decoder := json.NewDecoder(bytes.NewReader(contents))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return Config{}, fmt.Errorf("decode configuration: %w", err)
	}
	if err := requireEndOfJSON(decoder); err != nil {
		return Config{}, err
	}

	result := Default()
	if input.ListenAddress != nil {
		result.ListenAddress = *input.ListenAddress
	}
	if input.RegistryPath != nil {
		result.RegistryPath = *input.RegistryPath
	}
	if input.RBACPolicyPath != nil {
		result.RBACPolicyPath = *input.RBACPolicyPath
	}
	if input.ApproverKeysPath != nil {
		result.ApproverKeysPath = *input.ApproverKeysPath
	}
	if input.PolicyPath != nil {
		result.PolicyPath = *input.PolicyPath
	}
	if input.PolicyStatePath != nil {
		result.PolicyStatePath = *input.PolicyStatePath
	}
	if input.TLSCertificatePath != nil {
		result.TLSCertificatePath = *input.TLSCertificatePath
	}
	if input.TLSPrivateKeyPath != nil {
		result.TLSPrivateKeyPath = *input.TLSPrivateKeyPath
	}
	if input.TLSClientCAPath != nil {
		result.TLSClientCAPath = *input.TLSClientCAPath
	}
	if input.IssuerCertificatePath != nil {
		result.IssuerCertificatePath = *input.IssuerCertificatePath
	}
	if input.IssuerDNSSuffixes != nil {
		result.IssuerDNSSuffixes = append([]string(nil), (*input.IssuerDNSSuffixes)...)
	}
	if input.PKCS11ModulePath != nil {
		result.PKCS11ModulePath = *input.PKCS11ModulePath
	}
	if input.YubiKeyDevices != nil {
		result.YubiKeyDevices = make(map[string]string, len(*input.YubiKeyDevices))
		for device, serial := range *input.YubiKeyDevices {
			result.YubiKeyDevices[device] = serial
		}
	}
	if input.SecureChannelEvidence != nil {
		result.SecureChannelEvidence = *input.SecureChannelEvidence
	}
	if input.PINPaths != nil {
		result.PINPaths = make(map[string]string, len(*input.PINPaths))
		for device, path := range *input.PINPaths {
			result.PINPaths[device] = path
		}
	}
	if input.AuditJournalPath != nil {
		result.AuditJournalPath = *input.AuditJournalPath
	}
	if input.AuditSinkURL != nil {
		result.AuditSinkURL = *input.AuditSinkURL
	}
	if input.FencingLeasePath != nil {
		result.FencingLeasePath = *input.FencingLeasePath
	}
	if input.FencingStatePath != nil {
		result.FencingStatePath = *input.FencingStatePath
	}
	if input.CommissioningRecordPath != nil {
		// Deliberately NO rule here, unlike the other path families: requiring
		// fencing_public_key_path (which verifies the record) would drag the whole
		// all-or-nothing fencing triple onto any commissioned host — a coupling nobody
		// asked for. The pairing is enforced at runtime in checkProvenance, ordered so a
		// key problem cannot mask the missing-record refusals.
		result.CommissioningRecordPath = *input.CommissioningRecordPath
	}
	if input.FencingPublicKeyPath != nil {
		result.FencingPublicKeyPath = *input.FencingPublicKeyPath
	}
	if input.RevokedSerialsPath != nil {
		result.RevokedSerialsPath = *input.RevokedSerialsPath
	}
	if input.RuntimeAdmission != nil {
		result.RuntimeAdmission = *input.RuntimeAdmission
	}
	if input.RuntimeAdmissionPath != nil {
		result.RuntimeAdmissionPath = *input.RuntimeAdmissionPath
	}
	if input.RuntimeAdmissionOwner != nil {
		result.RuntimeAdmissionOwner = *input.RuntimeAdmissionOwner
	}
	if input.NodeID != nil {
		result.NodeID = *input.NodeID
	}
	if input.BootSessionPath != nil {
		result.BootSessionPath = *input.BootSessionPath
	}
	if input.MembershipChainPath != nil {
		result.MembershipChainPath = *input.MembershipChainPath
	}
	if input.MembershipChainOwner != nil {
		result.MembershipChainOwner = *input.MembershipChainOwner
	}
	if input.MembershipRootKeyPath != nil {
		result.MembershipRootKeyPath = *input.MembershipRootKeyPath
	}
	if input.OperationalStateEndpoint != nil {
		result.OperationalStateEndpoint = *input.OperationalStateEndpoint
	}
	if input.OperationalStateDir != nil {
		result.OperationalStateDir = *input.OperationalStateDir
	}
	if input.SessionKeyDir != nil {
		result.SessionKeyDir = *input.SessionKeyDir
	}
	if input.MetricsReaderPrincipals != nil {
		result.MetricsReaderPrincipals = append([]string(nil), (*input.MetricsReaderPrincipals)...)
	}
	if input.IssuerValidity != nil {
		result.IssuerValidity, err = time.ParseDuration(*input.IssuerValidity)
		if err != nil {
			return Config{}, fmt.Errorf("invalid issuer_validity: %w", err)
		}
	}
	if input.Site != nil {
		result.Site = *input.Site
	}
	if input.OperationTimeout != nil {
		result.OperationTimeout, err = time.ParseDuration(*input.OperationTimeout)
		if err != nil {
			return Config{}, fmt.Errorf("invalid operation_timeout: %w", err)
		}
	}
	if input.ShutdownTimeout != nil {
		result.ShutdownTimeout, err = time.ParseDuration(*input.ShutdownTimeout)
		if err != nil {
			return Config{}, fmt.Errorf("invalid shutdown_timeout: %w", err)
		}
	}
	if input.MaxConcurrentOperations != nil {
		result.MaxConcurrentOperations = *input.MaxConcurrentOperations
	}
	if err := result.Validate(); err != nil {
		return Config{}, err
	}
	return result, nil
}

func requireEndOfJSON(decoder *json.Decoder) error {
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("configuration contains more than one JSON value")
		}
		return fmt.Errorf("decode trailing configuration data: %w", err)
	}
	return nil
}

func (cfg Config) Validate() error {
	host, _, err := net.SplitHostPort(cfg.ListenAddress)
	if err != nil {
		return fmt.Errorf("invalid listen_address: %w", err)
	}
	// MUTUAL TLS IS ALL OR NOTHING. A certificate without its key, or either without the client
	// trust roots, is a half-configured transport — and the half that is missing is the half that
	// authenticates the caller. Refuse rather than start something that looks like mTLS.
	tlsFields := 0
	for _, path := range []string{cfg.TLSCertificatePath, cfg.TLSPrivateKeyPath, cfg.TLSClientCAPath} {
		if path != "" {
			tlsFields++
		}
	}
	if tlsFields != 0 && tlsFields != 3 {
		return errors.New("tls_certificate_path, tls_private_key_path and tls_client_ca_path must be configured together")
	}
	if host != "localhost" {
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			// A non-loopback listener is reachable by anything that can route to it, so the
			// transport must authenticate the caller before the handler ever sees a request.
			// Loopback stays permitted without TLS for development only.
			if tlsFields != 3 {
				return errors.New("listen_address is non-loopback: mutual TLS must be configured")
			}
		}
	}
	if cfg.OperationTimeout < 100*time.Millisecond || cfg.OperationTimeout > 10*time.Minute {
		return errors.New("operation_timeout must be between 100ms and 10m")
	}
	if cfg.ShutdownTimeout < time.Second || cfg.ShutdownTimeout > 2*time.Minute {
		return errors.New("shutdown_timeout must be between 1s and 2m")
	}
	if cfg.MaxConcurrentOperations < 1 || cfg.MaxConcurrentOperations > 64 {
		return errors.New("max_concurrent_operations must be between 1 and 64")
	}
	if (cfg.RegistryPath == "") != (cfg.Site == "") {
		return errors.New("registry_path and site must be configured together")
	}
	// CERTIFICATE ISSUING IS ALL OR NOTHING, for the same reason mutual TLS is: a partially
	// configured issuer is one whose missing part is the part that constrains it. An issuer with
	// no namespace would certify anything; one with no lifetime would certify it forever.
	issuerFields := 0
	if cfg.IssuerCertificatePath != "" {
		issuerFields++
	}
	if len(cfg.IssuerDNSSuffixes) > 0 {
		issuerFields++
	}
	if cfg.IssuerValidity != 0 {
		issuerFields++
	}
	if issuerFields != 0 && issuerFields != 3 {
		return errors.New("issuer_certificate_path, issuer_dns_suffixes and issuer_validity must be configured together")
	}
	if issuerFields == 3 {
		if cfg.IssuerValidity < time.Hour || cfg.IssuerValidity > 825*24*time.Hour {
			// 825 days is the longest lifetime widely accepted for a server certificate.
			return errors.New("issuer_validity must be between 1h and 825 days")
		}
		for _, suffix := range cfg.IssuerDNSSuffixes {
			if strings.TrimSpace(suffix) == "" || strings.ContainsAny(suffix, " *\t") {
				return fmt.Errorf("issuer_dns_suffixes contains an unusable entry %q", suffix)
			}
		}
	}
	// HARDWARE IS ALL OR NOTHING. A module without PIN material cannot log in; PIN material without
	// secure-channel evidence would use the token over an unproven channel; and either without an
	// audit journal would operate the token without a record. Each missing piece removes a control
	// the others assume is present.
	hardwareFields := 0
	if cfg.PKCS11ModulePath != "" {
		hardwareFields++
	}
	if len(cfg.YubiKeyDevices) > 0 {
		hardwareFields++
	}
	if len(cfg.PINPaths) > 0 {
		hardwareFields++
	}
	if cfg.SecureChannelEvidence != "" {
		hardwareFields++
	}
	if cfg.AuditJournalPath != "" {
		hardwareFields++
	}
	if cfg.PKCS11ModulePath != "" {
		// The PKCS#11 backend needs its three companions. YubiKey PIV devices may be served
		// beside it, in the same daemon: the HSM plus one YubiKey for what the HSM cannot do
		// (CONFIGURATIONS.md). yubikey_devices is then the fifth field, not a conflict.
		complete := 4
		if len(cfg.YubiKeyDevices) > 0 {
			complete = 5
		}
		if hardwareFields != complete {
			return errors.New("pkcs11_module_path, pin_paths, secure_channel_evidence_path and audit_journal_path must be configured together")
		}
	} else if len(cfg.YubiKeyDevices) > 0 {
		if cfg.SecureChannelEvidence != "" || hardwareFields != 3 {
			return errors.New("yubikey_devices, pin_paths and audit_journal_path must be configured together")
		}
	}
	for device := range cfg.YubiKeyDevices {
		if _, ok := cfg.PINPaths[device]; !ok {
			return fmt.Errorf("yubikey device %q has no PIN credential mapping", device)
		}
	}
	if hardwareFields > 0 && (cfg.RegistryPath == "" || cfg.PolicyPath == "" || cfg.RBACPolicyPath == "") {
		return errors.New("hardware requires registry_path, policy_path and rbac_policy_path: a token must not be operated without routing, policy and authorization")
	}
	if (cfg.PolicyPath == "") != (cfg.PolicyStatePath == "") {
		return errors.New("policy_path and policy_state_path must be configured together")
	}
	// RUNTIME ADMISSION IS STATED, NEVER ASSUMED. With a token configured, leaving the setting out is
	// refused: the default would be a daemon that serves with no lease, and on a production host
	// nothing would say so. "required" needs all four of its settings; "disabled-for-lab" needs none
	// of them, so a half-written block cannot pass as either.
	admissionFields := 0
	for _, value := range []string{cfg.RuntimeAdmissionPath, cfg.RuntimeAdmissionOwner, cfg.NodeID, cfg.BootSessionPath} {
		if value != "" {
			admissionFields++
		}
	}
	switch cfg.RuntimeAdmission {
	case RuntimeAdmissionRequired:
		if admissionFields != 4 {
			return errors.New("runtime_admission \"required\" needs runtime_admission_path, runtime_admission_owner, node_id and boot_session_path")
		}
		if !userNamePattern.MatchString(cfg.RuntimeAdmissionOwner) {
			return errors.New("runtime_admission_owner must be the name of the user the lease service runs as")
		}
		if !filepath.IsAbs(cfg.RuntimeAdmissionPath) || !filepath.IsAbs(cfg.BootSessionPath) {
			return errors.New("runtime_admission_path and boot_session_path must be absolute")
		}
		// Written as they are read: a ".." after a link would leave the directories the gate checks.
		if filepath.Clean(cfg.RuntimeAdmissionPath) != cfg.RuntimeAdmissionPath || filepath.Clean(cfg.BootSessionPath) != cfg.BootSessionPath {
			return errors.New("runtime_admission_path and boot_session_path must be clean paths, with no \"..\", \".\" or repeated \"/\"")
		}
		if !nodeIDPattern.MatchString(cfg.NodeID) {
			return errors.New("node_id must be this node's ID as the membership manifest spells it")
		}
	case RuntimeAdmissionDisabledForLab:
		if admissionFields != 0 {
			return errors.New("runtime_admission \"disabled-for-lab\" takes no runtime_admission_path, runtime_admission_owner, node_id or boot_session_path")
		}
	case "":
		if admissionFields != 0 {
			return errors.New("runtime_admission_path, runtime_admission_owner, node_id and boot_session_path need runtime_admission \"required\"")
		}
		if hardwareFields > 0 {
			return errors.New("a configuration with a token must state runtime_admission: \"required\", or \"disabled-for-lab\" on a lab or CI host; there is no default")
		}
	default:
		return fmt.Errorf("runtime_admission must be \"required\" or \"disabled-for-lab\", not %q", cfg.RuntimeAdmission)
	}
	// FENCING IS ALL OR NOTHING, and the missing piece is always the one that makes it safe. A lease
	// without its public key would be trusted unsigned; a lease without its epoch journal would let
	// a revoked active site present an old lease and sign again. Half a fence is a gate.
	fencingFields := 0
	for _, path := range []string{cfg.FencingLeasePath, cfg.FencingStatePath, cfg.FencingPublicKeyPath} {
		if path != "" {
			fencingFields++
		}
	}
	if fencingFields != 0 && fencingFields != 3 {
		return errors.New("fencing_lease_path, fencing_state_path and fencing_public_key_path must be configured together")
	}
	// The lease names the site it grants and is bound to the key registry it was issued against, so
	// fencing without either would have nothing to check the lease's claims against.
	if fencingFields == 3 && (cfg.Site == "" || cfg.RegistryPath == "") {
		return errors.New("fencing requires site and registry_path: a lease is granted to a named site for a known key set")
	}
	// THE OPERATIONAL STATE IS ALL OR NOTHING (D32): a watch with nowhere to publish what it applied, or a
	// session key nobody can read, leaves the lease request without its revision or its key.
	stateFields := 0
	for _, path := range []string{cfg.OperationalStateEndpoint, cfg.OperationalStateDir, cfg.SessionKeyDir} {
		if path != "" {
			stateFields++
			if !filepath.IsAbs(path) || filepath.Clean(path) != path {
				return errors.New("operational_state_endpoint, operational_state_dir and session_key_dir must be absolute, clean paths")
			}
		}
	}
	if stateFields != 0 && stateFields != 3 {
		return errors.New("operational_state_endpoint, operational_state_dir and session_key_dir must be configured together")
	}
	if stateFields == 3 && cfg.RuntimeAdmission != RuntimeAdmissionRequired {
		return errors.New("the operational state needs runtime_admission \"required\": the serving lease that names its revision and the session key is admission's")
	}
	// Its state-epoch entry is judged against the membership chain. Without one the daemon would run until a restore
	// writes that entry, and then never get a lease again: refused here instead (regalia-kms-gpg8).
	if stateFields == 3 && cfg.MembershipChainPath == "" {
		return errors.New("the operational state needs membership_chain_path: its state-epoch entry is judged against the membership chain")
	}
	// THE CHAIN AN ADMISSION IS JUDGED AGAINST (#432): its path and its writer together, with runtime admission.
	if (cfg.MembershipChainPath == "") != (cfg.MembershipChainOwner == "") {
		return errors.New("membership_chain_path and membership_chain_owner must be configured together")
	}
	if cfg.MembershipRootKeyPath != "" && cfg.MembershipChainPath == "" {
		return errors.New("membership_root_key_path is for membership_chain_path")
	}
	if cfg.MembershipChainPath != "" {
		if cfg.RuntimeAdmission != RuntimeAdmissionRequired {
			return errors.New("membership_chain_path needs runtime_admission \"required\": it is the admission that is judged against the chain")
		}
		if !userNamePattern.MatchString(cfg.MembershipChainOwner) {
			return errors.New("membership_chain_owner must be the name of the user regalia-sync runs as")
		}
		for _, path := range []string{cfg.MembershipChainPath, cfg.MembershipRootKeyPath} {
			if path != "" && (!filepath.IsAbs(path) || filepath.Clean(path) != path) {
				return errors.New("membership_chain_path and membership_root_key_path must be absolute, clean paths")
			}
		}
	}
	// Metrics readers are SPIFFE identities under the trust-domain prefix the
	// authenticator enforces. Anything else can never authenticate — accepting it
	// would be a silent no-op in the configuration.
	seen := map[string]struct{}{}
	for _, principal := range cfg.MetricsReaderPrincipals {
		if len(principal) == 0 || len(principal) > 256 || !strings.HasPrefix(principal, "spiffe://regalia/") || strings.ContainsAny(principal, " \t\n\r") {
			return fmt.Errorf("invalid metrics_reader_principals entry %q: want a spiffe://regalia/ identity", principal)
		}
		if _, duplicate := seen[principal]; duplicate {
			return fmt.Errorf("metrics_reader_principals repeats %q", principal)
		}
		seen[principal] = struct{}{}
	}
	return nil
}
