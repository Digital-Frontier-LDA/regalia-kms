package audit

// A TRAIL'S COLLECTOR BEHIND THE TRAIL'S OWN MARK.
//
// The trail's own record of what the collector confirmed is the shipper's head file (its
// committed line), beside the prune marker of a pruned trail (the collector must hold at least
// the pruned lines, as it stands today). A collector that stands behind that mark has lost lines
// it confirmed: it was rolled back, or replaced by an older copy. The shipper refuses to re-ship
// to it, raises an alarm at the collector, and stops; only the owner's signed step lifts the
// refusal, naming the position the collector stands at, and the re-ship starts there.
//
// The step is the journal's owner step (docs/design/journal-collector-recovery.md) in its own
// form for a trail: one document of the statement and its signature, the statement's canonical
// bytes signed by one of the manifest's owner keys and no other, the same standing, the same
// hour, and the client certificate the mark was written under, so a rotated one shows in the
// statement. Nothing is dropped or rewritten: the re-ship sends every line after the named
// position, in order.

import (
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"time"

	"github.com/Digital-Frontier-LDA/regalia-kms/cmd/regalia-unlock/membership"
)

// certSHA256Pattern is a certificate's SHA-256 as the statement holds it: 64 lowercase hex, the
// "sha256:" prefix being the collector's event hashes, not the certificates'.
var certSHA256Pattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

const (
	// TrailRecoverySchema is the step's statement's schema, in the statement itself.
	TrailRecoverySchema = "regalia.trail-recovery/v1"

	trailRecoveryDomain  = "regalia-trail-recovery/v1\x00"
	trailRecoveryMaxLife = 3600 // seconds from issued_at to expires_at, at most
	trailRecoverySkew    = 300  // seconds the owner's clock may be ahead of this node's
	trailRecoveryMaxFile = 32 << 10
)

// ErrTrailCollectorBehind: the collector stands behind the trail's own mark: it lost lines it
// confirmed. Nothing is re-shipped, and an alarm is raised at the collector; the owner's step
// lifts it.
var ErrTrailCollectorBehind = errors.New("the collector is behind the trail's own mark")

// trailRecoveryFields is the statement's fields, all of them required and no other allowed.
var trailRecoveryFields = []string{
	"schema", "node_id", "site", "trail", "acknowledged_sequence", "collector_sequence", "collector_hash",
	"collector_origin", "collector_cert_sha256", "client_cert_sha256", "previous_client_cert_sha256",
	"manifest_epoch", "manifest_digest", "issued_at", "expires_at",
}

// TrailRecord is what the shipper holds beside the trail itself: the mark, what its head file
// last saw the collector confirm, and the owner's step for a collector that lost confirmed lines
// (Step; nil for none). The zero value ships as before: the collector's head alone decides.
type TrailRecord struct {
	Mark uint64
	Step *TrailRecovery
}

// TrailStanding is what the host reads beside the collector now: the step's fields that do not
// depend on how far the two sides reach.
type TrailStanding struct {
	NodeID              string
	Site                string
	Trail               string
	CollectorOrigin     string
	CollectorCertSHA256 string
	ClientCertSHA256    string
	// PreviousClientCertSHA256 is the certificate the trail's own mark was written under
	// ("unknown" when the head file names none): the statement binds it, so a client
	// certificate rotated without a hand-over shows in the statement, as in the journal's.
	PreviousClientCertSHA256 string
}

// TrailRecovery is the owner's signed step for one trail, checked whole: the document's shape,
// the statement's fields, the signature (one of the manifest's owner keys', and the only
// counting party), the standing against the host's own readings, and the hour. It names the
// position the collector stands at, and the mark it was signed under.
type TrailRecovery struct {
	Site, Trail       string
	Acknowledged      uint64
	CollectorSequence uint64
	CollectorHash     string
	IssuedAt          int64 // unix seconds, as the statement's times hold them
	Expires           int64
}

// TrailRecoveryStatement is what the host writes for the owner to sign: the standing, the
// trail's own mark, and the collector's position as it stands now. The two times are the
// owner's machine's.
func TrailRecoveryStatement(standing TrailStanding, manifest map[string]any, mark, collectorSequence uint64, collectorHash string) map[string]any {
	return map[string]any{
		"schema":                      TrailRecoverySchema,
		"node_id":                     standing.NodeID,
		"site":                        standing.Site,
		"trail":                       standing.Trail,
		"acknowledged_sequence":       json.Number(strconv.FormatUint(mark, 10)),
		"collector_sequence":          json.Number(strconv.FormatUint(collectorSequence, 10)),
		"collector_hash":              collectorHash,
		"collector_origin":            standing.CollectorOrigin,
		"collector_cert_sha256":       standing.CollectorCertSHA256,
		"client_cert_sha256":          standing.ClientCertSHA256,
		"previous_client_cert_sha256": standing.PreviousClientCertSHA256,
		"manifest_epoch":              manifest["epoch"],
		"manifest_digest":             membership.Digest(manifest),
	}
}

// CheckTrailRecovery reads the owner's signed step and checks it whole, the way the journal's is
// checked: one document of the statement and its signature, the statement's fields exact, its
// signature one of the manifest's owner keys' and the only counting party, its standing this
// node's, and its hour this node's. manifest is the membership manifest the host verifies its
// chain to.
func CheckTrailRecovery(manifest map[string]any, raw []byte, standing TrailStanding, now time.Time) (*TrailRecovery, error) {
	if len(raw) > trailRecoveryMaxFile {
		return nil, fmt.Errorf("the signed step is larger than %d bytes", trailRecoveryMaxFile)
	}
	document, err := membership.Load(raw, trailRecoveryMaxFile)
	if err != nil {
		return nil, fmt.Errorf("the signed step: %w", err)
	}
	signed, ok := document.(map[string]any)
	if !ok || len(signed) != 2 {
		return nil, errors.New(`the signed step is one object of "recovery" and "signature"`)
	}
	recovery, hasRecovery := signed["recovery"]
	signature, hasSignature := signed["signature"]
	if !hasRecovery || !hasSignature {
		return nil, errors.New(`the signed step is one object of "recovery" and "signature"`)
	}
	statement, ok := recovery.(map[string]any)
	if !ok {
		return nil, errors.New("the step's statement is not an object")
	}
	for _, field := range trailRecoveryFields {
		if _, has := statement[field]; !has {
			return nil, fmt.Errorf("the statement has no %s", field)
		}
	}
	if len(statement) != len(trailRecoveryFields) {
		return nil, errors.New("the statement has fields this version does not know")
	}
	if err := sameStanding(statement, standing, manifest); err != nil {
		return nil, err
	}
	acknowledged, err := statementSequence(statement, "acknowledged_sequence")
	if err != nil {
		return nil, err
	}
	if acknowledged == 0 {
		return nil, errors.New("the statement's acknowledged_sequence is 0: the trail's own mark is what the step is for")
	}
	collectorSequence, err := statementSequence(statement, "collector_sequence")
	if err != nil {
		return nil, err
	}
	if collectorSequence > acknowledged {
		return nil, errors.New("the statement's collector_sequence is after the trail's own mark")
	}
	collectorHash, ok := statement["collector_hash"].(string)
	if !ok || (collectorHash != "" && !auditHashPattern.MatchString(collectorHash)) {
		return nil, errors.New("the statement's collector_hash is not a collector event's hash")
	}
	if (collectorSequence == 0) != (collectorHash == "") {
		return nil, errors.New("the statement's collector_sequence and collector_hash disagree: an empty collector has 0 and no hash, any other has both")
	}
	previousCert, ok := statement["previous_client_cert_sha256"].(string)
	if !ok || (previousCert != "unknown" && !certSHA256Pattern.MatchString(previousCert)) {
		return nil, errors.New("the statement's previous_client_cert_sha256 is not a certificate's SHA-256, or unknown")
	}
	issued, err := statementTime(statement, "issued_at")
	if err != nil {
		return nil, err
	}
	expires, err := statementTime(statement, "expires_at")
	if err != nil {
		return nil, err
	}
	switch life := expires - issued; {
	case life <= 0 || life > trailRecoveryMaxLife:
		return nil, fmt.Errorf("the step lives %d s: from 1 to %d is allowed", life, trailRecoveryMaxLife)
	case issued > now.Unix()+trailRecoverySkew:
		return nil, fmt.Errorf("the step is issued in the future (%v)", statement["issued_at"])
	case now.Unix() >= expires:
		return nil, fmt.Errorf("the step expired at %v: make a new request", statement["expires_at"])
	}
	message := append([]byte(trailRecoveryDomain), membership.Canonical(statement)...)
	parties, err := membership.CountingParties(manifest, message, []any{signature}, "the trail recovery step")
	if err != nil {
		return nil, err
	}
	if len(parties) != 1 || !parties[membership.OwnerParty] {
		return nil, errors.New("the trail recovery step is not signed by the owner")
	}
	return &TrailRecovery{
		Site:              standing.Site,
		Trail:             standing.Trail,
		Acknowledged:      acknowledged,
		CollectorSequence: collectorSequence,
		CollectorHash:     collectorHash,
		IssuedAt:          issued,
		Expires:           expires,
	}, nil
}

// sameStanding is requireSameFields over the step's standing: it refuses the first field, in
// name order, that is not what this node reads now.
func sameStanding(statement map[string]any, standing TrailStanding, manifest map[string]any) error {
	here := map[string]any{
		"schema":                      TrailRecoverySchema,
		"node_id":                     standing.NodeID,
		"site":                        standing.Site,
		"trail":                       standing.Trail,
		"collector_origin":            standing.CollectorOrigin,
		"collector_cert_sha256":       standing.CollectorCertSHA256,
		"client_cert_sha256":          standing.ClientCertSHA256,
		"previous_client_cert_sha256": standing.PreviousClientCertSHA256,
		"manifest_epoch":              manifest["epoch"],
		"manifest_digest":             membership.Digest(manifest),
	}
	names := make([]string, 0, len(here))
	for name := range here {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !reflect.DeepEqual(statement[name], here[name]) {
			return fmt.Errorf("the statement's %s is %v, but this node reads %v", name, statement[name], here[name])
		}
	}
	return nil
}

// statementSequence reads one of the statement's whole-number fields.
func statementSequence(statement map[string]any, name string) (uint64, error) {
	number, ok := statement[name].(json.Number)
	if !ok {
		return 0, fmt.Errorf("the statement's %s is not a whole number", name)
	}
	value, err := strconv.ParseUint(number.String(), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("the statement's %s is not a whole number", name)
	}
	return value, nil
}

// statementTime reads YYYY-MM-DDTHH:MM:SSZ and nothing else.
func statementTime(statement map[string]any, name string) (int64, error) {
	const layout = "2006-01-02T15:04:05Z"
	text, _ := statement[name].(string)
	at, err := time.Parse(layout, text)
	if err != nil || at.Format(layout) != text {
		return 0, fmt.Errorf("the statement's %s must be UTC, YYYY-MM-DDTHH:MM:SSZ", name)
	}
	return at.Unix(), nil
}

// inForce holds the step's hour to now, at the ship: an owner step is fresh for one hour.
func (step *TrailRecovery) inForce(now time.Time) bool {
	issued := now.Unix()
	return step.IssuedAt <= issued+trailRecoverySkew && issued < step.Expires
}
