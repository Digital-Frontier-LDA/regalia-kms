package opstate

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"sync"
	"time"
)

// AppliedFile is what this server has applied of the operational state, for the processes that stamp or
// judge a lease's state_revision (regalia-admission's lease request, regalia-sync's revision floor; #432):
//
//	{"boot_id": …, "boottime_ns": …, "cluster_id": "<16 hex>", "revision": …, "state_epoch": …}
//
// written by temp+rename, 0644, only while the watch is live. A cache that is not live stops writing, so
// the file goes stale and its readers refuse it: nothing ever writes "stale". Readers judge its age on their
// own CLOCK_BOOTTIME against boottime_ns, in the same boot (boot_id).
const AppliedFile = "applied.json"

var bootIDPattern = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

type appliedDocument struct {
	BootID     string `json:"boot_id"`
	BoottimeNs int64  `json:"boottime_ns"`
	ClusterID  string `json:"cluster_id"`
	Revision   int64  `json:"revision"`
	// StateEpoch is /regalia/v1/state-epoch's epoch (0 while the key is absent): it tells a survivor's history
	// from the lost tail, which (cluster_id, revision) cannot after --force-new-cluster (#432, 95's contract).
	StateEpoch int64 `json:"state_epoch"`
}

// Publisher writes AppliedFile from the cache's confirmations, at most once per Every.
type Publisher struct {
	Dir    string
	BootID string
	Every  time.Duration

	mu      sync.Mutex
	written time.Duration
	last    int64
	any     bool
	refused string      // the state-epoch refusal last said to Err, "" when the epoch was good since
	Err     func(error) // hears a write that failed; the next confirmation tries again
}

// NewPublisher checks the directory's path, the boot ID and the interval.
func NewPublisher(dir, bootID string, every time.Duration) (*Publisher, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || !bootIDPattern.MatchString(bootID) || every <= 0 {
		return nil, errors.New("opstate: the applied-revision file needs an absolute clean directory, the kernel's boot ID and an interval")
	}
	return &Publisher{Dir: dir, BootID: bootID, Every: every}, nil
}

// Applied is a Cache's OnApplied: a new revision is written at once, the same one again only once Every has
// passed since the last write (a progress notification confirming a quiet store). Every must be shorter than the interval
// between confirmations: one skipped for coming a little early leaves the file to age for two of them.
func (p *Publisher) Applied(s Snapshot) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !s.Live || (p.any && s.Revision == p.last && s.ConfirmedAt-p.written < p.Every) {
		return
	}
	if s.StateEpoch < 0 {
		// the state-epoch entry does not verify, or was deleted after it was seen: no epoch to report, so nothing
		// is written and the file goes stale; its readers then refuse it (no lease asked for, none issued). Said once
		// for each reason, not at every confirmation.
		said := "the store's state-epoch entry does not verify: applied.json is not written"
		if s.StateEpochRefusal != "" {
			said += ": " + s.StateEpochRefusal
		}
		if p.Err != nil && said != p.refused {
			p.Err(errors.New(said))
		}
		p.refused = said
		return
	}
	p.refused = ""
	if err := writeApplied(p.Dir, appliedDocument{BootID: p.BootID, BoottimeNs: int64(s.ConfirmedAt), ClusterID: fmt.Sprintf("%016x", s.ClusterID),
		Revision: s.Revision, StateEpoch: s.StateEpoch}); err != nil {
		if p.Err != nil {
			p.Err(err)
		}
		return
	}
	p.written, p.last, p.any = s.ConfirmedAt, s.Revision, true
}

func writeApplied(dir string, document appliedDocument) error {
	encoded, err := json.Marshal(document)
	if err != nil {
		return err
	}
	return replaceFile(dir, AppliedFile, append(encoded, '\n'))
}
