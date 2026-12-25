package opstate

import (
	"context"
	"strings"
	"testing"
	"time"
)

type fixedCache struct{ s Snapshot }

func (c *fixedCache) Snapshot() Snapshot { return c.s }

func TestTheStateGateServesOnlyOnStateAsNewAsItsLease(t *testing.T) {
	key, _ := NewSessionKey("0123abcd-0000-4000-8000-0123456789ab", 1)
	other, _ := NewSessionKey("0123abcd-0000-4000-8000-0123456789ab", 1)
	lease := LeaseFacts{Admitted: true, StateRevision: 40, ClusterID: 0xc1, SessionKey: key.Hex()}
	cache := &fixedCache{Snapshot{ClusterID: 0xc1, Revision: 40, ConfirmedAt: time.Hour, Live: true}}
	now := time.Hour + 10*time.Second
	var heard []string
	gate, err := NewStateGate(StateGateOptions{
		Lease: func(context.Context) LeaseFacts { return lease }, Cache: cache, Key: key,
		Boottime: func() (time.Duration, error) { return now, nil }, MaxStale: 30 * time.Second,
		OnTransition: func(ready bool, reason string) {
			if ready {
				reason = "READY"
			}
			heard = append(heard, reason)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	ready := func() {
		t.Helper()
		if !gate.Ready(context.Background()) {
			t.Fatalf("not ready: %s", gate.Reason())
		}
	}
	refused := func(want string) {
		t.Helper()
		if gate.Ready(context.Background()) {
			t.Fatalf("ready, where %q was expected", want)
		}
		if !strings.Contains(gate.Reason(), want) {
			t.Fatalf("refused for %q, not %q", gate.Reason(), want)
		}
	}
	ready()
	lease.Admitted = false
	refused("no serving lease is held")
	lease.Admitted, lease.SessionKey = true, other.Hex()
	refused("another instance of this daemon")
	lease.SessionKey = key.Hex()
	cache.s.Live = false
	refused("not being watched")
	cache.s.Live, lease.ClusterID = true, 0xbad
	refused("names etcd cluster 0000000000000bad, this server reads 00000000000000c1")
	lease.ClusterID, lease.StateEpoch = 0xc1, 1
	refused("names state epoch 1, this server holds 0")
	cache.s.StateEpoch = -1 // the store's state-epoch entry does not verify: refused by name, whatever the lease says
	refused("the store's state-epoch entry does not verify")
	lease.StateEpoch = -1
	refused("the store's state-epoch entry does not verify")
	cache.s.StateEpoch, lease.StateEpoch = 0, 1
	lease.StateEpoch, lease.StateRevision = 0, 41
	refused("at revision 40, behind the lease's 41: catching up")
	lease.StateRevision = 39 // a cache ahead of its lease serves
	ready()
	now = time.Hour + 30*time.Second
	refused("last confirmed 30s ago, longer than one lease (30s): the watch has stalled")
	now = time.Hour + 29*time.Second
	ready()
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	if gate.Ready(cancelled) {
		t.Fatal("ready for a cancelled request")
	}
	if len(heard) < 8 || heard[0] != "READY" {
		t.Fatalf("transitions: %v", heard)
	}
	if _, err := NewStateGate(StateGateOptions{}); err == nil {
		t.Fatal("empty options taken")
	}
}

// The gate's transitions follow the KIND of refusal (regalia-kms-gpg8): its words carry ages and revisions, and a line
// for each new number would be one a second for as long as a watch is stalled. A stale state epoch names both epochs.
func TestTheStateGateReportsAKindOfRefusalOnce(t *testing.T) {
	key, _ := NewSessionKey("0123abcd-0000-4000-8000-0123456789ab", 1)
	lease := LeaseFacts{Admitted: true, StateRevision: 40, ClusterID: 0xc1, SessionKey: key.Hex()}
	cache := &fixedCache{Snapshot{ClusterID: 0xc1, Revision: 40, ConfirmedAt: time.Hour, Live: true}}
	now := time.Hour
	var heard []string
	gate, err := NewStateGate(StateGateOptions{
		Lease: func(context.Context) LeaseFacts { return lease }, Cache: cache, Key: key,
		Boottime: func() (time.Duration, error) { return now, nil }, MaxStale: 30 * time.Second,
		OnTransition: func(ready bool, reason string) {
			if ready {
				reason = "READY"
			}
			heard = append(heard, reason)
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	expect := func(when string, count int, want string) {
		t.Helper()
		if len(heard) != count || !strings.Contains(heard[count-1], want) {
			t.Fatalf("%s: heard %q, want %d reports, the last with %q", when, heard, count, want)
		}
	}
	ctx := context.Background()
	gate.Ready(ctx)
	expect("a current state", 1, "READY")
	for age := 30; age < 60; age++ {
		now = time.Hour + time.Duration(age)*time.Second
		gate.Ready(ctx)
	}
	expect("a watch stalled for 30 s", 2, "the watch has stalled")
	if !strings.Contains(gate.Reason(), "last confirmed 59s ago") {
		t.Fatalf("the reason is not the current one: %s", gate.Reason())
	}
	now = time.Hour
	for revision := int64(41); revision < 50; revision++ {
		lease.StateRevision = revision
		gate.Ready(ctx)
	}
	expect("a cache catching up", 3, "catching up")
	lease.StateRevision, cache.s.StateEpoch = 40, 3
	gate.Ready(ctx)
	gate.Ready(ctx)
	expect("a lease of the history before a restore", 4, "the lease names state epoch 0, this server holds 3: the lease is stale, state epoch 3 is expected")
	cache.s.StateEpoch, lease.StateEpoch = 3, 5
	gate.Ready(ctx)
	expect("a store behind its lease", 5, "the lease names state epoch 5, this server holds 3: this server's state is stale, state epoch 5 is expected")
	cache.s.StateEpoch, cache.s.StateEpochRefusal = -1, "the store holds state epoch 4; 2 is not above it"
	gate.Ready(ctx)
	expect("an entry that is refused", 6, "the store holds state epoch 4; 2 is not above it")
	// a request that was cancelled says nothing about the state
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if gate.Ready(cancelled) {
		t.Fatal("ready for a cancelled request")
	}
	expect("a cancelled request", 6, "the store holds state epoch 4")
}
