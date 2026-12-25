package opstate

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// A STATE-EPOCH ENTRY REFUSED FOR ITS CHAIN IS JUDGED AGAIN (regalia-kms-gpg8). The daemon may start before
// regalia-sync has published the chain, or while the published chain is behind the entry's manifest. The entry in the
// store never changes after that, so a refusal kept until the key's next change would be kept for good.

// movingChain is the published chain as each judgement reads it.
type movingChain struct {
	mu        sync.Mutex
	manifests []map[string]any
	err       error
}

func (c *movingChain) read() ([]map[string]any, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.manifests, c.err
}

func (c *movingChain) set(manifests []map[string]any, err error) {
	c.mu.Lock()
	c.manifests, c.err = manifests, err
	c.mu.Unlock()
}

// heardSnapshots is every confirmation the cache reported.
type heardSnapshots struct {
	mu   sync.Mutex
	list []Snapshot
}

func (h *heardSnapshots) add(s Snapshot) {
	h.mu.Lock()
	h.list = append(h.list, s)
	h.mu.Unlock()
}

func (h *heardSnapshots) last() Snapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.list) == 0 {
		return Snapshot{}
	}
	return h.list[len(h.list)-1]
}

func (h *heardSnapshots) count() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.list)
}

// first is the first confirmation matching ok; it waits for one, as the cache's own state can lead its publish.
func (h *heardSnapshots) first(t *testing.T, ok func(Snapshot) bool) Snapshot {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		h.mu.Lock()
		for _, s := range h.list {
			if ok(s) {
				h.mu.Unlock()
				return s
			}
		}
		h.mu.Unlock()
		time.Sleep(time.Millisecond)
	}
	t.Fatal("the publisher never heard the wanted confirmation")
	return Snapshot{}
}

// startOnChain is a cache over a store holding `value` as its state-epoch entry, judged against `chain`.
func startOnChain(t *testing.T, chain *movingChain, value []byte) (*running, *heardSnapshots) {
	t.Helper()
	r := &running{source: newFakeSource(), clock: &clock{now: time.Hour}, states: make(chan string, 64)}
	r.source.values[StateEpochKey] = value
	r.source.revision, r.source.cluster, r.source.mods = 4800, vectorCluster, map[string]int64{StateEpochKey: 4712}
	heard := &heardSnapshots{}
	cache, err := New(Options{Source: r.source, Prefix: Prefix, Boottime: r.clock.read, Tombstone: KeyStateTombstone,
		Verify:        Judge(nil, func() map[string]ApproverSet { return nil }, chain.read),
		ProgressEvery: 10 * time.Millisecond, Retry: 10 * time.Millisecond, OnApplied: heard.add,
		OnState: func(live bool, reason string) {
			if live {
				reason = "LIVE"
			}
			r.states <- reason
		}})
	if err != nil {
		t.Fatal(err)
	}
	r.cache = cache
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cache.Run(ctx); close(done) }()
	r.stop = func() { cancel(); <-done }
	t.Cleanup(r.stop)
	return r, heard
}

// waitTicks waits until the cache has asked the store for progress `n` more times: `n` ticks have run.
func (r *running) waitTicks(t *testing.T, n int) {
	t.Helper()
	asked := func() int {
		r.source.mu.Lock()
		defer r.source.mu.Unlock()
		return r.source.progress
	}
	want := asked() + n
	deadline := time.Now().Add(5 * time.Second)
	for asked() < want {
		if time.Now().After(deadline) {
			t.Fatalf("the cache did not tick %d times", n)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestARefusedStateEpochIsJudgedAgainWhenTheChainCatchesUp(t *testing.T) {
	value, chain := stateEpochCase(t, "a's take-over at its quarantine epoch, signed by the key a holds since that epoch")
	for _, c := range []struct {
		name      string
		manifests []map[string]any
		err       error
		want      string
	}{
		{"no chain published yet", nil, errors.New("it cannot be opened"), "the membership chain: it cannot be opened"},
		{"a chain that is behind", chain[:1], nil, "the chain holds no manifest at epoch 2"},
	} {
		t.Run(c.name, func(t *testing.T) {
			published := &movingChain{}
			published.set(c.manifests, c.err)
			r, heard := startOnChain(t, published, value)
			r.stream(t)
			waitEpoch(t, r, -1)
			if why := r.cache.Snapshot().StateEpochRefusal; !strings.Contains(why, c.want) {
				t.Errorf("refused for %q, not %q", why, c.want)
			}
			published.set(chain, nil)
			waitEpoch(t, r, 2)
			// the publisher hears of the epoch at once, with the confirmation the store really gave last: re-judging
			// confirms nothing new, so the flip carries the time of the last answer (the list, at 1 h)
			flip := heard.first(t, func(s Snapshot) bool { return s.StateEpoch == 2 })
			if flip.ConfirmedAt != time.Hour || flip.Revision != 4800 || flip.StateEpochRefusal != "" {
				t.Fatalf("the re-judgement published %+v: want state epoch 2 at revision 4800, confirmed when the store was last heard", flip)
			}
			// a progress answer from the store since the advance confirms the same revision, restamped at the store's
			// own time: quiet is heard, not invented
			r.clock.advance(7 * time.Second)
			r.waitTicks(t, 2)
			got := heard.last()
			if got.StateEpoch != 2 || got.StateEpochRefusal != "" || got.ConfirmedAt != time.Hour+7*time.Second || got.Revision != 4800 {
				t.Fatalf("published %+v: want the store's progress answer since the advance: state epoch 2 at revision 4800, confirmed at the store's own time", got)
			}
			r.source.mu.Lock()
			defer r.source.mu.Unlock()
			if r.source.listCalls != 1 {
				t.Fatalf("the store was listed %d times: the entry is judged again in place", r.source.listCalls)
			}
		})
	}
}

// Re-judging publishes the confirmation the store really gave last: it reads no clock and moves no confirmation's
// time, so the publisher never hears a confirmation the store did not give (a judgement is not an answer). The clock
// moves before the verdict, so a restamped confirmation would say 1 h 7 s; the store's last answer is the list, at 1 h.
func TestRejudgingPublishesTheConfirmationTheStoreLastGave(t *testing.T) {
	value, chain := stateEpochCase(t, "a's take-over at its quarantine epoch, signed by the key a holds since that epoch")
	published := &movingChain{}
	published.set(nil, errors.New("it cannot be opened"))
	heard := &heardSnapshots{}
	source := newFakeSource()
	clock := &clock{now: time.Hour}
	cache, err := New(Options{Source: source, Prefix: Prefix, Boottime: clock.read, Tombstone: KeyStateTombstone,
		Verify:        Judge(nil, func() map[string]ApproverSet { return nil }, published.read),
		ProgressEvery: 10 * time.Millisecond, Retry: 10 * time.Millisecond, OnApplied: heard.add})
	if err != nil {
		t.Fatal(err)
	}
	// the initial list: the store confirms revision 4800 at 1 h; the entry is refused for its chain
	entries := map[string]Stored{StateEpochKey: {Value: value, ModRevision: 4712}}
	if err := cache.replace(entries, vectorCluster, 4800); err != nil {
		t.Fatal(err)
	}
	if s := cache.Snapshot(); !s.Live || s.StateEpoch != -1 {
		t.Fatalf("the entry listed at revision 4800: want it refused for its chain, got %+v", s)
	}
	clock.advance(7 * time.Second)
	published.set(chain, nil)

	cache.rejudge()

	if got := heard.count(); got != 1 {
		t.Fatalf("re-judging published %d confirmations, want 1", got)
	}
	got := heard.last()
	if got.StateEpoch != 2 || got.StateEpochRefusal != "" || got.ConfirmedAt != time.Hour || got.Revision != 4800 {
		t.Fatalf("re-judging published %+v: want state epoch 2 at revision 4800 with the confirmation the store last gave (1 h), never a new one", got)
	}
	if _, at, ok := cache.Applied(); !ok || at != time.Hour {
		t.Fatalf("re-judging moved the confirmation's time to %s: the store confirmed nothing new", at)
	}
	// the verdict is in: a later re-judgement says nothing, and the store is still the source of confirmations
	cache.rejudge()
	if got := heard.count(); got != 1 {
		t.Fatalf("a re-judgement of an accepted entry published %d confirmations, want none more", got)
	}
}

// While the entry is bad the watch stays: one list, one stream, live throughout, and the changes after it still applied.
func TestTheWatchDoesNotDropWhileTheStateEpochIsRefused(t *testing.T) {
	value, _ := stateEpochCase(t, "a's take-over at its quarantine epoch, signed by the key a holds since that epoch")
	published := &movingChain{}
	published.set(nil, errors.New("it cannot be opened"))
	r, _ := startOnChain(t, published, value)
	s := r.stream(t)
	waitEpoch(t, r, -1)
	r.waitTicks(t, 10)
	s <- Update{ClusterID: vectorCluster, Changes: []Change{{Key: Prefix + "nonces/x", Value: []byte("{}"), ModRevision: 4801}}}
	r.waitFor(t, func(revision int64, _ time.Duration, live bool) bool { return live && revision == 4801 })
	r.waitTicks(t, 5)
	if snapshot := r.cache.Snapshot(); !snapshot.Live || snapshot.StateEpoch != -1 {
		t.Fatalf("the cache is at %+v: want live, its state epoch still refused", snapshot)
	}
	r.source.mu.Lock()
	lists, watches := r.source.listCalls, len(r.source.from)
	r.source.mu.Unlock()
	if lists != 1 || watches != 1 {
		t.Fatalf("%d lists and %d watches while the entry was bad: want one of each", lists, watches)
	}
	if state := <-r.states; state != "LIVE" || len(r.states) != 0 {
		t.Fatalf("the watch was reported %q, then %d more changes: want LIVE once", state, len(r.states))
	}
}

// Judging again never forgives: an epoch that went back and a deleted entry stay refused, tick after tick.
func TestJudgingAgainKeepsARollbackAndADeleteRefused(t *testing.T) {
	a, chain := stateEpochCase(t, "a's take-over at its quarantine epoch, signed by the key a holds since that epoch")
	b, _ := stateEpochCase(t, "b's take-over at epoch 4 over a's at 2")
	published := &movingChain{}
	published.set(chain, nil)

	back, _ := startOnChain(t, published, a)
	s := back.stream(t)
	waitEpoch(t, back, 2)
	s <- Update{ClusterID: vectorCluster, Changes: []Change{{Key: StateEpochKey, Value: b, ModRevision: 4801}}}
	waitEpoch(t, back, 4)
	s <- Update{ClusterID: vectorCluster, Changes: []Change{{Key: StateEpochKey, Value: a, ModRevision: 4802}}}
	waitEpoch(t, back, -1)
	back.waitTicks(t, 5)
	if got := back.cache.Snapshot().StateEpoch; got != -1 {
		t.Fatalf("an epoch that went back was accepted on a later tick: %d", got)
	}

	gone, _ := startOnChain(t, published, a)
	g := gone.stream(t)
	waitEpoch(t, gone, 2)
	g <- Update{ClusterID: vectorCluster, Changes: []Change{{Key: StateEpochKey, Deleted: true, ModRevision: 4801}}}
	waitEpoch(t, gone, -1)
	gone.waitTicks(t, 5)
	if got := gone.cache.Snapshot().StateEpoch; got != -1 {
		t.Fatalf("a deleted entry came back on a later tick: %d", got)
	}
}

// The operator reads why the entry is refused, once per reason: not a bare "does not verify" at every confirmation.
func TestThePublisherSaysWhyTheStateEpochIsRefusedOncePerReason(t *testing.T) {
	publisher, err := NewPublisher(t.TempDir(), "0f3a9c1e-1111-4222-8333-444455556666", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var said []string
	publisher.Err = func(err error) { said = append(said, err.Error()) }
	refused := func(revision int64, why string) {
		publisher.Applied(Snapshot{ClusterID: vectorCluster, Revision: revision, ConfirmedAt: time.Hour, Live: true, StateEpoch: -1, StateEpochRefusal: why})
	}
	for revision := int64(1); revision <= 5; revision++ {
		refused(revision, "the membership chain: it cannot be opened")
	}
	if len(said) != 1 || !strings.Contains(said[0], "the membership chain: it cannot be opened") {
		t.Fatalf("five confirmations of one refusal said %q: want its reason, once", said)
	}
	refused(6, "the store holds state epoch 4; 2 is not above it")
	if len(said) != 2 || !strings.Contains(said[1], "the store holds state epoch 4; 2 is not above it") {
		t.Fatalf("another refusal said %q", said)
	}
	publisher.Applied(Snapshot{ClusterID: vectorCluster, Revision: 7, ConfirmedAt: time.Hour, Live: true, StateEpoch: 4})
	refused(8, "the store holds state epoch 4; 2 is not above it")
	if len(said) != 3 {
		t.Fatalf("the same refusal after a good entry said %q: want it said again", said)
	}
}
