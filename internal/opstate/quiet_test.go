package opstate

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.etcd.io/etcd/api/v3/etcdserverpb"
	"go.etcd.io/etcd/api/v3/mvccpb"
	clientv3 "go.etcd.io/etcd/client/v3"
)

// quietEtcd stands behind a real clientv3.Client, so the code under test is EtcdSource and Cache as the daemon runs
// them. It keeps the one rule of etcd v3.6 a quiet store depends on (server/storage/mvcc/watchable_store.go,
// progressIfSync): a progress request gets NO answer, and no error, while the store's revision is below the revision
// a watch was started from.
type quietEtcd struct {
	clientv3.KV
	clientv3.Watcher

	mu       sync.Mutex
	revision int64
	events   []*clientv3.Event
	stream   chan clientv3.WatchResponse
	startRev int64
	lists    int // Get calls: each is a list of the store
	watches  int // Watch calls: each is a watch the cache opened
}

// counts returns how many lists and watches the cache has made.
func (e *quietEtcd) counts() (lists, watches int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.lists, e.watches
}

// await waits until cond holds for the counts, or fails the test.
func (e *quietEtcd) await(t *testing.T, what string, cond func(lists, watches int) bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if cond(e.counts()) {
			return
		}
		time.Sleep(time.Millisecond)
	}
	lists, watches := e.counts()
	t.Fatalf("%s: %d lists and %d watches so far", what, lists, watches)
}

const quietCluster = 0xc1

func (e *quietEtcd) header() etcdserverpb.ResponseHeader {
	return etcdserverpb.ResponseHeader{ClusterId: quietCluster, Revision: e.revision}
}

func (e *quietEtcd) put(key, value string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.revision++
	e.events = append(e.events, &clientv3.Event{Type: clientv3.EventTypePut,
		Kv: &mvccpb.KeyValue{Key: []byte(key), Value: []byte(value), CreateRevision: e.revision, ModRevision: e.revision}})
}

func (e *quietEtcd) Get(_ context.Context, _ string, _ ...clientv3.OpOption) (*clientv3.GetResponse, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.lists++
	header := e.header()
	response := &clientv3.GetResponse{Header: &header}
	for _, event := range e.events {
		response.Kvs = append(response.Kvs, event.Kv)
	}
	return response, nil
}

func (e *quietEtcd) Watch(ctx context.Context, key string, opts ...clientv3.OpOption) clientv3.WatchChan {
	stream := make(chan clientv3.WatchResponse, 8)
	e.mu.Lock()
	defer e.mu.Unlock()
	e.watches++
	e.stream, e.startRev = stream, clientv3.OpGet(key, opts...).Rev()
	var replayed []*clientv3.Event
	for _, event := range e.events {
		if event.Kv.ModRevision >= e.startRev {
			replayed = append(replayed, event)
		}
	}
	if len(replayed) > 0 {
		stream <- clientv3.WatchResponse{Header: e.header(), Events: replayed}
	}
	go func() {
		<-ctx.Done()
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.stream == stream {
			e.stream = nil
		}
		close(stream)
	}()
	return stream
}

func (e *quietEtcd) RequestProgress(context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.stream != nil && e.revision >= e.startRev {
		select {
		case e.stream <- clientv3.WatchResponse{Header: e.header()}:
		default:
		}
	}
	return nil
}

// resume is what clientv3 does by itself when the connection to etcd is lost and comes back (etcd restarted): the same
// channel, watched from the revision after the last one confirmed.
func (e *quietEtcd) resume() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.startRev = e.revision + 1
}

func (e *quietEtcd) source(t *testing.T) *EtcdSource {
	t.Helper()
	client := clientv3.NewCtxClient(context.Background())
	client.KV, client.Watcher = e, e
	source, err := NewEtcdSource(client)
	if err != nil {
		t.Fatal(err)
	}
	return source
}

// publishing runs a cache over etcd with a Publisher, as the daemon does, and returns it with a wait for applied.json to
// carry a confirmation made at `at` or later.
func publishing(t *testing.T, etcd *quietEtcd, clk *clock) (*Cache, func(what string, at time.Duration)) {
	t.Helper()
	dir := t.TempDir()
	publisher, err := NewPublisher(dir, "0123abcd-0000-4000-8000-0123456789ab", time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	cache, err := New(Options{Source: etcd.source(t), Prefix: Prefix, Boottime: clk.read, ProgressEvery: 50 * time.Millisecond,
		Retry: 10 * time.Millisecond, OnApplied: publisher.Applied})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cache.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return cache, func(what string, at time.Duration) {
		t.Helper()
		var written appliedDocument
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			raw, err := os.ReadFile(filepath.Join(dir, AppliedFile))
			if err == nil && json.Unmarshal(raw, &written) == nil && time.Duration(written.BoottimeNs) >= at {
				return
			}
			time.Sleep(time.Millisecond)
		}
		t.Fatalf("%s: applied.json was last written at %s, not at %s or later (the cache: %q)", what, time.Duration(written.BoottimeNs), at, cache.Reason())
	}
}

// A STORE NOTHING HAS WRITTEN TO SINCE IT WAS LISTED IS STILL CONFIRMED (regalia-kms-2kmi). A one-node host's etcd is
// quiet from its first start: applied.json must be written again and again, or admission refuses it as stale and the
// host never gets its first lease.
func TestAQuietStoreIsConfirmedFromTheFirstList(t *testing.T) {
	for _, c := range []struct {
		name string
		seed func(*quietEtcd)
	}{
		{"an empty store", func(*quietEtcd) {}},
		{"the last write is under the prefix", func(e *quietEtcd) { e.put(Prefix+"keys/a/state", "enabled") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			etcd, clk := &quietEtcd{revision: 1}, &clock{now: time.Hour}
			c.seed(etcd)
			cache, written := publishing(t, etcd, clk)
			written("the first list", time.Hour)
			for i := 1; i <= 3; i++ {
				clk.advance(time.Minute)
				written("a quiet store", time.Hour+time.Duration(i)*time.Minute)
			}
			if revision, _, live := cache.Applied(); !live || revision != etcd.revision {
				t.Fatalf("revision %d, live %v: the store is at %d", revision, live, etcd.revision)
			}
			for _, event := range etcd.events {
				if v, ok, err := cache.Value(string(event.Kv.Key)); !ok || err != nil || string(v) != string(event.Kv.Value) {
					t.Fatalf("%s: %q %v %v", event.Kv.Key, v, ok, err)
				}
			}
		})
	}
}

// A WATCH THAT DOES NOT ANSWER IS LISTED AGAIN. After etcd restarts, clientv3 resumes the watch from the revision after
// the last one confirmed, and on a quiet store that watch is never answered again and never fails.
func TestAWatchThatStopsAnsweringIsListedAgain(t *testing.T) {
	etcd, clk := &quietEtcd{revision: 1}, &clock{now: time.Hour}
	_, written := publishing(t, etcd, clk)
	written("the first list", time.Hour)
	// the cache writes applied.json before it opens its watch: resuming before the watch exists would be overwritten by
	// that watch's own start, and the test would pass without the watch ever going unanswered
	etcd.await(t, "the first watch", func(_, watches int) bool { return watches >= 1 })
	listed, _ := etcd.counts() // before resume: the re-list may come within one progress interval of it
	etcd.resume()
	clk.advance(time.Minute)
	written("after the watch resumed", time.Hour+time.Minute)
	if lists, _ := etcd.counts(); lists <= listed {
		t.Fatalf("the store was confirmed again with no new list (%d lists before the watch resumed, %d after)", listed, lists)
	}
}

// What the watch was asked to start after is never delivered as a change, whatever the store replays.
func TestTheWatchDeliversNothingBelowItsFirstRevision(t *testing.T) {
	etcd := &quietEtcd{revision: 1}
	etcd.put(Prefix+"keys/a/state", "listed")
	etcd.put(Prefix+"keys/b/state", "after the list")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	select {
	case update := <-etcd.source(t).Watch(ctx, Prefix, 3):
		if update.Err != nil || len(update.Changes) != 1 || update.Changes[0].ModRevision != 3 {
			t.Fatalf("watched from revision 3: %+v", update)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the change at revision 3 was not delivered")
	}
}
