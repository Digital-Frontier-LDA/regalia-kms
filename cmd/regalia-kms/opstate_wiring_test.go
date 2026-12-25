package main

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	clientv3 "go.etcd.io/etcd/client/v3"

	"github.com/Digital-Frontier-LDA/regalia-kms/internal/config"
	"github.com/Digital-Frontier-LDA/regalia-kms/internal/opstate"
)

// An unconfigured daemon watches nothing and publishes nothing.
func TestNoOperationalStateIsWatchedUnlessConfigured(t *testing.T) {
	cache, key, stop, err := watchOperationalState(context.Background(), config.Config{}, nil)
	if err != nil || cache != nil || key != nil {
		t.Fatalf("unconfigured: %v %v %v", cache, key, err)
	}
	stop()
}

// THE DAEMON WATCHES THE STATE AND SAYS WHAT IT APPLIED (D32, #432). Against a real etcd on a unix socket, as on
// a host: the session key's public half is published, and applied.json follows the store's revision.
func TestTheDaemonWatchesTheOperationalStateAndPublishesWhatItApplied(t *testing.T) {
	binary := os.Getenv("ETCD_BIN")
	if binary == "" {
		if os.Getenv("REGALIA_EXPECT_ETCD") == "1" {
			t.Fatal("REGALIA_EXPECT_ETCD=1 but ETCD_BIN is not set")
		}
		t.Skip("ETCD_BIN is not set")
	}
	dir := t.TempDir()
	etcdInDir(t, binary, dir)
	etcd := exec.Command("./etcd", "--name", "a", "--data-dir", filepath.Join(dir, "data"),
		"--listen-client-urls", "unix://client.sock:0", "--advertise-client-urls", "unix://client.sock:0",
		"--listen-peer-urls", "unix://peer.sock:0", "--initial-advertise-peer-urls", "unix://peer.sock:0",
		"--initial-cluster", "a=unix://peer.sock:0", "--log-level", "error")
	etcd.Dir, etcd.Stderr = dir, os.Stderr
	if err := etcd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = etcd.Process.Kill(); _ = etcd.Wait() })
	stateDir, keyDir := filepath.Join(dir, "state"), filepath.Join(dir, "kms")
	for _, d := range []string{stateDir, keyDir} {
		if err := os.Mkdir(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	settings := config.Config{OperationalStateEndpoint: filepath.Join(dir, "client.sock:0"), OperationalStateDir: stateDir, SessionKeyDir: keyDir}
	restored, chain, _, _ := restoredEntry(t)
	cache, key, stop, err := watchOperationalState(context.Background(), settings, func() ([]map[string]any, error) { return chain, nil })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	raw, err := os.ReadFile(filepath.Join(keyDir, opstate.SessionKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	var published map[string]any
	if json.Unmarshal(raw, &published) != nil || published["session_key"] != key.Hex() {
		t.Fatalf("session key file %s", raw)
	}
	client, err := clientv3.New(clientv3.Config{Endpoints: []string{"unix://" + settings.OperationalStateEndpoint}, DialTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	var put *clientv3.PutResponse
	deadline := time.Now().Add(30 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		put, err = client.Put(ctx, opstate.Prefix+"keys/a/state", "enabled")
		cancel()
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("etcd did not answer: %v", err)
		}
		time.Sleep(100 * time.Millisecond)
	}
	for {
		var applied struct {
			Revision  int64  `json:"revision"`
			ClusterID string `json:"cluster_id"`
		}
		raw, err := os.ReadFile(filepath.Join(stateDir, opstate.AppliedFile))
		if err == nil && json.Unmarshal(raw, &applied) == nil && applied.Revision >= put.Header.Revision && len(applied.ClusterID) == 16 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("applied.json never reached revision %d: %s (%s)", put.Header.Revision, raw, cache.Reason())
		}
		time.Sleep(20 * time.Millisecond)
	}
	// THE DAEMON'S CACHE IS JUDGED, AGAINST THE CHAIN IT WAS GIVEN (regalia-kms-gpg8). A true restore entry of another
	// cluster is refused for its cluster: the last check of all, reached only once the chain, the owner's statement and
	// the node's signature all held. (Nothing in Go signs an entry for this etcd's own cluster: the accepted case is
	// TestARestoredHostPublishesItsRaisedStateEpoch, over a store of the vector's cluster.)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := client.Put(ctx, opstate.StateEpochKey, string(restored)); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(10 * time.Second)
	for {
		_, held, refusal := cache.Entry(opstate.StateEpochKey)
		if held && refusal != nil && strings.Contains(refusal.Error(), "names cluster 62ff5b5c1a2e3d4f; it is stored in cluster") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("another cluster's state-epoch entry: held %v, %v; want it refused for its cluster", held, refusal)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// EVERY CONFIRMATION OF A QUIET STORE IS WRITTEN, one that comes a little early too. A skipped one leaves applied.json
// to age for two intervals, which is the 10 s after which admission refuses it (deploy/baremetal/lease.py, read_applied).
func TestAnEarlyConfirmationOfAQuietStoreIsStillPublished(t *testing.T) {
	dir := t.TempDir()
	publisher, err := opstate.NewPublisher(dir, "0123abcd-0000-4000-8000-0123456789ab", statePublishEvery)
	if err != nil {
		t.Fatal(err)
	}
	publisher.Err = func(err error) { t.Error(err) }
	at := time.Hour
	for i, gap := range []time.Duration{0, stateProgressEvery + 20*time.Millisecond, stateProgressEvery - 20*time.Millisecond, stateProgressEvery} {
		at += gap
		publisher.Applied(opstate.Snapshot{ClusterID: 1, Revision: 1, ConfirmedAt: at, Live: true})
		var written struct {
			BoottimeNs int64 `json:"boottime_ns"`
		}
		raw, err := os.ReadFile(filepath.Join(dir, opstate.AppliedFile))
		if err != nil || json.Unmarshal(raw, &written) != nil {
			t.Fatalf("applied.json %q: %v", raw, err)
		}
		if time.Duration(written.BoottimeNs) != at {
			t.Fatalf("confirmation %d, %s after the one before it, was not written: applied.json still says %s", i, gap, time.Duration(written.BoottimeNs))
		}
	}
}

// etcdInDir links the etcd binary ETCD_BIN names into dir as "etcd", so the test runs a constant command
// ("./etcd", resolved against Dir) and never a path taken from the environment. ETCD_BIN must be an absolute
// path to an executable regular file: CI sets it to the checksum-pinned release it installed.
func etcdInDir(t *testing.T, binary, dir string) {
	t.Helper()
	info, err := os.Stat(binary)
	if !filepath.IsAbs(binary) || err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("ETCD_BIN %q is not an absolute path to an executable file", binary)
	}
	if err := os.Symlink(binary, filepath.Join(dir, "etcd")); err != nil {
		t.Fatal(err)
	}
}
