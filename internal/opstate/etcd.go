package opstate

import (
	"context"
	"errors"
	"fmt"

	clientv3 "go.etcd.io/etcd/client/v3"
)

// EtcdSource is the Source over an etcd client (the member on this server, through its unix socket).
type EtcdSource struct {
	client *clientv3.Client
}

// NewEtcdSource wraps a client the caller made and closes.
func NewEtcdSource(client *clientv3.Client) (*EtcdSource, error) {
	if client == nil {
		return nil, errors.New("opstate: no etcd client")
	}
	return &EtcdSource{client: client}, nil
}

// List is a linearizable read of the prefix: the revision it returns is the store's, as of a moment the
// majority agreed on.
func (s *EtcdSource) List(ctx context.Context, prefix string) (map[string]Stored, uint64, int64, error) {
	response, err := s.client.Get(ctx, prefix, clientv3.WithPrefix())
	if err != nil {
		return nil, 0, 0, err
	}
	if response.More {
		return nil, 0, 0, errors.New("the store answered with a partial list")
	}
	values := make(map[string]Stored, len(response.Kvs))
	for _, kv := range response.Kvs {
		values[string(kv.Key)] = Stored{Value: kv.Value, ModRevision: kv.ModRevision}
	}
	return values, response.Header.ClusterId, response.Header.Revision, nil
}

// Watch streams the prefix's changes from fromRevision on, with progress notifications.
func (s *EtcdSource) Watch(ctx context.Context, prefix string, fromRevision int64) <-chan Update {
	out := make(chan Update)
	// RequireLeader: a member cut off from the majority ends the stream instead of going quiet.
	watch := s.client.Watch(clientv3.WithRequireLeader(ctx), prefix, clientv3.WithPrefix(), clientv3.WithRev(startRevision(fromRevision)),
		clientv3.WithProgressNotify())
	go func() {
		defer close(out)
		for response := range watch {
			update := Update{ClusterID: response.Header.ClusterId, Revision: response.Header.Revision, Progress: response.IsProgressNotify()}
			switch {
			case response.CompactRevision != 0:
				update.Compacted = true
			case response.Canceled || response.Err() != nil:
				update.Err = fmt.Errorf("%v", response.Err())
			}
			for _, event := range response.Events {
				if event.Kv.ModRevision < fromRevision {
					continue // replayed by startRevision: the caller has it
				}
				update.Changes = append(update.Changes, Change{Key: string(event.Kv.Key), Value: event.Kv.Value,
					Deleted: event.Type == clientv3.EventTypeDelete, Created: event.IsCreate(), ModRevision: event.Kv.ModRevision})
			}
			if len(response.Events) > 0 && len(update.Changes) == 0 && update.Err == nil && !update.Compacted {
				continue
			}
			select {
			case out <- update:
			case <-ctx.Done():
				return
			}
			if update.Err != nil || update.Compacted {
				return
			}
		}
	}()
	return out
}

// startRevision is where the etcd watch starts so that changes from fromRevision on are delivered: one revision
// earlier. etcd answers no progress request, and says nothing about it, while its own revision is below the one a watch
// started from (v3.6 mvcc, progressIfSync). A watch started after the last revision listed would so stay unconfirmed
// until the next write, which on a quiet store may never come.
func startRevision(fromRevision int64) int64 {
	return max(fromRevision-1, 1) // 0 would mean "from now on"
}

// RequestProgress asks for a progress notification on this client's watch streams. etcd may not answer (startRevision),
// and clientv3 resumes a broken stream from the revision after the last one confirmed: the Cache lists again then.
func (s *EtcdSource) RequestProgress(ctx context.Context) error {
	return s.client.RequestProgress(clientv3.WithRequireLeader(ctx))
}
