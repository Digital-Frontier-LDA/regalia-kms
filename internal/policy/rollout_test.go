package policy

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The rollout preflight reads the same documents in tests/test_baremetal_update.py.
// Check which guard refused each document so an earlier failure cannot mask the fee rule.
func TestRolloutFeePolicies(t *testing.T) {
	paths, err := filepath.Glob("testdata/rollout/*.json")
	if err != nil {
		t.Fatal(err)
	}
	seen := make(map[string]bool)
	for _, path := range paths {
		name := filepath.Base(path)
		want, _, _ := strings.Cut(name, "-")
		seen[want] = true
		t.Run(name, func(t *testing.T) {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			policies, _, err := Load(bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			_, err = New(policies, &reportingState{ready: true}, time.Now)
			switch want {
			case "accept":
				if err != nil {
					t.Fatal(err)
				}
			case "refuse":
				reason := "no matching per-transaction transfer cap"
				switch {
				case strings.HasPrefix(name, "refuse-missing-"), strings.HasPrefix(name, "refuse-empty-"):
					reason = "Cosmos policy dimensions must be explicit"
				case name == "refuse-cosmos-null.json":
					reason = "with no Cosmos section"
				}
				if err == nil || !strings.Contains(err.Error(), reason) {
					t.Fatalf("want refusal containing %q, got %v", reason, err)
				}
			default:
				t.Fatal("fixture name must start with accept- or refuse-")
			}
		})
	}
	if !seen["accept"] || !seen["refuse"] {
		t.Fatal("need both accepted and refused rollout policies")
	}
}
