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
// A refusal by any other guard would leave the fee rule untested.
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
				if err == nil || !strings.Contains(err.Error(), "no matching per-transaction transfer cap") {
					t.Fatalf("want fee-only refusal, got %v", err)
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
