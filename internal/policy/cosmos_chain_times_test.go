package policy

// TIMESTAMPS, DURATIONS AND STRINGS THE CHAIN CANNOT DECODE ARE REFUSED (the #806 review, T1's class).
// Grant.expiration and BasicAllowance.expiration are read by the chain as a Go time.Time and
// DeploymentReclamation.min_window as a time.Duration, through the gogoproto fork's own range checks;
// every proto3 string goes through a UTF-8 check in the chain's tx decoder. A value refused there
// fails at CheckTx after the KMS has spent its sequence. Each refusal row below parsed before the fix;
// the rows marked accepted, and the generated fixtures, are the controls.

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

// withNestedField returns message with the field at path (field numbers, outermost first) replaced by
// value; an absent field on the path is appended. Every enclosing length is re-encoded.
func withNestedField(t *testing.T, message []byte, path []uint64, value []byte) []byte {
	t.Helper()
	var out []byte
	found := false
	if err := walkFields(message, func(tag, wire uint64, field []byte) error {
		switch {
		case tag == path[0] && !found && wire == 2:
			found = true
			if len(path) == 1 {
				out = append(out, encodeLengthDelimited(tag, value)...)
			} else {
				out = append(out, encodeLengthDelimited(tag, withNestedField(t, field, path[1:], value))...)
			}
		case wire == 2:
			out = append(out, encodeLengthDelimited(tag, field)...)
		case wire == 0:
			out = append(append(out, encodeTag(tag, 0)...), field...)
		default:
			t.Fatalf("field %d has wire %d, which this helper does not re-encode", tag, wire)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !found {
		if len(path) == 1 {
			out = append(out, encodeLengthDelimited(path[0], value)...)
		} else {
			out = append(out, encodeLengthDelimited(path[0], withNestedField(t, nil, path[1:], value))...)
		}
	}
	return out
}

// timeMessage encodes a google.protobuf.Timestamp or Duration as a generated encoder does: a zero
// field left out, a negative int32 sign-extended to ten bytes.
func timeMessage(seconds, nanos int64) []byte {
	var out []byte
	if seconds != 0 {
		out = append(append(out, encodeTag(1, 0)...), encodeVarint(uint64(seconds))...)
	}
	if nanos != 0 {
		out = append(append(out, encodeTag(2, 0)...), encodeVarint(uint64(nanos))...)
	}
	return out
}

// mutatedFixture rebuilds a generated fixture with one nested field of its message replaced. The
// unchanged rebuild must equal the fixture, so the mutation is the only difference.
func mutatedFixture(t *testing.T, fixture string, path []uint64, value []byte) []byte {
	t.Helper()
	original := consoleFixture(t, fixture)
	typeURL, message, auth := splitFixture(t, original)
	if !bytes.Equal(rebuildFixture(typeURL, message, auth), original) {
		t.Fatalf("%s does not rebuild to itself", fixture)
	}
	return rebuildFixture(typeURL, withNestedField(t, message, path, value), auth)
}

func TestTimestampsAndDurationsTheChainCannotDecodeAreRefused(t *testing.T) {
	// 2^63 ns is about 292 years: the largest whole number of seconds a time.Duration holds.
	const maxDurationWholeSeconds = 9223372036
	timestamps := []struct {
		name           string
		seconds, nanos int64
		ok             bool
	}{
		{"nanos -1", 1798761600, -1, false},
		{"nanos 1e9", 1798761600, 1_000_000_000, false},
		{"seconds at 10000-01-01", maxTimestampSeconds, 0, false},
		{"seconds before 0001-01-01", minTimestampSeconds - 1, 0, false},
		{"the last valid instant", maxTimestampSeconds - 1, 999_999_999, true},
		{"0001-01-01 itself", minTimestampSeconds, 0, true},
		{"2027-01-01", 1798761600, 0, true},
	}
	durations := []struct {
		name           string
		seconds, nanos int64
		ok             bool
	}{
		{"a 300-year window", 300 * 31_557_600, 0, false},
		{"one second past time.Duration", maxDurationWholeSeconds + 1, 0, false},
		{"nanos past time.Duration", maxDurationWholeSeconds, 854_775_808, false},
		{"beyond 10,000 years", maxDurationSeconds + 1, 0, false},
		{"nanos 1e9", 1, 1_000_000_000, false},
		{"seconds and nanos of different signs", 1, -1, false},
		{"the largest time.Duration", maxDurationWholeSeconds, 854_775_807, true},
		{"one hour", 3600, 0, true},
		{"zero", 0, 0, true}, // a negative window decodes, but MsgCreateDeployment refuses it (cosmos_validate_basic_test.go)
	}
	type row struct {
		name           string
		seconds, nanos int64
		ok             bool
	}
	for _, target := range []struct {
		fixture, field string
		path           []uint64
		rows           []row
	}{
		{"msggrant-depositauthorization", "Timestamp", []uint64{3, 2}, nil},       // MsgGrant.grant.expiration
		{"msggrantallowance-basicallowance", "Timestamp", []uint64{3, 2, 2}, nil}, // MsgGrantAllowance.allowance(Any).value.expiration
		{"msgcreatedeployment", "Duration", []uint64{5, 1}, nil},                  // MsgCreateDeployment.reclamation.min_window
	} {
		rows := target.rows
		if target.field == "Timestamp" {
			for _, r := range timestamps {
				rows = append(rows, row(r))
			}
		} else {
			for _, r := range durations {
				rows = append(rows, row(r))
			}
		}
		if _, err := ParseCosmosSignDoc(consoleFixture(t, target.fixture)); err != nil {
			t.Fatalf("the control, the generated %s, was refused: %v", target.fixture, err)
		}
		for _, r := range rows {
			t.Run(target.fixture+"/"+r.name, func(t *testing.T) {
				_, err := ParseCosmosSignDoc(mutatedFixture(t, target.fixture, target.path, timeMessage(r.seconds, r.nanos)))
				if r.ok && err != nil {
					t.Fatalf("a %s the chain decodes (%ds %dns) was refused: %v", target.field, r.seconds, r.nanos, err)
				}
				if !r.ok && (!errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), target.field)) {
					t.Fatalf("DEFECT: a %s the chain cannot decode (%ds %dns) was not refused as malformed (err=%v): signing it spends the sequence", target.field, r.seconds, r.nanos, err)
				}
			})
		}
	}
}

// A console string that is not UTF-8 is refused: the chain's decoder refuses it. One row per kind of
// place a string sits (a signer, a nested message, a repeated field); the generated fixtures are the
// controls, and a valid non-ASCII string is accepted.
func TestConsoleStringsThatAreNotUTF8AreRefused(t *testing.T) {
	for name, test := range map[string]struct {
		fixture string
		path    []uint64
		value   string
		ok      bool
	}{
		"a certificate owner":          {"msgcreatecertificate", []uint64{1}, "akash1\xff", false},
		"a deployment's group name":    {"msgcreatedeployment", []uint64{2, 1}, "web\xc3", false},
		"a deployment's group name, é": {"msgcreatedeployment", []uint64{2, 1}, "caf\xc3\xa9", true},
		"a revoked message type":       {"msgrevoke", []uint64{3}, "/x\x80", false},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseCosmosSignDoc(mutatedFixture(t, test.fixture, test.path, []byte(test.value)))
			if test.ok && err != nil {
				t.Fatalf("valid UTF-8 %q was refused: %v", test.value, err)
			}
			if !test.ok && (!errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), "not UTF-8")) {
				t.Fatalf("DEFECT: %q was not refused as malformed (err=%v): the chain cannot decode it", test.value, err)
			}
		})
	}
}
