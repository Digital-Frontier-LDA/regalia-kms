package policy

// THE PINNED AKASH ValidateBasic, MIRRORED (the #806 review: T5-T8 and the sweep S1-S17). The chain
// runs every message's ValidateBasic in CheckTx (cosmos-sdk baseapp validateBasicTxMsgs), and a
// refusal or a panic there leaves the account sequence where it was while the KMS has already
// reserved it. So the parser refuses, before policy, what pkg.akt.dev/go v0.4.8's ValidateBasic
// refuses. Each field has at least one refused row and an accepted row at its boundary; the generated
// fixtures are the base of every row. The refused rows parsed before this change.

import (
	"errors"
	"strconv"
	"strings"
	"testing"
)

// setField returns message with the field at path (field numbers, outermost first) replaced by
// encoded, a whole encoded field with its tag; removed when encoded is nil; or, with add, appended
// beside the fields already there. A message on the path that is absent is created.
func setField(t *testing.T, message []byte, path []uint64, encoded []byte, add bool) []byte {
	t.Helper()
	var out []byte
	done := false
	if err := walkFields(message, func(tag, wire uint64, value []byte) error {
		var field []byte
		switch wire {
		case 0:
			field = append(encodeTag(tag, 0), value...)
		case 2:
			field = encodeLengthDelimited(tag, value)
		default:
			t.Fatalf("field %d has wire %d, which this helper does not re-encode", tag, wire)
		}
		if tag != path[0] || done || (len(path) == 1 && add) {
			out = append(out, field...)
			return nil
		}
		done = true
		if len(path) == 1 {
			out = append(out, encoded...)
			return nil
		}
		if wire != 2 {
			t.Fatalf("field %d is on the path but is not a message", tag)
		}
		out = append(out, encodeLengthDelimited(tag, setField(t, value, path[1:], encoded, add))...)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !done {
		if len(path) == 1 {
			out = append(out, encoded...)
		} else {
			out = append(out, encodeLengthDelimited(path[0], setField(t, nil, path[1:], encoded, add))...)
		}
	}
	return out
}

// fieldAt returns the value of the first length-delimited field at path.
func fieldAt(t *testing.T, message []byte, path []uint64) []byte {
	t.Helper()
	var found []byte
	if err := walkFields(message, func(tag, wire uint64, value []byte) error {
		if found == nil && tag == path[0] && wire == 2 {
			found = append([]byte{}, value...)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if found == nil {
		t.Fatalf("no field %d", path[0])
	}
	if len(path) == 1 {
		return found
	}
	return fieldAt(t, found, path[1:])
}

func varintField(tag, value uint64) []byte { return append(encodeTag(tag, 0), encodeVarint(value)...) }

func textField(tag uint64, value string) []byte { return encodeString(tag, value) }

func nestedField(tag uint64, parts ...[]byte) []byte {
	var body []byte
	for _, part := range parts {
		body = append(body, part...)
	}
	return encodeLengthDelimited(tag, body)
}

type fieldEdit struct {
	path    []uint64
	encoded []byte
	add     bool
}

func setAt(path []uint64, encoded []byte) fieldEdit { return fieldEdit{path: path, encoded: encoded} }

func dropAt(path []uint64) fieldEdit { return fieldEdit{path: path} }

func addAt(path []uint64, encoded []byte) fieldEdit {
	return fieldEdit{path: path, encoded: encoded, add: true}
}

func under(base []uint64, rest ...uint64) []uint64 {
	return append(append([]uint64{}, base...), rest...)
}

// validateBasicRow is one edit of a generated fixture: want is a substring of the refusal, or "" for
// a row the chain accepts.
type validateBasicRow struct {
	name    string
	fixture string
	edits   []fieldEdit
	want    string
}

func runValidateBasicRows(t *testing.T, rows []validateBasicRow) {
	t.Helper()
	for _, row := range rows {
		t.Run(row.fixture+"/"+row.name, func(t *testing.T) {
			original := consoleFixture(t, row.fixture)
			typeURL, message, auth := splitFixture(t, original)
			for _, edit := range row.edits {
				message = setField(t, message, edit.path, edit.encoded, edit.add)
			}
			_, err := ParseCosmosSignDoc(rebuildFixture(typeURL, message, auth))
			if row.want == "" {
				if err != nil {
					t.Fatalf("the chain's ValidateBasic accepts this, but it was refused: %v", err)
				}
				return
			}
			if !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), row.want) {
				t.Fatalf("DEFECT: the chain's ValidateBasic refuses this at CheckTx, but it was not refused as malformed with %q (err=%v): the KMS would spend a sequence the chain never moves", row.want, err)
			}
		})
	}
}

// MsgCreateDeployment paths (pkg.akt.dev/go v0.4.8 field numbers).
var (
	deploymentDSeq     = []uint64{1, 2}
	deploymentGroup    = []uint64{2}
	deploymentUnit     = []uint64{2, 3}
	deploymentResource = []uint64{2, 3, 1}
	deploymentPrice    = []uint64{2, 3, 3}
	deploymentHash     = []uint64{3}
	deploymentDeposit  = []uint64{4, 1}
	deploymentWindow   = []uint64{5, 1}
	cpuUnits           = under(deploymentResource, 2, 1, 1)
	memoryQuantity     = under(deploymentResource, 3, 1, 1)
	storageQuantity    = under(deploymentResource, 4, 2, 1)
	gpuUnits           = under(deploymentResource, 5, 1, 1)
)

const (
	mebibyte = 1 << 20
	tebibyte = 1 << 40
)

func decimal(value uint64) []byte { return textField(1, strconv.FormatUint(value, 10)) }

func attribute(key, value string) []byte {
	return append(textField(1, key), textField(2, value)...)
}

func TestMsgCreateDeploymentResourcesFollowValidateBasic(t *testing.T) {
	const f = "msgcreatedeployment"
	runValidateBasicRows(t, []validateBasicRow{
		// T7/S8: per-unit bounds (validation_config.go:8-11,92-95; resourceunit.go:96-170).
		{"CPU 10", f, []fieldEdit{setAt(cpuUnits, decimal(10))}, ""},
		{"CPU 384000", f, []fieldEdit{setAt(cpuUnits, decimal(384000))}, ""},
		{"CPU 9", f, []fieldEdit{setAt(cpuUnits, decimal(9))}, "CPU units"},
		{"CPU 0", f, []fieldEdit{setAt(cpuUnits, decimal(0))}, "CPU units"},
		{"CPU 384001", f, []fieldEdit{setAt(cpuUnits, decimal(384001))}, "CPU units"},
		{"CPU 2^64", f, []fieldEdit{setAt(cpuUnits, textField(1, "18446744073709551616"))}, "CPU units"},
		{"CPU val absent", f, []fieldEdit{dropAt(cpuUnits)}, "CPU units"},
		{"CPU units absent", f, []fieldEdit{dropAt(under(deploymentResource, 2, 1))}, "CPU units"},
		// regalia-kms-9g1p: an absent GPU units, memory quantity or storage quantity is a nil math.Int,
		// which Units.Value() panics on (resourceunit.go:118,138,156). The generated values are the controls.
		{"GPU units absent", f, []fieldEdit{dropAt(under(deploymentResource, 5, 1))}, "GPU units is absent"},
		{"memory quantity absent", f, []fieldEdit{dropAt(under(deploymentResource, 3, 1))}, "Memory quantity is absent"},
		{"storage quantity absent", f, []fieldEdit{dropAt(under(deploymentResource, 4, 2))}, "Storage quantity is absent"},
		{"GPU 0", f, []fieldEdit{setAt(gpuUnits, decimal(0))}, ""},
		{"GPU 24", f, []fieldEdit{setAt(gpuUnits, decimal(24))}, ""},
		{"GPU 25", f, []fieldEdit{setAt(gpuUnits, decimal(25))}, "GPU units"},
		{"memory 1Mi", f, []fieldEdit{setAt(memoryQuantity, decimal(mebibyte))}, ""},
		{"memory 2Ti", f, []fieldEdit{setAt(memoryQuantity, decimal(2*tebibyte))}, ""},
		{"memory 1Mi-1", f, []fieldEdit{setAt(memoryQuantity, decimal(mebibyte-1))}, "Memory quantity"},
		{"memory 2Ti+1", f, []fieldEdit{setAt(memoryQuantity, decimal(2*tebibyte+1))}, "Memory quantity"},
		{"storage 5Mi", f, []fieldEdit{setAt(storageQuantity, decimal(5*mebibyte))}, ""},
		{"storage 32Ti", f, []fieldEdit{setAt(storageQuantity, decimal(32*tebibyte))}, ""},
		{"storage 5Mi-1", f, []fieldEdit{setAt(storageQuantity, decimal(5*mebibyte-1))}, "Storage quantity"},
		{"storage 32Ti+1", f, []fieldEdit{setAt(storageQuantity, decimal(32*tebibyte+1))}, "Storage quantity"},
		// S7: cpu, gpu and memory present, storage non-empty (resourceunit.go:96-155).
		{"no cpu", f, []fieldEdit{dropAt(under(deploymentResource, 2))}, "no cpu"},
		{"no gpu", f, []fieldEdit{dropAt(under(deploymentResource, 5))}, "no gpu"},
		{"no memory", f, []fieldEdit{dropAt(under(deploymentResource, 3))}, "no memory"},
		{"no storage", f, []fieldEdit{dropAt(under(deploymentResource, 4))}, "no storage"},
		// S6: resources id > 0, unique in the group (resourceunit.go:72-74; resourceunits.go:46-51).
		{"resources id 0", f, []fieldEdit{setAt(under(deploymentResource, 1), varintField(1, 0))}, "Resources id"},
		{"resources id absent", f, []fieldEdit{dropAt(under(deploymentResource, 1))}, "Resources id"},
		{"resources id 4294967295", f, []fieldEdit{setAt(under(deploymentResource, 1), varintField(1, 4294967295))}, ""},
		// S9: a GPU with 0 units carries no attributes (resourceunit.go:122-124).
		{"GPU 0 with an attribute", f, []fieldEdit{addAt(under(deploymentResource, 5, 2), nestedField(2, attribute("vendor/nvidia/model/a100", "true")))}, "0 units"},
		{"GPU 1 with an attribute", f, []fieldEdit{setAt(gpuUnits, decimal(1)), addAt(under(deploymentResource, 5, 2), nestedField(2, attribute("vendor/nvidia/model/a100", "true")))}, ""},
		// S10: attribute keys match the wildcard key pattern, once each (attribute.go:19,122-142).
		{"a CPU attribute key arch", f, []fieldEdit{addAt(under(deploymentResource, 2, 2), nestedField(2, attribute("arch", "x86_64")))}, ""},
		{"a two-character key", f, []fieldEdit{addAt(under(deploymentResource, 2, 2), nestedField(2, attribute("ab", "1")))}, ""},
		{"a key ending in *", f, []fieldEdit{addAt(under(deploymentResource, 2, 2), nestedField(2, attribute("ab*", "1")))}, ""},
		{"a one-character key", f, []fieldEdit{addAt(under(deploymentResource, 2, 2), nestedField(2, attribute("a", "1")))}, "attribute key"},
		{"a key starting with a digit", f, []fieldEdit{addAt(under(deploymentResource, 2, 2), nestedField(2, attribute("1arch", "1")))}, "attribute key"},
		{"a key with a space", f, []fieldEdit{addAt(under(deploymentResource, 3, 2), nestedField(2, attribute("bad key", "1")))}, "attribute key"},
		{"a key of 129 characters", f, []fieldEdit{addAt(under(deploymentResource, 2, 2), nestedField(2, attribute("a"+strings.Repeat("b", 128), "1")))}, "attribute key"},
		{"a key of 128 characters", f, []fieldEdit{addAt(under(deploymentResource, 2, 2), nestedField(2, attribute("a"+strings.Repeat("b", 127), "1")))}, ""},
		{"a storage key repeated", f, []fieldEdit{
			addAt(under(deploymentResource, 4, 3), nestedField(3, attribute("persistent", "true"))),
			addAt(under(deploymentResource, 4, 3), nestedField(3, attribute("persistent", "false"))),
		}, "twice"},
		// S11: group totals (resourceunits.go:56-79). Storage has no group total: resourceLimits.add
		// leaves it out (resourcelimits.go:22-27), so its loop runs over nothing.
		{"count 0", f, []fieldEdit{setAt(under(deploymentUnit, 2), varintField(2, 0))}, "total CPU"},
		{"CPU 384000 x 50", f, []fieldEdit{setAt(cpuUnits, decimal(384000)), setAt(under(deploymentUnit, 2), varintField(2, 50))}, ""},
		{"CPU 384000 x 51", f, []fieldEdit{setAt(cpuUnits, decimal(384000)), setAt(under(deploymentUnit, 2), varintField(2, 51))}, "total CPU"},
		{"GPU 24 x 50", f, []fieldEdit{setAt(gpuUnits, decimal(24)), setAt(under(deploymentUnit, 2), varintField(2, 50))}, ""},
		{"GPU 24 x 51", f, []fieldEdit{setAt(gpuUnits, decimal(24)), setAt(under(deploymentUnit, 2), varintField(2, 51))}, "total GPU"},
		{"memory 2Ti x 50", f, []fieldEdit{setAt(memoryQuantity, decimal(2*tebibyte)), setAt(under(deploymentUnit, 2), varintField(2, 50))}, ""},
		{"memory 2Ti x 51", f, []fieldEdit{setAt(memoryQuantity, decimal(2*tebibyte)), setAt(under(deploymentUnit, 2), varintField(2, 51))}, "total memory"},
		{"storage 32Ti x 51", f, []fieldEdit{setAt(storageQuantity, decimal(32*tebibyte)), setAt(under(deploymentUnit, 2), varintField(2, 51))}, ""},
	})
}

func TestMsgCreateDeploymentPricesAndGroupsFollowValidateBasic(t *testing.T) {
	const f = "msgcreatedeployment"
	secondUnit := func(t *testing.T, id uint64, denom string) fieldEdit {
		unit := fieldAt(t, fieldAt(t, consoleMessage(t, f), deploymentGroup), []uint64{3})
		unit = setField(t, unit, []uint64{1, 1}, varintField(1, id), false)
		unit = setField(t, unit, []uint64{3, 1}, textField(1, denom), false)
		return addAt(deploymentUnit, encodeLengthDelimited(3, unit))
	}
	runValidateBasicRows(t, []validateBasicRow{
		// T8/S12: the price (resourceunit.go:60-68; groupspec.go:165-182; msgs.go:104-109;
		// cosmos-sdk types/dec_coin.go:140-148).
		{"a price in the deposit's denom", f, nil, ""},
		{"a price denom of two characters", f, []fieldEdit{setAt(under(deploymentPrice, 1), textField(1, "ua"))}, "DecCoin denom"},
		{"a price denom starting with a digit", f, []fieldEdit{setAt(under(deploymentPrice, 1), textField(1, "1akt"))}, "DecCoin denom"},
		{"a price denom other than the deposit's", f, []fieldEdit{setAt(under(deploymentPrice, 1), textField(1, "uakt"))}, "deposit's"},
		{"another price denom with a zero deposit", f, []fieldEdit{
			setAt(under(deploymentPrice, 1), textField(1, "uakt")),
			setAt(deploymentDeposit, nestedField(1, textField(1, "uact"), textField(2, "0"))),
		}, ""},
		{"a price of 10^7", f, []fieldEdit{setAt(under(deploymentPrice, 2), textField(2, "1"+strings.Repeat("0", 25)))}, ""},
		{"a price above 10^7", f, []fieldEdit{setAt(under(deploymentPrice, 2), textField(2, "1"+strings.Repeat("0", 24)+"1"))}, "price"},
		{"no price", f, []fieldEdit{dropAt(deploymentPrice)}, "no price"},
		{"a price with no amount", f, []fieldEdit{dropAt(under(deploymentPrice, 2))}, "DecCoin amount"},
		{"a price with no denom", f, []fieldEdit{dropAt(under(deploymentPrice, 1))}, "DecCoin denom"},
		{"two units, one denom", f, []fieldEdit{secondUnit(t, 2, "uact")}, ""},
		{"two units, two denoms", f, []fieldEdit{secondUnit(t, 2, "uakt")}, "one denomination"},
		{"two units, one id", f, []fieldEdit{secondUnit(t, 1, "uact")}, "twice"},
		// S5: a group has a name (groupspec.go:149-152).
		{"a group with no name", f, []fieldEdit{dropAt(under(deploymentGroup, 1))}, "GroupSpec name"},
		{"a group named x", f, []fieldEdit{setAt(under(deploymentGroup, 1), textField(1, "x"))}, ""},
		// S1: a 32-byte hash (msgs.go:84-90).
		{"a 31-byte hash", f, []fieldEdit{setAt(deploymentHash, nestedField(3, make([]byte, 31)))}, "hash"},
		{"a 33-byte hash", f, []fieldEdit{setAt(deploymentHash, nestedField(3, make([]byte, 33)))}, "hash"},
		{"no hash", f, []fieldEdit{dropAt(deploymentHash)}, "hash"},
		{"a zero 32-byte hash", f, []fieldEdit{setAt(deploymentHash, nestedField(3, make([]byte, 32)))}, ""},
		// S3: dseq != 0 (deployment/v1/deployment.go:23-31).
		{"dseq 0", f, []fieldEdit{setAt(deploymentDSeq, varintField(2, 0))}, "dseq"},
		{"no dseq", f, []fieldEdit{dropAt(deploymentDSeq)}, "dseq"},
		{"dseq 1", f, []fieldEdit{setAt(deploymentDSeq, varintField(2, 1))}, ""},
		// S4: reclamation.min_window >= 0 (msgs.go:92-96).
		{"a min_window of -1s", f, []fieldEdit{setAt(deploymentWindow, nestedField(1, timeMessage(-1, 0)))}, "min_window"},
		{"a min_window of -1ns", f, []fieldEdit{setAt(deploymentWindow, nestedField(1, timeMessage(0, -1)))}, "min_window"},
		{"a min_window of 0", f, []fieldEdit{setAt(deploymentWindow, nestedField(1))}, ""},
	})
}

// consoleMessage is a generated fixture's message, the value of its one Any.
func consoleMessage(t *testing.T, fixture string) []byte {
	t.Helper()
	_, message, _ := splitFixture(t, consoleFixture(t, fixture))
	return message
}

func TestDeploymentLifecycleFollowsValidateBasic(t *testing.T) {
	runValidateBasicRows(t, []validateBasicRow{
		// S2: MsgUpdateDeployment hash (msgs.go:127-141); S3 dseq for update and close.
		{"a 31-byte hash", "msgupdatedeployment", []fieldEdit{setAt([]uint64{3}, nestedField(3, make([]byte, 31)))}, "hash"},
		{"no hash", "msgupdatedeployment", []fieldEdit{dropAt([]uint64{3})}, "hash"},
		{"a 32-byte hash", "msgupdatedeployment", []fieldEdit{setAt([]uint64{3}, nestedField(3, make([]byte, 32)))}, ""},
		{"dseq 0", "msgupdatedeployment", []fieldEdit{setAt(deploymentDSeq, varintField(2, 0))}, "dseq"},
		{"dseq 0", "msgclosedeployment", []fieldEdit{setAt(deploymentDSeq, varintField(2, 0))}, "dseq"},
		{"dseq 1", "msgclosedeployment", []fieldEdit{setAt(deploymentDSeq, varintField(2, 1))}, ""},
	})
}

func xidAccount(scope uint64, xid string) fieldEdit {
	return setAt([]uint64{2}, nestedField(2, varintField(1, scope), textField(2, xid)))
}

func TestMsgAccountDepositFollowsValidateBasic(t *testing.T) {
	const f = "msgaccountdeposit"
	owner, provider := fixtureFunding, fixtureProvider
	runValidateBasicRows(t, []validateBasicRow{
		// T5/S15: id.xid (escrow/id/v1/id.go:128-202); scope 1 is deployment, 2 is bid.
		{"deployment owner/1234", f, []fieldEdit{xidAccount(1, owner+"/1234")}, ""},
		{"deployment dseq 2^64-1", f, []fieldEdit{xidAccount(1, owner+"/18446744073709551615")}, ""},
		{"deployment dseq abc", f, []fieldEdit{xidAccount(1, owner+"/abc")}, "id.xid"},
		{"deployment three segments", f, []fieldEdit{xidAccount(1, owner+"/1/2")}, "id.xid"},
		{"deployment dseq 2^64", f, []fieldEdit{xidAccount(1, owner+"/18446744073709551616")}, "id.xid"},
		{"deployment dseq -1", f, []fieldEdit{xidAccount(1, owner+"/-1")}, "id.xid"},
		{"deployment dseq +1", f, []fieldEdit{xidAccount(1, owner+"/+1")}, "id.xid"},
		{"deployment dseq empty", f, []fieldEdit{xidAccount(1, owner+"/")}, "id.xid"},
		{"deployment no owner", f, []fieldEdit{xidAccount(1, "/1234")}, "id.xid"},
		{"bid owner/1/2/3/provider", f, []fieldEdit{xidAccount(2, owner+"/1/2/3/"+provider)}, ""},
		{"bid gseq 2^32-1", f, []fieldEdit{xidAccount(2, owner+"/1/4294967295/3/"+provider)}, ""},
		{"bid four segments", f, []fieldEdit{xidAccount(2, owner+"/1/2/3")}, "id.xid"},
		{"bid gseq 2^32", f, []fieldEdit{xidAccount(2, owner+"/1/4294967296/3/"+provider)}, "id.xid"},
		{"bid oseq x", f, []fieldEdit{xidAccount(2, owner+"/1/2/x/"+provider)}, "id.xid"},
		{"bid no provider", f, []fieldEdit{xidAccount(2, owner+"/1/2/3/")}, "id.xid"},
		// S14: a non-zero deposit (escrow/v1/msgs.go:68-70).
		{"a deposit of 0", f, []fieldEdit{setAt([]uint64{3, 1}, nestedField(1, textField(1, "uact"), textField(2, "0")))}, "zero"},
		{"a deposit of 1", f, []fieldEdit{setAt([]uint64{3, 1}, nestedField(1, textField(1, "uact"), textField(2, "1")))}, ""},
	})
}

func TestMsgCreateLeaseFollowsValidateBasic(t *testing.T) {
	const f = "msgcreatelease"
	runValidateBasicRows(t, []validateBasicRow{
		// S16: bid_id (market/v1beta5/msgs.go:153-155 -> market/v1/bid.go:61-79, order.go:37-45,
		// deployment/v1/group.go:34-42, deployment/v1/deployment.go:23-31).
		{"the generated lease", f, nil, ""},
		{"dseq 0", f, []fieldEdit{setAt([]uint64{1, 2}, varintField(2, 0))}, "dseq"},
		{"gseq 0", f, []fieldEdit{setAt([]uint64{1, 3}, varintField(3, 0))}, "gseq"},
		{"oseq 0", f, []fieldEdit{setAt([]uint64{1, 4}, varintField(4, 0))}, "oseq"},
		{"gseq and oseq 2^32-1", f, []fieldEdit{setAt([]uint64{1, 3}, varintField(3, 4294967295)), setAt([]uint64{1, 4}, varintField(4, 4294967295))}, ""},
		{"bseq 1", f, []fieldEdit{setAt([]uint64{1, 6}, varintField(6, 1))}, "bseq"},
		{"bseq 0", f, []fieldEdit{setAt([]uint64{1, 6}, varintField(6, 0))}, ""},
		{"a self-bid", f, []fieldEdit{setAt([]uint64{1, 5}, textField(5, fixtureFunding))}, "self-bid"},
	})
}

func TestMsgMintACTFollowsValidateBasic(t *testing.T) {
	const f = "msgmintact"
	runValidateBasicRows(t, []validateBasicRow{
		// S17: owner == to, a non-zero valid coin (bme/v1/msgs.go:124-149).
		{"the generated mint", f, nil, ""},
		{"to another address", f, []fieldEdit{setAt([]uint64{2}, textField(2, fixtureUser))}, "owner"},
		{"burning 0", f, []fieldEdit{setAt([]uint64{3}, nestedField(3, textField(1, "uakt"), textField(2, "0")))}, "zero"},
		{"burning 1", f, []fieldEdit{setAt([]uint64{3}, nestedField(3, textField(1, "uakt"), textField(2, "1")))}, ""},
	})
}
