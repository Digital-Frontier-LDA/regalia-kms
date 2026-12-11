package policy

// THE CHAIN MUST BE ABLE TO DECODE WHAT THE KMS SIGNS (the #806 CodeRabbit review, T1). A
// ResourceValue.val is a cosmossdk.io/math.Int and a DecCoin.amount is a math.LegacyDec, both carried
// as text and decoded by the chain with big.Int.UnmarshalText (base 0) and a range check. A value the
// chain cannot decode makes the transaction fail at CheckTx, so the sequence the KMS reserved is spent
// and the account blocks (COSMOS-SUPPORT.md). These rows parsed before the fix; each is refused now,
// with ErrCosmosSignDoc, before policy. The unchanged fixture is the control.

import (
	"bytes"
	"errors"
	"math/big"
	"strings"
	"testing"
)

// withFixtureValue swaps one length-prefixed text value in a generated fixture for another of the
// same length, so every enclosing length prefix stays right. The old value must occur exactly once.
func withFixtureValue(t *testing.T, signDoc []byte, tag byte, old, replacement string) []byte {
	t.Helper()
	if len(old) != len(replacement) || len(old) > 127 {
		t.Fatalf("a same-length swap needs equal one-byte lengths: %q -> %q", old, replacement)
	}
	needle := append([]byte{tag, byte(len(old))}, old...)
	if count := bytes.Count(signDoc, needle); count != 1 {
		t.Fatalf("%q occurs %d times in the fixture, want once", old, count)
	}
	return bytes.Replace(signDoc, needle, append([]byte{tag, byte(len(old))}, replacement...), 1)
}

func TestResourceValuesAndPricesTheChainCannotDecodeAreRefused(t *testing.T) {
	deployment := consoleFixture(t, "msgcreatedeployment")
	if _, err := ParseCosmosSignDoc(deployment); err != nil {
		t.Fatalf("the control, the generated MsgCreateDeployment, was refused: %v", err)
	}
	const cpuUnits, price = "100", "1000000000000000000" // ResourceValue.val is field 1; DecCoin.amount is field 2
	for name, test := range map[string]struct {
		tag              byte
		old, replacement string
		want             string
	}{
		"CPU units that are not a number":         {0x0a, cpuUnits, "1x0", "ResourceValue.val"},
		"negative CPU units":                      {0x0a, cpuUnits, "-10", "ResourceValue.val"},
		"CPU units with a sign":                   {0x0a, cpuUnits, "+10", "ResourceValue.val"},
		"CPU units the chain would read as octal": {0x0a, cpuUnits, "010", "ResourceValue.val"},
		"CPU units in hexadecimal":                {0x0a, cpuUnits, "0xa", "ResourceValue.val"},
		"a price with a decimal point":            {0x12, price, "1.00000000000000000", "DecCoin.amount"},
		"a negative price":                        {0x12, price, "-100000000000000000", "DecCoin.amount"},
		"a price with a leading zero":             {0x12, price, "0100000000000000000", "DecCoin.amount"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseCosmosSignDoc(withFixtureValue(t, deployment, test.tag, test.old, test.replacement))
			if !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("DEFECT: %s %q was not refused as malformed (err=%v): the chain cannot decode it, so signing it spends the sequence", test.want, test.replacement, err)
			}
		})
	}
}

// The range bounds are the chain's own: math.Int holds at most 256 bits, and a LegacyDec's integer
// (its value times 10^18) at most 2^256 * 10^18 - 1. Zero is accepted; an empty value is refused
// (TestAnEmptyResourceValueOrPriceIsRefused).
func TestChainIntegerBoundsAreTheChainDecodersBounds(t *testing.T) {
	two256 := new(big.Int).Lsh(big.NewInt(1), 256)
	decLimit := new(big.Int).Mul(two256, new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil))
	below := func(limit *big.Int) string { return new(big.Int).Sub(limit, big.NewInt(1)).String() }
	for _, test := range []struct {
		kind protoKind
		text string
		ok   bool
	}{
		{protoChainInt, "", false}, {protoChainInt, "0", true}, {protoChainInt, "100", true},
		{protoChainInt, below(two256), true}, {protoChainInt, two256.String(), false},
		{protoLegacyDec, "", false}, {protoLegacyDec, "0", true}, {protoLegacyDec, "1000000000000000000", true},
		{protoLegacyDec, below(decLimit), true}, {protoLegacyDec, decLimit.String(), false},
		{protoChainInt, "00", false}, {protoLegacyDec, " 1", false}, {protoChainInt, "1_000", false},
	} {
		if err := checkChainInteger(test.text, test.kind); (err == nil) != test.ok {
			t.Errorf("checkChainInteger(%q, kind %d) = %v, want accepted=%v", test.text, test.kind, err, test.ok)
		}
	}
}

// AN EMPTY VALUE IS REFUSED (the #806 review, C1). The chain decodes an empty math.Int or LegacyDec to
// nil, not to zero, and Akash's validation calls methods on it (DecCoin.Validate, Price.Amount.GT,
// Units.Val.Uint64), which can panic. No canonical encoder writes one: a zero is written "0". These
// rows parsed before the fix. A zero price is the control; ten CPU units, the chain's minimum, is the
// CPU control. ZERO CPU UNITS WAS A CONTROL HERE AND WAS WRONG (the #806 review, T7): the chain refuses
// fewer than 10 (validation_config.go:95, resourceunit.go:101-104), so it is a refusal row now.
func TestAnEmptyResourceValueOrPriceIsRefused(t *testing.T) {
	cpuUnitsVal := []uint64{2, 3, 1, 2, 1, 1} // groups.resources.resource.cpu.units.val
	priceAmount := []uint64{2, 3, 3, 2}       // groups.resources.price.amount
	for name, test := range map[string]struct {
		path  []uint64
		value string
		want  string
		ok    bool
	}{
		"empty CPU units": {cpuUnitsVal, "", "ResourceValue.val", false},
		"empty price":     {priceAmount, "", "DecCoin.amount", false},
		"zero CPU units":  {cpuUnitsVal, "0", "CPU units", false},
		"ten CPU units":   {cpuUnitsVal, "10", "", true},
		"zero price":      {priceAmount, "0", "", true},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseCosmosSignDoc(mutatedFixture(t, "msgcreatedeployment", test.path, []byte(test.value)))
			if test.ok && err != nil {
				t.Fatalf("%q, which the chain decodes, was refused: %v", test.value, err)
			}
			if !test.ok && (!errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), test.want)) {
				t.Fatalf("DEFECT: %q at %s was not refused as malformed (err=%v): the chain refuses it at CheckTx", test.value, test.want, err)
			}
		})
	}
}

// AN OVERSIZED NUMBER IS REFUSED BY ITS LENGTH, AND THE REFUSAL DOES NOT CARRY IT (the #806 review,
// T6). A math.Int below 2^256 has at most 78 digits and a LegacyDec's integer below 2^256 * 10^18 at
// most 96, so a longer canonical decimal is beyond the chain's range without being parsed, and the
// error names its length, not its digits: a 200,000-digit price must not become a 200 KB error in the
// audit log. The 78- and 96-digit values just below the limits are the controls
// (TestChainIntegerBoundsAreTheChainDecodersBounds).
func TestOversizedChainIntegersAreRefusedByTheirLength(t *testing.T) {
	for _, test := range []struct {
		kind protoKind
		text string
		want string
	}{
		{protoChainInt, strings.Repeat("9", 79), "79 digits"},
		{protoLegacyDec, strings.Repeat("9", 97), "97 digits"},
	} {
		err := checkChainInteger(test.text, test.kind)
		if err == nil || !strings.Contains(err.Error(), test.want) || strings.Contains(err.Error(), test.text) {
			t.Errorf("DEFECT: a %s refusal = %v; want one naming %q and not the digits", test.want, err, test.want)
		}
	}
	huge := strings.Repeat("9", 200_000)
	_, err := ParseCosmosSignDoc(mutatedFixture(t, "msgcreatedeployment", []uint64{2, 3, 3, 2}, []byte(huge)))
	if err == nil || !errors.Is(err, ErrCosmosSignDoc) || len(err.Error()) >= 256 {
		length := 0
		if err != nil {
			length = len(err.Error())
		}
		t.Fatalf("DEFECT: a 200,000-digit price was not refused with a short error (%d bytes)", length)
	}
}
