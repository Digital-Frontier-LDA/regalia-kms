package policy

// COIN DENOMINATIONS THE CHAIN REFUSES ARE REFUSED (the #806 review, C2). Every decoded Coin's denom
// is held to the SDK's ValidateDenom rule, [a-zA-Z][a-zA-Z0-9/:._-]{2,127}, which makes it ASCII too.
// A denom policy never reads (a zero deprecated spend_limit, dropped at parse) was otherwise signed,
// and the chain refuses the grant at DeliverTx (DepositAuthorization.ValidateBasic), after the fee and
// sequence are spent. The refused rows were accepted before the fix; the accepted rows are controls.

import (
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestCoinDenomsFollowTheChainsDenominationRule(t *testing.T) {
	for _, test := range []struct {
		denom string
		ok    bool
	}{
		{"uakt", true},
		{"ibc/27394FB092D2ECCD56123C74F36E4C1F926001CEADA9CA97EA622B25F41E5EB2", true},
		{"a:b.c_d-e", true},
		{"d" + strings.Repeat("d", 127), true},
		{"d" + strings.Repeat("d", 128), false},
		{"ua", false},
		{"1akt", false},
		{"u akt", false},
		{"uakt!", false},
		{"\xffakt", false},
		{"uakt\xc3", false},
		{"uakté", false},
	} {
		_, _, err := decodeCoin(coinBytes(test.denom, "1"))
		if test.ok && err != nil {
			t.Errorf("the valid denom %q was refused: %v", test.denom, err)
		}
		if !test.ok && (!errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), "Coin.denom")) {
			t.Errorf("DEFECT: the denom %q, which the chain refuses, was accepted or refused for another reason: %v", test.denom, err)
		}
	}
}

// depositGrant is a MsgGrant of a DepositAuthorization with the given deprecated spend_limit and one
// spend_limits coin, in the deployment scope.
func depositGrant(spendLimit, spendLimits []byte) []byte {
	authorization := append(append(encodeLengthDelimited(1, spendLimit), encodeLengthDelimited(2, []byte{1})...), encodeLengthDelimited(3, spendLimits)...)
	anyBytes := append(encodeString(1, typeDepositAuthorization), encodeLengthDelimited(2, authorization)...)
	out := append(encodeString(1, fixtureFunding), encodeString(2, fixtureUser)...)
	return append(out, encodeLengthDelimited(3, encodeLengthDelimited(1, anyBytes))...)
}

// The case the review found: a zero deprecated spend_limit is dropped before policy, so its denom was
// never read by anything.
func TestADroppedZeroSpendLimitWithABadDenomIsRefused(t *testing.T) {
	for _, denom := range []string{"\xff\xfeakt", "!!"} {
		_, err := decodeCosmosMessage(typeMsgGrant, depositGrant(coinBytes(denom, "0"), coinBytes("uact", "5")), false)
		if !errors.Is(err, ErrCosmosSignDoc) || !strings.Contains(err.Error(), "Coin.denom") {
			t.Errorf("DEFECT: a zero spend_limit in %q was signed unread: %v", denom, err)
		}
	}
	got, err := decodeCosmosMessage(typeMsgGrant, depositGrant(coinBytes("uakt", "0"), coinBytes("uact", "5")), false)
	if err != nil || !reflect.DeepEqual(got.Amounts, []Coin{{Denom: "uact", Amount: 5}}) {
		t.Fatalf("the control, a zero uakt spend_limit beside 5uact, = %+v, %v; want 5uact alone", got.Amounts, err)
	}
}
