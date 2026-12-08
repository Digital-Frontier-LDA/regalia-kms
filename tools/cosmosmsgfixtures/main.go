// Command cosmosmsgfixtures writes, or checks, the SignDoc fixtures in
// internal/policy/testdata/cosmos-msgs with the UPSTREAM generated protobuf bindings: the Cosmos SDK
// (the Akash fork the chain runs) and pkg.akt.dev/go, at the versions pinned in this module's go.mod.
//
// It is a separate module so that the KMS module does not depend on either. The fixtures must not
// come from an encoder written in this repository: the parser's correctness claim is that it reads
// what the chain's own encoder writes (regalia-kms-bze.1; COSMOS-SUPPORT.md, expansion rule 1).
//
//	GOFLAGS=-mod=mod go run . -write ../../internal/policy/testdata/cosmos-msgs   # regenerate
//	GOFLAGS=-mod=mod go run . -check ../../internal/policy/testdata/cosmos-msgs   # CI: the committed bytes are these
//
// GOFLAGS=-mod=mod because no go.sum is committed: the module checksums come from the Go checksum
// database, as in CI.
package main

import (
	"bytes"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	sdkmath "cosmossdk.io/math"
	"cosmossdk.io/x/feegrant"
	codectypes "github.com/cosmos/cosmos-sdk/codec/types"
	sdk "github.com/cosmos/cosmos-sdk/types"
	txtypes "github.com/cosmos/cosmos-sdk/types/tx"
	"github.com/cosmos/cosmos-sdk/types/tx/signing"
	"github.com/cosmos/cosmos-sdk/x/authz"
	"github.com/cosmos/gogoproto/proto"
	bmev1 "pkg.akt.dev/go/node/bme/v1"
	certv1 "pkg.akt.dev/go/node/cert/v1"
	dv1 "pkg.akt.dev/go/node/deployment/v1"
	dvbeta "pkg.akt.dev/go/node/deployment/v1beta4"
	eid "pkg.akt.dev/go/node/escrow/id/v1"
	escrowv1 "pkg.akt.dev/go/node/escrow/v1"
	mv1 "pkg.akt.dev/go/node/market/v1"
	mvbeta "pkg.akt.dev/go/node/market/v1beta5"
	attrv1 "pkg.akt.dev/go/node/types/attributes/v1"
	depositv1 "pkg.akt.dev/go/node/types/deposit/v1"
	rtypes "pkg.akt.dev/go/node/types/resources/v1beta4"
)

// Placeholder addresses: not valid bech32. No parser path checks an address, except a certificate's
// owner, which the chain parses in its ValidateBasic (msgs.go:35-38): the certificate fixture below
// is therefore a document the parser refuses, committed as a placeholder and not as a message the KMS
// signs.
var (
	funding  = "akash1" + strings.Repeat("q", 38)
	user     = "akash1" + strings.Repeat("v", 38)
	provider = "akash1" + strings.Repeat("p", 38)
	expires  = time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	dseq     = uint64(1234)
	hash     = bytes.Repeat([]byte{0xab}, 32)
)

func coin(denom string, amount int64) sdk.Coin {
	return sdk.Coin{Denom: denom, Amount: sdkmath.NewInt(amount)}
}

func value(amount int64) rtypes.ResourceValue {
	return rtypes.ResourceValue{Val: sdkmath.NewInt(amount)}
}

func packed(message proto.Message) *codectypes.Any {
	wrapped, err := codectypes.NewAnyWithValue(message)
	if err != nil {
		panic(err)
	}
	return wrapped
}

func accountDeposit(signer, owner string) *escrowv1.MsgAccountDeposit {
	return &escrowv1.MsgAccountDeposit{
		Signer:  signer,
		ID:      eid.Account{Scope: eid.ScopeDeployment, XID: fmt.Sprintf("%s/%d", owner, dseq)},
		Deposit: depositv1.Deposit{Amount: coin("uact", 5000000), Sources: depositv1.Sources{depositv1.SourceGrant}},
	}
}

// fixtures is one message per console funding-wallet type, as the console builds it
// (Akash-Console apps/api rpc-message.service.ts).
func fixtures() map[string]proto.Message {
	return map[string]proto.Message{
		"msggrant-depositauthorization": &authz.MsgGrant{Granter: funding, Grantee: user, Grant: authz.Grant{
			Authorization: packed(&escrowv1.DepositAuthorization{
				SpendLimit:  coin("uakt", 0),
				Scopes:      escrowv1.DepositAuthorizationScopes{escrowv1.DepositScopeDeployment},
				SpendLimits: sdk.Coins{coin("uact", 5000000)},
			}),
			Expiration: &expires,
		}},
		"msggrantallowance-basicallowance": &feegrant.MsgGrantAllowance{Granter: funding, Grantee: user,
			Allowance: packed(&feegrant.BasicAllowance{SpendLimit: sdk.Coins{coin("uakt", 1000000)}, Expiration: &expires})},
		"msgmintact":        &bmev1.MsgMintACT{Owner: funding, To: funding, CoinsToBurn: coin("uakt", 1000000)},
		"msgaccountdeposit": accountDeposit(funding, funding),
		"msgcreatedeployment": &dvbeta.MsgCreateDeployment{
			ID: dv1.DeploymentID{Owner: funding, DSeq: dseq},
			Groups: dvbeta.GroupSpecs{{
				Name:         "web",
				Requirements: attrv1.PlacementRequirements{},
				Resources: dvbeta.ResourceUnits{{
					Resources: rtypes.Resources{
						ID:        1,
						CPU:       &rtypes.CPU{Units: value(100)},
						Memory:    &rtypes.Memory{Quantity: value(134217728)},
						Storage:   rtypes.Volumes{{Name: "default", Quantity: value(536870912)}},
						GPU:       &rtypes.GPU{Units: value(0)},
						Endpoints: rtypes.Endpoints{{}},
					},
					Count: 1,
					Price: sdk.DecCoin{Denom: "uact", Amount: sdkmath.LegacyNewDec(1)},
				}},
			}},
			Hash:    hash,
			Deposit: depositv1.Deposit{Amount: coin("uact", 5000000), Sources: depositv1.Sources{depositv1.SourceGrant}},
		},
		"msgexec-msgaccountdeposit": &authz.MsgExec{Grantee: funding, Msgs: []*codectypes.Any{packed(accountDeposit(user, user))}},
		"msgrevoke":                 &authz.MsgRevoke{Granter: funding, Grantee: user, MsgTypeUrl: "/akash.escrow.v1.MsgAccountDeposit"},
		"msgrevokeallowance":        &feegrant.MsgRevokeAllowance{Granter: funding, Grantee: user},
		"msgclosedeployment":        &dvbeta.MsgCloseDeployment{ID: dv1.DeploymentID{Owner: funding, DSeq: dseq}},
		"msgupdatedeployment":       &dvbeta.MsgUpdateDeployment{ID: dv1.DeploymentID{Owner: funding, DSeq: dseq}, Hash: hash},
		"msgcreatelease": &mvbeta.MsgCreateLease{BidID: mv1.BidID{
			Owner: funding, DSeq: dseq, GSeq: 1, OSeq: 1, Provider: provider}},
		"msgcreatecertificate": &certv1.MsgCreateCertificate{Owner: funding,
			Cert:   []byte("-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n"),
			Pubkey: []byte("-----BEGIN EC PUBLIC KEY-----\nZml4dHVyZQ==\n-----END EC PUBLIC KEY-----\n")},
	}
}

// signDoc wraps one message in the SignDoc every fixture shares: akashnet-2, account 42, sequence 7,
// SIGN_MODE_DIRECT, no signer public key, a 5000uakt fee and a 200000 gas limit.
func signDoc(message proto.Message) []byte {
	body, err := (&txtypes.TxBody{Messages: []*codectypes.Any{packed(message)}}).Marshal()
	if err != nil {
		panic(err)
	}
	auth, err := (&txtypes.AuthInfo{
		SignerInfos: []*txtypes.SignerInfo{{
			ModeInfo: &txtypes.ModeInfo{Sum: &txtypes.ModeInfo_Single_{Single: &txtypes.ModeInfo_Single{Mode: signing.SignMode_SIGN_MODE_DIRECT}}},
			Sequence: 7,
		}},
		Fee: &txtypes.Fee{Amount: sdk.Coins{coin("uakt", 5000)}, GasLimit: 200000},
	}).Marshal()
	if err != nil {
		panic(err)
	}
	encoded, err := (&txtypes.SignDoc{BodyBytes: body, AuthInfoBytes: auth, ChainId: "akashnet-2", AccountNumber: 42}).Marshal()
	if err != nil {
		panic(err)
	}
	return encoded
}

func main() {
	write := flag.String("write", "", "directory to write the fixtures into")
	check := flag.String("check", "", "directory whose fixtures must equal the generated bytes")
	flag.Parse()
	if (*write == "") == (*check == "") {
		fmt.Fprintln(os.Stderr, "usage: cosmosmsgfixtures (-write DIR | -check DIR)")
		os.Exit(2)
	}
	generated := fixtures()
	names := make([]string, 0, len(generated))
	for name := range generated {
		names = append(names, name)
	}
	sort.Strings(names)
	failed := false
	for _, name := range names {
		encoded := hex.EncodeToString(signDoc(generated[name])) + "\n"
		if *write != "" {
			if err := os.WriteFile(filepath.Join(*write, name+".hex"), []byte(encoded), 0o644); err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(1)
			}
			continue
		}
		committed, err := os.ReadFile(filepath.Join(*check, name+".hex"))
		if err != nil || string(committed) != encoded {
			failed = true
			fmt.Printf("MISMATCH %s (read error: %v)\n  committed: %s  generated: %s", name, err, committed, encoded)
			continue
		}
		fmt.Printf("ok %s\n", name)
	}
	if failed {
		os.Exit(1)
	}
}
