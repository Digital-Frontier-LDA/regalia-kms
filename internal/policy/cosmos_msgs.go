package policy

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// THE CONSOLE FUNDING-WALLET MESSAGE SET (regalia-kms-bze.1, G-C1).
//
// Every type below is decoded in full before policy: each field is named by the upstream schema
// (cosmos-sdk v0.53 and pkg.akt.dev/go v0.4.8, the versions the generated fixtures in
// testdata/cosmos-msgs are built from), an unknown field or a wrong wire type is refused, and a
// non-repeated field given twice is refused rather than resolved last-wins -- the same rule the
// SignDoc envelope follows, for the same reason: the chain, an approver's display and this daemon
// must not be able to read one set of bytes two ways. Nested google.protobuf.Any values (a grant's
// authorization, a fee allowance, MsgExec's messages) are opened and decoded by type, never passed
// through: a policy cannot constrain a message it cannot inspect.
const (
	typeMsgSend              = "/cosmos.bank.v1beta1.MsgSend"
	typeMsgDelegate          = "/cosmos.staking.v1beta1.MsgDelegate"
	typeMsgGrant             = "/cosmos.authz.v1beta1.MsgGrant"
	typeMsgExec              = "/cosmos.authz.v1beta1.MsgExec"
	typeMsgRevoke            = "/cosmos.authz.v1beta1.MsgRevoke"
	typeMsgGrantAllowance    = "/cosmos.feegrant.v1beta1.MsgGrantAllowance"
	typeMsgRevokeAllowance   = "/cosmos.feegrant.v1beta1.MsgRevokeAllowance"
	typeBasicAllowance       = "/cosmos.feegrant.v1beta1.BasicAllowance"
	typeDepositAuthorization = "/akash.escrow.v1.DepositAuthorization"
	typeMsgAccountDeposit    = "/akash.escrow.v1.MsgAccountDeposit"
	typeMsgMintACT           = "/akash.bme.v1.MsgMintACT"
	typeMsgCreateDeployment  = "/akash.deployment.v1beta4.MsgCreateDeployment"
	typeMsgUpdateDeployment  = "/akash.deployment.v1beta4.MsgUpdateDeployment"
	typeMsgCloseDeployment   = "/akash.deployment.v1beta4.MsgCloseDeployment"
	typeMsgCreateLease       = "/akash.market.v1beta5.MsgCreateLease"
	typeMsgCreateCertificate = "/akash.cert.v1.MsgCreateCertificate"
)

// decodeCosmosMessage decodes one TxBody message (or one message MsgExec carries) by its type URL.
// insideExec is true for a message MsgExec carries: a MsgExec there is refused, so policy sees every
// message at depth 0 or 1 and nothing deeper.
func decodeCosmosMessage(typeURL string, inner []byte, insideExec bool) (CosmosMessage, error) {
	switch typeURL {
	case typeMsgSend:
		source, destination, amounts, err := decodeMsgSend(inner)
		if err != nil {
			return CosmosMessage{}, err
		}
		return CosmosMessage{Type: typeURL, Source: source, Destination: destination, Amounts: amounts}, nil
	case typeMsgDelegate:
		source, destination, amounts, err := decodeMsgDelegate(inner)
		if err != nil {
			return CosmosMessage{}, err
		}
		return CosmosMessage{Type: typeURL, Source: source, Destination: destination, Amounts: amounts}, nil
	case typeMsgGrant:
		return decodeMsgGrant(inner)
	case typeMsgGrantAllowance:
		return decodeMsgGrantAllowance(inner)
	case typeMsgRevoke:
		return decodeMsgRevoke(inner)
	case typeMsgRevokeAllowance:
		return decodeMsgRevokeAllowance(inner)
	case typeMsgExec:
		if insideExec {
			return CosmosMessage{}, fmt.Errorf("%w: MsgExec inside MsgExec is refused (one level of authz execution only)", ErrCosmosSignDoc)
		}
		return decodeMsgExec(inner)
	case typeMsgMintACT:
		return decodeMsgMintACT(inner)
	case typeMsgAccountDeposit:
		return decodeMsgAccountDeposit(inner)
	case typeMsgCreateDeployment:
		return decodeMsgCreateDeployment(inner)
	case typeMsgUpdateDeployment:
		return decodeDeploymentLifecycle(typeURL, msgUpdateDeploymentSchema, inner)
	case typeMsgCloseDeployment:
		return decodeDeploymentLifecycle(typeURL, msgCloseDeploymentSchema, inner)
	case typeMsgCreateLease:
		return decodeMsgCreateLease(inner)
	case typeMsgCreateCertificate:
		return decodeMsgCreateCertificate(inner)
	default:
		return CosmosMessage{}, fmt.Errorf("%w: unsupported message type %q", ErrCosmosSignDoc, typeURL)
	}
}

func decodeMsgGrant(inner []byte) (CosmosMessage, error) {
	message, err := decodeStrict(msgGrantSchema, inner)
	if err != nil {
		return CosmosMessage{}, err
	}
	granter, grantee, grant := message.text(1), message.text(2), message.nested(3)
	if granter == "" || grantee == "" || grant == nil || grant.nested(1) == nil {
		return CosmosMessage{}, fmt.Errorf("%w: MsgGrant missing granter, grantee or grant.authorization", ErrCosmosSignDoc)
	}
	authorization, value, err := openAny(grant.nested(1), "MsgGrant.grant.authorization")
	if err != nil {
		return CosmosMessage{}, err
	}
	// ONLY AN AUTHORIZATION THIS PARSER CAN MEASURE IS ACCEPTED. Any other type (a bank
	// SendAuthorization, a GenericAuthorization) is a grant of authority whose extent the policy
	// cannot see, so it is refused here rather than counted as a grant of nothing.
	if authorization != typeDepositAuthorization {
		return CosmosMessage{}, fmt.Errorf("%w: MsgGrant authorization type %q is not one this parser can inspect", ErrCosmosSignDoc, authorization)
	}
	deposit, err := decodeStrict(depositAuthorizationSchema, value)
	if err != nil {
		return CosmosMessage{}, err
	}
	scopes, err := enumNames(deposit, 2, "DepositAuthorization.scopes", depositAuthorizationScopes)
	if err != nil {
		return CosmosMessage{}, err
	}
	// THE GRANTED AMOUNT IS spend_limits. spend_limit is deprecated: a current encoder writes it as
	// zero, and the chain refuses a positive one (akash escrow v1 DepositAuthorization.ValidateBasic,
	// "spend limit is deprecated and must be zero") at DeliverTx, after the fee and sequence are
	// spent, so a positive one is refused here (the #806 review). A zero one grants nothing and is
	// dropped; its denom was still checked by decodeCoin.
	amounts := coinsOf(deposit, 3)
	if limits := deposit.values[1]; len(limits) == 1 && limits[0].coin.Amount > 0 {
		return CosmosMessage{}, fmt.Errorf("%w: DepositAuthorization.spend_limit is deprecated and must be zero, as the chain requires", ErrCosmosSignDoc)
	}
	if err := distinctDenominations(amounts, "DepositAuthorization spend limits"); err != nil {
		return CosmosMessage{}, err
	}
	return CosmosMessage{Type: typeMsgGrant, Source: granter, Destination: grantee, Amounts: amounts,
		Authorization: authorization, Scopes: scopes}, nil
}

func decodeMsgGrantAllowance(inner []byte) (CosmosMessage, error) {
	message, err := decodeStrict(msgGrantAllowanceSchema, inner)
	if err != nil {
		return CosmosMessage{}, err
	}
	granter, grantee, allowanceAny := message.text(1), message.text(2), message.nested(3)
	if granter == "" || grantee == "" || allowanceAny == nil {
		return CosmosMessage{}, fmt.Errorf("%w: MsgGrantAllowance missing granter, grantee or allowance", ErrCosmosSignDoc)
	}
	allowance, value, err := openAny(allowanceAny, "MsgGrantAllowance.allowance")
	if err != nil {
		return CosmosMessage{}, err
	}
	if allowance != typeBasicAllowance {
		return CosmosMessage{}, fmt.Errorf("%w: MsgGrantAllowance allowance type %q is not one this parser can inspect", ErrCosmosSignDoc, allowance)
	}
	basic, err := decodeStrict(basicAllowanceSchema, value)
	if err != nil {
		return CosmosMessage{}, err
	}
	// AN EMPTY spend_limit IS AN UNLIMITED FEE ALLOWANCE (feegrant), not an allowance of nothing. It
	// parses -- it is a well-formed message -- and reaches policy with no amounts, where a type that
	// moves value and names no amount is refused (cosmos-message).
	amounts := coinsOf(basic, 1)
	if err := distinctDenominations(amounts, "BasicAllowance.spend_limit"); err != nil {
		return CosmosMessage{}, err
	}
	return CosmosMessage{Type: typeMsgGrantAllowance, Source: granter, Destination: grantee, Amounts: amounts,
		Authorization: allowance}, nil
}

func decodeMsgRevoke(inner []byte) (CosmosMessage, error) {
	message, err := decodeStrict(msgRevokeSchema, inner)
	if err != nil {
		return CosmosMessage{}, err
	}
	granter, grantee, revoked := message.text(1), message.text(2), message.text(3)
	if granter == "" || grantee == "" || revoked == "" {
		return CosmosMessage{}, fmt.Errorf("%w: MsgRevoke missing granter, grantee or msg_type_url", ErrCosmosSignDoc)
	}
	return CosmosMessage{Type: typeMsgRevoke, Source: granter, Destination: grantee, Authorization: revoked}, nil
}

func decodeMsgRevokeAllowance(inner []byte) (CosmosMessage, error) {
	message, err := decodeStrict(msgRevokeAllowanceSchema, inner)
	if err != nil {
		return CosmosMessage{}, err
	}
	granter, grantee := message.text(1), message.text(2)
	if granter == "" || grantee == "" {
		return CosmosMessage{}, fmt.Errorf("%w: MsgRevokeAllowance missing granter or grantee", ErrCosmosSignDoc)
	}
	return CosmosMessage{Type: typeMsgRevokeAllowance, Source: granter, Destination: grantee}, nil
}

// decodeMsgExec decodes MsgExec and every message it carries. The grantee is the signer (Source);
// each inner message keeps its own Source, the granter whose authority it exercises.
func decodeMsgExec(inner []byte) (CosmosMessage, error) {
	message, err := decodeStrict(msgExecSchema, inner)
	if err != nil {
		return CosmosMessage{}, err
	}
	grantee, carried := message.text(1), message.values[2]
	if grantee == "" || len(carried) == 0 {
		return CosmosMessage{}, fmt.Errorf("%w: MsgExec missing grantee or messages", ErrCosmosSignDoc)
	}
	executed := make([]CosmosMessage, 0, len(carried))
	for _, value := range carried {
		typeURL, payload, err := openAny(value.message, "MsgExec.msgs")
		if err != nil {
			return CosmosMessage{}, err
		}
		decoded, err := decodeCosmosMessage(typeURL, payload, true)
		if err != nil {
			return CosmosMessage{}, err
		}
		executed = append(executed, decoded)
	}
	return CosmosMessage{Type: typeMsgExec, Source: grantee, Inner: executed}, nil
}

func decodeMsgMintACT(inner []byte) (CosmosMessage, error) {
	message, err := decodeStrict(msgMintACTSchema, inner)
	if err != nil {
		return CosmosMessage{}, err
	}
	owner, to, burned := message.text(1), message.text(2), message.values[3]
	if owner == "" || to == "" || len(burned) != 1 {
		return CosmosMessage{}, fmt.Errorf("%w: MsgMintACT missing owner, to or coins_to_burn", ErrCosmosSignDoc)
	}
	// bme/v1/msgs.go:135-146. The denom was checked by decodeCoin (Coin.Validate, :139).
	if owner != to {
		return CosmosMessage{}, fmt.Errorf("%w: MsgMintACT to is not the owner, which the chain requires", ErrCosmosSignDoc)
	}
	if burned[0].coin.Amount == 0 {
		return CosmosMessage{}, fmt.Errorf("%w: MsgMintACT burns zero, which the chain refuses", ErrCosmosSignDoc)
	}
	return CosmosMessage{Type: typeMsgMintACT, Source: owner, Destination: to, Amounts: []Coin{burned[0].coin}}, nil
}

func decodeMsgAccountDeposit(inner []byte) (CosmosMessage, error) {
	message, err := decodeStrict(msgAccountDepositSchema, inner)
	if err != nil {
		return CosmosMessage{}, err
	}
	signer, account := message.text(1), message.nested(2)
	if signer == "" || account == nil || !account.has(1) {
		return CosmosMessage{}, fmt.Errorf("%w: MsgAccountDeposit missing signer or id.scope", ErrCosmosSignDoc)
	}
	// THE DESTINATION IS THE ESCROW ACCOUNT'S OWNER, the first segment of id.xid ("owner/dseq" for a
	// deployment). An xid with no owner segment names no account a policy could list.
	//
	// THE xid IS READ AS THE CHAIN READS IT (escrow/id/v1/id.go:128-163 and validateBidScope,
	// :184-202): split on "/", two segments for scope deployment and five for bid, the dseq a
	// strconv.ParseUint(10, 64) and, for a bid, the gseq and oseq a ParseUint(10, 32). The owner and
	// the provider must be non-empty; their bech32 is not checked here (COSMOS-SUPPORT.md, residuals).
	//
	// FOR SCOPE bid THIS IS THE DEPLOYMENT OWNER, NOT THE PROVIDER whose bid escrow receives the
	// deposit: a bid xid also begins with the deployment owner, and the provider is a later segment
	// this parser does not judge. A policy whose rule lists the bid scope is therefore judging who owns
	// the deployment, not who is paid; the console policy lists only deployment. (#806 review, N1.)
	scope := escrowScopes[account.number(1)]
	owner, err := escrowXIDOwner(account.text(2), scope)
	if err != nil {
		return CosmosMessage{}, err
	}
	amount, sources, err := decodeDeposit(message.nested(3), "MsgAccountDeposit.deposit")
	if err != nil {
		return CosmosMessage{}, err
	}
	if amount.Amount == 0 { // escrow/v1/msgs.go:68-70
		return CosmosMessage{}, fmt.Errorf("%w: MsgAccountDeposit deposit amount is zero, which the chain refuses", ErrCosmosSignDoc)
	}
	return CosmosMessage{Type: typeMsgAccountDeposit, Source: signer, Destination: owner, Amounts: []Coin{amount},
		Scopes: []string{scope}, DepositSources: sources}, nil
}

func decodeMsgCreateDeployment(inner []byte) (CosmosMessage, error) {
	message, err := decodeStrict(msgCreateDeploymentSchema, inner)
	if err != nil {
		return CosmosMessage{}, err
	}
	owner, err := deploymentOwner(message, "MsgCreateDeployment")
	if err != nil {
		return CosmosMessage{}, err
	}
	if !message.has(2) { // msgs.go:80-82
		return CosmosMessage{}, fmt.Errorf("%w: MsgCreateDeployment has no groups", ErrCosmosSignDoc)
	}
	if err := checkDeploymentHash(message, "MsgCreateDeployment"); err != nil {
		return CosmosMessage{}, err
	}
	amount, sources, err := decodeDeposit(message.nested(4), "MsgCreateDeployment.deposit")
	if err != nil {
		return CosmosMessage{}, err
	}
	// msgs.go:92-96. checkDuration has made seconds and nanos one sign, so either being negative is a
	// negative time.Duration.
	if window := message.nested(5); window != nil && window.nested(1) != nil {
		if window.nested(1).signed(1) < 0 || window.nested(1).signed(2) < 0 {
			return CosmosMessage{}, fmt.Errorf("%w: MsgCreateDeployment reclamation.min_window is negative, which the chain refuses", ErrCosmosSignDoc)
		}
	}
	// msgs.go:104-109: a non-zero deposit is in the denomination every group is priced in. Each
	// group's prices share one denomination (checkGroupSpec), so its first unit's is the group's.
	if amount.Amount != 0 {
		for _, group := range message.values[2] {
			price := group.message.values[3][0].message.nested(3).text(1)
			if price != amount.Denom {
				return CosmosMessage{}, fmt.Errorf("%w: MsgCreateDeployment group %s is priced in %s, not the deposit's %s, which the chain refuses",
					ErrCosmosSignDoc, quoted(group.message.text(1)), quoted(price), quoted(amount.Denom))
			}
		}
	}
	return CosmosMessage{Type: typeMsgCreateDeployment, Source: owner, Amounts: []Coin{amount}, DepositSources: sources}, nil
}

// decodeDeploymentLifecycle decodes MsgUpdateDeployment and MsgCloseDeployment: they act on the
// owner's own deployment, move nothing and have no counterparty.
func decodeDeploymentLifecycle(typeURL string, schema *protoSchema, inner []byte) (CosmosMessage, error) {
	message, err := decodeStrict(schema, inner)
	if err != nil {
		return CosmosMessage{}, err
	}
	owner, err := deploymentOwner(message, schema.name)
	if err != nil {
		return CosmosMessage{}, err
	}
	if typeURL == typeMsgUpdateDeployment { // msgs.go:132-138
		if err := checkDeploymentHash(message, schema.name); err != nil {
			return CosmosMessage{}, err
		}
	}
	return CosmosMessage{Type: typeURL, Source: owner}, nil
}

func decodeMsgCreateLease(inner []byte) (CosmosMessage, error) {
	message, err := decodeStrict(msgCreateLeaseSchema, inner)
	if err != nil {
		return CosmosMessage{}, err
	}
	bid := message.nested(1)
	if bid == nil || bid.text(1) == "" || bid.text(5) == "" {
		return CosmosMessage{}, fmt.Errorf("%w: MsgCreateLease missing bid_id.owner or bid_id.provider", ErrCosmosSignDoc)
	}
	// BidID.Validate (market/v1/bid.go:61-79, through order.go:37-45, deployment/v1/group.go:34-42
	// and deployment/v1/deployment.go:23-31), in its order. The bech32 checks are not mirrored
	// (COSMOS-SUPPORT.md, residuals).
	var refusal string
	switch {
	case bid.number(2) == 0:
		refusal = "bid_id.dseq is 0"
	case bid.number(3) == 0:
		refusal = "bid_id.gseq is 0"
	case bid.number(4) == 0:
		refusal = "bid_id.oseq is 0"
	case bid.text(1) == bid.text(5):
		refusal = "bid_id is a self-bid: the owner is the provider"
	case bid.number(6) != 0:
		refusal = "bid_id.bseq is not 0"
	}
	if refusal != "" {
		return CosmosMessage{}, fmt.Errorf("%w: MsgCreateLease %s, which the chain refuses", ErrCosmosSignDoc, refusal)
	}
	return CosmosMessage{Type: typeMsgCreateLease, Source: bid.text(1), Destination: bid.text(5)}, nil
}

// THE PINNED AKASH ValidateBasic, MIRRORED (the #806 triage S18, regalia-kms-wx5y). The chain runs
// MsgCreateCertificate.ValidateBasic in CheckTx (node/cert/v1/msgs.go:34-46, over
// ParseAndValidateCertificate, node/cert/v1/cert.go:13-62): a refusal there leaves the account
// sequence where it was while the KMS has already reserved it. So every rule the chain applies is
// applied here, in the chain's order, before policy. (pkg.akt.dev/go v0.4.8.)
func decodeMsgCreateCertificate(inner []byte) (CosmosMessage, error) {
	message, err := decodeStrict(msgCreateCertificateSchema, inner)
	if err != nil {
		return CosmosMessage{}, err
	}
	owner, cert, pubkey := message.text(1), message.text(2), message.text(3)
	if owner == "" || cert == "" || pubkey == "" {
		return CosmosMessage{}, fmt.Errorf("%w: MsgCreateCertificate missing owner, cert or pubkey", ErrCosmosSignDoc)
	}
	// msgs.go:35-38: the owner is a bech32 account address (also the reference for the CN below).
	// Its bytes are carried forward: the CN is compared with them, not with a second decoding of
	// the same string.
	ownerBytes, err := bech32AccountAddress(owner)
	if err != nil {
		return CosmosMessage{}, fmt.Errorf("%w: MsgCreateCertificate owner %s is not a bech32 address the chain accepts: %v",
			ErrCosmosSignDoc, quoted(owner), err)
	}
	// cert.go:14-31: the pubkey is exactly one EC PUBLIC KEY block parsing as an ECDSA key.
	ecKey, err := decodeCertPubkey(pubkey)
	if err != nil {
		return CosmosMessage{}, fmt.Errorf("%w: MsgCreateCertificate.pubkey %s", ErrCosmosSignDoc, err)
	}
	// cert.go:33-45: the cert is exactly one CERTIFICATE block parsing as an x509 certificate.
	parsedCert, err := decodeCertPEM(cert)
	if err != nil {
		return CosmosMessage{}, fmt.Errorf("%w: MsgCreateCertificate.cert %s", ErrCosmosSignDoc, err)
	}
	// cert.go:47-53: the certificate's signature, over its TBS bytes, verifies under the pubkey.
	hash := sha256.Sum256(parsedCert.RawTBSCertificate)
	if !ecdsa.VerifyASN1(ecKey, hash[:], parsedCert.Signature) {
		return CosmosMessage{}, fmt.Errorf("%w: MsgCreateCertificate certificate signature does not verify under its public key",
			ErrCosmosSignDoc)
	}
	// cert.go:55-62: the Subject CN is a bech32 account address equal to the owner.
	cnBytes, err := bech32AccountAddress(parsedCert.Subject.CommonName)
	if err != nil {
		return CosmosMessage{}, fmt.Errorf("%w: MsgCreateCertificate certificate CommonName %s is not a bech32 address the chain accepts: %v",
			ErrCosmosSignDoc, quoted(parsedCert.Subject.CommonName), err)
	}
	if !bytes.Equal(ownerBytes, cnBytes) {
		return CosmosMessage{}, fmt.Errorf("%w: MsgCreateCertificate certificate CommonName does not match the owner", ErrCosmosSignDoc)
	}
	return CosmosMessage{Type: typeMsgCreateCertificate, Source: owner}, nil
}

// decodeCertPubkey is cert.go:14-31: exactly one PEM block (no trailing bytes), of type EC PUBLIC
// KEY (types.go:13), whose bytes parse as an ECDSA public key.
func decodeCertPubkey(pubkey string) (*ecdsa.PublicKey, error) {
	block, rest := pem.Decode([]byte(pubkey))
	if block == nil || len(rest) > 0 {
		return nil, errors.New("is not exactly one PEM block")
	}
	if block.Type != "EC PUBLIC KEY" { // types.go:13, PemBlkTypeECPublicKey
		return nil, fmt.Errorf("is a %q PEM block, not EC PUBLIC KEY", quoted(block.Type))
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("does not parse as a public key: %v", err)
	}
	ecKey, ok := parsed.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("is not an ECDSA public key")
	}
	return ecKey, nil
}

// decodeCertPEM is cert.go:33-45: exactly one PEM block (no trailing bytes), of type CERTIFICATE
// (types.go:11), whose bytes parse as an x509 certificate.
func decodeCertPEM(cert string) (*x509.Certificate, error) {
	block, rest := pem.Decode([]byte(cert))
	if block == nil || len(rest) > 0 {
		return nil, errors.New("is not exactly one PEM block")
	}
	if block.Type != "CERTIFICATE" { // types.go:11, PemBlkTypeCertificate
		return nil, fmt.Errorf("is a %q PEM block, not CERTIFICATE", quoted(block.Type))
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("does not parse as an x509 certificate: %v", err)
	}
	return parsed, nil
}

// bech32AccountAddress is the chain's AccAddressFromBech32 (cosmos-sdk types/address.go:194-212,
// GetFromBech32 :687-702 over github.com/cosmos/btcutil/bech32, then VerifyAddressFormat
// :166-180): the string decodes as bech32, its HRP is the account prefix, and the decoded bytes are
// a non-empty address of at most 255 bytes. It returns the decoded bytes, which are what the chain
// compares (owner.Equals). This KMS is akash-specific, so the account prefix is "akash".
func bech32AccountAddress(s string) ([]byte, error) {
	hrp, addr, err := bech32Decode(s)
	if err != nil {
		return nil, err
	}
	if hrp != "akash" {
		return nil, fmt.Errorf("bech32 prefix %q is not the account prefix", quoted(hrp))
	}
	if len(addr) == 0 || len(addr) > 255 {
		return nil, fmt.Errorf("decodes to %d bytes, outside [1, 255]", len(addr))
	}
	return addr, nil
}

// bech32Decode mirrors the chain's bech32 decoder (btcutil bech32.Decode, limit 1023, then
// DecodeAndConvert's ConvertBits 5->8, pad false): a single case, each character in 33..126, a
// separator with a non-empty HRP and at least a 6-character data tail, data in the BIP-173 charset,
// a valid checksum. It returns the lowercased HRP and the decoded address bytes.
func bech32Decode(s string) (string, []byte, error) {
	if len(s) < 8 || len(s) > 1023 {
		return "", nil, errors.New("length outside [8, 1023]")
	}
	hasLower, hasUpper := false, false
	lower := make([]byte, len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 33 || c > 126 {
			return "", nil, errors.New("has a character outside 33..126")
		}
		switch {
		case c >= 'a' && c <= 'z':
			hasLower = true
			lower[i] = c
		case c >= 'A' && c <= 'Z':
			hasUpper = true
			lower[i] = c + ('a' - 'A')
		default:
			lower[i] = c
		}
	}
	if hasLower && hasUpper {
		return "", nil, errors.New("mixes upper and lower case")
	}
	s = string(lower)
	sep := strings.LastIndexByte(s, '1')
	if sep < 1 || sep+7 > len(s) {
		return "", nil, errors.New("has no separator with a HRP and a checksum")
	}
	hrp := s[:sep]
	data := make([]byte, 0, len(s)-sep-1)
	for i := sep + 1; i < len(s); i++ {
		index := strings.IndexByte(bech32Charset, s[i])
		if index < 0 {
			return "", nil, errors.New("has a data character outside the charset")
		}
		data = append(data, byte(index))
	}
	checksum := data[len(data)-6:]
	values := data[:len(data)-6]
	if bech32Polymod(hrp, append(append([]byte{}, values...), checksum...)) != 1 {
		return "", nil, errors.New("has an invalid checksum")
	}
	addr, err := bech32ConvertBits(values, 5, 8, false)
	if err != nil {
		return "", nil, err
	}
	return hrp, addr, nil
}

// bech32Charset is the BIP-173 alphabet, in the same order the chain's decoder uses.
const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// bech32Gen is the BIP-173 generator polynomial (the chain's decoder's own constants).
var bech32Gen = []uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}

// bech32Polymod is the BIP-173 polymod over the HRP and a data/checksum value list, the same
// arithmetic btcutil bech32.bech32Polymod runs.
func bech32Polymod(hrp string, values []byte) uint32 {
	chk := uint32(1)
	for i := 0; i < len(hrp); i++ {
		b := chk >> 25
		chk = ((chk & 0x1ffffff) << 5) ^ uint32(hrp[i]>>5)
		for j := 0; j < 5; j++ {
			if (b>>uint(j))&1 == 1 {
				chk ^= bech32Gen[j]
			}
		}
	}
	b := chk >> 25
	chk = (chk & 0x1ffffff) << 5
	for j := 0; j < 5; j++ {
		if (b>>uint(j))&1 == 1 {
			chk ^= bech32Gen[j]
		}
	}
	for i := 0; i < len(hrp); i++ {
		b := chk >> 25
		chk = ((chk & 0x1ffffff) << 5) ^ uint32(hrp[i]&31)
		for j := 0; j < 5; j++ {
			if (b>>uint(j))&1 == 1 {
				chk ^= bech32Gen[j]
			}
		}
	}
	for _, v := range values {
		b := chk >> 25
		chk = ((chk & 0x1ffffff) << 5) ^ uint32(v)
		for j := 0; j < 5; j++ {
			if (b>>uint(j))&1 == 1 {
				chk ^= bech32Gen[j]
			}
		}
	}
	return chk
}

// bech32ConvertBits is btcutil bech32.ConvertBits: regroup a value list of fromBits-bit groups into
// toBits-bit groups, padding the final group only when pad is set, and refusing a final group that
// carries non-zero bits past its length.
func bech32ConvertBits(data []byte, fromBits, toBits uint8, pad bool) ([]byte, error) {
	out := make([]byte, 0, len(data)*int(fromBits)/int(toBits)+1)
	nextByte := byte(0)
	filledBits := uint8(0)
	for _, b := range data {
		b = b << (8 - fromBits)
		remFromBits := fromBits
		for remFromBits > 0 {
			remToBits := toBits - filledBits
			toExtract := remFromBits
			if remToBits < toExtract {
				toExtract = remToBits
			}
			nextByte = (nextByte << toExtract) | (b >> (8 - toExtract))
			b = b << toExtract
			remFromBits -= toExtract
			filledBits += toExtract
			if filledBits == toBits {
				out = append(out, nextByte)
				filledBits = 0
				nextByte = 0
			}
		}
	}
	if pad && filledBits > 0 {
		nextByte = nextByte << (toBits - filledBits)
		out = append(out, nextByte)
		filledBits = 0
		nextByte = 0
	}
	if filledBits > 0 && (filledBits > 4 || nextByte != 0) {
		return nil, errors.New("has a non-zero trailing bit group")
	}
	return out, nil
}

func deploymentOwner(message *protoMessage, what string) (string, error) {
	id := message.nested(1)
	if id == nil || id.text(1) == "" {
		return "", fmt.Errorf("%w: %s missing id.owner", ErrCosmosSignDoc, what)
	}
	if id.number(2) == 0 { // DeploymentID.Validate, deployment/v1/deployment.go:28-29
		return "", fmt.Errorf("%w: %s id.dseq is 0, which the chain refuses", ErrCosmosSignDoc, what)
	}
	return id.text(1), nil
}

// checkDeploymentHash is msgs.go:84-90 (create) and :132-138 (update): a hash of exactly 32 bytes.
func checkDeploymentHash(message *protoMessage, what string) error {
	if length := len(message.text(3)); length != 32 {
		return fmt.Errorf("%w: %s hash is %d bytes; the chain requires 32", ErrCosmosSignDoc, what, length)
	}
	return nil
}

// escrowXIDOwner returns an escrow account xid's owner, refusing an xid the chain's
// Account.ValidateBasic refuses (escrow/id/v1/id.go:128-163, 184-202).
func escrowXIDOwner(xid, scope string) (string, error) {
	parts := strings.Split(xid, "/")
	valid := len(parts) > 0 && parts[0] != ""
	switch scope {
	case "deployment":
		valid = valid && len(parts) == 2
	case "bid":
		valid = valid && len(parts) == 5
	default:
		valid = false
	}
	if valid {
		_, err := strconv.ParseUint(parts[1], 10, 64)
		valid = err == nil
	}
	if valid && scope == "bid" {
		_, gseq := strconv.ParseUint(parts[2], 10, 32)
		_, oseq := strconv.ParseUint(parts[3], 10, 32)
		valid = gseq == nil && oseq == nil && parts[4] != ""
	}
	if !valid {
		return "", fmt.Errorf("%w: MsgAccountDeposit id.xid %s is not owner/dseq (deployment) or owner/dseq/gseq/oseq/provider (bid), as the chain requires",
			ErrCosmosSignDoc, quoted(xid))
	}
	return parts[0], nil
}

// quoted quotes text for an error, cut to 64 bytes: a refusal must not carry a crafted megabyte into
// the audit log (the #806 review, T6).
func quoted(text string) string {
	if len(text) <= 64 {
		return fmt.Sprintf("%q", text)
	}
	return fmt.Sprintf("%q... (%d bytes)", text[:64], len(text))
}

// decodeDeposit reads an akash.base.deposit.v1.Deposit: the amount is required, and the sources --
// where the funds come from (the signer's balance, or a deposit grant) -- must be named, each once.
func decodeDeposit(deposit *protoMessage, what string) (Coin, []string, error) {
	if deposit == nil || !deposit.has(1) {
		return Coin{}, nil, fmt.Errorf("%w: %s missing amount", ErrCosmosSignDoc, what)
	}
	sources, err := enumNames(deposit, 5, what+".sources", depositSources)
	if err != nil {
		return Coin{}, nil, err
	}
	return deposit.values[1][0].coin, sources, nil
}

// openAny returns an Any's type URL and value. Both must be present: an Any with no type names
// nothing a parser could select, and one with no value is a message the encoder did not write.
func openAny(value *protoMessage, what string) (string, []byte, error) {
	if value == nil || value.text(1) == "" || !value.has(2) {
		return "", nil, fmt.Errorf("%w: %s is an incomplete Any", ErrCosmosSignDoc, what)
	}
	return value.text(1), []byte(value.text(2)), nil
}

// enumNames returns a repeated enum field's names, refusing an empty list and a repeated value.
func enumNames(message *protoMessage, tag uint64, what string, names map[uint64]string) ([]string, error) {
	values := message.values[tag]
	if len(values) == 0 {
		return nil, fmt.Errorf("%w: %s is empty", ErrCosmosSignDoc, what)
	}
	seen := make(map[uint64]bool, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if seen[value.number] {
			return nil, fmt.Errorf("%w: %s names %s twice", ErrCosmosSignDoc, what, names[value.number])
		}
		seen[value.number] = true
		result = append(result, names[value.number])
	}
	return result, nil
}

func coinsOf(message *protoMessage, tag uint64) []Coin {
	var coins []Coin
	for _, value := range message.values[tag] {
		coins = append(coins, value.coin)
	}
	return coins
}

// distinctDenominations refuses a coin list naming one denomination twice: the chain refuses such a
// list as invalid coins, and a policy summing it would judge an amount the chain never grants.
func distinctDenominations(coins []Coin, what string) error {
	seen := make(map[string]bool, len(coins))
	for _, coin := range coins {
		if seen[coin.Denom] {
			return fmt.Errorf("%w: %s names %q twice", ErrCosmosSignDoc, what, coin.Denom)
		}
		seen[coin.Denom] = true
	}
	return nil
}

// ---- the strict schema decoder ----

// protoKind is how one field is read off the wire.
type protoKind uint8

const (
	protoString    protoKind = iota // wire 2, kept as text
	protoBytes                      // wire 2, kept as bytes (in protoValue.text)
	protoUint64                     // wire 0
	protoUint32                     // wire 0, at most 2^32-1
	protoInt64                      // wire 0, two's complement
	protoInt32                      // wire 0, an int32 sign-extended to 64 bits
	protoEnum                       // wire 0, one of the field's named values
	protoCoin                       // wire 2, a cosmos.base.v1beta1.Coin, read by decodeCoin
	protoNested                     // wire 2, a nested schema
	protoChainInt                   // wire 2, a cosmossdk.io/math.Int as text, checked by checkChainInteger
	protoLegacyDec                  // wire 2, a cosmossdk.io/math.LegacyDec as text (the value times 10^18), checked likewise
)

type protoField struct {
	name     string
	kind     protoKind
	repeated bool
	enum     map[uint64]string
	schema   *protoSchema
}

type protoSchema struct {
	name   string
	fields map[uint64]protoField
	// valid, when set, is the chain decoder's own check on the whole decoded message (a Timestamp's or
	// a Duration's range): what it refuses, the chain cannot decode.
	valid func(*protoMessage) error
}

type protoValue struct {
	text    string
	number  uint64
	coin    Coin
	message *protoMessage
}

type protoMessage struct {
	values map[uint64][]protoValue
}

// maxProtoDepth bounds message nesting. The deepest console message (MsgCreateDeployment ->
// GroupSpec -> ResourceUnit -> Resources -> CPU -> Attribute) is six levels; the bound refuses
// a crafted document long before recursion could matter.
const maxProtoDepth = 12

func decodeStrict(schema *protoSchema, input []byte) (*protoMessage, error) {
	return decodeStrictAt(schema, input, 0)
}

func decodeStrictAt(schema *protoSchema, input []byte, depth int) (*protoMessage, error) {
	if depth > maxProtoDepth {
		return nil, fmt.Errorf("%w: %s nests more than %d messages deep", ErrCosmosSignDoc, schema.name, maxProtoDepth)
	}
	message := &protoMessage{values: map[uint64][]protoValue{}}
	err := walkFields(input, func(tag, wire uint64, value []byte) error {
		field, known := schema.fields[tag]
		if !known {
			return fmt.Errorf("%w: %s.field %d not allowed", ErrCosmosSignDoc, schema.name, tag)
		}
		if !field.repeated && len(message.values[tag]) > 0 {
			return fmt.Errorf("%w: %s.%s appears twice", ErrCosmosSignDoc, schema.name, field.name)
		}
		decoded, err := field.decode(schema.name, wire, value, depth)
		if err != nil {
			return err
		}
		message.values[tag] = append(message.values[tag], decoded...)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if schema.valid != nil {
		if err := schema.valid(message); err != nil {
			return nil, fmt.Errorf("%w: %s %v", ErrCosmosSignDoc, schema.name, err)
		}
	}
	return message, nil
}

func (field protoField) decode(owner string, wire uint64, value []byte, depth int) ([]protoValue, error) {
	switch field.kind {
	case protoString, protoBytes, protoCoin, protoNested, protoChainInt, protoLegacyDec:
		if wire != 2 {
			return nil, fmt.Errorf("%w: %s.%s wire %d not allowed", ErrCosmosSignDoc, owner, field.name, wire)
		}
		switch field.kind {
		case protoCoin:
			denom, amount, err := decodeCoin(value)
			if err != nil {
				return nil, fmt.Errorf("%s.%s: %w", owner, field.name, err)
			}
			return []protoValue{{coin: Coin{Denom: denom, Amount: amount}}}, nil
		case protoNested:
			nested, err := decodeStrictAt(field.schema, value, depth+1)
			if err != nil {
				return nil, err
			}
			return []protoValue{{message: nested}}, nil
		case protoChainInt, protoLegacyDec:
			if err := checkChainInteger(string(value), field.kind); err != nil {
				return nil, fmt.Errorf("%w: %s.%s %v", ErrCosmosSignDoc, owner, field.name, err)
			}
			return []protoValue{{text: string(value)}}, nil
		case protoString:
			// The chain's tx decoder (cosmossdk.io/x/tx decode, anyutil.Unpack) reads each message with
			// google.golang.org/protobuf, which refuses a proto3 string that is not UTF-8.
			if !utf8.Valid(value) {
				return nil, fmt.Errorf("%w: %s.%s %s is not UTF-8", ErrCosmosSignDoc, owner, field.name, quoted(string(value)))
			}
			return []protoValue{{text: string(value)}}, nil
		default:
			return []protoValue{{text: string(value)}}, nil
		}
	}
	switch {
	case wire == 0:
		number, _, err := decodeVarint(value)
		if err != nil {
			return nil, fmt.Errorf("%w: %s.%s: %v", ErrCosmosSignDoc, owner, field.name, err)
		}
		checked, err := field.check(owner, number)
		if err != nil {
			return nil, err
		}
		return []protoValue{{number: checked}}, nil
	case wire == 2 && field.repeated:
		// PACKED AND UNPACKED ARE BOTH ACCEPTED for a repeated scalar, as every protobuf decoder must:
		// the chain's gogoproto encoder packs Deposit.sources, and the console's TypeScript encoder
		// writes one tagged varint per element. Both mean the same list.
		var values []protoValue
		for offset := 0; offset < len(value); {
			number, consumed, err := decodeVarint(value[offset:])
			if err != nil {
				return nil, fmt.Errorf("%w: %s.%s packed: %v", ErrCosmosSignDoc, owner, field.name, err)
			}
			offset += consumed
			checked, err := field.check(owner, number)
			if err != nil {
				return nil, err
			}
			values = append(values, protoValue{number: checked})
		}
		return values, nil
	default:
		return nil, fmt.Errorf("%w: %s.%s wire %d not allowed", ErrCosmosSignDoc, owner, field.name, wire)
	}
}

// THE CHAIN'S NUMBERS, DECODED AS THE CHAIN DECODES THEM (the #806 review, T1). A math.Int or
// math.LegacyDec field is text the chain reads with big.Int.UnmarshalText, which takes base 0: a sign,
// a 0x/0o/0b prefix, underscores and a leading 0 (octal) are all read, and anything else fails to
// decode, so the transaction fails at CheckTx after the KMS has spent its sequence. This accepts only
// the canonical unsigned decimal the chain's encoder writes, inside the chain's range: below 2^256 for
// an Int, and below 2^256 * 10^18 for a LegacyDec's integer. That is narrower than the chain (no sign,
// no prefix, no leading zero), so nothing accepted here reads two ways or fails to decode on the chain.
// A negative value is refused too: no console message carries a negative resource or price. An empty
// value is refused (the #806 review, C1): the chain decodes it to nil, not zero, and its validation
// calls methods on that nil (DecCoin.Validate, Price.Amount.GT, Units.Val.Uint64); no canonical
// encoder writes one, since a zero is written "0".
var (
	chainIntLimit  = new(big.Int).Lsh(big.NewInt(1), 256)
	legacyDecLimit = new(big.Int).Mul(chainIntLimit, new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil))
)

// A LONGER NUMBER IS REFUSED BY ITS LENGTH, BEFORE IT IS PARSED, AND NO REFUSAL QUOTES THE TEXT (the
// #806 review, T6): 2^256 has 78 digits and 2^256 * 10^18 has 96, so a longer canonical decimal is
// out of range, and a crafted 200,000-digit value costs one pass over its bytes and a short error.
const (
	chainIntDigits  = 78
	legacyDecDigits = 96
)

func checkChainInteger(text string, kind protoKind) error {
	if text == "" {
		return fmt.Errorf("is empty, which the chain decodes to nil, not zero")
	}
	for index := 0; index < len(text); index++ { // by byte, as decodeCoinAmount does
		if text[index] < '0' || text[index] > '9' {
			return fmt.Errorf("is not an unsigned decimal integer (%d bytes)", len(text))
		}
	}
	if len(text) > 1 && text[0] == '0' {
		return fmt.Errorf("has a leading zero, which the chain reads as octal")
	}
	digits, limit := chainIntDigits, chainIntLimit
	if kind == protoLegacyDec {
		digits, limit = legacyDecDigits, legacyDecLimit
	}
	if len(text) > digits {
		return fmt.Errorf("has %d digits, beyond the chain's range", len(text))
	}
	value, _ := new(big.Int).SetString(text, 10)
	if value.Cmp(limit) >= 0 {
		return fmt.Errorf("has %d digits and is beyond the chain's range", len(text))
	}
	return nil
}

// THE PINNED AKASH ValidateBasic, MIRRORED (the #806 review: T7, T8, S5-S12). A MsgCreateDeployment
// the chain's ValidateBasic refuses fails at CheckTx -- a refusal, or a panic baseapp recovers --
// after the KMS has reserved its sequence. These are pkg.akt.dev/go v0.4.8's rules, each cited by
// file:line under node/deployment/v1beta4 unless named otherwise, checked as each message is decoded
// (protoSchema.valid). Bech32 is not checked (COSMOS-SUPPORT.md, residuals).
//
// The per-unit bounds are validation_config.go:8-13 and :92-95 (unit.Mi and unit.Ti are 2^20 and
// 2^40, types/unit/unit.go); a group's totals are the per-unit maxima times maxUnitCount (:103-107).
const (
	minUnitCPU     = 10
	maxUnitCPU     = 384 * 1000
	minUnitGPU     = 0
	maxUnitGPU     = 24
	minUnitMemory  = 1 << 20
	maxUnitMemory  = 2 << 40
	minUnitStorage = 5 << 20
	maxUnitStorage = 32 << 40
	maxUnitCount   = 50
)

var (
	// maxUnitPrice is validation_config.go:13, 10000000, as a LegacyDec's integer (times 10^18).
	maxUnitPrice = new(big.Int).Mul(big.NewInt(10000000), new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil))

	// attributeKey is the wildcard key pattern Attributes.Validate uses (types/attributes/v1/
	// attribute.go:19 and :122-124), the same expression.
	attributeKey = regexp.MustCompile(`^([a-zA-Z][\w\/\.\-]{1,126}[\w\*]?)$`)
)

// resourceQuantity is a ResourceValue's val inside [low, high]. Units.Value() is Val.Uint64(), which
// panics on a nil val (an absent units or val) and on one beyond uint64; both are refused, as is a
// value outside the bounds (resourceunit.go:96-170).
func resourceQuantity(message *protoMessage, tag uint64, what string, low, high uint64) (*big.Int, error) {
	units := message.nested(tag)
	if units == nil || !units.has(1) {
		return nil, fmt.Errorf("%s is absent, which the chain reads as a nil number", what)
	}
	value, _ := new(big.Int).SetString(units.text(1), 10)
	if value.Cmp(new(big.Int).SetUint64(low)) < 0 || value.Cmp(new(big.Int).SetUint64(high)) > 0 {
		return nil, fmt.Errorf("%s %s is outside [%d, %d]", what, value, low, high) // at most 78 digits
	}
	return value, nil
}

// checkAttributes is Attributes.Validate (types/attributes/v1/attribute.go:122-142): each key matches
// the pattern, and no key appears twice.
func checkAttributes(message *protoMessage, tag uint64) error {
	seen := make(map[string]bool, len(message.values[tag]))
	for _, value := range message.values[tag] {
		key := value.message.text(1)
		if !attributeKey.MatchString(key) {
			return fmt.Errorf("attribute key %s does not match the chain's key pattern", quoted(key))
		}
		if seen[key] {
			return fmt.Errorf("attribute key %s appears twice", quoted(key))
		}
		seen[key] = true
	}
	return nil
}

// checkCPU is validateCPU (resourceunit.go:96-111).
func checkCPU(message *protoMessage) error {
	if _, err := resourceQuantity(message, 1, "units", minUnitCPU, maxUnitCPU); err != nil {
		return err
	}
	return checkAttributes(message, 2)
}

// checkGPU is validateGPU (resourceunit.go:113-132): a GPU with 0 units carries no attributes.
func checkGPU(message *protoMessage) error {
	units, err := resourceQuantity(message, 1, "units", minUnitGPU, maxUnitGPU)
	if err != nil {
		return err
	}
	if units.Sign() == 0 && message.has(2) {
		return fmt.Errorf("has attributes with 0 units, which the chain refuses")
	}
	return checkAttributes(message, 2)
}

// checkMemory is validateMemory (resourceunit.go:134-148).
func checkMemory(message *protoMessage) error {
	if _, err := resourceQuantity(message, 1, "quantity", minUnitMemory, maxUnitMemory); err != nil {
		return err
	}
	return checkAttributes(message, 2)
}

// checkStorage is validateStorage's check of one volume (resourceunit.go:150-170).
func checkStorage(message *protoMessage) error {
	if _, err := resourceQuantity(message, 2, "quantity", minUnitStorage, maxUnitStorage); err != nil {
		return err
	}
	return checkAttributes(message, 3)
}

// checkResources is validateResources (resourceunit.go:72-94): an id above 0, and cpu, gpu and
// memory present and storage non-empty, which validateCPU, validateGPU, validateMemory and
// validateStorage refuse as nil.
func checkResources(message *protoMessage) error {
	if message.number(1) == 0 {
		return fmt.Errorf("id is 0; the chain requires one above 0")
	}
	for _, part := range []struct {
		tag  uint64
		name string
	}{{2, "cpu"}, {5, "gpu"}, {3, "memory"}, {4, "storage"}} {
		if !message.has(part.tag) {
			return fmt.Errorf("has no %s, which the chain refuses", part.name)
		}
	}
	return nil
}

// checkDecCoin is DecCoin.Validate (cosmos-sdk types/dec_coin.go:140-148), which
// ResourceUnit.validatePricing calls (resourceunit.go:60-63): a valid denom, and an amount present (a
// nil LegacyDec panics in IsNegative). A negative amount is refused by checkChainInteger.
func checkDecCoin(message *protoMessage) error {
	if !validDenom(message.text(1)) {
		return fmt.Errorf("denom %s is not a denomination the chain accepts", quoted(message.text(1)))
	}
	if !message.has(2) {
		return fmt.Errorf("amount is absent, which the chain reads as a nil number")
	}
	return nil
}

// checkResourceUnit is ResourceUnit.validatePricing (resourceunit.go:60-70): a price, at most
// maxUnitPrice. The resource is checked by checkResources; an absent one has id 0.
func checkResourceUnit(message *protoMessage) error {
	if !message.has(1) {
		return fmt.Errorf("has no resource, which the chain refuses")
	}
	if !message.has(3) {
		return fmt.Errorf("has no price, which the chain refuses")
	}
	amount, _ := new(big.Int).SetString(message.nested(3).text(2), 10)
	if amount.Cmp(maxUnitPrice) > 0 {
		return fmt.Errorf("price is above the chain's maximum unit price of 10000000")
	}
	return nil
}

// checkGroupSpec is GroupSpec.validate (groupspec.go:149-163): a name; ResourceUnits.Validate
// (resourceunits.go:36-82): resource ids unique in the group, and the totals of cpu, gpu and memory,
// each unit's times its count, inside the group bounds (storage has no group total: resourceLimits.add
// leaves it out, resourcelimits.go:22-27); and validatePricing (groupspec.go:165-182): every price in
// one denomination.
func checkGroupSpec(message *protoMessage) error {
	if message.text(1) == "" {
		return fmt.Errorf("name is empty, which the chain refuses")
	}
	ids := make(map[uint64]bool, len(message.values[3]))
	cpu, gpu, memory := new(big.Int), new(big.Int), new(big.Int)
	denom := ""
	for index, value := range message.values[3] {
		unit := value.message
		resources := unit.nested(1)
		id := resources.number(1)
		if ids[id] {
			return fmt.Errorf("names resources id %d twice, which the chain refuses", id)
		}
		ids[id] = true
		count := new(big.Int).SetUint64(unit.number(2))
		cpu.Add(cpu, new(big.Int).Mul(quantityOf(resources, 2), count))
		gpu.Add(gpu, new(big.Int).Mul(quantityOf(resources, 5), count))
		memory.Add(memory, new(big.Int).Mul(quantityOf(resources, 3), count))
		price := unit.nested(3).text(1)
		if index == 0 {
			denom = price
		} else if price != denom {
			return fmt.Errorf("prices are not all in one denomination, which the chain refuses")
		}
	}
	bound := func(perUnit uint64) *big.Int {
		return new(big.Int).Mul(new(big.Int).SetUint64(perUnit), big.NewInt(maxUnitCount))
	}
	switch {
	case cpu.Sign() <= 0 || cpu.Cmp(bound(maxUnitCPU)) > 0:
		return fmt.Errorf("total CPU %s is outside (0, %s]", cpu, bound(maxUnitCPU))
	case gpu.Sign() != 0 && gpu.Cmp(bound(maxUnitGPU)) > 0:
		return fmt.Errorf("total GPU %s is above %s", gpu, bound(maxUnitGPU))
	case memory.Sign() <= 0 || memory.Cmp(bound(maxUnitMemory)) > 0:
		return fmt.Errorf("total memory %s is outside (0, %s]", memory, bound(maxUnitMemory))
	}
	return nil
}

// quantityOf is a cpu's (2), memory's (3) or gpu's (5) val, its field 1's field 1, checked by its own
// schema before the group is.
func quantityOf(resources *protoMessage, tag uint64) *big.Int {
	value, _ := new(big.Int).SetString(resources.nested(tag).nested(1).text(1), 10)
	return value
}

// TIMESTAMPS AND DURATIONS, DECODED AS THE CHAIN DECODES THEM (the #806 review, T1's class). Grant
// and BasicAllowance expirations are stdtime and a deployment's reclamation window is stdduration
// upstream, so the chain reads them through the gogoproto fork's StdTimeUnmarshal and
// StdDurationUnmarshal (gogoproto v1.7.0-akash.2, types/timestamp.go and types/duration.go). A value
// those refuse fails to decode at CheckTx, after the KMS has spent its sequence. These are the same
// rules, exactly.
const (
	minTimestampSeconds = -62135596800 // 0001-01-01T00:00:00Z
	maxTimestampSeconds = 253402300800 // 10000-01-01T00:00:00Z, excluded
	maxDurationSeconds  = int64(10000 * 365.25 * 24 * 60 * 60)
)

func (message *protoMessage) signed(tag uint64) int64 {
	if values := message.values[tag]; len(values) > 0 {
		return int64(values[0].number) // int64 is two's complement; int32 was sign-extended
	}
	return 0
}

// checkTimestamp is validateTimestamp: seconds in [0001-01-01, 10000-01-01), nanos in [0, 1e9).
func checkTimestamp(message *protoMessage) error {
	seconds, nanos := message.signed(1), message.signed(2)
	if seconds < minTimestampSeconds || seconds >= maxTimestampSeconds {
		return fmt.Errorf("seconds %d is outside [0001-01-01, 10000-01-01)", seconds)
	}
	if nanos < 0 || nanos >= 1e9 {
		return fmt.Errorf("nanos %d is outside [0, 1e9)", nanos)
	}
	return nil
}

// checkDuration is DurationFromProto: validateDuration (|seconds| at most 10,000 years, |nanos| below
// 1e9, the two of one sign), then the time.Duration overflow checks, in the same arithmetic.
func checkDuration(message *protoMessage) error {
	seconds, nanos := message.signed(1), message.signed(2)
	if seconds < -maxDurationSeconds || seconds > maxDurationSeconds {
		return fmt.Errorf("seconds %d is out of range", seconds)
	}
	if nanos <= -1e9 || nanos >= 1e9 {
		return fmt.Errorf("nanos %d is out of range", nanos)
	}
	if (seconds < 0 && nanos > 0) || (seconds > 0 && nanos < 0) {
		return fmt.Errorf("seconds %d and nanos %d have different signs", seconds, nanos)
	}
	duration := time.Duration(seconds) * time.Second
	if int64(duration/time.Second) != seconds {
		return fmt.Errorf("seconds %d overflow a time.Duration", seconds)
	}
	if nanos != 0 {
		duration += time.Duration(nanos) * time.Nanosecond
		if (duration < 0) != (nanos < 0) {
			return fmt.Errorf("%ds %dns overflow a time.Duration", seconds, nanos)
		}
	}
	return nil
}

// check refuses a varint its field's type cannot hold, so no value is truncated on the way to policy.
func (field protoField) check(owner string, number uint64) (uint64, error) {
	switch field.kind {
	case protoUint32:
		if number > math.MaxUint32 {
			return 0, fmt.Errorf("%w: %s.%s %d exceeds 32 bits", ErrCosmosSignDoc, owner, field.name, number)
		}
	case protoInt32:
		if number > math.MaxInt32 && number < 0xFFFFFFFF80000000 {
			return 0, fmt.Errorf("%w: %s.%s %d is not an int32", ErrCosmosSignDoc, owner, field.name, number)
		}
	case protoEnum:
		if _, named := field.enum[number]; !named {
			return 0, fmt.Errorf("%w: %s.%s value %d is not one this parser knows", ErrCosmosSignDoc, owner, field.name, number)
		}
	}
	return number, nil
}

func (message *protoMessage) has(tag uint64) bool { return len(message.values[tag]) > 0 }

func (message *protoMessage) text(tag uint64) string {
	if values := message.values[tag]; len(values) > 0 {
		return values[0].text
	}
	return ""
}

func (message *protoMessage) number(tag uint64) uint64 {
	if values := message.values[tag]; len(values) > 0 {
		return values[0].number
	}
	return 0
}

func (message *protoMessage) nested(tag uint64) *protoMessage {
	if values := message.values[tag]; len(values) > 0 {
		return values[0].message
	}
	return nil
}

func scalar(name string, kind protoKind) protoField { return protoField{name: name, kind: kind} }

func repeatedScalar(name string, kind protoKind) protoField {
	return protoField{name: name, kind: kind, repeated: true}
}

func enumField(name string, names map[uint64]string, repeated bool) protoField {
	return protoField{name: name, kind: protoEnum, enum: names, repeated: repeated}
}

func messageField(name string, schema *protoSchema) protoField {
	return protoField{name: name, kind: protoNested, schema: schema}
}

func repeatedMessage(name string, schema *protoSchema) protoField {
	return protoField{name: name, kind: protoNested, schema: schema, repeated: true}
}

// The enum values a field may carry, by name. Zero is the "invalid" value of every Akash enum here,
// so it is not listed and is refused.
var (
	escrowScopes               = map[uint64]string{1: "deployment", 2: "bid"}
	depositAuthorizationScopes = map[uint64]string{1: "deployment", 2: "bid"}
	depositSources             = map[uint64]string{1: "balance", 2: "grant"}
	endpointKinds              = map[uint64]string{0: "shared_http", 1: "random_port", 2: "leased_ip"}
)

// The schemas, field number by field number, as the upstream .proto files declare them.
var (
	timestampSchema = &protoSchema{name: "Timestamp", fields: map[uint64]protoField{
		1: scalar("seconds", protoInt64), 2: scalar("nanos", protoInt32)}, valid: checkTimestamp}
	durationSchema = &protoSchema{name: "Duration", fields: map[uint64]protoField{
		1: scalar("seconds", protoInt64), 2: scalar("nanos", protoInt32)}, valid: checkDuration}
	anySchema = &protoSchema{name: "Any", fields: map[uint64]protoField{
		1: scalar("type_url", protoString), 2: scalar("value", protoBytes)}}

	// cosmos.authz.v1beta1
	grantSchema = &protoSchema{name: "Grant", fields: map[uint64]protoField{
		1: messageField("authorization", anySchema), 2: messageField("expiration", timestampSchema)}}
	msgGrantSchema = &protoSchema{name: "MsgGrant", fields: map[uint64]protoField{
		1: scalar("granter", protoString), 2: scalar("grantee", protoString), 3: messageField("grant", grantSchema)}}
	msgExecSchema = &protoSchema{name: "MsgExec", fields: map[uint64]protoField{
		1: scalar("grantee", protoString), 2: repeatedMessage("msgs", anySchema)}}
	msgRevokeSchema = &protoSchema{name: "MsgRevoke", fields: map[uint64]protoField{
		1: scalar("granter", protoString), 2: scalar("grantee", protoString), 3: scalar("msg_type_url", protoString)}}

	// cosmos.feegrant.v1beta1
	msgGrantAllowanceSchema = &protoSchema{name: "MsgGrantAllowance", fields: map[uint64]protoField{
		1: scalar("granter", protoString), 2: scalar("grantee", protoString), 3: messageField("allowance", anySchema)}}
	msgRevokeAllowanceSchema = &protoSchema{name: "MsgRevokeAllowance", fields: map[uint64]protoField{
		1: scalar("granter", protoString), 2: scalar("grantee", protoString)}}
	basicAllowanceSchema = &protoSchema{name: "BasicAllowance", fields: map[uint64]protoField{
		1: repeatedScalar("spend_limit", protoCoin), 2: messageField("expiration", timestampSchema)}}

	// akash.escrow.v1, akash.escrow.id.v1, akash.base.deposit.v1
	depositAuthorizationSchema = &protoSchema{name: "DepositAuthorization", fields: map[uint64]protoField{
		1: scalar("spend_limit", protoCoin), 2: enumField("scopes", depositAuthorizationScopes, true),
		3: repeatedScalar("spend_limits", protoCoin)}}
	escrowAccountSchema = &protoSchema{name: "Account", fields: map[uint64]protoField{
		1: enumField("scope", escrowScopes, false), 2: scalar("xid", protoString)}}
	depositSchema = &protoSchema{name: "Deposit", fields: map[uint64]protoField{
		1: scalar("amount", protoCoin), 5: enumField("sources", depositSources, true)}}
	msgAccountDepositSchema = &protoSchema{name: "MsgAccountDeposit", fields: map[uint64]protoField{
		1: scalar("signer", protoString), 2: messageField("id", escrowAccountSchema), 3: messageField("deposit", depositSchema)}}

	// akash.bme.v1
	msgMintACTSchema = &protoSchema{name: "MsgMintACT", fields: map[uint64]protoField{
		1: scalar("owner", protoString), 2: scalar("to", protoString), 3: scalar("coins_to_burn", protoCoin)}}

	// akash.deployment.v1, akash.deployment.v1beta4, akash.base.attributes.v1, akash.base.resources.v1beta4
	deploymentIDSchema = &protoSchema{name: "DeploymentID", fields: map[uint64]protoField{
		1: scalar("owner", protoString), 2: scalar("dseq", protoUint64)}}
	attributeSchema = &protoSchema{name: "Attribute", fields: map[uint64]protoField{
		1: scalar("key", protoString), 2: scalar("value", protoString)}}
	signedBySchema = &protoSchema{name: "SignedBy", fields: map[uint64]protoField{
		1: repeatedScalar("all_of", protoString), 2: repeatedScalar("any_of", protoString)}}
	placementRequirementsSchema = &protoSchema{name: "PlacementRequirements", fields: map[uint64]protoField{
		1: messageField("signed_by", signedBySchema), 2: repeatedMessage("attributes", attributeSchema)}}
	resourceValueSchema = &protoSchema{name: "ResourceValue", fields: map[uint64]protoField{
		1: scalar("val", protoChainInt)}}
	cpuSchema = &protoSchema{name: "CPU", fields: map[uint64]protoField{
		1: messageField("units", resourceValueSchema), 2: repeatedMessage("attributes", attributeSchema)},
		valid: checkCPU}
	memorySchema = &protoSchema{name: "Memory", fields: map[uint64]protoField{
		1: messageField("quantity", resourceValueSchema), 2: repeatedMessage("attributes", attributeSchema)},
		valid: checkMemory}
	storageSchema = &protoSchema{name: "Storage", fields: map[uint64]protoField{
		1: scalar("name", protoString), 2: messageField("quantity", resourceValueSchema),
		3: repeatedMessage("attributes", attributeSchema)}, valid: checkStorage}
	gpuSchema = &protoSchema{name: "GPU", fields: map[uint64]protoField{
		1: messageField("units", resourceValueSchema), 2: repeatedMessage("attributes", attributeSchema)},
		valid: checkGPU}
	endpointSchema = &protoSchema{name: "Endpoint", fields: map[uint64]protoField{
		1: enumField("kind", endpointKinds, false), 2: scalar("sequence_number", protoUint32)}}
	resourcesSchema = &protoSchema{name: "Resources", fields: map[uint64]protoField{
		1: scalar("id", protoUint32), 2: messageField("cpu", cpuSchema), 3: messageField("memory", memorySchema),
		4: repeatedMessage("storage", storageSchema), 5: messageField("gpu", gpuSchema),
		6: repeatedMessage("endpoints", endpointSchema)}, valid: checkResources}
	decCoinSchema = &protoSchema{name: "DecCoin", fields: map[uint64]protoField{
		1: scalar("denom", protoString), 2: scalar("amount", protoLegacyDec)}, valid: checkDecCoin}
	resourceUnitSchema = &protoSchema{name: "ResourceUnit", fields: map[uint64]protoField{
		1: messageField("resource", resourcesSchema), 2: scalar("count", protoUint32), 3: messageField("price", decCoinSchema)},
		valid: checkResourceUnit}
	groupSpecSchema = &protoSchema{name: "GroupSpec", fields: map[uint64]protoField{
		1: scalar("name", protoString), 2: messageField("requirements", placementRequirementsSchema),
		3: repeatedMessage("resources", resourceUnitSchema)}, valid: checkGroupSpec}
	reclamationSchema = &protoSchema{name: "DeploymentReclamation", fields: map[uint64]protoField{
		1: messageField("min_window", durationSchema)}}
	msgCreateDeploymentSchema = &protoSchema{name: "MsgCreateDeployment", fields: map[uint64]protoField{
		1: messageField("id", deploymentIDSchema), 2: repeatedMessage("groups", groupSpecSchema),
		3: scalar("hash", protoBytes), 4: messageField("deposit", depositSchema),
		5: messageField("reclamation", reclamationSchema)}}
	msgUpdateDeploymentSchema = &protoSchema{name: "MsgUpdateDeployment", fields: map[uint64]protoField{
		1: messageField("id", deploymentIDSchema), 3: scalar("hash", protoBytes)}}
	msgCloseDeploymentSchema = &protoSchema{name: "MsgCloseDeployment", fields: map[uint64]protoField{
		1: messageField("id", deploymentIDSchema)}}

	// akash.market.v1, akash.market.v1beta5
	bidIDSchema = &protoSchema{name: "BidID", fields: map[uint64]protoField{
		1: scalar("owner", protoString), 2: scalar("dseq", protoUint64), 3: scalar("gseq", protoUint32),
		4: scalar("oseq", protoUint32), 5: scalar("provider", protoString), 6: scalar("bseq", protoUint32)}}
	msgCreateLeaseSchema = &protoSchema{name: "MsgCreateLease", fields: map[uint64]protoField{
		1: messageField("bid_id", bidIDSchema)}}

	// akash.cert.v1
	msgCreateCertificateSchema = &protoSchema{name: "MsgCreateCertificate", fields: map[uint64]protoField{
		1: scalar("owner", protoString), 2: scalar("cert", protoBytes), 3: scalar("pubkey", protoBytes)}}
)
