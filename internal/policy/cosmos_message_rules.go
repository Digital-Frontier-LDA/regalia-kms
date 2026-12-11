package policy

import (
	"fmt"
	"sort"
	"strings"
)

// legacyCosmosTypes are the two transfer types that predate message rules: they are judged by the
// policy's top-level Destinations and may not have a rule of their own.
var legacyCosmosTypes = map[string]bool{typeMsgSend: true, typeMsgDelegate: true}

func listsLegacyTransfer(messageTypes []string) bool {
	for _, messageType := range messageTypes {
		if legacyCosmosTypes[messageType] {
			return true
		}
	}
	return false
}

// cosmosMessageSpec says which dimensions a message type has (regalia-kms-bze.2). Its rule must list
// every dimension the type has and may list no other, so no security-relevant field of a parsed
// message goes unjudged and no rule names a dimension that judges nothing.
type cosmosMessageSpec struct {
	// valueBearing types move coins or grant authority over them; their amounts count toward the
	// per-transaction and per-day caps, and one carrying no amount is refused. Every other type,
	// except MsgExec, moves nothing and must be named zero_value.
	valueBearing bool
	// counterparty types carry a Destination their rule's counterparties must list.
	counterparty bool
	// authorizations, when non-nil, are the authorization or allowance types the parser can inspect,
	// and so the only ones a rule may list. revokes marks MsgRevoke, whose authorizations are the
	// msg_type_urls it may revoke.
	authorizations map[string]bool
	revokes        bool
	scopes         bool
	depositSources bool
	exec           bool
}

var cosmosMessageSpecs = map[string]cosmosMessageSpec{
	typeMsgGrant:             {valueBearing: true, counterparty: true, authorizations: map[string]bool{typeDepositAuthorization: true}, scopes: true},
	typeMsgGrantAllowance:    {valueBearing: true, counterparty: true, authorizations: map[string]bool{typeBasicAllowance: true}},
	typeMsgRevoke:            {counterparty: true, revokes: true},
	typeMsgRevokeAllowance:   {counterparty: true},
	typeMsgExec:              {counterparty: true, exec: true},
	typeMsgMintACT:           {valueBearing: true, counterparty: true},
	typeMsgAccountDeposit:    {valueBearing: true, counterparty: true, scopes: true, depositSources: true},
	typeMsgCreateDeployment:  {valueBearing: true, depositSources: true},
	typeMsgUpdateDeployment:  {},
	typeMsgCloseDeployment:   {},
	typeMsgCreateLease:       {counterparty: true},
	typeMsgCreateCertificate: {},
}

func (spec cosmosMessageSpec) hasAuthorizations() bool {
	return spec.authorizations != nil || spec.revokes
}

func (spec cosmosMessageSpec) authorizationAllowed(value string) bool {
	if spec.revokes {
		return len(value) > 1 && strings.HasPrefix(value, "/")
	}
	return spec.authorizations[value]
}

func namedIn(names map[uint64]string) func(string) bool {
	return func(value string) bool {
		for _, name := range names {
			if name == value {
				return true
			}
		}
		return false
	}
}

// compileMessageRules is the load guard for message rules. A listed type the parser cannot decode, a
// listed type with no rule, a rule for a type nothing lists, and an incomplete or over-broad rule are
// all refused, so the policy that loads is the policy that is enforced.
func compileMessageRules(cosmos *CosmosPolicy) (map[string]compiledMessageRule, error) {
	governed := map[string]bool{}
	for _, messageType := range cosmos.MessageTypes {
		if legacyCosmosTypes[messageType] {
			continue
		}
		if _, known := cosmosMessageSpecs[messageType]; !known {
			return nil, fmt.Errorf("Cosmos message type %q has no parser", messageType)
		}
		governed[messageType] = true
	}
	// THE TYPES A MsgExec EXECUTES need rules too, whether or not they are listed on their own: a
	// policy may allow a deposit only through MsgExec.
	if execRule, listed := cosmos.MessageRules[typeMsgExec]; listed && governed[typeMsgExec] {
		for _, innerType := range execRule.InnerTypes {
			spec, known := cosmosMessageSpecs[innerType]
			if !known || spec.exec {
				return nil, fmt.Errorf("Cosmos MsgExec inner type %q is not one MsgExec may carry", innerType)
			}
			governed[innerType] = true
		}
	}
	messageTypes := make([]string, 0, len(cosmos.MessageRules))
	for messageType := range cosmos.MessageRules {
		messageTypes = append(messageTypes, messageType)
	}
	sort.Strings(messageTypes)
	rules := make(map[string]compiledMessageRule, len(cosmos.MessageRules))
	for _, messageType := range messageTypes {
		if legacyCosmosTypes[messageType] {
			return nil, fmt.Errorf("Cosmos message rule for %q: MsgSend and MsgDelegate are governed by destinations, not message rules", messageType)
		}
		if !governed[messageType] {
			return nil, fmt.Errorf("Cosmos message rule for %q governs no listed message type", messageType)
		}
		compiled, err := compileMessageRule(messageType, cosmosMessageSpecs[messageType], cosmos.MessageRules[messageType])
		if err != nil {
			return nil, err
		}
		rules[messageType] = compiled
	}
	for messageType := range governed {
		if _, ruled := rules[messageType]; !ruled {
			return nil, fmt.Errorf("Cosmos message type %q has no message rule: its dimensions must be explicit", messageType)
		}
	}
	return rules, nil
}

func compileMessageRule(messageType string, spec cosmosMessageSpec, rule CosmosMessageRule) (compiledMessageRule, error) {
	compiled := compiledMessageRule{
		counterparties: stringSet(rule.Counterparties), authorizations: stringSet(rule.Authorizations),
		scopes: stringSet(rule.Scopes), depositSources: stringSet(rule.DepositSources), innerTypes: stringSet(rule.InnerTypes),
	}
	for _, dimension := range []struct {
		name     string
		values   []string
		set      map[string]struct{}
		required bool
		allowed  func(string) bool
	}{
		{"counterparties", rule.Counterparties, compiled.counterparties, spec.counterparty, nil},
		{"authorizations", rule.Authorizations, compiled.authorizations, spec.hasAuthorizations(), spec.authorizationAllowed},
		{"scopes", rule.Scopes, compiled.scopes, spec.scopes, namedIn(escrowScopes)},
		{"deposit_sources", rule.DepositSources, compiled.depositSources, spec.depositSources, namedIn(depositSources)},
		{"inner_types", rule.InnerTypes, compiled.innerTypes, spec.exec, nil},
	} {
		if !dimension.required {
			if len(dimension.values) != 0 {
				return compiledMessageRule{}, fmt.Errorf("Cosmos message rule for %q sets %s, a dimension that type does not have", messageType, dimension.name)
			}
			continue
		}
		if len(dimension.values) == 0 {
			return compiledMessageRule{}, fmt.Errorf("Cosmos message rule for %q: dimensions must be explicit (%s is empty)", messageType, dimension.name)
		}
		if len(dimension.set) != len(dimension.values) {
			return compiledMessageRule{}, fmt.Errorf("Cosmos message rule for %q: %s must not contain duplicates or wildcards", messageType, dimension.name)
		}
		for _, value := range dimension.values {
			if dimension.allowed != nil && !dimension.allowed(value) {
				return compiledMessageRule{}, fmt.Errorf("Cosmos message rule for %q: %s value %q is not one the parser can produce", messageType, dimension.name, value)
			}
		}
	}
	// ZERO-VALUE TYPES ARE ALLOWED ONLY WHEN NAMED. A type that moves no coins is admitted only by a
	// rule saying so; zero_value on a type that moves value (or on MsgExec, whose value is its
	// executed messages') would read as permission to move nothing while admitting what it moves.
	if zeroValue := !spec.valueBearing && !spec.exec; rule.ZeroValue != zeroValue {
		if zeroValue {
			return compiledMessageRule{}, fmt.Errorf("Cosmos message type %q moves no coins: its rule must name it zero_value", messageType)
		}
		return compiledMessageRule{}, fmt.Errorf("Cosmos message type %q is not a zero-value type: its rule must not set zero_value", messageType)
	}
	return compiled, nil
}

// messageShapeAllowed judges everything about one message except its counterparty, source and
// amounts, which have rules of their own. The message's type is already known to be listed, or (for
// a message a MsgExec executes) to be one of the MsgExec rule's inner types.
func (policy compiledPolicy) messageShapeAllowed(message CosmosMessage) bool {
	if legacyCosmosTypes[message.Type] {
		return len(message.Amounts) != 0 && message.Authorization == "" && len(message.Scopes) == 0 &&
			len(message.DepositSources) == 0 && len(message.Inner) == 0
	}
	spec, known := cosmosMessageSpecs[message.Type]
	rule, ruled := policy.rules[message.Type]
	if !known || !ruled {
		return false
	}
	// A VALUE-BEARING MESSAGE MOVING NOTHING IS REFUSED: a fee allowance with an empty spend_limit is
	// unlimited, and a grant with no limit grants nothing this policy can cap.
	if spec.valueBearing != (len(message.Amounts) != 0) {
		return false
	}
	if spec.hasAuthorizations() {
		if _, ok := rule.authorizations[message.Authorization]; !ok {
			return false
		}
	} else if message.Authorization != "" {
		return false
	}
	if spec.scopes && len(message.Scopes) == 0 {
		return false
	}
	for _, scope := range message.Scopes {
		if _, ok := rule.scopes[scope]; !ok {
			return false
		}
	}
	if spec.depositSources && len(message.DepositSources) == 0 {
		return false
	}
	for _, source := range message.DepositSources {
		if _, ok := rule.depositSources[source]; !ok {
			return false
		}
	}
	if !spec.exec {
		return len(message.Inner) == 0
	}
	if len(message.Inner) == 0 {
		return false
	}
	// DEPTH 1: an executed message is judged by its own rule, and may not itself execute anything.
	for _, executed := range message.Inner {
		if _, ok := rule.innerTypes[executed.Type]; !ok || len(executed.Inner) != 0 || !policy.messageShapeAllowed(executed) {
			return false
		}
	}
	return true
}

// destinationAllowed judges a message's counterparty: the top-level destinations for MsgSend and
// MsgDelegate, the type's rule for every other type that has one, and nothing at all for a type
// that has none (whose Destination the parser leaves empty).
func (policy compiledPolicy) destinationAllowed(message CosmosMessage) bool {
	if legacyCosmosTypes[message.Type] {
		_, ok := policy.destinations[message.Destination]
		return ok
	}
	spec := cosmosMessageSpecs[message.Type]
	switch {
	case spec.exec:
		// MsgExec's counterparties are the granters it acts for, judged against each executed
		// message's source with the sources.
		return message.Destination == ""
	case spec.counterparty:
		_, ok := policy.rules[message.Type].counterparties[message.Destination]
		return ok
	default:
		return message.Destination == ""
	}
}

// withExecuted is the message followed by every message it executes.
func withExecuted(message CosmosMessage) []CosmosMessage {
	return append([]CosmosMessage{message}, message.Inner...)
}
