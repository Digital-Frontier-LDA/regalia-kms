module github.com/Digital-Frontier-LDA/regalia-kms/tools/cosmosmsgfixtures

// A separate module: the KMS module must not depend on the chain SDKs. These requirements and replaces
// are pkg.akt.dev/go v0.4.8's own (a dependency's replace directives do not apply to its importer, so
// they are repeated here). There is no go.sum: CI resolves the graph with GOFLAGS=-mod=mod, and every
// module it downloads is checked against the Go checksum database.
go 1.26.11

require (
	cosmossdk.io/math v1.5.3
	cosmossdk.io/x/feegrant v0.2.0
	github.com/cosmos/cosmos-sdk v0.53.5
	github.com/cosmos/gogoproto v1.7.2
	pkg.akt.dev/go v0.4.8
)

replace (
	github.com/99designs/keyring => github.com/cosmos/keyring v1.2.0
	github.com/bytedance/sonic => github.com/bytedance/sonic v1.15.0
	github.com/cometbft/cometbft => github.com/akash-network/cometbft v0.38.21-akash.1
	github.com/cosmos/cosmos-sdk => github.com/akash-network/cosmos-sdk v0.53.7-akash.2
	github.com/cosmos/gogoproto => github.com/akash-network/gogoproto v1.7.0-akash.2
	github.com/gogo/protobuf => github.com/cosmos/gogoproto v1.3.3-alpha.regen.1
	github.com/syndtr/goleveldb => github.com/syndtr/goleveldb v1.0.1-0.20210819022825-2ae1ddf74ef7
	golang.org/x/exp => golang.org/x/exp v0.0.0-20230711153332-06a737ee72cb
	google.golang.org/genproto/googleapis/api => google.golang.org/genproto/googleapis/api v0.0.0-20240123012728-ef4313101c80
	pgregory.net/rapid => pgregory.net/rapid v0.5.5
)
