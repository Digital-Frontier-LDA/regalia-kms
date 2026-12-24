# Shared offline collector validation (dx7.9 C1)

The collector configuration gate will reuse the endpoint validation already provided by
`regalia-audit-ship check`. `internal/audit.LoadCollectorEndpoint` now provides that existing
validation with explicit paths and time. It checks the HTTPS origin, site, current client
certificate/key pair, usable collector CA and at least one correctly encoded receipt public key.
The CLI retains its flags, error semantics and explicit `-probe` behavior.

Loading validates one service role's supplied files without contacting the collector. It does
not establish reachability, authenticate a response, attest another service's credentials, or
authorize a request. The caller must provide stable configuration files and revalidate when
they change or their validity interval ends. The returned material is not a persistent fact
or an ownership/permission attestation.

Single-node configuredness enforcement is now in place (regalia-kms-dx7.9, PA decision D2): under a
single-node admission with no audit collector configured, the daemon refuses every stateful operation
(wrap, key-agreement, release-secret, seal-envelope) with `collector-not-configured` (503, retryable)
before any policy or opstate reservation — the refusal is in the coordinator, before the spend.
A sign carrying a Cosmos transaction (content type `application/vnd.cosmos.tx+protobuf`) is refused
likewise: its allowed evaluation reserves the Cosmos account sequence, so the coordinator asks the
policy engine before it routes — a plain sign reserves nothing the decision did not already accept.
Stateless operations (plain sign, unwrap, certificate-sign) pass this check, and so does any operation when
a collector is configured but unreachable. Neither is served: the synchronous audit acknowledgement
refuses every allowed operation the collector does not acknowledge, and the startup continuity check
refuses to start a daemon whose configured collector does not answer. Those controls and backlog readiness
remain in force. Collector downtime is not an additional offline configuration failure.
[AUDIT-COLLECTOR.md](../../deploy/baremetal/AUDIT-COLLECTOR.md), section 4.1, has the behaviour case by case.

Direct loader tests cover offline behavior and invalid configuration. Existing CLI check, probe
and conformance tests retain the command contract. This extraction alone does not complete dx7.9.
