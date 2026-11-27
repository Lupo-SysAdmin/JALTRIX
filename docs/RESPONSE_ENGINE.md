[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](RESPONSE_ENGINE.es.md)

<a id="respuesta-e-investigación--040"></a>

# Response and investigation — 0.4.0

| Flow | Implemented | Scope |
|---|---|---|
| PCAP | Copy/hash, PCAPNG, explorer/bytes, real replay | Packet association available in replay; does not invent PCAP for external logs |
| Cases | Create/Open, Notes, Statuses and History | Local, without roles or multi-user collaboration |
| Firewall | Preview, CIDR policy, authentication, nftables, TTL, query/revocation | Disabled by default; own table; tested in isolated namespace and VM |
| EDR | Contract, capabilities and rejection in backend | No provider; isolation/restoration disabled by owner's decision |
| Allowlist | Audited candidate and triage exception limited by signature/IP/TTL | Note; does not eliminate alerts or change detection |
| Blocklist | Local candidate with a reason/TTL | Your approval does not automatically apply firewall; this requires its explicit flow |
| Rule | Draft from alert, editing/validation, deploy and rollback | Replaces local rules of the managed profile, after review |

The GUI prepares a reviewable plan; the root helper validates scope and arguments again. Profile changes use precondition hash, actual validation as sensor user, copy of previous profile and verification. The administrative log records authenticated UID and result.

For host firewall, first configure root policy with 1–32 bounded CIDRs, without `/0`. Loopback, link-local, multicast, self-address, gateway and DNS are rejected. The TTL is from the kernel and remains effective without GUI. Repeating an existing block does not extend its expiration. View/Revoke are still available when the policy is disabled. No foreign tables are touched and no event-supplied nft syntax is allowed.

Isolated tests verified real traffic, TTL and rollback, rejecting protected/out-of-policy destinations, and preserving a foreign table. The host policy was not activated in Kali. The operations are local to the machine where JALTRIX is running; they are not a central firewall or remote isolation.

No multi-user RBAC, distributed queuing, or immutable remote auditing was implemented. Authorizations correspond to the Linux account and the authenticated administrator. Review SECURITY.md before production.
