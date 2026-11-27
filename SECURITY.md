[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](SECURITY.es.md)

<a id="seguridad-y-límites"></a>

# Security and limits

The GUI and collector run without root. There is no web server or network listener of its own. JSON, captures, and command output are treated as data; the interface uses plain text. Processes use structured arguments, resource limits, and timeouts. Selecting an engine or rules remains an operator's decision.

<a id="privilegios-y-respuesta"></a>

## Privileges and response

Sensor and firewall operations require native authentication. The installed helper runs with isolated Python, verifies root ownership and absence of writing by third parties to privileged paths, and only accepts operations and fixed locations. It does not accept arbitrary commands, Lua, or nft syntax. It validates rules using Snort as the sensor user, displays differences, and checks the hash precondition before deployment. On error, it attempts to restore the previous profile; writing multiple files is not a power outage resistant transaction.

The host response enforces explicit root policy of allowed CIDRs, denies default routes as scope, protects local, gateway and DNS addresses, and enforces 1–3600 second TTL in the kernel. It uses only its table `inet jaltrix` identified with its own comment. An administrator authorization still allows you to affect communications with approved destinations: review the destination and the administration path before confirming. It is not an enterprise RBAC system or a perimeter firewall. Revocation is still available when you disable the policy.

EDR denies by default on backend. There is no connected provider and no successful isolation is simulated. Snort health does not imply EDR health.

<a id="datos"></a>

## Data

Separate stores by mode, databases with 0600 permissions and 0700 new directories. Private evidence copies, integrity hashes, quarantine of invalid entries and CSV with formula neutralization. The data is not automatically sent to third parties. External links are opened by the operator. No own disk encryption: use system protection when needed.

The collector retains the rotated log descriptor and looks for the previous inode on restart if it still exists in the directory. An incomplete chunk of a rotated file is quarantined after two seconds of no growth. Copytruncate with identical regrowth, deletion/compression before reclaiming the inode, and late writes after abandoning a file can lose data. Lossless delivery is not guaranteed for every rotation strategy; preserve original logs and monitor errors.

Optional retention by ingestion time, preserving events linked to cases. Exports contain sensitive data. Do not publish PCAP, private logs or secrets.

<a id="auditoría-y-reporte"></a>

## Audit and reporting

Administrative operations record authenticated actor, request, and result in `/var/lib/jaltrix/audit.jsonl`. Local histories and proposal hash chain help detect partial modifications; they do not protect against root or an attacker capable of rewriting the entire database. There is no external anchor or multi-user identity.

Report vulnerabilities using [GitHub Private Vulnerability Reporting](https://github.com/Lupo-SysAdmin/JALTRIX/security/advisories/new). The maintenance policy for the 1.x series is described below. Do not submit vulnerabilities with sensitive data in public issues. This release requires additional security review before a production response deployment.

<a id="serie-estable-1x"></a>

## Stable Series 1.x

The stable scope is a local console with system authentication for administrative changes. Versions prior to 1.0 must be updated to the latest corrective version of the 1.x series. Fixes are distributed as new versions with sources, notices, checksums, and tests; no binary or rule updates are run automatically.

User backups are private (0600), with no built-in encryption. SQLite is copied using its backup API; integrity is verified when restoring. Restoration requires a new destination and validates paths, size, and SHA-256 inventory. It does not reset firewall policies or activate services. The hash verifies integrity, not authenticity, against anyone who can rewrite the backup and its manifest.

Use the Security tab of the repository for sensitive reports. The maintainer's noreply address only identifies the account; It is not a support mailbox. A private channel is not announced as operational before it is enabled.

<a id="evidencia-local-de-linux-13"></a>

## Linux local evidence (1.3)

The journald/auditd feeds are optional and work with the user's permissions. Messages are not classified as SSH/sudo just because they declare a syslog identifier: executable metadata provided by the journal is checked. The original records are preserved as plain text data. The machine identity is local; does not constitute authentication of a remote agent. It does not protect against a root administrator falsifying or deleting logs.

Mapping a Snort source to the host requires explicit association. Do not use a traffic sensor from other equipment as if it were evidence of the local host. Reading an audit file does not certify that there are sufficient audit rules or prove content changes from a simple write open. Correlations do not execute actions. Manual review and original records are still required.

The additional database has batch limits, transactional checkpoints, retention and protection of evidence pinned to cases. Cases and evidence live on different databases: copies are consistent per database, without promising a distributed transaction of the entire application. If access is lacking, a diagnostic is shown; the program does not elevate privileges or grant global reading of logs on its own.
