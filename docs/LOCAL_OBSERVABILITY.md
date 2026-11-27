[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](LOCAL_OBSERVABILITY.es.md)

<a id="observabilidad-local-de-linux--diseño-130"></a>

# Linux local observability — design 1.3.0

JALTRIX expands Snort investigations with local Linux events. The scope of this release is journald, existing auditd logs, a common format, and three explainable correlations. osquery, Falco, remote agents and new response engines are left for later deliveries.

<a id="compatibilidad-y-aislamiento"></a>

## Compatibility and isolation

- Snort 1.2.0 databases, identifiers, checkpoints and cases are preserved.
- Additional events use `live/host-events.sqlite3`; Its collector is independent of the Snort collector and the window.
- New sources are disabled by default. Demo mode does not query actual local events.
- Reading with operator permissions. auditd is not installed, administrator rules are not overridden, and the firewall is not changed when you enable observability.
- Relating Snort alerts to the local computer requires an explicit association of the selected source. An IP address does not constitute a reliable identity of a computer.

<a id="modelo-y-correlación"></a>

## Model and correlation

Source identity, computer identity, UTC date and timestamp confidence, actor, process, file, network address, result and original record are preserved. Unknown fields are not invented. Missing dates and ambiguous actors do not produce positive matches.

The planned rules are:

1. Five or more SSH failures and subsequent successful access by the same user, IP and computer within five minutes.
2. SSH access and audited successful write or metadata operation on `authorized_keys` by the same actor and host within ten minutes.
3. Snort alert of traffic to SSH, successful SSH access from that IP and subsequent use of sudo by the same user/computer within ten minutes. Requires explicit association of the sensor to the equipment.

Each result preserves the evidence and explains the window and related fields. A correlation is a investigative hypothesis, not an automatic demonstration of intrusion. Creating a case reuses existing cases and protects your evidence from retention. No correlation executes blocking, isolation, or response commands.

<a id="criterios-de-publicación"></a>

## Publication criteria

The delivery must validate migration without changes to previous data, mode separation, inaccessible sources, restart/rotation, deduplication, late events, retention and consumption limits, cases with protected evidence, false positives between hosts/users and ES/EN translation. Testing with fixtures will be distinguished from actual journald/auditd testing and package checks per distribution.

<a id="uso-del-módulo-es"></a>

## Using the module

In LIVE mode, open **System events → Sources**. Select the sources that already exist on your computer, save the configuration and start the collector. This service is independent of the sensor and the collection of Snort alerts. Starting it enables it to boot upon login; stopping it also disables that boot. Closing the window with Ctrl+Q does not stop standalone services.

- **Linux Journal:** read journald logs accessible through `journalctl`, with your account permissions. On the first start it consults the last 15 minutes; then continues from the saved cursor. Old logs before that window are not automatically imported. If the journal deleted a cursor, it reports the problem instead of silently skipping over it.
- **auditd:** chooses an existing and readable local record. It's reading logs, not installing or configuring auditd. Without proper auditing rules, the file may contain authentications and contain no operations on files or processes. A recorded write access does not in itself prove a change of content. An account without permission will see the corresponding diagnosis; JALTRIX does not run as root to bypass this.
- **Snort:** selects a LIVE source and expressly confirms that it belongs to the local host before relating it to your events. Do not associate a sensor that observes other computers: an alert towards port 22 does not prove that the local computer is the destination.

Tabs allow you to search for events, view observed equipment, examine correlations, and open a case with its timeline and original records. The inventory shows equipment present in these local sources; it does not discover or manage remote endpoints. Sources and real cases do not appear in demo mode.

Initial retention of this additional database: 30 days and 100,000 events; events pinned to cases are preserved even if that exceeds the limit. The Snort alert retention policy does not change. Journal/audit data can contain usernames, paths, and command arguments: protect backups and do not publish them to GitHub. The existing backup also includes this SQLite database and its configuration.

To diagnose access, run as your user `journalctl -n 5 --no-pager` and check that you can read the chosen audit file. If you don't have permissions, ask your administrator for read access based on your distribution's policy. Belonging to a group such as `adm` or `systemd-journal` can grant reading of many system logs; It is not a permission limited to JALTRIX. Changing groups requires a new session. The software never adds groups or permissions automatically.

Vendor references: [journalctl](https://www.freedesktop.org/software/systemd/man/latest/journalctl.html), [auditctl](https://github.com/linux-audit/audit-userspace/blob/master/docs/auditctl.8), and [auditd.conf](https://github.com/linux-audit/audit-userspace/blob/master/docs/auditd.conf.5).

## Operation (EN)

In LIVE mode, open **System events → Sources**. Select existing local sources, save their configuration and start the separate collector. Starting enables it at user login; stopping also disables that autostart. Closing the desktop window does not stop independent services.

Journal collection starts with the previous 15 minutes, then resumes its saved cursor. Access is limited by your account's permissions. Missing or expired journal cursors are reported rather than silently skipped. auditd ingestion reads an existing local regular log file: the administrator must separately arrange auditd, appropriate audit rules and read permission. A writable open or metadata operation does not prove file-content modification. Do not select another machine's audit log as local evidence.

Snort correlations require an explicit association of the selected LIVE source with this machine. A sensor observing other machines must not be bound to the local host merely because its alerts mention SSH. Correlations are investigatory leads based on identity and time, not automatic proof of compromise. They never block an address or isolate a machine.

The event, host and correlation tabs expose original evidence and links to existing cases. Inventory is restricted to observed local evidence, with no remote agent or network discovery. Real observations stay hidden in demo mode. Host-event retention defaults to 30 days and 100,000 events, while evidence pinned to cases remains protected. The separate Snort retention policy is unchanged. Existing backups include the new database; protect them because logs may contain usernames, paths and command arguments.

No new root helper, automatic audit rules, broad permission grants, cloud upload, osquery, Falco or remote EDR is included in this stage.

<a id="límites-de-consulta-y-correlación"></a>

## Query and correlation limits

The view shows up to 100 recent correlations; the original events are queried in pages of 100. The rule that binds network, SSH, and sudo evaluates at most the user's 64 most recent SSH accesses within its ten-minute window, to limit burst work. The three rules do not cover all techniques nor are they a substitute for a manual review. The correlation backlog is preserved and continued in subsequent collector cycles.

The UI lists up to 100 recent correlations and pages original observations by 100. The network/SSH/sudo rule considers at most the most recent 64 matching SSH logins in its ten-minute window. This is a bounded investigation aid, not complete detection coverage. Pending correlation work persists across collector cycles and restarts.

When selecting an audit file with history, the first load may take several cycles. The “Processing Pending History” status reflects that job (`backlog`); until it reaches the end it should not be interpreted as real-time tracking. The journal starts with a 15 minute window, while audit reads from the beginning of the selected file.

An existing audit log is read from its beginning, so initial historical catch-up can take multiple bounded cycles. A backlog means the collector has not yet reached the current end of that source; do not treat it as fully caught-up live monitoring.
