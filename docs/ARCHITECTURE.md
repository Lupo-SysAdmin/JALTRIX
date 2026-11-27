[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](ARCHITECTURE.es.md)

<a id="arquitectura-actual--100"></a>

# Current architecture — 1.0.0

Unprivileged PySide6/QML, virtualized models, and ingest/replay/operations tasks outside of the GUI thread. `app.py` coordinates queries and triage; `advanced.py` exposes browser, telemetry, context, and response plans. The standardized event contract of `snort.py` is preserved.

`collector.py` is a non-Qt, window-independent process with systemd user unit and lock. `AlertStore` offers checkpoints, paginated SQL queries, and retention. `reporting.py` loops through a query snapshot for full export. Triage, cases, proposals, and mappings use stores separated by mode. Original captures are copied and verified before replay; `capture.py` parses formats without running content.

`operations.py` prepares diffs and requests; `privileged.py`, installed and owned by root, limits changes to managed profile and own nft table. Polkit authentication, preconditions and backend validation. The application does not run an arbitrary terminal: the bottom panel reads bounded journal. EDR retains capacity contract and denial by default.

`backup.py` generates SQLite snapshots using its backup API, retains per-file hashes, and restores only to new folders. Ingestion uses BEGIN IMMEDIATE to serialize checkpoints between processes; SID indexes allow numerical queries without decoding the entire source.

<a id="registro-histórico-de-diseño"></a>

## Historical design record

<a id="estado-de-arquitectura--actualización-020"></a>

# Architecture status — update 0.2.0

The initial base below is a historical record of the first increment. Currently there are adapters `snort.py` (JSON/checkpoints), `engine.py` (PCAP/replay/validation), `localization.py`, `response.py` (proposals/audit) and `integrations/edr.py` (contract and default rejection). A single-thread executor performs the read/execute outside of the UI; each task opens its own SQLite connection. The UI receives the result via Qt timer. The virtualized QML model is maintained.

Ingest is still tied to the window: standalone service, SQL paging, retention, metrics, and active monitoring are still pending. See README, SNORT_SETUP and RESPONSE_ENGINE for current capabilities. Engine 3.13.2.0 is already compiled to a private prefix with documented patches, without host capture.

The es-419/en-US languages ​​use catalog and QTranslator with stable IDs separate from the presented text; preferences are saved with QSettings. About is authored by Jan Herrera, GitHub profile and local GPL-3.0-or-later.

---

<a id="arquitectura-y-decisiones--2026-11-09"></a>

# Architecture and decisions — 2026-11-09

<a id="inspección"></a>

## Inspection

Empty repository with Git initialized, no commits. Host Kali 2026.3 amd64, Python 3.14.8, PySide6 6.10.3, Qt 6.10.2. Uninstalled Snort in the previous task. QEMU, virsh and `/dev/kvm` available; 62 GiB of memory and approximately 140 GiB free. No virtual machines have been created.

<a id="decisión-de-interfaz"></a>

## Interface decision

Python + PySide6 + Qt Quick/QML, without web server. QML allows you to maintain the requested design; QAbstractListModel limits delegates to the visible window. The current prototype keeps the demo collection in memory: virtualizing the view is not equivalent to paging a database. The actual ingestion will require paginated queries, SQL aggregations, and threads/processes outside of the UI thread.

Current separation: `core.py` contains fixtures, filters/aggregates and demo storage; `app.py` adapts data to Qt; `ui/Main.qml` presents the interface. These modules will be divided by domain when real adapters are incorporated, avoiding anticipating empty folders.

<a id="contrato-futuro-de-detección"></a>

## Future detection contract

AlertEvent: source_id, event_id, observed_at, ingested_at, original_timestamp, timestamp_confidence, gid, sid, rev, src_ip, src_port, dst_ip, dst_port, protocol, message, classification, priority, action, raw_record and mode. Missing fields are null. Keep Snort priority, derived severity, and triage state separate.

Ingestion identity: source + file generation + record position; persist checkpoint and event in the same transaction. Consider rename/copytruncate rotation, incomplete line, quarantine, restarts, and resource limits. A legitimate repeat alert should not be removed due to SID/IP sharing.

Engine as a separate process. Profiles: connect existing installation or managed instance with own configuration/service. Do not automatically modify `/etc/snort`. First validate the offline traversal with a benign PCAP and a laboratory rule.

Initial release candidate: Snort 3.13.2.0, queried at https://www.snort.org/downloads and https://github.com/snort3/snort3/releases/tag/3.13.2.0. Not installed or tested at this milestone. Review dependencies and compatible rules before building. Logger: https://docs.snort.org/start/alert_logging. Qt: https://doc.qt.io/qtforpython-6/PySide6/QtQml/QQmlApplicationEngine.html.

<a id="respuesta-e-investigación"></a>

## Response and investigation

The future core will separate policy, planning, execution, verification and rollback from the UI. Required contracts: ResponseCommand, ActionTarget, Capability, PolicyDecision, ActionPlan, ExecutionResult, VerificationResult, RollbackPlan, AuditEvent and CaseRecord. Not implemented yet.

Each operation will persist identity, actor, scope, justification, idempotence key and evidence references. States: unavailable, planned, awaiting approval, queued, running, verified, failed, partial, unknown, reverted and expired. Closing the UI will not inadvertently cancel a TTL or rollback: persistent jobs in separate service.

Order: PCAP and cases; triage exceptions and draft rules; nftables in isolated laboratory; EDR provider selected after checking API and availability. Do not confuse alert IP with endpoint identity. Secrets in system store, minimal Polkit helper, GUI without root. Authorized laboratory operations will be automated without redundant requests; the actual system limits will be reported.

<a id="secuencia-de-entregas"></a>

## Delivery sequence

1. Incremental demo UI and accessibility work, contracts and tests (current).
2. Real offline Snort → JSON → persistence → query → export; fixtures captured from the real engine.
3. Continuous intake, recovery and sensor health.
4. PCAP, complete cases, rules, MITRE and observed topology.
5. Tested response engine, policies and adapters.
6. Actual EDR subject to laboratory/provider.
7. DEB/RPM/PKGBUILD packages and testing by distribution; GitHub post with evidence.

The entire project and specification gates are not completed by this first increment.

## Local Linux evidence (1.3.0)

`host_events.py` stores normalized local observations in `live/host-events.sqlite3`, independently of the existing Snort schema. `linux_sources.py` parses trusted journal metadata and multipart audit records; `host_collector.py` commits observations and source checkpoints together. `host_service.py` controls the optional `jaltrix-host-events.service` user unit. Sources start disabled and operate with the user's existing read permissions.

`correlation.py` uses a durable, bounded host/time work queue, including late arrivals, to produce three explainable temporal associations. Retention protects evidence pinned to cases. `host_ui.py` performs reads and source operations outside the GUI thread; `HostView.qml` consumes separate model signals so a periodic health refresh does not rebuild unchanged event lists. Existing `CaseStore` and backups are reused. No additional privileged helper, remote agent, automatic response or cloud service is introduced.

This single-user service model supports one active data directory per user collector unit. The service refuses start/stop requests from another `--data-dir`. Stop it from the original instance before selecting another directory; stopping removes its own generated unit while preserving data and configuration. Separate Linux user accounts are required for independent concurrent service instances.
