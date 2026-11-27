[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](VALIDATION.es.md)

<a id="validación-130--2026-11-12"></a>

# Validation 1.3.0 — 2026-11-12

- **179 tests passed** with real engine in Kali, Ubuntu and Parrot; **176 PASS / 3 SKIP** in Arch and Fedora due to the absence of Snort. The host Kali suite also got 179 PASS with Snort 3.13.2.0.
- Native update from 1.2.0 data: identifiers, checkpoints, cases, history, notes, favorites and copies/restore preserved. Sensor status and configuration do not change when updating.
- ES/EN installed interface: wizard, map, four local event tabs and case chronology. 1080x720 windows verified with their visible limits and real screenshots; zero QML warnings. Kali VM uses explicit Xvfb because its session is in the greeter; Parrot uses KDE/Xwayland and the other VMs use Xfce desktops.
- Real Ubuntu: SSH, sudo-rs and auditd generate evidence; an operation on the watched file produces the SSH→authorized_keys mapping. Evidence fixation, retention, backup/restore and user service start/restart/stop PASS. The audit history of 946,634 bytes required 78.8 s to reach the end in this test; no cursor was seeded and no records were skipped. The temporary audit watch and the file were restored.
- Fedora: real SSH journal and correct audit.log diagnosis without permissions, without granting privileges. Real cursor continuity checked in Ubuntu, Fedora and Arch. A non-existent cursor that journalctl resolves with output 0 is detected and the checkpoint is not advanced.
- 100,000 synthetic observations: zero rejections, restart recovery, late events, duplicates and PASS protected evidence. Process RSS peak ~46 MiB; It does not measure Snort capture or guarantee performance. [Complete measurements](evidence/1.3.0/host-benchmark.json).
- Ruff, format, desktop/AppStream and lintian PASS. Ubuntu/Fedora issue a PyGI/GLib deprecation warning in the suite, without failure; AppStream retains a pedantic disclaimer. These warnings are not presented as application errors.
- GitHub Actions passed in Python 3.11–3.14 for working code; [execution](https://github.com/Lupo-SysAdmin/JALTRIX/actions/runs/43343261748). The release and final documentation changes retain the footprint of the tested code and are checked in Actions.

The revision detected and fixed the Breeze selection imposed by KDE when creating the application and two screenshot checker bugs: navigation reset when changing language and resizing before Xwayland mapping. The captures were repeated with navigation and real limits verified; the initial captures are not evidence of the final PASS. The first installed audit test timed out before processing the history; the corrected test waits for actual recovery without skipping data.

The interior emblem uses the requested clean variant; the original full logo remains for the repository. New sources remain initially turned off. The stable scope and limits are in [RELEASE.md](RELEASE.md), [compatibility matrix](COMPATIBILITY_MATRIX.md), and [source guide](LOCAL_OBSERVABILITY.md). [Structured evidence](evidence/1.3.0/validation.json).

<a id="evidencia-histórica-no-representa-pruebas-nuevas-de-13"></a>

## Historical evidence (does not represent new evidence from 1.3)

<a id="validación-120--2026-11-09"></a>

# Validation 1.2.0 — 2026-11-09

<a id="cierre-de-publicación-instalaciones-nuevas-y-encendido-posterior"></a>

## Release completion: new installations and subsequent power-on

- Kali 2026.3 (Owner VM, Snort 3.12.2.0 / DAQ 3.0.24) and Parrot Security 7.4 (Owner VM, Snort 3.1.82.0 / DAQ 3.0.22): DEB installation, separate engine, sensor registration and native Polkit authorizations completed by operator: PASS.
- Sensor on `lo`, HOME_NET `127.0.0.0/8`, benign UDP rule: four real alerts per VM during the tutorial. Close with Ctrl+Q, independent collection and reopen LIVE: PASS. Then the DEB was installed with the final links and the complete suite was executed: **61 PASS in each VM**, with its real engine. They are additional results; the counters of the other VMs in the original matrix are not rewritten.
- After power cycling both VMs, `jaltrix-sensor.service` was active/enabled and user collector active/enabled at login. A new local dispatch produced two additional alerts: six events at each database, `PRAGMA quick_check=ok`. It was not necessary to manually start services: PASS.
- In Parrot `/usr/sbin/snort` was selected from the wizard. The `snort.service` service that had just enabled the distro package was disabled to only use the JALTRIX sensor. This is not an instruction to stop pre-existing sensors in use.
- [Summary evidence without private data](evidence/1.2.0/commissioning.json) and [edited tutorials](TUTORIALS.md). The subsequent power-on was verified separately and is not part of the original recording.

- Final DEB package: installation/upgrade on both VMs kept the sensor active and boot enabled. Lintian run on Parrot: no errors or warnings. Desktop/AppStream and format review: PASS.
- GitHub Actions validates Python 3.11–3.14. The first run detected the absence of `libEGL.so.1` in the runner; The workflow installs the necessary Qt libraries. Check the result of the commit published in [Actions](https://github.com/Lupo-SysAdmin/JALTRIX/actions). Snort tests are explicitly omitted in that runner without Snort; the actual integration is checked separately.

<a id="matriz-automática-anterior-al-cierre"></a>

## Pre-close automatic matrix

- Kali and Ubuntu: 61 tests passed. Arch/Fedora/Parrot: 58 PASS, 3 SKIP due to absence of the real engine.
- First start without implicit demo, engine absent/3/2/invalid, LIVE persistence, recovery after lost file, ES/EN and 1080×720 geometry.
- Installed GUI, map and wizard in ES/EN on all four VM desktops.
- Ubuntu, actual creation: invalid rules rejected before writing profile, helper authorization tested in lab root context, no overwrite, service stopped and boot disabled, subsequent startup and UDP loopback alert readable by the operator. The Polkit registration dialog was not automated; the existing authorization channel is reused.
- The legacy lab account kept /home/snort-soc; that migration is supported. Ubuntu allows the syslog group to write /var/log; privileged modifications to the new record are made using descriptors without following links. The laboratory fixture disables and restores its previous startup to simulate a new installation.
- Load/rotation tests and other integrations from 1.1.0 are historical evidence, not new tests for this version. There is no publishing or running of GitHub Actions.

<a id="validación-jaltrix-110--2026-11-09"></a>

# JALTRIX 1.1.0 Validation — 2026-11-09

- **55 PASS** on Kali and Ubuntu; **52 PASS / 3 SKIP** in Arch, Fedora and Parrot (Snort engine absent in those three VMs).
- Map over entire query (1308 events test, off first page), countries and markers, pagination, mode/source isolation, more specific IPv4/IPv6 network matching and private/unknown IPs without location: PASS.
- GUI interaction through clicks on country/marker/alert, inspector, tabs, persistent private CSV, ES/EN, 1080x720 and no QML errors: PASS. Installed GUI and open map on the real desktops of the four VMs.
- Native update 1.0.1 → 1.1.0 with new fixtures, within the same boot: PASS in four VMs; preserves identities/checkpoints/cases/notes. A historical rename checker found two generations in its old Fedora fixture; that evidence was retained and a before/after comparison was prepared specific to this update. It is not presented as a continuity test in case of device/inode changes.
- On Parrot, the first graphical attempt did not find the KDE X11 authorization after restarting the lab. Fixed graphical session detection in verifier and successfully replayed suite and GUI; It was not an omission from the graphic test.
- Map test with **100,000 synthetic alerts**: full summary 0.296 s and last country page 0.131 s on this device. The RSS in the report corresponds to the entire process that also created/ingested the dataset, not the isolated map. It is not a guarantee of performance.
- Collector: **600,000 synthetic alerts**, 10,000/s for 60 s, five rotations and restart; no losses/duplicates, SQLite OK. It does not measure Snort capture capacity.
- Evidence: [summary](evidence/1.1.0/validation.json), [map](evidence/1.1.0/geomap-benchmark.json), [collector](evidence/1.1.0/soak.json) and VM/update reports in that directory.

Privileged integrations and the prepackage cycle are documented below, with their original versions. The map is offline, requires local GeoIP for real IP and separates the demo. Remote GitHub Actions still NOT RUN. EDR remains disabled without provider.

<a id="evidencia-histórica"></a>

## Historical evidence

<a id="validación-jaltrix-101--2026-11-09"></a>

# JALTRIX 1.0.1 Validation — 2026-11-09

<a id="cambio-de-nombre-y-cierre-nativo"></a>

## Renaming and native closure

- Suite: **51 PASS** on Kali/Ubuntu; **48 PASS / 3 SKIP** in Arch/Fedora/Parrot due to the absence of Snort in those three VMs. Includes migration and Ctrl+Q with focus on a text field.
- Actual replacement of package 1.0.0 with `jaltrix`: tested in Kali and all four VMs. Retired old command and menu; data, events, checkpoints, cases, notes and favorites preserved.
- Migrated sensor with identical rules: on Kali it remained stopped and disabled; on Ubuntu it remained active and enabled. Account/service/directories use JALTRIX; compatibility links preserve old routes.
- Helper installed in Ubuntu: real validation of rules, rollback, rejection of invalid rules, HOME_NET and firewall in PASS isolated namespaces. The test detected an incorrect table reference during the name change; was corrected and completely repeated satisfactorily. The owner's host firewall was not altered.
- Backup/restore and remove/reinstall the new package: PASS on all four VMs, preserving data and resetting the collector if it was active.
- Installed real desktop and window icon: check in the matrix; Original SVG preserved byte by byte. Ctrl+Q uses Qt's `Shortcut` with explicit Ctrl+Q in all layouts and the same window closing path.
- New collector test: **600,000 events at 10,000/s for 60 s**, 5 rotations and restart; 600,000 stored/unique, zero rejected. Actual duration 62.25 s; queries up to 0.030 s; SQLite OK. It does not measure Snort capture capacity.
- Current test references: `docs/evidence/1.0.1/validation.json`, reports of the four VMs and soak. The 1.0.0 evidence below is historical, not attributed back to 1.0.1.

Remote GitHub Actions still **NOT RUN**. EDR remains **NOT CONFIGURED** and disabled. No legal certification, universal support, or complete threat detection is claimed. See [migration](MIGRATION.md) and [compatibility matrix](COMPATIBILITY_MATRIX.md).

<a id="evidencia-histórica-de-100"></a>

## Historical evidence of 1.0.0

<a id="validación-estable-100--2026-11-09"></a>

# Stable validation 1.0.0 — 2026-11-09

<a id="resultado-actual"></a>

## Current result

- **45 PASS** on Kali and Ubuntu, with real Snort: `artifacts/tests-v100.log`, `ubuntu-vm-tests-v100.log`.
- **42 PASS / 3 SKIP** on Arch, Fedora and Parrot; three engine tests skipped due to not being installed. GUI installed on real desktop: PASS on all five platforms.
- Real update of packages since 0.4: preserves alerts, checkpoint, cases, notes and favorites; checked on all four VMs using `test_upgrade_vm.py`.
- Open SQLite backup with WAL, restore, hashes, overwrite rejection/path traversal and two concurrent writers: PASS. Recovery of the collector after temporarily switching to a non-existent source: PASS.
- Original SVGs intact, SVG/PNG icons packaged, full logo in UI, real EWMH window icon: PASS. Added explicit SVG dependency in Arch, Debian and RPM; the source uses PNG if the runtime does not have an SVG decoder.
- Ruff (F/E9) and format: PASS. Desktop/AppStream: PASS. Lintian: **0 errors**, warning `initial-upload-closes-no-bugs` expected because this standalone package does not close an ITP of the Debian archive.
- Rules/configuration/rollback and isolated firewall with helper installed: PASS in Kali and Ubuntu. Host-scope firewall within Ubuntu VM: real block, TTL and PASS revocation. In Kali no host firewall was enabled.
- SOURCES and DEB: two consecutive identical byte-by-byte builds with SOURCE_DATE_EPOCH. Final hashes and inventory are delivered to the installers.

<a id="ensayos-del-recolector"></a>

## Collector Trials

| Test | Events | Scheduled/actual duration | Rotations | Restart | Losses / duplicates |
|---|---:|---:|---:|---|---|
| 1,000 events/s, before optimizing SID indices | 600,000 | 600s / 603.64s | 59 | Yes | 0 / 0 |
| 10,000 events/s, with SID indices | 600,000 | 60s / 62.27s | 5 | Yes | 0 / 0 |

SQLite quick_check: OK on both. The initial test detected SID queries of up to 10.182 s; dedicated indices reduced the maximum observed to 0.035 s in the second trial. The loads and durations are different: it is not presented as a general controlled comparison or latency guarantee for arbitrary filters. Maximum RSS sampled from collector approximately 26 MiB; does not include GUI or Snort.

Evidence: `artifacts/soak-v100.json` and `soak-fast-v100.json`. They are synthetic events written to files, real collector, rotation/restart and concurrent SQL readers; **they are not a measurement of packet capture capacity nor a test of operation for days**.

<a id="alcance-y-publicación"></a>

## Scope and publication

The stable version corresponds to a local console, separate engine and authorized local response. Actual EDR: NOT CONFIGURED by owner's decision. Arm64, multi-user enterprise deployments, or distribution versions outside the matrix are not certified. Snort 3.13.2.0 remains the source code version listed on [official download page](https://www.snort.org/downloads), accessed November 9, 2026; The lab build contains the two documented patches.

GitHub Actions is ready but **NOT RUN remote**, because the repository is not published to this task. Run it and check it when publishing; Don't show a made-up badge of success. Release documentation: RELEASE.md.

<a id="evidencia-histórica-04"></a>

## Historical evidence 0.4

<a id="validación-040--2026-11-09"></a>

# Validation 0.4.0 — 2026-11-09

<a id="suite-local"></a>

## Local suite

`QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software python3 -m pytest -q -ra`: **41 PASS**, including three tests with real Snort (PCAP/PCAPNG validation and replay). Evidence: `artifacts/tests-v040.log`. Snort 3.13.2.0 with two local build patches; It is not presented as an official redistributed binary.

Coverage: normalization, unknown dates, invalid entries/quarantine, checkpoints/rotation/truncating/restart, rotated descriptor recovery, incomplete fragment, SQL/CIDR/SID/pagination, full export of 1200 alerts and secure CSV, case-preserving retention, PCAPNG/conversion/bytes, concurrent triage, versioned mappings, local GeoIP, telemetry, EDR contracts, proposals/audit and denial of unauthorized actions. GUI: scrollable service panel in small windows, navigation of all pages, ES/EN, selection, cases, 100,000 virtualized rows, service status queries without flicker or QML warnings.

<a id="integraciones-reales"></a>

## Real integrations

- `artifacts/advanced-admin-v040.log`: Kali, helper installed, native authorization, deployment and rollback of rules, rejection of invalid rule preserving profile, HOME_NET configuration and restoration. Firewall in own namespace: real traffic blocked/restored, TTL and foreign table preserved. Unmodified host firewall.
- `artifacts/ubuntu-host-firewall-v040.json`: Disposable Ubuntu KVM, host-scope response, real block, TTL, self-IP protection/loopback, out-of-policy rejection and revocation after disabling policy. Test network/table/policy deleted upon completion.
- `artifacts/collector-systemd-v040.json`: User systemd collector without GUI, ingest and restart without duplicating data.
- `artifacts/ubuntu-reboot-before.txt` / `ubuntu-reboot-after.txt`: VM reboot, active sensor and collector after boot. Kali did not reboot.
- `artifacts/ubuntu-live-sensor-v040.json`: Benign alert actually caught; `ubuntu-daq-shutdown-v040.log`: Checked afpacket switch and stop/restart.
- `artifacts/*-package-lifecycle-v040.json`: remove/purge depending on manager, launcher/menu removed, data preserved, reinstallation and restoration of the collector when it was active.

<a id="rendimiento"></a>

## Performance

`artifacts/benchmark-v040.json`: **5 second** synthetic runs at 1,000 and 10,000 events/s; 5,000 and 50,000 records, respectively, zero rejected/lost in that trial, 4.912 and 4.948 seconds measured. They do not include GUI or packet capture and are **not a long-term stability or performance test of Snort**. RSS reported by the testing process is not an isolated measurement of GUI consumption.

<a id="distribuciones-y-empaquetado"></a>

## Distributions and packaging

See [matrix](COMPATIBILITY_MATRIX.md) for actual desktop, available engine and SKIP. Offscreen source tests are complemented with an executable installed on a real graphical session. The screenshots are of the executed application, not generated mockups.

AppStream `validate --no-net`: PASS (a pedantic notice); desktop-file-validate: PASS. Built and installed DEB, RPM and Arch. `lintian` was not installed: NOT RUN; do not replace with PASS. GitHub CI defined, still NOT RUN. Attempting to reroll containers 0.4.0 did not access the Docker socket; It is not considered a success and was replaced by the KVM matrix.

<a id="límites-del-resultado"></a>

## Result limits

PASS accredits executed cases, not security certification. Actual EDR: NOT CONFIGURED, explicitly disabled. Engine not installed on Parrot/Fedora/Arch VMs: three SKIP engine tests, although the GUI and the remaining suite pass. No arm64 testing, production LAN capture, multi-user RBAC, external auditing, or long soak. Maintain visible limits when publishing a release.
