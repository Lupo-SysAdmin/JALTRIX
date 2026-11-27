[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](USER_GUIDE.es.md)

<a id="manual-operativo-100"></a>

# Operational Manual 1.0.0

<a id="alertas-e-investigación"></a>

## Alerts and investigation

In Settings, import an `alert_json` or follow an accessible file. LIVE mode means tracking a source, it does not by itself prove that the sensor is healthy. DEMO uses separate data. The unknown date is kept as unknown; Temporal filters do not invent dates.

Search for free text, `src:192.0.2.0/24`, `dst:198.51.100.1`, `sid:1000001`, `gid:1`, `proto:UDP`, `port:9999`, or a CIDR without a prefix for both ends. Terms are combined with AND. The table pages by SQL; interval/source and topology plots span that page. The map and classification counters span the entire query. Export JSON/CSV loops through the entire query and preserves filters/origin. Do not export sensitive evidence without reviewing the destination.

Selecting an alert allows triage with notes, tags and favorites; creating a case preserves the association. Triage exceptions have signature/IP and expiration: they note the match, without hiding it or changing detection rules.

<a id="capturas-y-reglas"></a>

## Captures and rules

Opening PCAP/PCAPNG in the browser preserves a verified hash copy. Inspect metadata, search for packets, select bytes, or open with the registered external application. The hexadecimal view is limited to 256 bytes per packet. To analyze with Snort, select engine and rules and execute replay. No network traffic is captured on replay.

The parser supports Ethernet/VLAN and basic IPv4/IPv6 decoding; It is not intended to replace Wireshark. PCAPNG conversion requires timestamps and a uniform link type; Legacy blocks or unsupported formats are explicitly rejected.

Creating a rule from an alert generates a broad draft that must be reviewed. Validate with Snort; to deploy, check the diff and authorize in the system window. The deployment replaces `local.rules` of the managed profile, it does not add rules to external configurations. Rollback restores the previous profile and restarts only if it was active.

<a id="servicio-y-continuidad"></a>

## Service and continuity

The sensor and the collector are independent. Start/stop and system boot control `jaltrix-sensor.service`. The `jaltrix-ingest.service` collector belongs to the user, follows the log with the window closed and starts when logging in. Stopping it does not disable its startup at login; use `systemctl --user disable --now jaltrix-ingest.service` to disable it. Check health and log reading permissions. The optional retention is applied by ingestion time and respects cases.

<a id="contexto-y-respuesta"></a>

## Context and response

Traffic shows actual counters for the chosen interface. Topology represents alert relationships, not an infrastructure scan. ATT&CK requires exact signature `gid:sid:rev`, technique, confidence, and manual justification. GeoIP uses local CSV with `network,country,latitude,longitude,source` header, approximate coordinates and provenance; does not consult external services.

The firewall is disabled until an administrative policy of allowed destinations is configured. Choose laboratory or host scope, IP and TTL, review, provide reason and authenticate. Check status or revoke; the kernel expires the block even if the GUI is closed. Host response was not enabled on the owner's Kali. Host testing was performed within a disposable VM.

Isolate/restore by EDR remains disabled until connecting and testing a real provider. Do not confuse local blocking of an IP with isolation of a remote endpoint.

<a id="copia-de-seguridad-y-recuperación-10"></a>

## Backup and recovery (1.0)

Settings → Save Backup creates a private ZIP outside the data directory. Includes databases using SQLite snapshots, preferences, evidence, and a SHA-256 inventory. Does not include sensor configuration in `/etc`, systemd units, or firewall status. Each database is individually consistent; to simultaneously preserve all stores, stop the collector and close other windows before copying. The ZIP is not encrypted.

`jaltrix --backup /ruta/copia.zip` can also be executed. To recover, close the GUI and use `jaltrix --restore /ruta/copia.zip --data-dir /ruta/directorio-nuevo`. The destination must be nonexistent: the restore rejects overwrites, unsafe paths, and invalid hashes. Check later with `jaltrix --data-dir /ruta/directorio-nuevo`. Services and capture are not activated when restoring. Keep the previous folder until you check cases, evidence, and settings.

<a id="atajos-de-teclado"></a>

## Keyboard shortcuts

- **Ctrl+Q**: close JALTRIX using the same closing path as the window button. It does not stop the sensor or the independent collector.
- **Ctrl+K**: focus the search.

<a id="mapa-pestañas-y-barra-de-estado"></a>

## Map, tabs and status bar

See [GEOIP.md](GEOIP.md) to import a local database, explore countries/markers and open alerts, distinguish demo from real locations, and understand the range of counters and sensor states.

<a id="primer-inicio-120"></a>

## First start (1.2.0)

See [SETUP.md](SETUP.md). The wizard opens on new installations and can be reopened from Settings; the console remembers the last successful LIVE connection.
