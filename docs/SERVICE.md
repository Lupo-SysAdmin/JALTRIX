[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](SERVICE.es.md)

<a id="servicio-del-sensor--120"></a>

# Sensor Service — 1.2.0

The [First Start Wizard](SETUP.md) can create a new profile with a Snort 3 installed and rules chosen by the user. It is explicitly authorized and is stopped.

In Service, **Manage real service** exits demo. Start/Stop exclusively controls `jaltrix-sensor.service`. **Boot with system** enables booting independently: stopping does not disable the next boot. The status is confirmed after the operation; The periodic query does not recreate the dashboard or display a loading status for each poll.

Non-root GUI, native Polkit authorization, dedicated sensor account and limited capabilities. The GUI package does not install an engine or activate capture. `tools/install_lab_sensor.py` is a lab installer for the local engine; refuses to overwrite an existing profile. The managed profile uses `/usr/local/lib/jaltrix-engine`, `/etc/jaltrix`, and `/var/log/jaltrix/alert_json.txt`, separate from external installations.

Old lab profile captures **loopback** with DAQ `afpacket`, benign marker rule and checksum disabled by local offload. It does not protect the LAN. Configure interface/HOME_NET from the GUI shows differences, validates with Snort and requests authentication. Review traffic rules and visibility before using another interface.

<a id="recolector-independiente"></a>

## Independent collector

`jaltrix-ingest.service` is a **user** unit: follows file and updates SQLite with GUI closed, boots on login, no network listener. It does not require root and requires log read permission. The sensor can be started by powering up the system before that session; They are different services. Linger is not automatically enabled.

Start collector writes its configuration and enables the unit; stopping does not remove its enablement. To disable: `systemctl --user disable --now jaltrix-ingest.service`. The GUI can reconnect your source. A writer lock, transactional checkpoint, health and rotation recovery are used. Optional retention 0–3650 days, where 0 disables deletion; protects events linked to cases. Check rotation limits at SECURITY.md.

<a id="evidencia"></a>

## Evidence

In Kali: start/stop, enable/disable, native authentication, real benign UDP alert, permissions and validated deployment/rollback. Restored **stopped/boot disabled**; the owner host was not restarted. Independent collector and reset with checkpoint: PASS.

On Ubuntu KVM: full boot after reboot with sensor and collector enabled, desktop operational and no reimport of previous events: PASS. The transition to DAQ afpacket was verified with a real alert and stop/restart of about 0.16 seconds on that VM; it is not a universal latency guarantee.
