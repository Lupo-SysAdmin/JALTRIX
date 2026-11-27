[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](SETUP.es.md)

<a id="primer-inicio--first-run--jaltrix-12"></a>

# First run — JALTRIX 1.2

A fresh installation opens the wizard, without simulated alerts. Demo mode is an explicit choice. Installing the GUI package does not download Snort or activate capture.

<a id="1-motor"></a>

## 1. Engine

The wizard looks for the configured executable, `snort` in PATH and the managed engine; runs `-V` as the desktop user, with a time limit. Distinguishes Snort 3, incompatible versions, absence and execution errors. **Detect again** checks again after installation; **Select engine...** accepts a custom path.

If it is missing, open the [official Snort 3 installation guide](https://docs.snort.org/start/installation) or [official downloads](https://www.snort.org/snort3). Follow the LibDAQ and Snort dependencies and steps for your distribution. Check the available package version before installing: `snort` may designate Snort 2, and is not available in all repositories. JALTRIX does not add repositories or run privileged downloads. The installation of the engine is manual, guided by these links; There is no automatic universal installer.

Please check `snort -V` and `snort --daq-list`. The managed service requires Snort 3 installed under `/usr` or `/opt`, files and directories owned by root and not writable by group or others, DAQ `afpacket`, systemd, Polkit and `setfacl` (package `acl`). An executable in the personal folder can be used for unprivileged playback, but not for system service.

<a id="2-sensor-existente-o-nuevo"></a>

## 2. Existing or new sensor

**Existing/external:** keep its service and rules. Configure [alert_json in Snort 3](https://docs.snort.org/start/alert_logging) and connect a local copy or a local file readable by your user. There is no need for a local engine to analyze that file. JALTRIX does not start or stop third-party services.

**New:** select interface, HOME_NET in CIDR and paste Snort 3 local rules. Review the operation and authorize with the native system window. It checks the engine, DAQ and rules before writing the configuration. The service uses a dedicated account, passive capture, and limited permissions. `/etc/jaltrix`, `/var/log/jaltrix`, and `jaltrix-sensor.service` are created; read access to the log is granted to the user who authorized it. The service is stopped and without automatic start. A collection of protection rules is not included; Coverage depends on rules and visible traffic.

An existing profile, service, or log directory is not overwritten. If there is a partial installation, check its files before recreating it. An existing profile has access to configure interface/HOME_NET and review rules. `lo` observes traffic from the computer itself; it does not protect the entire network.

<a id="3-alertas-y-arranque"></a>

## 3. Alerts and boot

**Start Service** and **Start with System** are separate decisions. Then press **Connect JALTRIX Alerts**, or select an existing `alert_json`. A successful read, even of an empty file, allows the actual console to be opened. Does not guarantee capture: an active service and a readable file are different states from having detected traffic. To verify the entire route, use an authorized laboratory rule and traffic.

The last successfully read LIVE connection is remembered per user. When reopening, the same file is followed, without starting or enabling services. If permissions are missing or lost, the wizard displays the problem and keeps actual data separate; It doesn't change to demo. The demo choice is also remembered. A REPLAY import does not replace the saved LIVE connection. Previous installations without saved preference see the wizard once.

You can go back from **Settings → Setup Wizard**, or `jaltrix --setup`. Closing the interface does not stop Snort. The stand-alone collector retains its separate controls in Service.

<a id="english"></a>

# Summary

New installations open the setup assistant with no simulated alerts. Demo is an explicit, remembered choice. The GUI package does not bundle or automatically install Snort. The assistant checks the engine version, links to official installation instructions, and detects it again after manual installation. It can read local alerts from an external sensor without a local engine.

Keep an existing sensor and connect its readable `alert_json`, or create a separate JALTRIX sensor using a root-owned Snort 3 installation under `/usr` or `/opt`, afpacket, systemd, Polkit and `acl`. Supply the interface, HOME_NET and your local rules. Native authorization is required; validation precedes configuration writes. Existing profiles are preserved. No protection ruleset is bundled. Creation leaves capture and boot startup disabled; enable them independently.

A successful LIVE file connection is remembered. Missing or unreadable files show a setup error instead of demo data. Opening the GUI never starts the sensor automatically. Use Settings → Setup assistant or `jaltrix --setup` to revisit setup. Engine/service availability, readable alerts and confirmed packet detection are separate facts.
