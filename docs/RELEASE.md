[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](RELEASE.es.md)

<a id="publicación-jaltrix-130"></a>

# JALTRIX 1.3.0 Release

<a id="alcance-de-la-versión-estable"></a>

## Stable version scope

**Local, native Linux console for a single operator**, with separate demo, alert/capture investigation, independent collection, rules and authorized local response. Stable means that the documented features passed the controls of this release; It is not a full commercial, legal or detection certification.

Real EDR remains out of scope because the owner has no provider. Multi-tenancy/enterprise RBAC, remote isolation, immutable remote auditing, self-encryption, commercial rules feed, and universal distribution support are not advertised. MITRE is explicit analyst mapping; GeoIP needs a local file from the operator. These capabilities are presented with their limits in UI and documentation.

<a id="novedades-130"></a>

## What's new 1.3.0

Optional local observability: reading journald and existing auditd logs, an additional versioned database, and a separate user service. Sources are enabled explicitly and respect the operator's permissions. The software does not automatically install auditd, change its rules, or grant administrative access.

The **System Events** view incorporates paged events, observed computers, feed configuration, and three explainable SSH mappings. Allows you to open existing cases with a timeline of evidence protected against retention. Matches are hypotheses to investigate, with verifiable identity and time windows; They do not trigger responses. To cross Snort and the host, it is required to expressly associate the selected local source. See [ES/EN guide](LOCAL_OBSERVABILITY.md).

The update preserves Snort databases and checkpoints, cases, notes and previous configuration. The packages carry the same JALTRIX identity as the previous version. Real sources are checked in the laboratory and synthetic tests, package tests and engine tests are distinguished; exact results in [VALIDATION.md](VALIDATION.md).

<a id="funciones-incorporadas-en-120"></a>

## Features added in 1.2.0

ES/EN first start wizard, Snort 3 detection, official guide to install it if it is missing, connection to existing sensors and optional creation of your own service with rule validation. The LIVE connection and the demo choice are remembered. Engine installation remains manual; it does not download or run automatically. See [SETUP.md](SETUP.md).

New sensor creation was tested with real Snort on Ubuntu: invalid rules rejected, existing profile preserved, creation stopped/disabled, and operator-readable benign UDP alert. The package does not activate the service during installation or update. Additionally, new installations were completed with native authorizations and post-power testing on Kali and Parrot; see [validation](VALIDATION.md) and [tutorials](TUTORIALS.md).

<a id="funciones-incorporadas-en-110"></a>

## Features added in 1.1.0

Offline world map with markers, countries and paginated browsing alerts; persistent local GeoIP database; tabs with classification counters; status bar and readability/actions improvements. See [GEOIP.md](GEOIP.md). Actual locations require a CSV from the operator; Land mapping is included.

<a id="archivos-que-acompañan-la-publicación"></a>

## Files that accompany the publication

- DEB for tested Debian platforms, RPM for Fedora and Arch native package.
- Tarball of **corresponding sources** with licenses, original SVGs, tools, tests and CI.
- SHA256SUMS, direct component inventory and release manifest.
- README ES/EN, changelog, security, backup instructions, matrix and test evidence.

The packages do not include modified Snort or redistributed Qt dependencies. The engine is installed separately. To redistribute the modified local build of the engine you need its separate source/patches/notices bundle; do not add `.runtime` to the release.

<a id="actualización-y-cambio-de-nombre"></a>

## Update and name change

Version 1.0.1 uses `jaltrix` as the package/command, `io.github.LupoSysAdmin.Jaltrix` as the graphical identity, and `jaltrix-sensor.service` for the managed sensor. The packages declare the replacement of the previous package. Read [MIGRATION.md](MIGRATION.md) before updating; documents copies, compatibility links, case preservation, and explicit sensor migration.

<a id="controles-de-publicación"></a>

## Publishing controls

Run pytest with real engine where available; Ruff review and formatting; desktop/AppStream and lintian validation; install/upgrade/remove across the compatibility matrix; replay PCAP/PCAPNG; laboratory response tests and prolonged ingestion test. Register SKIP for absent engine, do not convert it into PASS. The exact results are at VALIDATION.md.

`python3 tools/source_archive.py` produces a reproducible tarball with SOURCE_DATE_EPOCH. `python3 tools/build_deb.py` normalizes permissions and times. The release manifest verifies that the version and packaged assets correspond to the tested tree. The checksum proves integrity, not an identity signature.

<a id="paso-público-del-propietario"></a>

## Public release steps for the owner

Project repository: [Lupo-SysAdmin/JALTRIX](https://github.com/Lupo-SysAdmin/JALTRIX). For each release: enable Issues and Private Vulnerability Reporting, upload sources and run Actions, fix any remote bugs before marking the public release, and attach packages, sources, hashes, and notes. Do not claim that the remote CI passed before observing its result. Do not upload keys, VM images, `.runtime`, databases, private screenshots or the entire `artifacts` directory indiscriminately.

Maintainer: Jan Herrera. Public package identity: `281252544+Lupo-SysAdmin@users.noreply.github.com`, chosen by the owner to not expose personal mail. It is not a support mailbox. The GitHub button and package metadata point to the project repository.
