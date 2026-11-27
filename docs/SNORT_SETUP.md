[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](SNORT_SETUP.es.md)

<a id="motor-local-de-laboratorio"></a>

# Local laboratory engine

Target version consulted: Snort 3.13.2.0, official release https://github.com/snort3/snort3/releases/tag/3.13.2.0. LibDAQ 3.0.29.

Official sources were compiled at `.runtime/`, ignored by Git. The interface does not include or redistribute the engine binary. The resulting build is identified as **3.13.2.0 + local patches**:

1. `packaging/patches/snort-3.13.2.0-appid-linkage.patch`: Removes `inline` from an external definition used from other build units. Unpatched build fails when linking `appid_log`.
2. `packaging/patches/snort-3.13.2.0-isolated-rpath.patch`: Honor RPATH to load LibDAQ from private prefix. Without this, the host's DAQ 3.0.24 was loaded. Final build confirmed with DAQ 3.0.29.0.

Dependencies installed with owner authentication: libpcap-dev, libdumbnet-dev, libluajit-5.1-dev, libhwloc-dev, flex, bison, libtool, autoconf, automake. APT updated libpcap to 1.11.0 and installed its dependencies; The system Snort service was not installed or activated. The host already had CMake/Ninja, compiler and other required libraries.

Reproduce the build: `tools/build_engine.sh`. Script with fixed versions and hashes of downloaded files, and versioned patches in the repository. Requires development dependencies. It does not ask for root or modify `/etc/snort`. Logs of this execution in `.runtime/*build*.log`.

This build has Hyperscan, LibML, Brotli and Libunwind disabled due to the absence of those optional dependencies. No support for its features is announced. Laboratory rules only detect a benign UDP marker; They are not equivalent to a protection ruleset.

`engine.replay` first validates `-T`, copies PCAP/rules to a runtime directory, generates its own minimal Lua profile, and runs `-r` as a normal user. Preserves SHA-256 evidence/rules, output, and metadata. Checksum is disabled with `-k none` for replay and this setting is recorded. It never uses shell for file arguments. Maximum PCAP 1 GiB, maximum replay rules 8 MiB, timeout 90 s. PCAPNG is rejected with explanation.

`seconds` of the JSON allows converting to UTC. A `timestamp` without year/zone is preserved without creating a date. Priority 1 → High, 2 → Medium, 3 → Low; the rest → No information. Criticality is not automatically derived. The action `allow` or `would_drop` is never presented as a block.
