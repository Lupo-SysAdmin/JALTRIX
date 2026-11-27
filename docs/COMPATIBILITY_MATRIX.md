[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](COMPATIBILITY_MATRIX.es.md)

<a id="compatibilidad-130--2026-11-12"></a>

# Compatibility 1.3.0 — 2026-11-12

| amd64 platform | Tested package/desktop | Final suite | GUI and update |
|---|---|---|---|
| Kali 2026.3 | DEB; VM with explicit Xvfb as user | 179 PASS, Snort 3.12.2.0 | PASS: ES/EN, 1080×720, data and sensor preserved |
| Ubuntu 26.04.1 LTS | DEB; KVM, Xfce/Xorg | 179 PASS, real engine | PASS; real journald/auditd and independent service |
| Parrot Security 7.4 | DEB; Owner VM, KDE/Wayland using Xwayland | 179 PASS, Snort 3.1.82.0 | PASS; Qt style, ES/EN, 1080×720 and preserved sensor |
| Arch rolling | pacman package .pkg.tar.zst built with makepkg; KVM, Xfce | 176 PASS / 3 SKIP | PASS; without engine, explicit SKIP of its three tests |
| Fedora 44 Cloud | RPM; KVM, Xfce/Xorg | 176 PASS / 3 SKIP | PASS; without engine; audit read denial correctly diagnosed |

The host Kali's local suite got 179 PASS with Snort 3.13.2.0. Data from 1.2.0 was compared before and after installing the new package; cases, checkpoints, notes and sensor configuration were preserved. Additionally, installed application files were compared with verified sources on a byte-by-byte basis. Detailed versions and screenshots are in [evidence 1.3.0](evidence/1.3.0/validation.json).

The DEB is not universal: it requires the declared Python/Qt/PySide versions. Arm64, Ubuntu 24.04, Fedora 45 and untested distributions are not certified. In Arch the file `.pkg.tar.zst` is the native package that installs pacman; the published PKGBUILD sets the hash of the corresponding tarball. It has not been published in AUR.

VM Python: Kali 3.14.8, Ubuntu 3.14.4, Arch 3.14.9, Fedora 3.14.3 and Parrot 3.13.5. GitHub Actions adds Python 3.11–3.14, but does not replace testing real Snort or distributions. Linux sources require operator permissions and, for auditd, existing logs and rules; a GUI that opens correctly does not test detection coverage.

The original lab images were verified with hashes from the vendors. Evidence of previous versions is preserved in [VALIDATION.md](VALIDATION.md) and the Git history; No old firewall, host reboot, or long duration tests that have not been repeated are attributed to this delivery.
