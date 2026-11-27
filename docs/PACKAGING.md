[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](PACKAGING.es.md)

<a id="paquetes-130"></a>

# Packages 1.3.0

`python3 tools/build_deb.py` generates DEB with private modules `/usr/lib/jaltrix`, `/usr/bin/jaltrix` launcher, menu, icon, AppStream, man page, documentation and licenses. Does not include engine, commercial rule sets or activate services. `postinst` normalizes own directory permissions to upgrade previous installations that were group-writable; does not change user data.

`python3 tools/source_archive.py` generates the tarball for RPM/Arch. Excludes engines, VM images, private databases, and original requirements document. RPM is built with `rpmbuild -bb packaging/rpm/jaltrix.spec`, placing the tarball in SOURCES of the topdir. Arch uses `packaging/arch/PKGBUILD` and local tarball with `makepkg` without root. The local recipe uses SKIP checksum; Before distributing it outside this tree, the hash of the final tarball must be fixed. It is not published in AUR.

Snort is detected by configuration/`JALTRIX_ENGINE`, PATH, managed profile `/usr/local/lib/jaltrix-engine/bin/snort`, or development build. nftables/Polkit/iproute2 are optional management capabilities, not requirements to open demo. A distribution without the specified graphical dependencies is not supported just by accepting `all`/`noarch`.

Data and settings reside outside the package, in XDG; removing/purging the package does not ask to delete evidence. A user-configured collector must be stopped/disabled before removing modules. The separate sensor must be administered separately; Removing the GUI does not delete an external installation.

Validations: desktop-file-validate, AppStream without network, DEB content/permissions inspection, installation and update on test machines. The matrix details the GUI/engine scope by distribution. Remote CI is defined but is not declared executed until it has results from GitHub Actions.

<a id="serie-10"></a>

## Series 1.0

The package is called `jaltrix`, it replaces the previous package and distributes scalable SVG icon in addition to the PNG. The full SVG logo is included in the interface. Debian incorporates copyright with DEP-5 format and distribution changelog; The full legal texts remain available within the application. The maintainer uses the chosen noreply address, not personal email.

SOURCES and DEB normalize times with SOURCE_DATE_EPOCH. The Arch recipe within sources still supports local building; the recipe prepared for publication in `dist/PKGBUILD-1.3.0` includes the specific SHA-256 of that tarball, avoiding a circular reference to the hash of a file that contains its own recipe.

The version is taken from `pyproject.toml` in the build scripts; native recipes declare the same version. `assemble_release.py` requires evidence of the current version, a fingerprint of the tested code, complete checks and hashes of the verified artifacts. Does not accept historical reports as a substitute for current controls. The manifest and hashes are generated after the packages are built and tested, avoiding circular references.
