[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](MIGRATION.es.md)

<a id="cambio-de-identidad-a-jaltrix-101"></a>

# Identity change to JALTRIX 1.0.1

The public name of the Python package, command, and module is `jaltrix`. The launcher and icon use `io.github.LupoSysAdmin.Jaltrix`. The managed sensor uses `jaltrix-sensor.service`, account `jaltrix-sensor`, `/etc/jaltrix`, `/var/log/jaltrix`, and `/usr/local/lib/jaltrix-engine`.

Snort remains Cisco's external engine; Its name and legal notices are retained. Rebranding this app does not modify third-party licenses or guarantee the legal availability of a brand.

<a id="instalaciones-nuevas"></a>

## New installations

They do not create any old identifiers. Installing the JALTRIX package does not automatically install the engine or enable capture, firewall, or EDR.

<a id="actualización-del-paquete-anterior"></a>

## Update from previous package

1. Close the interface and save a private copy of the data. In version 1.0.0: `snort-soc --backup /ruta/backup-antes-de-jaltrix.zip`. Also save the managed sensor configuration if it exists.
2. Temporarily stop the collector with `systemctl --user stop jaltrix-ingest.service`, if used. This does not disable its startup at login.
3. Install `jaltrix_1.0.1-1_all.deb` with `sudo apt install ./jaltrix_1.0.1-1_all.deb`; on Fedora use `sudo dnf install ./jaltrix-1.0.1-1.noarch.rpm`; in Arch `sudo pacman -U ./jaltrix-1.0.1-1-any.pkg.tar.zst`. The manager replaces `snort-soc-desktop`, removing the old command and menu.
4. If the previous managed sensor exists, run `jaltrix --migrate-system` and complete native authorization. The migration preserves rules, files, permissions, UID/GID, active/stopped state, and autostart. External configuration `/etc/snort` does not participate. The original unit and state are saved to `/var/lib/jaltrix/migration-1.0.1-*`. In the event of an error, an attempt is made to reverse the changes and restore the previous service. If there are custom units, overrides, or directory/account conflicts, it is stopped for review without blindly merging them.
5. Open `jaltrix`. Using the default directory migrates `$XDG_DATA_HOME/snort-soc-desktop` to `$XDG_DATA_HOME/jaltrix`, updates the collector unit, and maintains its startup preferences. If you stopped it manually in step 2, start it again from the interface and check its health. Explicit `--data-dir` preserves the chosen path.

Old data/config/engine/logs paths are preserved as compatibility links **on migrated installations only**. They allow you to open evidence with absolute paths and preserve external references. Do not delete them while old references exist. They are not additional packages or a second installation. The identity of the alerts and checkpoints is preserved: the same lines are not imported again due to the directory change.

If both data directories exist and contain different sets, the migration is rejected; both are preserved. Open the desired one with `--data-dir` and review/copy data before choosing one as default. Do not combine SQLite databases manually.

<a id="publicación"></a>

## Publication

Current installers and ZIPs only have JALTRIX in their name. References to the above identifier are limited to migration, package replacement relationships, testing, and historical evidence. They are necessary to update correctly; The software is not presented as an official Snort product.

Historical builds from this machine were archived under `.runtime/releases-before-jaltrix/`, excluded by Git and the tarball. Do not publish that folder. The current release is prepared in `dist/JALTRIX-1.0.1/` and `dist/JALTRIX-1.0.1-release.zip`.

## English upgrade summary

Back up and close the old GUI; stop the user collector if used. Install the new `jaltrix` package with your distribution's package manager. It replaces the old package and removes the old menu/launcher. Run `jaltrix --migrate-system` if you have the old managed sensor, then open `jaltrix` and restart any collector you stopped manually. Default user data migrates automatically; explicit custom data directories remain unchanged. Legacy symlinks preserve evidence paths. Existing rules and sensor running/boot states are retained. Conflicting directories, accounts and custom service overrides require review. Keep backups and do not remove compatibility aliases while old references remain.
