[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](CONTRIBUTING.es.md)

<a id="contribuir"></a>

# Contribute

Python >=3.11, PySide6 >=6.8,<7 and pytest. Run `QT_QPA_PLATFORM=offscreen QT_QUICK_BACKEND=software python3 -m pytest -q -ra`. Engine tests require Snort and report SKIP if it does not exist. Do not replace a real result with a mock presented as an integration.

Separate demo/live/replay data, translate ES/EN interface strings, maintain rootless GUI and justify permissions. Accompany functional changes with meaningful regression tests and document limitations. Do not upload private screenshots, credentials, VM images, or engine binaries. Privileged tests are carried out only in our own laboratories and their scope is reviewed; host ones require disposable VM.

Code contributions are distributed under GPL-3.0-or-later. Declare provenance and license of added assets/dependencies. Review `SECURITY.md` before reporting sensitive issues.

Static checks: `ruff check src tests tools`; format: `ruff format --check src tests tools`. The versioned configuration enables F/E9. Package tests run on disposable VMs, never changing production rules.

## Documentation languages

Write the default README and project documentation in American English. Maintain Latin American Spanish counterparts in `.es.md` files and keep both language buttons working. Update both languages when behavior or validation scope changes. `README.en.md` remains an English compatibility copy of `README.md`.
