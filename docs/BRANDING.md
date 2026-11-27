[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](BRANDING.es.md)

<a id="identidad-jaltrix"></a>

# JALTRIX Identity

Jan Herrera contributed two transparent SVG files on November 9, 2026 and requested to replace the previous emblem with them:

- `design/branding/jaltrix-logo.svg`: full copy of JALTRIX_LOGO_VECTOR_TRANSPARENTE.svg, original full logo preserved for the repository image and presentation material.
- `design/branding/jaltrix-icon.svg`: full copy of JALTRIX_ICONO_VECTOR_TRANSPARENTE.svg, shield for launcher, windows/Alt+Tab and packages.

The SVGs are distributed in `src/jaltrix/ui`, and the shield in the Linux theme `hicolor/scalable/apps`. The backup PNGs are rendered from those same SVGs with `python3 tools/render_branding.py` (librsvg/PyGObject/Cairo), with no imaging or added backgrounds. The SVG does not contain external images or executable code. The application preserves proportions and transparency.

The original ones provided replace the previous wolf in the new packages. The previous design history remains in the working tree, but is not included in the new version tarball. These SVGs are not attributed a generation provenance not declared by the owner. Its authorized incorporation does not certify exclusivity of rights or availability of the JALTRIX brand.

Since 1.0.1, package `jaltrix`, command `jaltrix`, identifier `io.github.LupoSysAdmin.Jaltrix`, data directories, and service `jaltrix-sensor.service` are adopted with the migration described in [MIGRATION.md](MIGRATION.md) to preserve preferences and cases. Snort identifies the external engine and preserves its warnings.

In 1.3.0, at the direction of the owner, the sidebar and About use `jaltrix-emblem.svg` / `app-emblem.svg`: a variant of the original shield without the `network-globe` outer decorative group in the footer or the full logo typographic block. Retains shield, radar, nodes, lock, orbit and transparency. The two original SVGs and the main image in the repository are left unchanged. The launcher and Alt+Tab icons retain their previous variant. The emblem backing PNG is also rendered directly from the SVG.
