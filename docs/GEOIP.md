[![Español](https://img.shields.io/badge/Language-Espa%C3%B1ol-39D3C5?style=for-the-badge)](GEOIP.es.md)

<a id="mapa-de-amenazas--jaltrix-11"></a>

# Threat map — JALTRIX 1.1

Open **Threat Map** from the menu, press **Explore** on the Dashboard map or run `jaltrix --map`. The entire map works locally - no browser, API, token or connection to map services required.

<a id="lectura-e-interacción"></a>

## Reading and interaction

- The summary counts **all alerts in the query** from the selected source, with search, severity, interval and classification; not just the 500 rows on the table page.
- The countries show alerts, different source IPs and percentage of the alerts located. Percentages are rounded to one decimal place.
- Clicking a country filters the markers and the bottom list. Tapping a marker selects its location. Multiple IPs with the same country/coordinates are grouped into one marker.
- The list below pages 100 by 100. Clicking on an alert opens its inspector and allows you to create a case. Selecting the map does not silently change the overall table's filters or the scope of its exports.
- +/− buttons zoom in/out; Dragging moves the enlarged map. ↺ resets the scale. Markers and countries are also keyboard-accessible controls.
- Up to 1000 locations, sorted by frequency, are drawn in the chosen view; a notice indicates if there are more. Totals and paginated scan still include all.

**No location** includes private/reserved IPs, missing addresses, and public addresses with no database match. They are not placed in invented coordinates. The location of an IP is approximate: it can point to a provider, VPN or shared infrastructure; it does not identify a person or demonstrate the physical origin of an attacker.

<a id="base-geoip-real"></a>

## Real GeoIP database

World mapping is included, but **a global IP geolocation base is not included**. Import a local database with **Local GeoIP Base**. The operator must have authorization/license for its data; JALTRIX does not download or redistribute commercial databases.

UTF-8 CSV up to 8 MiB, with these exact five columns:

```csv
network,country,latitude,longitude,source
```

Each row contains a canonical IPv4/IPv6 CIDR network, two uppercase letter country code, latitude −90 to 90, longitude −180 to 180, and non-empty provenance. If several networks match, the most specific one is used. Use verified ranges and coordinates from your provider, not example values, to classify real traffic.

The application validates the import and saves a private copy `geoip.csv` in its data directory. The copy persists after closing, is included in user backups, and does not depend on preserving the original CSV. An invalid CSV does not replace the valid database. The SHA-256 fingerprint identifies the data file used by the summary.

<a id="demostración"></a>

## Demo

In DEMO, six **synthetic** locations are assigned to the fixture's reserved addresses. The screen and the small map announce this explicitly. Those assignments are not used for LIVE or REPLAY alerts. Real documentation-range and private IP addresses remain unlocated.

<a id="categorías-y-estado-operativo"></a>

## Categories and operational status

The Dashboard tabs show the fixture categories in DEMO. In LIVE/REPLAY they show **the original Snort classification** (`class`), with their own names and counters. “Malware” or “Scanning” is not inferred by the country of an IP or by vague matches in the message. The counter for each tab respects search/severity/interval and is calculated before applying the selected tab; `Todas` shows the sum.

The top bar distinguishes the local service, mode, configured interface, recent collector status, and time of the last alert from the source. The service is queried without interactive authorization and without clearing the UI during the query. **An active service does not imply verified packet capture**. No packet rates or loaded rules are presented without verifiable measurement. The last alert comes from the selected file, not necessarily from the local sensor.

<a id="cartografía"></a>

## Cartography

Natural Earth 1:110m earth silhouettes in equirectangular projection, without political borders. Public domain data under [Natural Earth terms](https://www.naturalearthdata.com/about/terms-of-use/). The application includes the notice, origin, and hash of the GeoJSON used to derive the SVG. There are no external requests during viewing.

## English summary

The offline map summarizes the entire filtered source query, groups source IPs by country/location and provides paginated alert drilldown. Real data requires a locally imported, properly licensed GeoIP CSV with `network,country,latitude,longitude,source` columns, at most 8 MiB. The validated private copy persists across restarts. Private/reserved and unmapped IPs remain unlocated. Demo locations are explicitly synthetic and never applied to real alerts. Coordinates do not identify an attacker. Native Snort classification tabs and the local service status strip do not imply packet capture or threat attribution. Map land geometry is public-domain Natural Earth data.
