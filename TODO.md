# VulnWatch — TODO

## Watch `data/db.json` Size & Prevent Unbounded Growth

### Current Baseline
- `db.findings` is capped at **2,000** items (`lib/scanner.js`), with no age-based pruning.
- `db.scanLogs` is capped at **100** runs (`lib/scanner.js`).
- `writeDb()` (`lib/store.js`) writes pretty-printed JSON (`JSON.stringify(..., null, 2)`).
- No byte-size limit, server warning, or UI storage indicator exists yet.

### Planned Implementation
- [ ] Add `getStorageStats()` in `lib/store.js` (exact `data/db.json` file size in bytes, finding counts by status, scan log count, and warning/limit status).
- [ ] Expose storage stats from `server.js` (e.g., via `/api/dashboard` or `/api/storage`) and display a size indicator + warning badge in the UI (`public/index.html`, `public/app.js`).
- [ ] Add configurable retention settings (e.g., auto-prune `dismissed` and `acknowledged` findings older than N days while preserving `new` and `investigating` items).
- [ ] Add a hard byte-size guard in `writeDb()` (e.g., 10 MB default) that trims oldest `scanLogs` (keeping the latest 20), then oldest `dismissed` -> `acknowledged` findings, and switches to compact JSON if needed.
- [ ] Optional: Add a manual **Prune Now** button and optional gzip archiving (`data/archives/YYYY-MM.json.gz` using Node's built-in `zlib`) before removing old entries.
