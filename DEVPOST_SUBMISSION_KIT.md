# Devpost Submission Kit — UGREEN AI NAS $46,000 Cash Hackathon

- **Hackathon**: UGREEN AI NAS Hackathon (Round 1 closes **Dec 16, 2026** — no hardware required!)
- **Project Name**: **NAS VaultGuard & Smart Archive Skill**
- **Primary Track**: **Automate Your Workflow**
- **Secondary Alignment**: **Bring Memories to Life** (pure-Python EXIF camera/capture-date extraction + chronological `YYYY/MM` memory archival + natural-language photo search)

---

## Devpost Tagline (1-Liner)

> Zero-dependency, local-first AI NAS Skill that audits duplicate waste, extracts EXIF photo & document metadata offline, answers natural-language queries, and reorganizes messy NAS folders via SHA-256 verified **Dry-Run -> Apply -> Rollback** with zero file deletion.

---

## Devpost Pitch ("About the Project")

### Inspiration
Home NAS owners and creative studios accumulate terabytes of raw `IMG_*` / `DSC_*` photos, duplicate family backups (`(1).jpg`), stale tax PDFs, and chaotic `Downloads/` folders. Cloud AI assistants require uploading private family photos and financial CSVs to third-party servers, while naive "AI organizer" scripts risk silently deleting or overwriting irreplaceable files.

### What It Does
**NAS VaultGuard & Smart Archive Skill** runs **100% locally on Python 3 stdlib (zero pip dependencies, zero cloud egress)** and ships both an agent-ready AI NAS Skill (`SKILL.md` + `ugos-skill-manifest.json`) and a sleek local Web Dashboard (`127.0.0.1:8788`):
1. **Read-Only Storage & Duplicate Audit**: Streams SHA-256 hashes over any sandboxed directory tree, computes exact duplicate groups and recoverable bytes, skips symlinks safely, and flags oversized, stale, and unorganized files.
2. **Pure-Python Metadata Extraction (No Pillow / No ExifTool)**: Parses PNG `IHDR` dimensions, JPEG `SOF0` dimensions + `APP1 EXIF IFD0` camera Make/Model/DateTime, SVG `viewBox`/`<title>`, Markdown titles/headings, CSV headers/row counts, and JSON top-level keys directly from raw bytes.
3. **Natural-Language Local Search**: Translates natural queries like `"photos from 2026 Sony"`, `"duplicates"`, `"invoices csv"`, `"stale"`, or `"> 500kb"` into structured filters + ranked metadata matches.
4. **Lossless Dry-Run -> Apply -> Rollback**: Never deletes a single file. Exact duplicates are safely quarantined to `Archive/Duplicates_Review/<hash>/` and raw photos are organized into `Archive/Photos/YYYY/MM/` using EXIF capture dates. Every move is SHA-256 pre-verified and logged in `.vaultguard_journal/<plan_id>.json` for one-click byte-for-byte rollback.

### How We Built It
- `src/nas_skill.py`: Core indexing, binary header parsers (PNG IHDR, JPEG SOF0 + TIFF/EXIF IFD0), natural-language search engine, and atomic move/rollback journal engine in pure Python 3.
- `src/server.py` + `public/index.html`: Zero-dependency `ThreadingHTTPServer` REST API + dark-mode interactive dashboard with storage breakdown bar, duplicate savings cards, smart search chips, and dry-run/apply/rollback controls.
- `SKILL.md` & `ugos-skill-manifest.json`: UGOS Pro / AI agent skill contract explicitly separating read-only tools from confirmation-guarded write tools.

### Why It Fits UGREEN AI NAS
- **Zero deployment friction** on UGOS Pro (pure Python 3, zero external wheels, tiny memory footprint, works offline on day 1).
- **Trustworthy by design** for family and studio storage: read-only default, zero deletion, sandboxed root enforcement, and verifiable rollback.

---

## 2-Minute Demo Video Script

1. **[0:00–0:20] Problem & Launch**: Show messy NAS folder (`Downloads/`, `Family_Backups/`, raw `IMG_*`, duplicate copies, loose stale `.txt`). Run `python3 src/server.py --port 8788` and open `http://127.0.0.1:8788`.
2. **[0:20–0:50] Storage Audit & Pure-Python EXIF**: Walk through the KPI cards (total files, duplicate savings, unorganized downloads, oversized/stale hygiene flags) and storage breakdown bar. Point out the extracted EXIF tags (`Sony ILCE-7M4`, `4032x3024`, `EXIF 2026:10:14`) and CSV/Markdown/SVG metadata extracted with zero external packages.
3. **[0:50–1:15] Natural-Language Memory & File Search**: Click filter chips (`photos from 2026`, `Sony Kyoto (EXIF)`, `duplicates`, `invoices csv`, `> 500kb`) showing instant local ranking and match-reason badges.
4. **[1:15–1:50] Dry-Run -> Apply -> Instant Rollback**: Click **1. Preview Dry-Run Plan**, inspect exact `src -> dst` moves (highlighting `0 files deleted` and `Archive/Duplicates_Review/`), click **2. Apply Safe Moves**, see the vault reorganize chronologically, then click **Rollback** in the Undo Journals table to restore the exact original directory tree byte-for-byte!
5. **[1:50–2:00] Skill Integration & Tests**: Show `SKILL.md`, `ugos-skill-manifest.json`, and `python3 -m unittest discover -s tests -v` passing 100%.

---

## GitHub Push Commands (Run Manually When Ready to Publish)

```bash
cd /Users/lennoxlv/.gemini/antigravity/scratch/first-100-usd/track08-ugreen-ai-nas-hackathon
git init -b main
git add README.md SKILL.md ugos-skill-manifest.json DEVPOST_SUBMISSION_KIT.md src/ public/ tests/
git commit -m "feat: NAS VaultGuard & Smart Archive Skill for UGREEN AI NAS Hackathon"

# Create public repo and push (when ready):
gh repo create nas-vaultguard-ugreen-skill --public --source=. --remote=origin --push
```
