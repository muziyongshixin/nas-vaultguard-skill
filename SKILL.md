---
name: nas-vaultguard-smart-archive
description: Local-first AI NAS skill for UGREEN UGOS Pro / OpenClaw agents. Audits NAS storage, detects exact SHA-256 duplicate waste, extracts pure-Python photo EXIF & document metadata, runs natural-language file search, and executes deterministic dry-run -> apply -> rollback organization plans with zero file deletion.
version: 1.0.0
license: Apache-2.0
tracks:
  - Automate Your Workflow
  - Bring Memories to Life
---

# NAS VaultGuard & Smart Archive Skill

A zero-dependency Python 3 AI NAS Skill designed for **UGREEN AI NAS** (`UGOS Pro`) and local AI agents. It keeps family memories and creative studio archives private, indexed, deduplicated, and organized without ever sending files to external clouds or deleting user data.

## Safety Guarantees

1. **Read-Only by Default**: `scan`, `search`, and `plan` never mutate files on disk.
2. **Zero File Deletion**: `apply` only moves files within the explicitly sandboxed NAS root; exact duplicate copies are safely routed to `Archive/Duplicates_Review/<sha256_prefix>/` for human review.
3. **SHA-256 Verified Rollback**: Every applied move is pre-verified and recorded in `<root>/.vaultguard_journal/<plan_id>.json`. Running `rollback` verifies every destination SHA-256 and restores the exact original directory tree and cleans up empty directories created by the plan.
4. **Symlink & Path-Traversal Safe**: Symlinks are never followed or mutated; all source and target paths are strictly resolved inside the configured vault root.

## Agent Tools

| Tool Name | Mode | Purpose |
|---|---|---|
| `vaultguard_scan` | Read-only | Index vault tree by category/date/size/SHA-256, detect exact duplicate waste, flag oversized/stale/unorganized downloads, extract pure-Python metadata (PNG/JPEG+EXIF/SVG/Markdown/JSON/CSV). |
| `vaultguard_search` | Read-only | Natural-language search supporting years (`2026`), months, EXIF camera models (`Sony`), size filters (`> 500kb`), categories (`photos`), extensions (`csv`), and hygiene flags (`duplicates`, `stale`, `unorganized`). |
| `vaultguard_plan` | Read-only | Generate a deterministic dry-run move plan (`plan_<hash>`) organizing raw photos chronologically (`Archive/Photos/YYYY/MM/`) and quarantining exact duplicate copies without deleting anything. |
| `vaultguard_apply` | Guarded Write | Execute a reviewed dry-run plan strictly within the sandboxed root after re-verifying every source file's SHA-256, writing an atomic undo journal. |
| `vaultguard_rollback` | Guarded Write | Restore every move from a recorded `plan_id` journal back to its exact original path after verifying destination SHA-256 hashes. |

## Quick Commands

```bash
# 1. Seed a sample NAS vault and inspect storage + duplicates (read-only)
python3 src/nas_skill.py demo-seed ./demo_vault
python3 src/nas_skill.py scan ./demo_vault --oversized-mb 1

# 2. Natural-language memory & file search
python3 src/nas_skill.py search ./demo_vault "photos from 2026 Sony"
python3 src/nas_skill.py search ./demo_vault "duplicates"

# 3. Deterministic Dry-Run -> Apply -> Rollback
python3 src/nas_skill.py plan ./demo_vault --out /tmp/vault_plan.json
python3 src/nas_skill.py apply ./demo_vault /tmp/vault_plan.json
python3 src/nas_skill.py rollback ./demo_vault <plan_id>

# 4. Launch the interactive local Web Dashboard (127.0.0.1:8788)
python3 src/server.py --port 8788
```
