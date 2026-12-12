# NAS VaultGuard & Smart Archive Skill

**Local-First AI NAS Skill & Interactive Dashboard for UGREEN AI NAS (`UGOS Pro`)**

> Zero external dependencies (Python 3 stdlib only). Read-only by default. Zero file deletion. SHA-256 verified dry-run -> apply -> rollback.

![Demo Preview](docs/preview.png)

## Quick Start

```bash
# Run the automated test suite (100% offline, zero pip installs)
python3 -m unittest discover -s tests -v

# Launch the interactive Web Dashboard (auto-seeds ./demo_vault on 127.0.0.1:8788)
python3 src/server.py --port 8788
```

See [SKILL.md](./SKILL.md), [ugos-skill-manifest.json](./ugos-skill-manifest.json), and [DEVPOST_SUBMISSION_KIT.md](./DEVPOST_SUBMISSION_KIT.md) for the AI NAS Skill schema and Devpost hackathon package.
