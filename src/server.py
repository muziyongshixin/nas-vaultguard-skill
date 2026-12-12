#!/usr/bin/env python3
"""
NAS VaultGuard & Smart Archive Skill — Local Web Dashboard & JSON API Server
Zero external dependencies (Python 3 standard library only).
Listens on 127.0.0.1:8788 by default.
"""

from __future__ import annotations

import argparse
import json
import mimetypes
import sys
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional
from urllib.parse import parse_qs, urlparse

SRC_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SRC_DIR.parent
PUBLIC_DIR = PROJECT_ROOT / "public"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from nas_skill import (
    apply_organization_plan,
    build_organization_plan,
    list_journals,
    rollback_plan,
    scan_vault,
    search_vault,
    seed_demo_vault,
)


class VaultGuardServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        vault_root: Path,
        *,
        oversized_mb: float = 1.0,
        stale_days: int = 180,
        allow_custom_roots: bool = False,
    ) -> None:
        super().__init__(server_address, VaultGuardHandler)
        self.vault_root = vault_root.resolve()
        self.oversized_mb = oversized_mb
        self.stale_days = stale_days
        self.allow_custom_roots = allow_custom_roots


class VaultGuardHandler(BaseHTTPRequestHandler):
    server: VaultGuardServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:
        # Quiet clean logging during unit tests or normal runs
        if getattr(self.server, "quiet", False):
            return
        super().log_message(format, *args)

    def _send_json(self, payload: Dict[str, Any], status: int = HTTPStatus.OK) -> None:
        body = (json.dumps(payload, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, file_path: Path) -> None:
        if not file_path.is_file():
            self._send_json({"error": "Not found"}, status=HTTPStatus.NOT_FOUND)
            return
        mime, _ = mimetypes.guess_type(str(file_path))
        content = file_path.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", (mime or "application/octet-stream") + ("; charset=utf-8" if (mime or "").startswith("text/") else ""))
        self.send_header("Content-Length", str(len(content)))
        self.end_headers()
        self.wfile.write(content)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", "0") or "0")
        if length <= 0:
            return {}
        if length > 5 * 1024 * 1024:
            raise ValueError("Request body exceeds 5 MB limit.")
        raw = self.rfile.read(length)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("JSON request body must be an object.")
        return data

    def _resolve_root(self, requested: Optional[str]) -> Path:
        if not requested:
            return self.server.vault_root
        candidate = Path(requested).resolve()
        if candidate == self.server.vault_root:
            return candidate
        if not self.server.allow_custom_roots:
            raise PermissionError("Custom root paths are restricted to the configured sandboxed vault root.")
        if not candidate.is_dir():
            raise FileNotFoundError(f"Directory not found: {candidate}")
        return candidate

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path
        qs = parse_qs(parsed.query)

        try:
            if route == "/" or route == "/index.html":
                self._send_file(PUBLIC_DIR / "index.html")
                return
            if route == "/api/health":
                self._send_json({
                    "ok": True,
                    "service": "nas-vaultguard-skill",
                    "vault_root": str(self.server.vault_root),
                    "read_only_default": True,
                    "zero_deletion": True,
                })
                return
            if route == "/api/scan":
                root = self._resolve_root(qs.get("root", [None])[0])
                oversized_mb = float(qs.get("oversized_mb", [str(self.server.oversized_mb)])[0])
                stale_days = int(qs.get("stale_days", [str(self.server.stale_days)])[0])
                report = scan_vault(root, oversized_mb=oversized_mb, stale_days=stale_days)
                report["journals"] = list_journals(root)
                self._send_json(report)
                return
            if route == "/api/search":
                root = self._resolve_root(qs.get("root", [None])[0])
                query = qs.get("q", [""])[0]
                limit = int(qs.get("limit", ["50"])[0])
                idx = scan_vault(root, oversized_mb=self.server.oversized_mb, stale_days=self.server.stale_days)
                self._send_json(search_vault(idx, query, limit=limit))
                return
            if route == "/api/journals":
                root = self._resolve_root(qs.get("root", [None])[0])
                self._send_json({"root": str(root), "journals": list_journals(root)})
                return

            # Static asset under public/
            rel = route.lstrip("/")
            candidate = (PUBLIC_DIR / rel).resolve()
            try:
                candidate.relative_to(PUBLIC_DIR.resolve())
            except ValueError:
                self._send_json({"error": "Forbidden"}, status=HTTPStatus.FORBIDDEN)
                return
            self._send_file(candidate)
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.FORBIDDEN)
        except FileNotFoundError as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.NOT_FOUND)
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        route = parsed.path

        try:
            body = self._read_json_body()
            root = self._resolve_root(body.get("root"))

            if route == "/api/plan":
                plan = build_organization_plan(
                    root,
                    quarantine_duplicates=bool(body.get("quarantine_duplicates", True)),
                    organize_unorganized=bool(body.get("organize_unorganized", True)),
                    organize_all_by_category=bool(body.get("organize_all_by_category", False)),
                    oversized_mb=float(body.get("oversized_mb", self.server.oversized_mb)),
                    stale_days=int(body.get("stale_days", self.server.stale_days)),
                )
                self._send_json(plan)
                return

            if route == "/api/apply":
                plan = body.get("plan")
                if not isinstance(plan, dict):
                    # Rebuild deterministically from options if caller passed plan_id or options directly
                    plan = build_organization_plan(
                        root,
                        quarantine_duplicates=bool(body.get("quarantine_duplicates", True)),
                        organize_unorganized=bool(body.get("organize_unorganized", True)),
                        organize_all_by_category=bool(body.get("organize_all_by_category", False)),
                        oversized_mb=float(body.get("oversized_mb", self.server.oversized_mb)),
                        stale_days=int(body.get("stale_days", self.server.stale_days)),
                    )
                result = apply_organization_plan(root, plan)
                self._send_json(result)
                return

            if route == "/api/rollback":
                plan_id = body.get("plan_id")
                if not isinstance(plan_id, str) or not plan_id:
                    raise ValueError("plan_id is required for rollback.")
                result = rollback_plan(root, plan_id)
                self._send_json(result)
                return

            self._send_json({"error": "Endpoint not found"}, status=HTTPStatus.NOT_FOUND)
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.FORBIDDEN)
        except FileNotFoundError as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.NOT_FOUND)
        except (ValueError, FileExistsError, json.JSONDecodeError) as exc:
            self._send_json({"error": str(exc)}, status=HTTPStatus.BAD_REQUEST)


def create_server(
    host: str = "127.0.0.1",
    port: int = 8788,
    vault_root: Optional[Path] = None,
    *,
    oversized_mb: float = 1.0,
    stale_days: int = 180,
    allow_custom_roots: bool = False,
    quiet: bool = False,
) -> VaultGuardServer:
    root = (vault_root or (PROJECT_ROOT / "demo_vault")).resolve()
    if vault_root is None:
        seed_demo_vault(root)
    srv = VaultGuardServer(
        (host, port),
        root,
        oversized_mb=oversized_mb,
        stale_days=stale_days,
        allow_custom_roots=allow_custom_roots,
    )
    srv.quiet = quiet  # type: ignore[attr-defined]
    return srv


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="NAS VaultGuard & Smart Archive Dashboard Server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8788)
    parser.add_argument("--root", default=None, help="Sandboxed NAS directory to index (defaults to auto-seeded ./demo_vault)")
    parser.add_argument("--oversized-mb", type=float, default=1.0, help="Oversized threshold in MB (default 1.0 for demo)")
    parser.add_argument("--stale-days", type=int, default=180)
    args = parser.parse_args(argv)

    root = Path(args.root).resolve() if args.root else None
    srv = create_server(
        args.host,
        args.port,
        root,
        oversized_mb=args.oversized_mb,
        stale_days=args.stale_days,
    )
    actual_host, actual_port = srv.server_address
    print(f"NAS VaultGuard & Smart Archive Dashboard listening on http://{actual_host}:{actual_port}")
    print(f"Sandboxed vault root: {srv.vault_root} (read-only by default, zero deletion)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down cleanly...")
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
