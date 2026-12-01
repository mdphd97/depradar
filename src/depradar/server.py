"""Lightweight Local Interactive Server for DepRadar.
Uses Python standard library http.server to provide zero-dependency live visualization,
real-time re-scanning, and safe directory pruning.
"""

import json
import shutil
import platform
import webbrowser
from pathlib import Path
from http.server import HTTPServer, BaseHTTPRequestHandler
from typing import Dict, Any, Optional

from .graph import build_graph
from .generator import generate_html
from .models import get_default_output_dir
from .diff import save_snapshot, list_snapshots
from .audit import audit_packages
from .history import get_timeline_events, load_last_refresh_diff

PROTECTED_REL_NAMES = {".ssh", ".gnupg", ".aws", ".kube", ".agents", ".env", ".bashrc", ".zshrc", ".profile"}
MAX_POST_BODY_BYTES = 64 * 1024


def is_allowed_origin(origin: Optional[str], port: int) -> bool:
    """Validates that an Origin header matches the local loopback server."""
    if not origin:
        return True
    allowed = {
        f"http://localhost:{port}",
        f"http://127.0.0.1:{port}",
    }
    return origin.rstrip("/") in allowed


def is_safe_prune_target(target: Path, home: Path) -> bool:
    """Ensures prune requests stay strictly inside user home and avoid critical/sensitive paths."""
    try:
        resolved_target = target.resolve()
        resolved_home = home.resolve()
    except Exception:
        return False

    if resolved_target == resolved_home or resolved_target == Path("/") or len(resolved_target.parts) < 3:
        return False

    try:
        rel = resolved_target.relative_to(resolved_home)
    except ValueError:
        return False

    if not rel.parts or rel.parts[0] in PROTECTED_REL_NAMES:
        return False

    if len(rel.parts) >= 2 and rel.parts[0] == ".config" and rel.parts[1] == "depradar":
        return False

    return True


class DepRadarHandler(BaseHTTPRequestHandler):
    graph_data_cache: Optional[Dict[str, Any]] = None

    def log_message(self, format, *args):
        # Quiet logging
        pass

    def _server_port(self) -> int:
        return int(self.server.server_address[1])

    def _send_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        origin = self.headers.get("Origin")
        if origin and is_allowed_origin(origin, self._server_port()):
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Vary", "Origin")

    def _reject_if_cross_site(self) -> bool:
        origin = self.headers.get("Origin")
        if origin and not is_allowed_origin(origin, self._server_port()):
            self.send_json(403, {"error": "Cross-origin request rejected"})
            return True
        fetch_site = self.headers.get("Sec-Fetch-Site")
        if fetch_site == "cross-site":
            self.send_json(403, {"error": "Cross-site request rejected"})
            return True
        return False

    def send_json(self, status_code: int, data: Any):
        payload = json.dumps(data).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self._send_security_headers()
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        url = self.path.split("?")[0]

        if url == "/" or url == "/index.html":
            # Generate and serve live HTML viewer (record baseline only if none exists yet)
            has_baseline = (get_default_output_dir() / "last_refresh.json").exists()
            g = build_graph(record_refresh=not has_baseline)
            out_file = get_default_output_dir() / "live_viewer.html"
            generate_html(g, out_file)
            content = out_file.read_bytes()

            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(content)))
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(content)
            return

        elif url == "/api/graph":
            g = build_graph(record_refresh=False)
            self.send_json(200, g.to_dict())
            return

        elif url == "/api/whats-new":
            diff_res = load_last_refresh_diff()
            if diff_res is None:
                g = build_graph(record_refresh=False)
                diff_res = g.metadata.get("refresh_diff", {})
            self.send_json(200, diff_res)
            return

        elif url == "/api/timeline":
            g = build_graph(record_refresh=False)
            self.send_json(200, get_timeline_events(g))
            return

        elif url == "/api/audit":
            g = build_graph(record_refresh=False)
            res = audit_packages(g)
            self.send_json(200, res)
            return

        elif url == "/api/snapshots":
            snaps = list_snapshots()
            self.send_json(200, snaps)
            return

        elif url == "/api/health":
            self.send_json(200, {"status": "ok", "platform": platform.system()})
            return

        else:
            self.send_response(404)
            self._send_security_headers()
            self.end_headers()

    def do_POST(self):
        if self._reject_if_cross_site():
            return

        url = self.path.split("?")[0]
        try:
            content_length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self.send_json(400, {"error": "Invalid Content-Length header"})
            return

        if content_length < 0 or content_length > MAX_POST_BODY_BYTES:
            self.send_json(413, {"error": "Request payload too large"})
            return

        body = self.rfile.read(content_length) if content_length else b""
        req_data: Dict[str, Any] = {}
        if body:
            try:
                parsed = json.loads(body.decode("utf-8"))
                if isinstance(parsed, dict):
                    req_data = parsed
            except Exception:
                self.send_json(400, {"error": "Invalid JSON body"})
                return

        if url == "/api/refresh":
            g = build_graph(record_refresh=True)
            self.send_json(200, g.to_dict())
            return

        elif url == "/api/snapshot":
            g = build_graph(record_refresh=False)
            label = str(req_data.get("label", "manual"))[:80]
            snap_path = save_snapshot(g, label)
            self.send_json(200, {"success": True, "path": str(snap_path)})
            return

        elif url == "/api/prune":
            target_path_str = req_data.get("path")
            if not target_path_str or not isinstance(target_path_str, str):
                self.send_json(400, {"error": "Missing target path"})
                return

            raw_target = Path(target_path_str)
            if raw_target.is_symlink():
                self.send_json(403, {"error": "Refusing to delete symlink target directly"})
                return

            home = Path.home().resolve()
            if not is_safe_prune_target(raw_target, home):
                self.send_json(403, {"error": "Refusing to delete protected or out-of-scope directory"})
                return

            target = raw_target.resolve()
            if not target.exists():
                self.send_json(404, {"error": "Target path does not exist"})
                return

            try:
                try:
                    import send2trash
                    send2trash.send2trash(str(target))
                    method = "trash"
                except ImportError:
                    if target.is_dir():
                        shutil.rmtree(target)
                    else:
                        target.unlink()
                    method = "delete"

                self.send_json(200, {
                    "success": True,
                    "target": str(target),
                    "method": method,
                    "message": f"Successfully removed {target.name}"
                })
            except OSError:
                self.send_json(500, {"error": "Failed to remove target path"})
            return

        else:
            self.send_response(404)
            self._send_security_headers()
            self.end_headers()


def run_server(port: int = 8080, open_browser: bool = True):
    """Starts the local DepRadar HTTP server daemon."""
    server_address = ("127.0.0.1", port)
    try:
        httpd = HTTPServer(server_address, DepRadarHandler)
    except OSError:
        port += 1
        server_address = ("127.0.0.1", port)
        httpd = HTTPServer(server_address, DepRadarHandler)

    url = f"http://localhost:{port}"
    print(f"🚀 DepRadar interactive daemon running at: {url}")
    print("📡 Real-time API endpoints active: /api/graph, /api/refresh, /api/whats-new, /api/timeline, /api/audit, /api/snapshots, /api/prune")
    print("Press Ctrl+C to stop.")

    if open_browser:
        webbrowser.open(url)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping DepRadar server...")
        httpd.server_close()
