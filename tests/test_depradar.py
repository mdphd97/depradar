"""Comprehensive test suite for DepRadar."""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

import unittest
from depradar.models import Node, Link, GraphData
from depradar.diff import compute_diff
from depradar.audit import parse_semver, is_version_vulnerable, audit_packages
from depradar.scanners.base import format_size, calculate_age_and_status, size_to_radius
from depradar.scanners.code_scanner import is_valid_pkg_name

class TestDepRadarCore(unittest.TestCase):

    def test_models_serialization(self):
        node = Node(
            id="test:node",
            name="Test Node",
            category="Desktop & System",
            type="runtime",
            path="/usr/bin/test",
            size_bytes=1024 * 1024,
            size_human="1.0 MB",
            last_used="2026-11-11",
            days_inactive=1,
            status="active"
        )
        link = Link(source="test:node", target="target:node", relationship="test_rel")
        graph = GraphData(nodes=[node], links=[link], metadata={"test": True})

        d = graph.to_dict()
        self.assertEqual(len(d["nodes"]), 1)
        self.assertEqual(len(d["links"]), 1)
        self.assertEqual(d["nodes"][0]["name"], "Test Node")
        self.assertEqual(d["links"][0]["relationship"], "test_rel")

    def test_base_utilities(self):
        self.assertEqual(format_size(500), "500 B")
        self.assertEqual(format_size(1024 * 500), "500.0 KB")
        self.assertEqual(format_size(1024 * 1024 * 500), "500.0 MB")
        self.assertEqual(format_size(1024 * 1024 * 1024 * 2), "2.00 GB")

        self.assertGreater(size_to_radius(1024 * 1024 * 1000), size_to_radius(1024))

        date_str, days, status = calculate_age_and_status(100000.0)
        self.assertEqual(status, "stale")

    def test_pkg_name_validation(self):
        self.assertTrue(is_valid_pkg_name("torch"))
        self.assertTrue(is_valid_pkg_name("@google/generative-ai"))
        self.assertTrue(is_valid_pkg_name("scikit-learn"))
        self.assertFalse(is_valid_pkg_name("not a package with spaces"))
        self.assertFalse(is_valid_pkg_name("sentence with \n newline"))
        self.assertFalse(is_valid_pkg_name("malicious * asterisk"))

    def test_diff_engine(self):
        old_graph = {
            "nodes": [
                {"id": "node:1", "name": "Node 1", "category": "Dev", "size_bytes": 1000, "size_human": "1 KB", "status": "active", "installed_packages": [{"name": "reqs", "version": "1.0.0"}]}
            ],
            "links": []
        }
        new_graph = {
            "nodes": [
                {"id": "node:1", "name": "Node 1", "category": "Dev", "size_bytes": 5000000, "size_human": "5 MB", "status": "active", "installed_packages": [{"name": "reqs", "version": "2.0.0"}, {"name": "numpy", "version": "1.24"}]},
                {"id": "node:2", "name": "Node 2", "category": "Dev", "size_bytes": 2000, "size_human": "2 KB", "status": "active"}
            ],
            "links": []
        }
        res = compute_diff(old_graph, new_graph)
        self.assertEqual(res["summary"]["added_count"], 1)
        self.assertEqual(res["summary"]["removed_count"], 0)
        self.assertEqual(res["summary"]["modified_count"], 1)
        self.assertEqual(len(res["modified"][0]["packages_added"]), 1)
        self.assertEqual(len(res["modified"][0]["packages_upgraded"]), 1)

    def test_security_audit(self):
        self.assertEqual(parse_semver("3.1.3"), [3, 1, 3])
        self.assertEqual(parse_semver("10.2"), [10, 2, 0])
        self.assertTrue(is_version_vulnerable("3.1.2", "3.1.3"))
        self.assertFalse(is_version_vulnerable("3.1.4", "3.1.3"))

        vulnerable_node = Node(
            id="test:venv",
            name="Vulnerable venv",
            category="Data Science & ML",
            type="python-venv",
            path="/tmp/v",
            size_bytes=100,
            size_human="100 B",
            last_used="Today",
            days_inactive=0,
            status="active",
            installed_packages=[{"name": "jinja2", "version": "3.1.2"}]
        )
        graph = GraphData(nodes=[vulnerable_node])
        findings = audit_packages(graph)
        self.assertEqual(findings["total_vulnerabilities_found"], 1)
        self.assertEqual(findings["findings"][0]["cve"], "CVE-2024-22195")

    def test_mcp_server(self):
        import io
        import json
        from unittest.mock import patch
        from depradar.mcp import run_mcp_server

        input_data = "\n".join([
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize"}),
            json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
            json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "depradar_get_system_overview", "arguments": {}}}),
            json.dumps({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "depradar_audit_vulnerabilities", "arguments": {"online": False}}}),
            json.dumps({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "depradar_list_stale_dependencies", "arguments": {}}}),
            ""
        ])
        output_buffer = io.StringIO()
        with patch("sys.stdin", io.StringIO(input_data)), patch("sys.stdout", output_buffer):
            run_mcp_server()

        lines = [line for line in output_buffer.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 5)
        resp1 = json.loads(lines[0])
        self.assertEqual(resp1["id"], 1)
        self.assertIn("capabilities", resp1["result"])

        resp2 = json.loads(lines[1])
        tool_names = [t["name"] for t in resp2["result"]["tools"]]
        self.assertIn("depradar_get_system_overview", tool_names)
        self.assertIn("depradar_audit_vulnerabilities", tool_names)
        self.assertIn("depradar_get_whats_new", tool_names)
        self.assertIn("depradar_get_install_timeline", tool_names)


class TestRefreshDiffAndTimeline(unittest.TestCase):

    def test_node_install_and_change_fields(self):
        node = Node(
            id="venv:demo",
            name="demo (.venv)",
            category="AI & Agents",
            type="python-venv",
            path="/tmp/demo/.venv",
            size_bytes=1024,
            size_human="1.0 KB",
            last_used="2026-11-30",
            days_inactive=0,
            status="active",
            installed_at="2026-11-15",
            installed_ts=1763164800.0,
            install_source="birthtime",
            change_status="updated",
            new_packages=[{"name": "httpx", "version": "0.27.2", "installed_at": "2026-11-30", "installed_ts": 1764460800.0}],
        )
        d = node.to_dict()
        self.assertEqual(d["installed_at"], "2026-11-15")
        self.assertEqual(d["change_status"], "updated")
        self.assertEqual(len(d["new_packages"]), 1)

    def test_install_timestamp_helpers(self):
        import tempfile
        from depradar.scanners.base import get_path_install_ts, format_timestamp
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.txt"
            p.write_text("hello", encoding="utf-8")
            ts, source = get_path_install_ts(p)
            self.assertGreater(ts, 0.0)
            self.assertIn(source, ("birthtime", "stat-birth", "mtime", "ctime"))
            date_s, dt_s = format_timestamp(ts)
            self.assertEqual(len(date_s), 10)
            self.assertIn(" ", dt_s)

    def test_python_dist_info_scanner_captures_install_times(self):
        import tempfile
        from depradar.scanners.python_scanner import get_dist_info_packages
        with tempfile.TemporaryDirectory() as tmp:
            venv = Path(tmp) / ".venv"
            sp = venv / "lib" / "python3.11" / "site-packages"
            dist_info = sp / "httpx-0.27.2.dist-info"
            dist_info.mkdir(parents=True)
            (dist_info / "METADATA").write_text("Name: httpx\nVersion: 0.27.2\n", encoding="utf-8")
            pkgs = get_dist_info_packages(venv)
            self.assertEqual(len(pkgs), 1)
            self.assertEqual(pkgs[0]["name"], "httpx")
            self.assertEqual(pkgs[0]["version"], "0.27.2")
            self.assertGreater(pkgs[0]["installed_ts"], 0.0)
            self.assertTrue(pkgs[0]["installed_at"])

    def test_node_local_packages_scanner(self):
        import json
        import tempfile
        from depradar.scanners.node_scanner import get_node_installed_packages
        with tempfile.TemporaryDirectory() as tmp:
            proj = Path(tmp) / "web-app"
            nm = proj / "node_modules" / "zod"
            nm.mkdir(parents=True)
            (proj / "package.json").write_text(json.dumps({"dependencies": {"zod": "^3.23.0"}}), encoding="utf-8")
            (nm / "package.json").write_text(json.dumps({"name": "zod", "version": "3.23.8"}), encoding="utf-8")
            pkgs = get_node_installed_packages(proj)
            self.assertEqual(len(pkgs), 1)
            self.assertEqual(pkgs[0]["name"], "zod")
            self.assertEqual(pkgs[0]["version"], "3.23.8")
            self.assertGreater(pkgs[0]["installed_ts"], 0.0)

    def test_downloads_scanner_finds_models_and_downloads(self):
        import tempfile
        from depradar.scanners.downloads_scanner import scan_downloads
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            hf_model = home / ".cache" / "huggingface" / "hub" / "models--meta-llama--Llama-3-8B"
            hf_model.mkdir(parents=True)
            (hf_model / "weights.bin").write_bytes(b"0" * (2 * 1024 * 1024))

            dl_dir = home / "Downloads"
            dl_dir.mkdir(parents=True)
            (dl_dir / "torch-2.5.0-cp311-linux_x86_64.whl").write_bytes(b"1" * (2 * 1024 * 1024))

            nodes, links = scan_downloads(home)
            ids = {n.id for n in nodes}
            self.assertIn("model:hf:meta-llama/Llama-3-8B", ids)
            self.assertIn("download:torch-2.5.0-cp311-linux_x86_64.whl", ids)
            for n in nodes:
                self.assertGreater(n.installed_ts, 0.0)
                self.assertTrue(n.installed_at)

    def test_rolling_refresh_tracking_and_timeline(self):
        import tempfile
        from depradar.history import apply_refresh_tracking, get_timeline_events, load_last_refresh_diff
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp)

            g1 = GraphData(nodes=[
                Node(
                    id="venv:proj", name="proj (.venv)", category="AI & Agents", type="python-venv",
                    path="/tmp/proj/.venv", size_bytes=10_000_000, size_human="9.5 MB",
                    last_used="2026-11-29", days_inactive=1, status="active",
                    installed_at="2026-11-01", installed_ts=1761955200.0,
                    installed_packages=[{"name": "requests", "version": "2.31.0", "installed_at": "2026-11-01", "installed_ts": 1761955200.0}]
                ),
                Node(
                    id="download:old.whl", name="old.whl", category="Desktop & System", type="download",
                    path="/tmp/old.whl", size_bytes=1_000_000, size_human="1.0 MB",
                    last_used="2026-11-10", days_inactive=20, status="inactive",
                    installed_at="2026-11-10", installed_ts=1762732800.0
                ),
            ])
            apply_refresh_tracking(g1, state_dir=state_dir, record_refresh=True)
            self.assertFalse(g1.metadata["refresh_diff"]["has_previous"])

            # Second refresh: old.whl removed, requests upgraded, httpx added, new model downloaded
            g2 = GraphData(nodes=[
                Node(
                    id="venv:proj", name="proj (.venv)", category="AI & Agents", type="python-venv",
                    path="/tmp/proj/.venv", size_bytes=15_000_000, size_human="14.3 MB",
                    last_used="2026-11-30", days_inactive=0, status="active",
                    installed_at="2026-11-01", installed_ts=1761955200.0,
                    installed_packages=[
                        {"name": "requests", "version": "2.32.3", "installed_at": "2026-11-30", "installed_ts": 1764460800.0},
                        {"name": "httpx", "version": "0.27.2", "installed_at": "2026-11-30", "installed_ts": 1764460800.0},
                    ]
                ),
                Node(
                    id="model:hf:org/tiny", name="org/tiny (HF Model)", category="AI & Agents", type="ai-model",
                    path="/tmp/hf/tiny", size_bytes=50_000_000, size_human="47.7 MB",
                    last_used="2026-11-30", days_inactive=0, status="active",
                    installed_at="2026-11-30", installed_ts=1764460800.0
                ),
            ])
            # Read-only check first (record_refresh=False) shouldn't overwrite baseline
            apply_refresh_tracking(g2, state_dir=state_dir, record_refresh=False)
            rd = g2.metadata["refresh_diff"]
            self.assertTrue(rd["has_previous"])
            self.assertEqual(rd["added_count"], 1)
            self.assertEqual(rd["updated_count"], 1)
            self.assertEqual(rd["removed_count"], 1)
            self.assertEqual(rd["new_packages_count"], 1)
            self.assertEqual(rd["upgraded_packages_count"], 1)

            venv_node = next(n for n in g2.nodes if n.id == "venv:proj")
            self.assertEqual(venv_node.change_status, "updated")
            self.assertEqual(venv_node.new_packages[0]["name"], "httpx")
            self.assertEqual(venv_node.upgraded_packages[0]["name"], "requests")

            model_node = next(n for n in g2.nodes if n.id == "model:hf:org/tiny")
            self.assertEqual(model_node.change_status, "new")

            # Timeline events check
            events = get_timeline_events(g2)
            self.assertGreaterEqual(len(events), 4)
            self.assertTrue(all("ts" in e and "date" in e for e in events))

            # Recording refresh persists last_refresh_diff.json
            apply_refresh_tracking(g2, state_dir=state_dir, record_refresh=True)
            saved_diff = load_last_refresh_diff(state_dir=state_dir)
            self.assertEqual(saved_diff["added_count"], 1)

    def test_html_generation_includes_timeline_and_refresh_ui(self):
        import tempfile
        from depradar.generator import generate_html
        from depradar.history import apply_refresh_tracking, format_whats_new_cli, format_timeline_cli, get_timeline_events
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            out_html = Path(tmp) / "graph.html"
            g = GraphData(nodes=[
                Node(
                    id="venv:app", name="app (.venv)", category="AI & Agents", type="python-venv",
                    path="/tmp/app/.venv", size_bytes=1024, size_human="1.0 KB",
                    last_used="2026-11-30", days_inactive=0, status="active",
                    installed_at="2026-11-30", installed_ts=1764460800.0,
                    installed_packages=[{"name": "httpx", "version": "0.27.2", "installed_at": "2026-11-30", "installed_ts": 1764460800.0}]
                )
            ])
            apply_refresh_tracking(g, state_dir=state_dir, record_refresh=True)
            generate_html(g, out_html)
            html = out_html.read_text(encoding="utf-8")
            self.assertIn("timelineBar", html)
            self.assertIn("refreshBanner", html)
            self.assertIn("whatsNewPanel", html)
            self.assertIn("btnRefresh", html)
            self.assertIn("refresh_diff", html)
            self.assertIn("httpx", html)

            tl_txt = format_timeline_cli(get_timeline_events(g))
            self.assertIn("app (.venv)", tl_txt)
            wn_txt = format_whats_new_cli(g.metadata["refresh_diff"])
            self.assertIn("First refresh recorded", wn_txt)


class TestSecurityPerfAndPolish(unittest.TestCase):

    def test_generator_escapes_script_breakout(self):
        import tempfile
        from depradar.generator import generate_html
        with tempfile.TemporaryDirectory() as tmp:
            out_html = Path(tmp) / "xss.html"
            g = GraphData(nodes=[
                Node(
                    id="download:evil", name="</script><script>alert(1)</script>",
                    category="Desktop & System", type="download", path="/tmp/evil",
                    size_bytes=100, size_human="100 B", last_used="2026-11-30",
                    days_inactive=0, status="active",
                )
            ])
            generate_html(g, out_html)
            html = out_html.read_text(encoding="utf-8")
            self.assertNotIn("</script><script>alert(1)</script>", html)
            self.assertIn("\\u003c/script\\u003e", html)

    def test_server_prune_blocks_sensitive_paths_and_cross_origin(self):
        from depradar.server import is_safe_prune_target, is_allowed_origin
        home = Path.home().resolve()
        self.assertFalse(is_safe_prune_target(home, home))
        self.assertFalse(is_safe_prune_target(Path("/"), home))
        self.assertFalse(is_safe_prune_target(home / ".ssh", home))
        self.assertFalse(is_safe_prune_target(home / ".agents" / ".env", home))
        self.assertFalse(is_safe_prune_target(Path("/etc/passwd"), home))
        self.assertTrue(is_safe_prune_target(home / "Projects" / "demo" / ".venv", home))

        self.assertTrue(is_allowed_origin(None, 8080))
        self.assertTrue(is_allowed_origin("http://localhost:8080", 8080))
        self.assertTrue(is_allowed_origin("http://127.0.0.1:8080", 8080))
        self.assertFalse(is_allowed_origin("https://evil.example", 8080))

    def test_code_scanner_extracts_toplevel_and_lazy_imports(self):
        import tempfile
        from depradar.scanners.code_scanner import extract_python_imports
        with tempfile.TemporaryDirectory() as tmp:
            py_file = Path(tmp) / "mod.py"
            py_file.write_text(
                "import os\nimport requests\nfrom bs4 import BeautifulSoup\n"
                "def helper():\n    import httpx\n    from pydantic import BaseModel\n    return 1 + 2\n",
                encoding="utf-8",
            )
            imps = extract_python_imports(py_file)
            self.assertIn("requests", imps)
            self.assertIn("bs4", imps)
            self.assertIn("httpx", imps)
            self.assertIn("pydantic", imps)
            self.assertNotIn("os", imps)

    def test_online_audit_maps_findings_to_affected_nodes(self):
        import io
        import json
        from unittest.mock import patch
        node = Node(
            id="venv:myproj", name="myproj (.venv)", category="AI & Agents",
            type="python-venv", path="/tmp/myproj/.venv", size_bytes=100, size_human="100 B",
            last_used="2026-11-30", days_inactive=0, status="active",
            installed_packages=[{"name": "httpx", "version": "0.24.0"}],
        )
        graph = GraphData(nodes=[node])
        fake_resp = io.BytesIO(json.dumps({
            "results": [{"vulns": [{"id": "GHSA-test-1234", "summary": "Test advisory"}]}]
        }).encode("utf-8"))
        fake_resp.__enter__ = lambda s: s
        fake_resp.__exit__ = lambda s, *a: None
        with patch("urllib.request.urlopen", return_value=fake_resp):
            res = audit_packages(graph, online=True)
        self.assertEqual(res["total_vulnerabilities_found"], 1)
        self.assertEqual(res["findings"][0]["node_id"], "venv:myproj")
        self.assertEqual(res["findings"][0]["node_name"], "myproj (.venv)")

if __name__ == "__main__":
    unittest.main()
