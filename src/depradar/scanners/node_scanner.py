"""Scanner for Node.js runtimes, global packages, and dependencies."""

import json
import subprocess
from pathlib import Path
from typing import List, Tuple, Dict, Any
from ..models import Node, Link
from .base import (
    get_dir_size_and_mtime,
    format_size,
    calculate_age_and_status,
    size_to_radius,
    get_path_install_ts,
    format_timestamp,
)

def get_node_installed_packages(proj_dir: Path) -> List[Dict[str, Any]]:
    """Extracts installed npm package versions and install timestamps from node_modules."""
    pkgs: List[Dict[str, Any]] = []
    nm_dir = proj_dir / "node_modules"
    if not nm_dir.is_dir():
        return pkgs

    declared_names = set()
    pkg_json = proj_dir / "package.json"
    if pkg_json.exists():
        try:
            pdata = json.loads(pkg_json.read_text(encoding="utf-8", errors="ignore"))
            for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                if isinstance(pdata.get(section), dict):
                    declared_names.update(pdata[section].keys())
        except Exception:
            pass

    def _inspect_pkg_dir(pkg_path: Path, pkg_name: str):
        pjson = pkg_path / "package.json"
        if not pjson.exists():
            return
        ver = ""
        try:
            meta = json.loads(pjson.read_text(encoding="utf-8", errors="ignore"))
            ver = str(meta.get("version", ""))
        except Exception:
            pass
        ts, src = get_path_install_ts(pjson, use_stat_cmd=False)
        date_str, dt_str = format_timestamp(ts)
        pkgs.append({
            "name": pkg_name,
            "version": ver,
            "installed_at": dt_str or date_str,
            "installed_ts": ts,
            "install_source": src or "npm",
        })

    if declared_names:
        for name in sorted(declared_names):
            candidate = nm_dir / name
            if candidate.is_dir():
                _inspect_pkg_dir(candidate, name)
    else:
        try:
            for entry in nm_dir.iterdir():
                if not entry.is_dir() or entry.name.startswith("."):
                    continue
                if entry.name.startswith("@"):
                    for sub in entry.iterdir():
                        if sub.is_dir():
                            _inspect_pkg_dir(sub, f"{entry.name}/{sub.name}")
                else:
                    _inspect_pkg_dir(entry, entry.name)
        except Exception:
            pass

    return pkgs

def scan_node(home: Path) -> Tuple[List[Node], List[Link]]:
    nodes: List[Node] = []
    links: List[Link] = []

    # Node.js Root Runtime Node
    node_rt_id = "runtime:node"
    node_version = "v20"
    try:
        ver = subprocess.check_output(["node", "-v"], text=True, stderr=subprocess.DEVNULL).strip()
        if ver:
            node_version = ver
    except Exception:
        pass

    nvm_dir = home / ".nvm"
    rt_ts, rt_src = get_path_install_ts(nvm_dir) if nvm_dir.exists() else (0.0, "")
    rt_date, _ = format_timestamp(rt_ts)
    nodes.append(Node(
        id=node_rt_id,
        name=f"Node.js Runtime ({node_version})",
        category="Desktop & System",
        type="runtime",
        path=str(nvm_dir),
        size_bytes=180 * 1024 * 1024,
        size_human="~180 MB",
        last_used="Active",
        days_inactive=0,
        status="active",
        notes="Primary JavaScript/TypeScript runtime via NVM",
        val=16.0,
        installed_at=rt_date,
        installed_ts=rt_ts,
        install_source=rt_src,
    ))

    # Global NPM packages
    try:
        res = subprocess.run(["npm", "list", "-g", "--depth=0", "--json"], capture_output=True, text=True)
        if res.returncode == 0:
            npm_data = json.loads(res.stdout)
            deps = npm_data.get("dependencies", {})
            prefix = ""
            try:
                prefix = subprocess.check_output(["npm", "root", "-g"], text=True).strip()
            except Exception:
                pass

            for pkg, info in deps.items():
                if pkg in ["npm", "corepack"]:
                    continue

                pkg_dir = Path(prefix) / pkg if prefix else Path()
                size_bytes, mtime = get_dir_size_and_mtime(pkg_dir) if pkg_dir.exists() else (1024*1024*5, 0)
                date_str, days, status = calculate_age_and_status(mtime)

                category = "AI & Agents" if "agent" in pkg or "firecrawl" in pkg or "antigravity" in pkg else "Automation & Scraping"
                if pkg == "yarn":
                    category = "Desktop & System"

                node_id = f"npm:{pkg}"
                ver_str = info.get("version", "")
                display_name = f"{pkg}@{ver_str}" if ver_str else pkg
                ts_target = pkg_dir / "package.json" if (pkg_dir / "package.json").exists() else pkg_dir
                inst_ts, inst_src = get_path_install_ts(ts_target) if pkg_dir.exists() else (0.0, "")
                inst_date, _ = format_timestamp(inst_ts)

                nodes.append(Node(
                    id=node_id,
                    name=display_name,
                    category=category,
                    type="npm-global",
                    path=str(pkg_dir),
                    size_bytes=size_bytes,
                    size_human=format_size(size_bytes),
                    last_used=date_str,
                    days_inactive=days,
                    status=status,
                    uninstall_cmd=f"npm uninstall -g {pkg}",
                    notes=f"Global Node.js CLI tool ({category})",
                    val=size_to_radius(size_bytes),
                    installed_at=inst_date,
                    installed_ts=inst_ts,
                    install_source=inst_src,
                ))

                # Link from Node Runtime to this package
                links.append(Link(
                    source=node_rt_id,
                    target=node_id,
                    relationship="Global CLI Tool",
                    description=f"Node.js runtime hosts and executes {display_name} globally"
                ))
    except Exception:
        pass

    return nodes, links
