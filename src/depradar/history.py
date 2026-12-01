"""Rolling Refresh Diff & Chronological Install Timeline Engine for DepRadar."""

import json
import time
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List, Optional

from .models import GraphData, Node, get_default_output_dir
from .scanners.base import format_size, format_timestamp, get_path_install_ts


def _fmt_delta_size(delta_bytes: int) -> str:
    if delta_bytes == 0:
        return "0 B"
    sign = "+" if delta_bytes > 0 else "-"
    return f"{sign}{format_size(abs(delta_bytes))}"


def _resolve_state_dir(state_dir: Optional[Path] = None) -> Path:
    d = state_dir if state_dir is not None else get_default_output_dir()
    d.mkdir(parents=True, exist_ok=True)
    return d


def _load_json(path: Path, default: Any) -> Any:
    if not path.exists():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _save_json_atomic(path: Path, payload: Any) -> None:
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    tmp.replace(path)


def _backfill_install_timestamps(graph: GraphData, history_ledger: Dict[str, Any], now_ts: float) -> None:
    """Ensures every node has a valid installed_ts/installed_at using disk forensics + ledger."""
    nodes_ledger = history_ledger.setdefault("nodes", {})

    for node in graph.nodes:
        # Synthetic AST import leaves and physical hardware nodes aren't disk-installed software artifacts
        if node.type in ("code-import", "hardware"):
            node.installed_ts = 0.0
            node.installed_at = ""
            node.install_source = ""
            continue

        # 1. Disk path fallback if scanner didn't set installed_ts
        if not node.installed_ts or node.installed_ts <= 0:
            p = Path(node.path) if node.path else None
            if p and not node.path.startswith(("Imported in ", "docker://")) and p.exists():
                ts, src = get_path_install_ts(p, use_stat_cmd=False)
                if ts > 0:
                    node.installed_ts = ts
                    node.install_source = src

        # 2. Earliest installed package fallback (great for venvs / node projects)
        if (not node.installed_ts or node.installed_ts <= 0) and node.installed_packages:
            pkg_times = [float(p.get("installed_ts", 0.0) or 0.0) for p in node.installed_packages]
            valid_times = [t for t in pkg_times if t > 0]
            if valid_times:
                node.installed_ts = min(valid_times)
                node.install_source = node.install_source or "packages"

        # 3. Ledger reconciliation
        rec = nodes_ledger.get(node.id)
        if rec and rec.get("first_seen_ts"):
            first_seen = float(rec["first_seen_ts"])
            if not node.installed_ts or node.installed_ts <= 0:
                node.installed_ts = first_seen
                node.install_source = "ledger"
        elif not node.installed_ts or node.installed_ts <= 0:
            node.installed_ts = now_ts
            node.install_source = "ledger"

        date_str, _ = format_timestamp(node.installed_ts)
        if date_str and not node.installed_at:
            node.installed_at = date_str

        # Ensure every package entry has change_status default
        for pkg in node.installed_packages:
            pkg.setdefault("change_status", "unchanged")
            if pkg.get("installed_ts") and not pkg.get("installed_at"):
                d_s, dt_s = format_timestamp(float(pkg["installed_ts"]))
                pkg["installed_at"] = dt_s or d_s


def _compute_refresh_delta(old_graph: Optional[Dict[str, Any]], graph: GraphData, now_ts: float) -> Dict[str, Any]:
    """Compares current graph against previous refresh snapshot and annotates nodes."""
    _, cur_dt = format_timestamp(now_ts)

    if not old_graph:
        for node in graph.nodes:
            node.change_status = "unchanged"
            node.new_packages = []
            node.upgraded_packages = []
            node.removed_packages = []
            node.size_delta_bytes = 0
        return {
            "has_previous": False,
            "previous_refresh_at": "",
            "current_refresh_at": cur_dt,
            "added_count": 0,
            "updated_count": 0,
            "removed_count": 0,
            "new_packages_count": 0,
            "upgraded_packages_count": 0,
            "net_storage_bytes": 0,
            "net_storage_human": "0 B",
            "added_nodes": [],
            "updated_nodes": [],
            "removed_nodes": [],
            "new_packages": [],
            "upgraded_packages": [],
        }

    old_nodes: Dict[str, Dict[str, Any]] = {n["id"]: n for n in old_graph.get("nodes", []) if "id" in n}
    new_node_ids = {n.id for n in graph.nodes}

    added_nodes: List[Dict[str, Any]] = []
    updated_nodes: List[Dict[str, Any]] = []
    removed_nodes: List[Dict[str, Any]] = []
    flat_new_pkgs: List[Dict[str, Any]] = []
    flat_upgraded_pkgs: List[Dict[str, Any]] = []
    net_bytes = 0

    for node in graph.nodes:
        if node.id not in old_nodes:
            node.change_status = "new"
            node.size_delta_bytes = node.size_bytes
            net_bytes += node.size_bytes
            node.new_packages = []
            for p in node.installed_packages:
                p["change_status"] = "new"
                entry = {
                    "node_id": node.id,
                    "node_name": node.name,
                    "name": p.get("name", ""),
                    "version": p.get("version", ""),
                    "installed_at": p.get("installed_at", node.installed_at),
                    "installed_ts": float(p.get("installed_ts", 0.0) or node.installed_ts),
                }
                node.new_packages.append(entry)
                flat_new_pkgs.append(entry)

            added_nodes.append({
                "id": node.id,
                "name": node.name,
                "category": node.category,
                "type": node.type,
                "size_bytes": node.size_bytes,
                "size_human": node.size_human,
                "path": node.path,
                "installed_at": node.installed_at,
                "installed_ts": node.installed_ts,
                "packages_count": len(node.installed_packages),
            })
        else:
            old_n = old_nodes[node.id]
            size_diff = node.size_bytes - int(old_n.get("size_bytes", 0) or 0)
            net_bytes += size_diff
            node.size_delta_bytes = size_diff

            old_pkgs = {
                str(p.get("name", "")).lower(): p
                for p in old_n.get("installed_packages", [])
                if p.get("name")
            }
            cur_pkg_names = set()
            node_new_pkgs: List[Dict[str, Any]] = []
            node_upgraded_pkgs: List[Dict[str, Any]] = []
            node_removed_pkgs: List[Dict[str, Any]] = []

            for p in node.installed_packages:
                pname = str(p.get("name", ""))
                pnorm = pname.lower()
                pver = str(p.get("version", ""))
                cur_pkg_names.add(pnorm)
                if pnorm not in old_pkgs:
                    p["change_status"] = "new"
                    entry = {
                        "node_id": node.id,
                        "node_name": node.name,
                        "name": pname,
                        "version": pver,
                        "installed_at": p.get("installed_at", ""),
                        "installed_ts": float(p.get("installed_ts", 0.0) or 0.0),
                    }
                    node_new_pkgs.append(entry)
                    flat_new_pkgs.append(entry)
                else:
                    old_ver = str(old_pkgs[pnorm].get("version", ""))
                    if pver != old_ver:
                        p["change_status"] = "upgraded"
                        entry = {
                            "node_id": node.id,
                            "node_name": node.name,
                            "name": pname,
                            "old_version": old_ver,
                            "new_version": pver,
                            "installed_at": p.get("installed_at", ""),
                            "installed_ts": float(p.get("installed_ts", 0.0) or 0.0),
                        }
                        node_upgraded_pkgs.append(entry)
                        flat_upgraded_pkgs.append(entry)
                    else:
                        p["change_status"] = "unchanged"

            for old_norm, old_p in old_pkgs.items():
                if old_norm not in cur_pkg_names:
                    node_removed_pkgs.append({
                        "name": old_p.get("name", old_norm),
                        "version": old_p.get("version", ""),
                    })

            node.new_packages = node_new_pkgs
            node.upgraded_packages = node_upgraded_pkgs
            node.removed_packages = node_removed_pkgs

            has_pkg_changes = bool(node_new_pkgs or node_upgraded_pkgs or node_removed_pkgs)
            has_sig_size_change = abs(size_diff) >= 512 * 1024
            if has_pkg_changes or has_sig_size_change:
                node.change_status = "updated"
                updated_nodes.append({
                    "id": node.id,
                    "name": node.name,
                    "category": node.category,
                    "type": node.type,
                    "size_bytes": node.size_bytes,
                    "size_human": node.size_human,
                    "size_delta_bytes": size_diff,
                    "size_delta_human": _fmt_delta_size(size_diff),
                    "new_packages": node_new_pkgs,
                    "upgraded_packages": node_upgraded_pkgs,
                    "removed_packages": node_removed_pkgs,
                })
            else:
                node.change_status = "unchanged"

    for o_id, old_n in old_nodes.items():
        if o_id not in new_node_ids:
            o_size = int(old_n.get("size_bytes", 0) or 0)
            net_bytes -= o_size
            removed_nodes.append({
                "id": o_id,
                "name": old_n.get("name", o_id),
                "category": old_n.get("category", ""),
                "type": old_n.get("type", ""),
                "size_bytes": o_size,
                "size_human": old_n.get("size_human", format_size(o_size)),
                "path": old_n.get("path", ""),
            })

    prev_meta = old_graph.get("refresh_metadata") or old_graph.get("metadata") or {}
    prev_at = prev_meta.get("refreshed_at") or prev_meta.get("generated_at") or ""

    flat_new_pkgs.sort(key=lambda x: x.get("installed_ts", 0.0), reverse=True)
    flat_upgraded_pkgs.sort(key=lambda x: x.get("installed_ts", 0.0), reverse=True)

    return {
        "has_previous": True,
        "previous_refresh_at": prev_at,
        "current_refresh_at": cur_dt,
        "added_count": len(added_nodes),
        "updated_count": len(updated_nodes),
        "removed_count": len(removed_nodes),
        "new_packages_count": len(flat_new_pkgs),
        "upgraded_packages_count": len(flat_upgraded_pkgs),
        "net_storage_bytes": net_bytes,
        "net_storage_human": _fmt_delta_size(net_bytes),
        "added_nodes": added_nodes,
        "updated_nodes": updated_nodes,
        "removed_nodes": removed_nodes,
        "new_packages": flat_new_pkgs,
        "upgraded_packages": flat_upgraded_pkgs,
    }


def get_timeline_events(graph: GraphData, days: Optional[int] = None) -> List[Dict[str, Any]]:
    """Returns chronological install events across nodes and installed packages."""
    events: List[Dict[str, Any]] = []
    cutoff_ts = (time.time() - days * 86400) if days is not None else 0.0

    for node in graph.nodes:
        if node.type in ("code-import", "hardware"):
            continue
        ts = float(node.installed_ts or 0.0)
        if ts > 0 and ts >= cutoff_ts:
            d_str, dt_str = format_timestamp(ts)
            events.append({
                "kind": "node",
                "id": node.id,
                "node_id": node.id,
                "name": node.name,
                "category": node.category,
                "type": node.type,
                "size_bytes": node.size_bytes,
                "size_human": node.size_human,
                "ts": ts,
                "date": d_str or node.installed_at,
                "datetime": dt_str or d_str or node.installed_at,
                "install_source": node.install_source,
                "change_status": node.change_status,
            })

        for pkg in node.installed_packages:
            pts = float(pkg.get("installed_ts", 0.0) or 0.0)
            if pts > 0 and pts >= cutoff_ts:
                d_str, dt_str = format_timestamp(pts)
                events.append({
                    "kind": "package",
                    "id": f"{node.id}:{pkg.get('name', '')}",
                    "node_id": node.id,
                    "node_name": node.name,
                    "name": f"{pkg.get('name', '')} v{pkg.get('version', '')}".strip(),
                    "pkg_name": pkg.get("name", ""),
                    "version": pkg.get("version", ""),
                    "category": node.category,
                    "type": "package",
                    "ts": pts,
                    "date": d_str,
                    "datetime": dt_str or d_str,
                    "install_source": pkg.get("install_source", ""),
                    "change_status": pkg.get("change_status", "unchanged"),
                })

    events.sort(key=lambda e: e["ts"])
    return events


def build_timeline_metadata(graph: GraphData) -> Dict[str, Any]:
    """Builds compact timeline bounds & events index for the viewer's bottom time scrubber."""
    all_events = get_timeline_events(graph)
    node_ts = [float(n.installed_ts or 0.0) for n in graph.nodes if (n.installed_ts or 0.0) > 0]
    all_ts = [e["ts"] for e in all_events] + node_ts

    min_ts = min(all_ts) if all_ts else time.time()
    max_ts = max(all_ts) if all_ts else time.time()

    # Keep all node events + up to 500 most recent package events for crisp rendering
    node_events = [e for e in all_events if e["kind"] == "node"]
    pkg_events = [e for e in all_events if e["kind"] == "package"][-500:]
    combined = sorted(node_events + pkg_events, key=lambda e: e["ts"])

    return {
        "min_ts": min_ts,
        "max_ts": max_ts,
        "total_events": len(all_events),
        "events": combined,
    }


def apply_refresh_tracking(
    graph: GraphData,
    state_dir: Optional[Path] = None,
    record_refresh: bool = False,
) -> GraphData:
    """Applies install timestamp backfill, refresh diffing, and timeline indexing to GraphData."""
    sdir = _resolve_state_dir(state_dir)
    now_ts = time.time()
    _, now_dt = format_timestamp(now_ts)

    history_path = sdir / "install_history.json"
    last_refresh_path = sdir / "last_refresh.json"
    last_diff_path = sdir / "last_refresh_diff.json"

    ledger = _load_json(history_path, {"nodes": {}})
    _backfill_install_timestamps(graph, ledger, now_ts)

    old_refresh = _load_json(last_refresh_path, None)
    refresh_diff = _compute_refresh_delta(old_refresh, graph, now_ts)

    graph.metadata["refresh_diff"] = refresh_diff
    graph.metadata["timeline"] = build_timeline_metadata(graph)

    if record_refresh:
        # Update persistent first-seen ledger
        nodes_ledger = ledger.setdefault("nodes", {})
        for node in graph.nodes:
            if node.id not in nodes_ledger:
                nodes_ledger[node.id] = {
                    "first_seen_ts": node.installed_ts or now_ts,
                    "first_seen_at": node.installed_at or now_dt,
                    "name": node.name,
                }
        _save_json_atomic(history_path, ledger)

        # Save lightweight current snapshot as the new rolling baseline
        baseline_payload = {
            "refresh_metadata": {
                "refreshed_at": now_dt,
                "timestamp": now_ts,
            },
            "nodes": [
                {
                    "id": n.id,
                    "name": n.name,
                    "category": n.category,
                    "type": n.type,
                    "path": n.path,
                    "size_bytes": n.size_bytes,
                    "size_human": n.size_human,
                    "installed_at": n.installed_at,
                    "installed_ts": n.installed_ts,
                    "installed_packages": [
                        {
                            "name": p.get("name", ""),
                            "version": p.get("version", ""),
                            "installed_at": p.get("installed_at", ""),
                            "installed_ts": p.get("installed_ts", 0.0),
                        }
                        for p in n.installed_packages
                    ],
                }
                for n in graph.nodes
            ],
        }
        _save_json_atomic(last_refresh_path, baseline_payload)
        _save_json_atomic(last_diff_path, refresh_diff)

    return graph


def load_last_refresh_diff(state_dir: Optional[Path] = None) -> Optional[Dict[str, Any]]:
    """Loads the most recently recorded refresh diff summary."""
    sdir = _resolve_state_dir(state_dir)
    return _load_json(sdir / "last_refresh_diff.json", None)


def format_whats_new_cli(refresh_diff: Dict[str, Any]) -> str:
    """Formats refresh diff into readable terminal output."""
    if not refresh_diff or not refresh_diff.get("has_previous"):
        return "📡 First refresh recorded! Run `depradar` again later to see newly downloaded packages and tools."

    lines = [
        "══════════════════════════════════════════════════════════════",
        " ✨ DepRadar: New & Changed Since Previous Refresh",
        "══════════════════════════════════════════════════════════════",
        f" Previous Refresh: {refresh_diff.get('previous_refresh_at') or 'Unknown'}",
        f" Current Refresh:  {refresh_diff.get('current_refresh_at') or 'Now'}",
        (
            f" Summary: +{refresh_diff.get('added_count', 0)} new nodes | "
            f"~{refresh_diff.get('updated_count', 0)} updated | "
            f"-{refresh_diff.get('removed_count', 0)} removed | "
            f"+{refresh_diff.get('new_packages_count', 0)} new pkgs | "
            f"Net: {refresh_diff.get('net_storage_human', '0 B')}"
        ),
        "",
    ]

    added = refresh_diff.get("added_nodes", [])
    if added:
        lines.append("🟢 NEWLY DOWNLOADED / ADDED COMPONENTS:")
        for a in added:
            inst = f" (installed {a['installed_at']})" if a.get("installed_at") else ""
            lines.append(f"  + [{a.get('category')}] {a.get('name')} ({a.get('size_human')}){inst}")
        lines.append("")

    new_pkgs = refresh_diff.get("new_packages", [])
    if new_pkgs:
        lines.append("📦 NEWLY INSTALLED PACKAGES:")
        for p in new_pkgs[:25]:
            inst = f" @ {p['installed_at']}" if p.get("installed_at") else ""
            lines.append(f"  + {p['name']} v{p['version']} -> {p['node_name']}{inst}")
        if len(new_pkgs) > 25:
            lines.append(f"  ... and {len(new_pkgs) - 25} more packages")
        lines.append("")

    upgraded = refresh_diff.get("upgraded_packages", [])
    if upgraded:
        lines.append("⬆️  UPGRADED PACKAGES:")
        for u in upgraded[:20]:
            lines.append(f"  ~ {u['name']} ({u['old_version']} -> {u['new_version']}) in {u['node_name']}")
        lines.append("")

    removed = refresh_diff.get("removed_nodes", [])
    if removed:
        lines.append("🔴 REMOVED SINCE PREVIOUS REFRESH:")
        for r in removed:
            lines.append(f"  - [{r.get('category')}] {r.get('name')} ({r.get('size_human')})")
        lines.append("")

    if not (added or new_pkgs or upgraded or removed):
        lines.append("✨ Nothing new downloaded or changed since the previous refresh.")

    return "\n".join(lines)


def format_timeline_cli(events: List[Dict[str, Any]], limit: int = 40) -> str:
    """Formats install timeline events newest-first for terminal display."""
    if not events:
        return "🕒 No timestamped install events found."

    ordered = sorted(events, key=lambda e: e["ts"], reverse=True)[:limit]
    lines = [
        "══════════════════════════════════════════════════════════════",
        f" 🕒 DepRadar Install Timeline (Showing {len(ordered)} of {len(events)} events)",
        "══════════════════════════════════════════════════════════════",
        "",
    ]
    last_date = None
    for ev in ordered:
        d = ev.get("date") or "Unknown"
        if d != last_date:
            lines.append(f"📅 {d}")
            last_date = d
        badge = "✨ NEW " if ev.get("change_status") == "new" else ""
        if ev["kind"] == "node":
            src = f" [{ev['install_source']}]" if ev.get("install_source") else ""
            lines.append(f"  • {badge}[{ev.get('type')}] {ev['name']} ({ev.get('size_human', '')}){src}")
        else:
            lines.append(f"  • {badge}[pkg] {ev['name']} in {ev.get('node_name', '')}")
    return "\n".join(lines)
