"""Base utilities for DepRadar scanners."""

import os
import re
import json
import time
import platform
import subprocess
from pathlib import Path
from datetime import datetime
from typing import Tuple, Dict, Optional

def format_size(bytes_val: int) -> str:
    if bytes_val < 1024:
        return f"{bytes_val} B"
    elif bytes_val < 1024 * 1024:
        return f"{bytes_val / 1024:.1f} KB"
    elif bytes_val < 1024 * 1024 * 1024:
        return f"{bytes_val / (1024 * 1024):.1f} MB"
    else:
        return f"{bytes_val / (1024 * 1024 * 1024):.2f} GB"

def format_timestamp(ts: float) -> Tuple[str, str]:
    """Formats a Unix timestamp into (YYYY-MM-DD, YYYY-MM-DD HH:MM)."""
    if not ts or ts <= 0:
        return "", ""
    try:
        dt = datetime.fromtimestamp(ts)
        return dt.strftime("%Y-%m-%d"), dt.strftime("%Y-%m-%d %H:%M")
    except Exception:
        return "", ""

def get_path_install_ts(path_obj: Path, use_stat_cmd: bool = True) -> Tuple[float, str]:
    """Best-effort cross-platform creation/install timestamp for a file or directory."""
    if not path_obj.exists():
        return 0.0, ""
    try:
        st = path_obj.stat()
        btime = getattr(st, "st_birthtime", None)
        if btime and btime > 0:
            return float(btime), "birthtime"
        if use_stat_cmd and platform.system() == "Linux":
            try:
                out = subprocess.check_output(
                    ["stat", "-c", "%W", str(path_obj)],
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=1,
                ).strip()
                w_ts = float(out)
                if w_ts > 0:
                    return w_ts, "stat-birth"
            except Exception:
                pass
        if st.st_ctime and st.st_ctime > 0 and st.st_ctime < st.st_mtime:
            return float(st.st_ctime), "ctime"
        return float(st.st_mtime), "mtime"
    except Exception:
        return 0.0, ""

def get_git_first_commit_ts(proj_dir: Path) -> Optional[float]:
    """Returns the timestamp of the earliest git commit in a repository if available."""
    if not (proj_dir / ".git").exists():
        return None
    try:
        out = subprocess.check_output(
            ["git", "-C", str(proj_dir), "log", "--reverse", "--format=%ct", "-n", "1"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=2,
        ).strip()
        if out:
            val = float(out.splitlines()[0].strip())
            if val > 0:
                return val
    except Exception:
        pass
    return None

def parse_apt_install_times() -> Dict[str, Tuple[float, str]]:
    """Extracts APT/dpkg package install timestamps on Debian/Ubuntu systems."""
    times: Dict[str, Tuple[float, str]] = {}
    if platform.system() != "Linux":
        return times

    # 1. /var/log/apt/history.log has exact Start-Date + Install commands
    history_log = Path("/var/log/apt/history.log")
    if history_log.exists():
        try:
            current_ts = 0.0
            for line in history_log.read_text(encoding="utf-8", errors="ignore").splitlines():
                if line.startswith("Start-Date:"):
                    raw_dt = line.split(":", 1)[1].strip()
                    # Format: YYYY-MM-DD  HH:MM:SS
                    raw_dt = re.sub(r"\s+", " ", raw_dt)
                    try:
                        current_ts = datetime.strptime(raw_dt, "%Y-%m-%d %H:%M:%S").timestamp()
                    except Exception:
                        current_ts = 0.0
                elif line.startswith("Install:") and current_ts > 0:
                    pkgs_part = line.split(":", 1)[1]
                    for m in re.finditer(r"([a-zA-Z0-9.+_-]+):[a-z0-9]+", pkgs_part):
                        times.setdefault(m.group(1), (current_ts, "apt-log"))
        except Exception:
            pass

    # 2. Fallback to /var/lib/dpkg/info/<pkg>.list timestamps
    dpkg_info = Path("/var/lib/dpkg/info")
    if dpkg_info.exists():
        try:
            for item in dpkg_info.iterdir():
                if item.name.endswith(".list"):
                    pkg_name = item.name[:-5].split(":")[0]
                    if pkg_name not in times:
                        try:
                            st = item.stat()
                            btime = getattr(st, "st_birthtime", None) or st.st_mtime
                            times[pkg_name] = (float(btime), "dpkg")
                        except Exception:
                            pass
        except Exception:
            pass

    return times

def parse_brew_install_time(cellar_pkg_dir: Path) -> Optional[float]:
    """Reads Homebrew INSTALL_RECEIPT.json install time on macOS/Linuxbrew."""
    receipt = cellar_pkg_dir / "INSTALL_RECEIPT.json"
    if not receipt.exists():
        return None
    try:
        data = json.loads(receipt.read_text(encoding="utf-8", errors="ignore"))
        t = data.get("time")
        if t:
            return float(t)
    except Exception:
        pass
    return None

def get_dir_size_and_mtime(path_obj: Path, max_depth: int = 4) -> Tuple[int, float]:
    if not path_obj.exists():
        return 0, time.time()
    total_size = 0
    latest_mtime = path_obj.stat().st_mtime
    try:
        if path_obj.is_file():
            return path_obj.stat().st_size, latest_mtime
        
        # Traverse with controlled depth to remain high performance
        root_depth = len(path_obj.parts)
        for root, dirs, files in os.walk(path_obj):
            cur_depth = len(Path(root).parts) - root_depth
            if cur_depth >= max_depth:
                dirs.clear()
                continue
            dirs[:] = [d for d in dirs if d not in [".git", "node_modules", ".cache", "__pycache__"]]
            for f in files:
                fp = Path(root) / f
                try:
                    st = fp.stat()
                    total_size += st.st_size
                    if st.st_mtime > latest_mtime:
                        latest_mtime = st.st_mtime
                except (PermissionError, FileNotFoundError):
                    pass
    except Exception:
        pass
    return total_size, latest_mtime

def calculate_age_and_status(mtime_timestamp: float) -> Tuple[str, int, str]:
    now = datetime.now()
    dt = datetime.fromtimestamp(mtime_timestamp)
    days = max(0, (now - dt).days)
    date_str = dt.strftime("%Y-%m-%d")
    if days < 14:
        status = "active"
    elif days < 30:
        status = "inactive"
    else:
        status = "stale"
    return date_str, days, status

def size_to_radius(bytes_val: int) -> float:
    # Scale from 4 to 28 for node rendering
    mb = bytes_val / (1024 * 1024)
    if mb < 1:
        return 4.0
    elif mb < 10:
        return 6.0
    elif mb < 100:
        return 10.0
    elif mb < 500:
        return 15.0
    elif mb < 1000:
        return 20.0
    else:
        return 26.0
