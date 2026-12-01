"""Granular Scanner for Downloaded Models, Browser Binaries, Package Caches, Docker Images, and ~/Downloads Artifacts."""

import os
import shutil
import platform
import subprocess
from datetime import datetime
from pathlib import Path
from typing import List, Tuple
from ..models import Node, Link
from .base import (
    get_dir_size_and_mtime,
    format_size,
    calculate_age_and_status,
    size_to_radius,
    get_path_install_ts,
    format_timestamp,
)

# Extensions treated as developer packages, installers, models, or datasets in ~/Downloads
DEV_INSTALLER_EXTS = {".whl", ".deb", ".rpm", ".appimage", ".dmg", ".pkg", ".msi", ".exe", ".gguf", ".safetensors", ".onnx"}
LARGE_ARCHIVE_EXTS = {".tar.gz", ".tgz", ".zip", ".iso", ".pt", ".pth", ".bin", ".parquet", ".gz", ".xz"}


def _delete_cmd(path_obj: Path, is_win: bool) -> str:
    if is_win:
        return f'rmdir /s /q "{path_obj}"' if path_obj.is_dir() else f'del /f /q "{path_obj}"'
    return f"rm -rf '{path_obj}'"


def _parse_docker_created(raw: str) -> float:
    """Parses `docker images --format '{{.CreatedAt}}'` (e.g. '2026-11-15 10:22:33 -0600 CST')."""
    try:
        parts = raw.strip().split()
        if len(parts) >= 2:
            dt = datetime.strptime(f"{parts[0]} {parts[1]}", "%Y-%m-%d %H:%M:%S")
            return dt.timestamp()
    except Exception:
        pass
    return 0.0


def _parse_docker_size(raw: str) -> int:
    """Converts Docker human sizes like '1.42GB' or '320MB' into bytes."""
    s = raw.strip().upper()
    multipliers = [("GB", 1024**3), ("MB", 1024**2), ("KB", 1024), ("B", 1)]
    for unit, mult in multipliers:
        if s.endswith(unit):
            try:
                return int(float(s[: -len(unit)].strip()) * mult)
            except Exception:
                return 0
    return 0


def scan_downloads(home: Path) -> Tuple[List[Node], List[Link]]:
    nodes: List[Node] = []
    links: List[Link] = []
    is_win = platform.system() == "Windows"

    # 1. HuggingFace Hub Downloaded Models & Datasets
    hf_hub = home / ".cache" / "huggingface" / "hub"
    if hf_hub.is_dir():
        try:
            for item in hf_hub.iterdir():
                if not item.is_dir():
                    continue
                if item.name.startswith(("models--", "datasets--")):
                    kind = "HF Model" if item.name.startswith("models--") else "HF Dataset"
                    repo_name = item.name.split("--", 1)[1].replace("--", "/")
                    size_bytes, mtime = get_dir_size_and_mtime(item, max_depth=4)
                    if size_bytes < 100 * 1024:
                        continue
                    date_str, days, status = calculate_age_and_status(mtime)
                    inst_ts, inst_src = get_path_install_ts(item)
                    inst_date, _ = format_timestamp(inst_ts)
                    prefix = "model:hf" if kind == "HF Model" else "dataset:hf"
                    n_id = f"{prefix}:{repo_name}"

                    nodes.append(Node(
                        id=n_id,
                        name=f"{repo_name} ({kind})",
                        category="Data Science & ML",
                        type="ai-model",
                        path=str(item),
                        size_bytes=size_bytes,
                        size_human=format_size(size_bytes),
                        last_used=date_str,
                        days_inactive=days,
                        status=status,
                        uninstall_cmd=_delete_cmd(item, is_win),
                        notes=f"Cached HuggingFace Hub {kind.lower()} weights & snapshots",
                        val=size_to_radius(size_bytes),
                        installed_at=inst_date,
                        installed_ts=inst_ts,
                        install_source=inst_src,
                    ))
                    links.append(Link(
                        source="runtime:python",
                        target=n_id,
                        relationship="Cached Model",
                        description=f"HuggingFace Hub downloaded {repo_name} ({format_size(size_bytes)})",
                    ))
        except Exception:
            pass

    # 2. Ollama Local Models
    ollama_manifests = home / ".ollama" / "models" / "manifests"
    if ollama_manifests.is_dir():
        try:
            for model_file in ollama_manifests.rglob("*"):
                if not model_file.is_file():
                    continue
                rel = model_file.relative_to(ollama_manifests).parts
                model_label = "/".join(rel[-2:]) if len(rel) >= 2 else model_file.name
                size_bytes = model_file.stat().st_size
                inst_ts, inst_src = get_path_install_ts(model_file)
                inst_date, _ = format_timestamp(inst_ts)
                date_str, days, status = calculate_age_and_status(model_file.stat().st_mtime)
                n_id = f"model:ollama:{model_label}"
                nodes.append(Node(
                    id=n_id,
                    name=f"{model_label} (Ollama)",
                    category="AI & Agents",
                    type="ai-model",
                    path=str(model_file),
                    size_bytes=max(size_bytes, 50 * 1024 * 1024),
                    size_human="Ollama Manifest",
                    last_used=date_str,
                    days_inactive=days,
                    status=status,
                    uninstall_cmd=f"ollama rm {model_label.replace('/', ':')}",
                    notes="Local LLM manifest managed by Ollama",
                    val=14.0,
                    installed_at=inst_date,
                    installed_ts=inst_ts,
                    install_source=inst_src,
                ))
        except Exception:
            pass

    # 3. PyTorch Hub Checkpoints
    torch_ckpts = home / ".cache" / "torch" / "hub" / "checkpoints"
    if torch_ckpts.is_dir():
        try:
            for ckpt in torch_ckpts.iterdir():
                if ckpt.is_file() and ckpt.stat().st_size > 1024 * 1024:
                    sz = ckpt.stat().st_size
                    mt = ckpt.stat().st_mtime
                    date_str, days, status = calculate_age_and_status(mt)
                    inst_ts, inst_src = get_path_install_ts(ckpt)
                    inst_date, _ = format_timestamp(inst_ts)
                    n_id = f"model:torch:{ckpt.name}"
                    nodes.append(Node(
                        id=n_id,
                        name=f"{ckpt.name} (PyTorch)",
                        category="Data Science & ML",
                        type="ai-model",
                        path=str(ckpt),
                        size_bytes=sz,
                        size_human=format_size(sz),
                        last_used=date_str,
                        days_inactive=days,
                        status=status,
                        uninstall_cmd=_delete_cmd(ckpt, is_win),
                        notes="Cached PyTorch Hub pretrained checkpoint",
                        val=size_to_radius(sz),
                        installed_at=inst_date,
                        installed_ts=inst_ts,
                        install_source=inst_src,
                    ))
                    links.append(Link(
                        source="runtime:python",
                        target=n_id,
                        relationship="Model Checkpoint",
                        description=f"PyTorch downloaded pretrained weights {ckpt.name}",
                    ))
        except Exception:
            pass

    # 4. Downloaded Headless Browser Binaries (Playwright / Puppeteer)
    browser_cache_dirs = [
        ("Playwright", home / ".cache" / "ms-playwright"),
        ("Playwright", home / "Library" / "Caches" / "ms-playwright"),
        ("Playwright", Path(os.environ.get("LOCALAPPDATA", "")) / "ms-playwright" if os.environ.get("LOCALAPPDATA") else None),
        ("Puppeteer", home / ".cache" / "puppeteer"),
    ]
    for tool_label, bdir in browser_cache_dirs:
        if not bdir or not bdir.is_dir():
            continue
        try:
            for sub in bdir.iterdir():
                if not sub.is_dir() or sub.name.startswith("."):
                    continue
                sz, mt = get_dir_size_and_mtime(sub, max_depth=3)
                if sz < 5 * 1024 * 1024:
                    continue
                date_str, days, status = calculate_age_and_status(mt)
                inst_ts, inst_src = get_path_install_ts(sub)
                inst_date, _ = format_timestamp(inst_ts)
                n_id = f"browser:{tool_label.lower()}:{sub.name}"
                nodes.append(Node(
                    id=n_id,
                    name=f"{sub.name} ({tool_label})",
                    category="Automation & Scraping",
                    type="browser-binary",
                    path=str(sub),
                    size_bytes=sz,
                    size_human=format_size(sz),
                    last_used=date_str,
                    days_inactive=days,
                    status=status,
                    uninstall_cmd=_delete_cmd(sub, is_win),
                    notes=f"Downloaded headless browser runtime for {tool_label}",
                    val=size_to_radius(sz),
                    installed_at=inst_date,
                    installed_ts=inst_ts,
                    install_source=inst_src,
                ))
                parent_rt = "runtime:python" if tool_label == "Playwright" else "runtime:node"
                links.append(Link(
                    source=parent_rt,
                    target=n_id,
                    relationship="Browser Runtime",
                    description=f"{tool_label} downloaded {sub.name} browser binary",
                ))
        except Exception:
            pass

    # 5. UV & Pip Download Caches
    py_cache_dirs = [
        ("cache:uv", "UV Package & Wheel Cache", home / ".cache" / "uv", "uv cache clean"),
        ("cache:pip", "Pip Download Cache", home / ".cache" / "pip", "pip cache purge"),
    ]
    for cid, cname, cdir, clean_cmd in py_cache_dirs:
        if cdir.is_dir():
            sz, mt = get_dir_size_and_mtime(cdir, max_depth=3)
            if sz > 10 * 1024 * 1024:
                date_str, days, status = calculate_age_and_status(mt)
                inst_ts, inst_src = get_path_install_ts(cdir)
                inst_date, _ = format_timestamp(inst_ts)
                nodes.append(Node(
                    id=cid,
                    name=cname,
                    category="Desktop & System",
                    type="cache",
                    path=str(cdir),
                    size_bytes=sz,
                    size_human=format_size(sz),
                    last_used=date_str,
                    days_inactive=days,
                    status=status,
                    uninstall_cmd=clean_cmd,
                    notes="Reclaimable Python wheel and source archive download cache",
                    val=size_to_radius(sz),
                    installed_at=inst_date,
                    installed_ts=inst_ts,
                    install_source=inst_src,
                ))
                links.append(Link(
                    source="runtime:python",
                    target=cid,
                    relationship="Download Cache",
                    description=f"Stores downloaded Python wheels and archives in {cdir}",
                ))

    # 6. Docker Images (if docker CLI responds quickly)
    docker_bin = shutil.which("docker")
    if docker_bin:
        try:
            out = subprocess.check_output(
                [docker_bin, "images", "--format", "{{.Repository}}:{{.Tag}}\t{{.ID}}\t{{.Size}}\t{{.CreatedAt}}"],
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=2,
            )
            for line in out.splitlines():
                parts = line.split("\t")
                if len(parts) < 4:
                    continue
                repo_tag, img_id, size_str, created_raw = parts[0], parts[1], parts[2], parts[3]
                if "<none>" in repo_tag:
                    repo_tag = f"untagged:{img_id[:12]}"
                sz = _parse_docker_size(size_str)
                cts = _parse_docker_created(created_raw)
                date_str, days, status = calculate_age_and_status(cts) if cts else ("Unknown", 0, "active")
                inst_date, _ = format_timestamp(cts)
                n_id = f"docker-img:{repo_tag}"
                nodes.append(Node(
                    id=n_id,
                    name=f"{repo_tag} (Docker)",
                    category="Desktop & System",
                    type="docker-image",
                    path=f"docker://{img_id}",
                    size_bytes=sz,
                    size_human=size_str,
                    last_used=date_str,
                    days_inactive=days,
                    status=status,
                    uninstall_cmd=f"docker rmi {repo_tag if not repo_tag.startswith('untagged:') else img_id}",
                    notes=f"Local Docker container image ({img_id})",
                    val=size_to_radius(sz),
                    installed_at=inst_date,
                    installed_ts=cts,
                    install_source="docker-inspect" if cts else "",
                ))
                links.append(Link(
                    source="suite:docker",
                    target=n_id,
                    relationship="Container Image",
                    description=f"Docker stores pulled/built image {repo_tag} ({size_str})",
                ))
        except Exception:
            pass

    # 7. Developer Artifacts & Installers in ~/Downloads
    downloads_dir = home / "Downloads"
    if downloads_dir.is_dir():
        try:
            for item in downloads_dir.iterdir():
                if item.name.startswith(".") or not item.is_file():
                    continue
                lower = item.name.lower()
                is_dev_ext = any(lower.endswith(ext) for ext in DEV_INSTALLER_EXTS)
                is_large_ext = any(lower.endswith(ext) for ext in LARGE_ARCHIVE_EXTS)
                if not (is_dev_ext or is_large_ext):
                    continue
                try:
                    st = item.stat()
                except Exception:
                    continue
                sz = st.st_size
                if is_large_ext and not is_dev_ext and sz < 1024 * 1024:
                    continue

                date_str, days, status = calculate_age_and_status(st.st_mtime)
                inst_ts, inst_src = get_path_install_ts(item)
                inst_date, _ = format_timestamp(inst_ts)

                cat = "Data Science & ML" if lower.endswith((".gguf", ".safetensors", ".onnx", ".pt", ".pth", ".parquet")) else "Desktop & System"
                n_id = f"download:{item.name}"
                nodes.append(Node(
                    id=n_id,
                    name=item.name,
                    category=cat,
                    type="download",
                    path=str(item),
                    size_bytes=sz,
                    size_human=format_size(sz),
                    last_used=date_str,
                    days_inactive=days,
                    status=status,
                    uninstall_cmd=_delete_cmd(item, is_win),
                    notes="Downloaded package, model artifact, or installer in ~/Downloads",
                    val=size_to_radius(sz),
                    installed_at=inst_date,
                    installed_ts=inst_ts,
                    install_source=inst_src,
                ))
                target_rt = "runtime:python" if lower.endswith(".whl") else ("runtime:apt" if lower.endswith(".deb") else "runtime:os")
                links.append(Link(
                    source=target_rt,
                    target=n_id,
                    relationship="Downloaded Artifact",
                    description=f"Downloaded artifact saved to ~/Downloads ({format_size(sz)})",
                ))
        except Exception:
            pass

    return nodes, links
