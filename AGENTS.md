# DepRadar Development Guidelines

## Project Overview
- **Name**: `depradar`
- **Purpose**: Interactive System & Package Dependency Radar with force-directed graph & AI agent MCP server.
- **Language**: Python >= 3.9
- **Build System**: Hatchling (`pyproject.toml`)

## Architecture & Constraints
- **Zero Runtime Dependencies**: The core CLI and graph generator must maintain **zero external Python package dependencies** (standard library only).
- **Visualization**: Single self-contained HTML output (`src/depradar/templates/viewer.html`) with embedded JavaScript/CSS. No local server required for viewing.
- **MCP Server**: Native Model Context Protocol support implemented in `src/depradar/mcp.py`.

## Commands & Testing
- **Run local CLI**: `python3 -m depradar.cli` or `pip install -e .`
- **Run tests**: `pytest tests/`
- **Build package**: `hatchling build` or `python3 -m build`
