"""PyPI / pip ecosystem adapter (supports pip, pip3, pipx, uv, uvx, and poetry)."""

from cli_guard.ecosystems.pypi.resolver import PyPIAdapter, parse_pypi_spec

__all__ = ["PyPIAdapter", "parse_pypi_spec"]
