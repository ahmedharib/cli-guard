"""CLI command parser for pip, pip3, pipx, uv, uvx, and poetry install/exec interception."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

from cli_guard.ecosystems.npm.command_parser import InterceptedCommand
from cli_guard.ecosystems.pypi.lockfile import STANDARD_PYPI_HOSTS, parse_requirements_txt
from cli_guard.ecosystems.pypi.resolver import parse_pypi_spec
from cli_guard.models import PackageSpec

PYPI_MANAGERS: frozenset[str] = frozenset({"pip", "pip3", "pipx", "uv", "uvx", "poetry"})

_FLAGS_WITH_VALUE: frozenset[str] = frozenset(
    {
        "-c",
        "--constraint",
        "-t",
        "--target",
        "--platform",
        "--python-version",
        "--implementation",
        "--abi",
        "--root",
        "--prefix",
        "--src",
        "--upgrade-strategy",
        "--cache-dir",
        "--timeout",
        "--retries",
        "--trusted-host",
        "--cert",
        "--client-cert",
        "--proxy",
        "--log",
        "--python",
        "-p",
        "--from",
        "--with",
        "--group",
        "-G",
        "--directory",
        "--project",
        "--index",
        "--default-index",
    }
)
_INDEX_FLAGS: frozenset[str] = frozenset({"-i", "--index-url", "--extra-index-url", "-f", "--find-links"})


def _load_specs_from_requirements_file(req_path: Path) -> list[PackageSpec]:
    if not req_path.is_file():
        return []
    specs: list[PackageSpec] = []
    for pkg in parse_requirements_txt(req_path):
        raw = f"{pkg.name}=={pkg.version}" if pkg.version and pkg.version != "*" else pkg.name
        try:
            specs.append(parse_pypi_spec(raw))
        except ValueError:
            continue
    return specs


def _extract_pip_targets(
    args: list[str],
    *,
    cwd: Path | None,
    is_exec_target: bool = False,
    stop_after_first: bool = False,
) -> tuple[list[PackageSpec], list[str]]:
    """Extract PackageSpec list and non-standard index warnings from pip/uv/pipx args."""
    specs: list[PackageSpec] = []
    warnings: list[str] = []
    base = cwd or Path.cwd()

    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        if tok == "--":
            i += 1
            continue
        if tok in {"-r", "--requirement"} and i + 1 < n:
            req_file = Path(args[i + 1])
            if not req_file.is_absolute():
                req_file = base / req_file
            specs.extend(_load_specs_from_requirements_file(req_file))
            i += 2
            continue
        if tok.startswith("--requirement="):
            req_file = Path(tok.split("=", 1)[1])
            if not req_file.is_absolute():
                req_file = base / req_file
            specs.extend(_load_specs_from_requirements_file(req_file))
            i += 1
            continue
        if tok in {"-e", "--editable"} and i + 1 < n:
            try:
                specs.append(parse_pypi_spec(args[i + 1], is_exec_target=is_exec_target))
            except ValueError:
                pass
            i += 2
            continue
        if tok in _INDEX_FLAGS and i + 1 < n:
            idx_url = args[i + 1]
            host = (urlparse(idx_url).hostname or "").lower()
            if host and host not in STANDARD_PYPI_HOSTS:
                warnings.append(f"Non-standard PyPI index URL via `{tok}`: {idx_url}")
            i += 2
            continue
        if any(tok.startswith(f"{f}=") for f in ("--index-url", "--extra-index-url", "--find-links")):
            idx_url = tok.split("=", 1)[1]
            host = (urlparse(idx_url).hostname or "").lower()
            if host and host not in STANDARD_PYPI_HOSTS:
                warnings.append(f"Non-standard PyPI index URL: {idx_url}")
            i += 1
            continue
        if tok in _FLAGS_WITH_VALUE and i + 1 < n:
            if tok in {"--from", "--with"}:
                try:
                    specs.append(parse_pypi_spec(args[i + 1], is_exec_target=is_exec_target))
                except ValueError:
                    pass
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        try:
            specs.append(parse_pypi_spec(tok, is_exec_target=is_exec_target))
        except ValueError:
            pass
        if stop_after_first and specs:
            break
        i += 1

    return specs, warnings


def parse_pypi_manager_command(
    manager: str,
    args: list[str],
    *,
    cwd: Path | None = None,
) -> InterceptedCommand:
    """Parse pip / pip3 / pipx / uv / uvx / poetry commands for install/exec interception."""
    pm = manager.lower().strip()
    if pm not in PYPI_MANAGERS:
        return InterceptedCommand(manager=pm, action="passthrough", raw_args=args)

    if not args or any(a in {"-h", "--help", "-V", "--version"} for a in args[:2]):
        return InterceptedCommand(manager=pm, action="passthrough", raw_args=args)

    # `uvx <tool> ...` — immediate CLI execution
    if pm == "uvx":
        specs, _ = _extract_pip_targets(args, cwd=cwd, is_exec_target=True, stop_after_first=True)
        return InterceptedCommand(manager=pm, action="exec", specs=specs, raw_args=args)

    # `pip` / `pip3`
    if pm in {"pip", "pip3"}:
        sub = args[0].lower()
        if sub in {"install", "download", "wheel"}:
            specs, _ = _extract_pip_targets(args[1:], cwd=cwd, is_exec_target=False)
            return InterceptedCommand(
                manager=pm,
                action="install",
                specs=specs,
                use_project_manifest=(not specs),
                raw_args=args,
            )
        return InterceptedCommand(manager=pm, action="passthrough", raw_args=args)

    # `pipx install <pkg>` / `pipx run <pkg>`
    if pm == "pipx":
        sub = args[0].lower()
        if sub in {"install", "upgrade", "inject"}:
            specs, _ = _extract_pip_targets(args[1:], cwd=cwd, is_exec_target=True)
            return InterceptedCommand(manager=pm, action="install", specs=specs, raw_args=args)
        if sub == "run":
            specs, _ = _extract_pip_targets(args[1:], cwd=cwd, is_exec_target=True, stop_after_first=True)
            return InterceptedCommand(manager=pm, action="exec", specs=specs, raw_args=args)
        return InterceptedCommand(manager=pm, action="passthrough", raw_args=args)

    # `uv pip install`, `uv add`, `uv sync`, `uv tool install`, `uv tool run`
    if pm == "uv":
        sub = args[0].lower()
        if sub == "pip" and len(args) >= 2 and args[1].lower() in {"install", "sync"}:
            specs, _ = _extract_pip_targets(args[2:], cwd=cwd, is_exec_target=False)
            return InterceptedCommand(
                manager=pm,
                action="install",
                specs=specs,
                use_project_manifest=(not specs),
                raw_args=args,
            )
        if sub == "add":
            specs, _ = _extract_pip_targets(args[1:], cwd=cwd, is_exec_target=False)
            return InterceptedCommand(manager=pm, action="install", specs=specs, raw_args=args)
        if sub == "sync":
            return InterceptedCommand(manager=pm, action="install", use_project_manifest=True, raw_args=args)
        if sub == "tool" and len(args) >= 2 and args[1].lower() in {"install", "run"}:
            is_run = args[1].lower() == "run"
            specs, _ = _extract_pip_targets(
                args[2:], cwd=cwd, is_exec_target=True, stop_after_first=is_run
            )
            return InterceptedCommand(
                manager=pm,
                action="exec" if is_run else "install",
                specs=specs,
                raw_args=args,
            )
        return InterceptedCommand(manager=pm, action="passthrough", raw_args=args)

    # `poetry add <pkgs>` / `poetry install`
    if pm == "poetry":
        sub = args[0].lower()
        if sub == "add":
            specs, _ = _extract_pip_targets(args[1:], cwd=cwd, is_exec_target=False)
            return InterceptedCommand(manager=pm, action="install", specs=specs, raw_args=args)
        if sub in {"install", "update"}:
            return InterceptedCommand(manager=pm, action="install", use_project_manifest=True, raw_args=args)
        return InterceptedCommand(manager=pm, action="passthrough", raw_args=args)

    return InterceptedCommand(manager=pm, action="passthrough", raw_args=args)
