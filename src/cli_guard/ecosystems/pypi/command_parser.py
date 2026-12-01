"""CLI command parser for pip, pip3, pipx, uv, uvx, and poetry install/exec interception."""

from __future__ import annotations

import os
import tomllib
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
        "--python-preference",
        "--index-strategy",
        "--exclude-newer",
        "--reinstall-package",
        "--pip-args",
        "--no-binary",
        "--only-binary",
        "--config-settings",
        "--source",
        "--spec",
        "-p",
        "--from",
        "--with",
        "-w",
        "--with-requirements",
        "--group",
        "-G",
        "-C",
        "--directory",
        "--project",
        "--index",
        "--default-index",
    }
)
_INDEX_FLAGS: frozenset[str] = frozenset(
    {"-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--index", "--default-index"}
)
_DIR_FLAGS: frozenset[str] = frozenset({"-C", "--directory", "--project"})


def _check_index_url(url: str, label: str, warnings: list[str]) -> None:
    host = (urlparse(url).hostname or "").lower()
    if host and host not in STANDARD_PYPI_HOSTS:
        warnings.append(f"Non-standard PyPI index URL via `{label}`: {url}")


def _load_specs_from_requirements_file(req_path: Path, warnings: list[str]) -> list[PackageSpec]:
    if not req_path.is_file():
        warnings.append(f"Requirements file not found: {req_path}")
        return []
    specs: list[PackageSpec] = []
    for pkg in parse_requirements_txt(req_path):
        for w in pkg.warnings:
            if w not in warnings:
                warnings.append(w)
        if pkg.resolved_url and pkg.version == "*":
            raw = pkg.resolved_url
        elif pkg.version and pkg.version != "*":
            raw = f"{pkg.name}=={pkg.version}" if pkg.version[0].isdigit() else f"{pkg.name}{pkg.version}"
        else:
            raw = pkg.name
        try:
            specs.append(parse_pypi_spec(raw))
        except ValueError:
            continue
    return specs


def _load_specs_from_pyproject_toml(cwd: Path) -> list[PackageSpec]:
    """Extract declared dependencies from `pyproject.toml` when no Python lockfile exists."""
    pp_path = cwd / "pyproject.toml"
    if not pp_path.is_file():
        return []
    try:
        doc = tomllib.loads(pp_path.read_text(encoding="utf-8", errors="replace"))
    except Exception:
        return []

    raw_items: list[str] = []
    bs = doc.get("build-system")
    if isinstance(bs, dict) and isinstance(bs.get("requires"), list):
        raw_items.extend(str(x) for x in bs["requires"] if isinstance(x, str))
    proj = doc.get("project")
    if isinstance(proj, dict):
        if isinstance(proj.get("dependencies"), list):
            raw_items.extend(str(x) for x in proj["dependencies"] if isinstance(x, str))
        opt = proj.get("optional-dependencies")
        if isinstance(opt, dict):
            for lst in opt.values():
                if isinstance(lst, list):
                    raw_items.extend(str(x) for x in lst if isinstance(x, str))
    poetry_deps = ((doc.get("tool") or {}).get("poetry") or {}).get("dependencies")
    if isinstance(poetry_deps, dict):
        for k, v in poetry_deps.items():
            if str(k).lower() == "python":
                continue
            if isinstance(v, str) and v != "*":
                raw_items.append(f"{k}{v}" if v[0] in "<>=!~" else str(k))
            else:
                raw_items.append(str(k))

    specs: list[PackageSpec] = []
    seen: set[str] = set()
    for item in raw_items:
        try:
            sp = parse_pypi_spec(item)
            if sp.raw_spec not in seen:
                seen.add(sp.raw_spec)
                specs.append(sp)
        except ValueError:
            continue
    return specs


def _scan_dir_and_env_indexes(args: list[str], base_cwd: Path) -> tuple[Path, list[str]]:
    eff_cwd = base_cwd
    warnings: list[str] = []
    for env_key in ("PIP_INDEX_URL", "PIP_EXTRA_INDEX_URL", "UV_INDEX_URL", "UV_DEFAULT_INDEX"):
        val = (os.environ.get(env_key) or "").strip()
        if val:
            _check_index_url(val, env_key, warnings)

    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        if tok == "--":
            break
        if tok in _DIR_FLAGS and i + 1 < n:
            cand = Path(args[i + 1])
            eff_cwd = cand if cand.is_absolute() else (eff_cwd / cand)
            i += 2
            continue
        if any(tok.startswith(f"{df}=") for df in _DIR_FLAGS):
            cand = Path(tok.split("=", 1)[1])
            eff_cwd = cand if cand.is_absolute() else (eff_cwd / cand)
            i += 1
            continue
        i += 1
    return eff_cwd, warnings


def _extract_pip_targets(
    args: list[str],
    *,
    cwd: Path | None,
    is_exec_target: bool = False,
    stop_after_first: bool = False,
    only_with_flags: bool = False,
) -> tuple[list[PackageSpec], list[str]]:
    """Extract PackageSpec list and non-standard index warnings from pip/uv/pipx args."""
    specs: list[PackageSpec] = []
    warnings: list[str] = []
    base = cwd or Path.cwd()
    after_double_dash = False

    def _add_spec(raw_s: str, *, exec_target: bool = is_exec_target) -> None:
        try:
            specs.append(parse_pypi_spec(raw_s, is_exec_target=exec_target))
        except ValueError:
            pass

    i = 0
    n = len(args)
    while i < n:
        tok = args[i]
        if tok == "--" and not after_double_dash:
            after_double_dash = True
            i += 1
            continue
        if not after_double_dash:
            if tok in {"-r", "--requirement", "--with-requirements"} and i + 1 < n:
                req_file = Path(args[i + 1])
                if not req_file.is_absolute():
                    req_file = base / req_file
                specs.extend(_load_specs_from_requirements_file(req_file, warnings))
                i += 2
                continue
            if tok.startswith(("--requirement=", "--with-requirements=")) or (
                tok.startswith("-r") and len(tok) > 2
            ):
                raw_path = tok[2:] if tok.startswith("-r") else tok.split("=", 1)[1]
                req_file = Path(raw_path)
                if not req_file.is_absolute():
                    req_file = base / req_file
                specs.extend(_load_specs_from_requirements_file(req_file, warnings))
                i += 1
                continue
            if tok in {"-e", "--editable"} and i + 1 < n:
                _add_spec(args[i + 1])
                i += 2
                continue
            if tok.startswith("--editable=") or (tok.startswith("-e") and len(tok) > 2):
                raw_ed = tok[2:] if tok.startswith("-e") else tok.split("=", 1)[1]
                _add_spec(raw_ed)
                i += 1
                continue
            if tok in _INDEX_FLAGS and i + 1 < n:
                _check_index_url(args[i + 1], tok, warnings)
                i += 2
                continue
            if any(
                tok.startswith(f"{f}=")
                for f in ("--index-url", "--extra-index-url", "--find-links", "--index", "--default-index")
            ):
                _check_index_url(tok.split("=", 1)[1], tok.split("=", 1)[0], warnings)
                i += 1
                continue
            if tok in {"--from", "--with", "-w", "--spec"} and i + 1 < n:
                _add_spec(args[i + 1])
                i += 2
                continue
            if any(tok.startswith(f"{f}=") for f in ("--from", "--with", "--spec")) or (
                tok.startswith("-w") and len(tok) > 2
            ):
                val = tok[2:] if tok.startswith("-w") else tok.split("=", 1)[1]
                _add_spec(val)
                i += 1
                continue
            if tok in _FLAGS_WITH_VALUE and i + 1 < n:
                i += 2
                continue
            if tok.startswith("-"):
                i += 1
                continue

        if not only_with_flags:
            _add_spec(tok)
            if stop_after_first and specs:
                break
        elif after_double_dash or tok.endswith(".py"):
            # For `uv run --with ... script.py`, stop scanning positional script args
            break
        i += 1

    return specs, warnings


def _locate_subcommands(args: list[str]) -> tuple[list[tuple[str, int]], bool]:
    """Return ([(token_lower, idx), ...], saw_help_or_version_before_subcmd) skipping leading global flags."""
    found: list[tuple[str, int]] = []
    i = 0
    n = len(args)
    while i < n and len(found) < 2:
        tok = args[i]
        if tok == "--":
            break
        if tok in {"-h", "--help", "-V", "--version"} and not found:
            return [], True
        if tok in _INDEX_FLAGS and i + 1 < n:
            i += 2
            continue
        if tok in _FLAGS_WITH_VALUE and i + 1 < n:
            i += 2
            continue
        if tok.startswith("-"):
            i += 1
            continue
        found.append((tok.lower(), i))
        i += 1
    return found, False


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

    base_cwd = cwd or Path.cwd()
    eff_cwd, env_warnings = _scan_dir_and_env_indexes(args, base_cwd)

    def _merge_warnings(w: list[str]) -> list[str]:
        out = list(env_warnings)
        for item in w:
            if item not in out:
                out.append(item)
        return out

    if not args or args[0] in {"-h", "--help", "-V", "--version"}:
        return InterceptedCommand(manager=pm, action="passthrough", raw_args=args, effective_cwd=eff_cwd)

    # `uvx <tool> ...` — immediate CLI execution
    if pm == "uvx":
        specs, w = _extract_pip_targets(args, cwd=eff_cwd, is_exec_target=True, stop_after_first=True)
        return InterceptedCommand(
            manager=pm,
            action="exec" if specs else "passthrough",
            specs=specs,
            raw_args=args,
            warnings=_merge_warnings(w),
            effective_cwd=eff_cwd,
        )

    subcmds, is_help = _locate_subcommands(args)
    if is_help or not subcmds:
        return InterceptedCommand(manager=pm, action="passthrough", raw_args=args, effective_cwd=eff_cwd)

    sub, sub_idx = subcmds[0]
    rest = args[sub_idx + 1 :]

    # `pip` / `pip3`
    if pm in {"pip", "pip3"}:
        if sub in {"install", "download", "wheel"}:
            specs, w = _extract_pip_targets(rest, cwd=eff_cwd, is_exec_target=False)
            return InterceptedCommand(
                manager=pm,
                action="install",
                specs=specs,
                use_project_manifest=(not specs),
                raw_args=args,
                warnings=_merge_warnings(w),
                effective_cwd=eff_cwd,
            )
        return InterceptedCommand(manager=pm, action="passthrough", raw_args=args, effective_cwd=eff_cwd)

    # `pipx install <pkg>` / `pipx run <pkg>`
    if pm == "pipx":
        if sub in {"install", "upgrade", "inject"}:
            specs, w = _extract_pip_targets(rest, cwd=eff_cwd, is_exec_target=True)
            return InterceptedCommand(
                manager=pm,
                action="install",
                specs=specs,
                raw_args=args,
                warnings=_merge_warnings(w),
                effective_cwd=eff_cwd,
            )
        if sub == "run":
            specs, w = _extract_pip_targets(rest, cwd=eff_cwd, is_exec_target=True, stop_after_first=True)
            return InterceptedCommand(
                manager=pm,
                action="exec" if specs else "passthrough",
                specs=specs,
                raw_args=args,
                warnings=_merge_warnings(w),
                effective_cwd=eff_cwd,
            )
        return InterceptedCommand(manager=pm, action="passthrough", raw_args=args, effective_cwd=eff_cwd)

    # `uv pip install`, `uv add`, `uv sync`, `uv run --with`, `uv tool install/run`
    if pm == "uv":
        if sub == "pip" and len(subcmds) >= 2 and subcmds[1][0] in {"install", "sync"}:
            specs, w = _extract_pip_targets(args[subcmds[1][1] + 1 :], cwd=eff_cwd, is_exec_target=False)
            return InterceptedCommand(
                manager=pm,
                action="install",
                specs=specs,
                use_project_manifest=(not specs),
                raw_args=args,
                warnings=_merge_warnings(w),
                effective_cwd=eff_cwd,
            )
        if sub == "add":
            specs, w = _extract_pip_targets(rest, cwd=eff_cwd, is_exec_target=False)
            return InterceptedCommand(
                manager=pm,
                action="install",
                specs=specs,
                raw_args=args,
                warnings=_merge_warnings(w),
                effective_cwd=eff_cwd,
            )
        if sub == "run":
            specs, w = _extract_pip_targets(rest, cwd=eff_cwd, is_exec_target=True, only_with_flags=True)
            if specs or w:
                return InterceptedCommand(
                    manager=pm,
                    action="exec",
                    specs=specs,
                    raw_args=args,
                    warnings=_merge_warnings(w),
                    effective_cwd=eff_cwd,
                )
            return InterceptedCommand(manager=pm, action="passthrough", raw_args=args, effective_cwd=eff_cwd)
        if sub == "sync":
            _, w = _extract_pip_targets(rest, cwd=eff_cwd, is_exec_target=False)
            return InterceptedCommand(
                manager=pm,
                action="install",
                specs=_load_specs_from_pyproject_toml(eff_cwd),
                use_project_manifest=True,
                raw_args=args,
                warnings=_merge_warnings(w),
                effective_cwd=eff_cwd,
            )
        if sub == "tool" and len(subcmds) >= 2 and subcmds[1][0] in {"install", "run"}:
            is_run = subcmds[1][0] == "run"
            specs, w = _extract_pip_targets(
                args[subcmds[1][1] + 1 :], cwd=eff_cwd, is_exec_target=True, stop_after_first=is_run
            )
            return InterceptedCommand(
                manager=pm,
                action="exec" if is_run else "install",
                specs=specs,
                raw_args=args,
                warnings=_merge_warnings(w),
                effective_cwd=eff_cwd,
            )
        return InterceptedCommand(manager=pm, action="passthrough", raw_args=args, effective_cwd=eff_cwd)

    # `poetry add <pkgs>` / `poetry install` / `poetry update`
    if pm == "poetry":
        if sub == "add":
            specs, w = _extract_pip_targets(rest, cwd=eff_cwd, is_exec_target=False)
            return InterceptedCommand(
                manager=pm,
                action="install",
                specs=specs,
                raw_args=args,
                warnings=_merge_warnings(w),
                effective_cwd=eff_cwd,
            )
        if sub in {"install", "update"}:
            _, w = _extract_pip_targets(rest, cwd=eff_cwd, is_exec_target=False)
            return InterceptedCommand(
                manager=pm,
                action="install",
                specs=_load_specs_from_pyproject_toml(eff_cwd),
                use_project_manifest=(sub == "install"),
                raw_args=args,
                warnings=_merge_warnings(w),
                effective_cwd=eff_cwd,
            )
        return InterceptedCommand(manager=pm, action="passthrough", raw_args=args, effective_cwd=eff_cwd)

    return InterceptedCommand(manager=pm, action="passthrough", raw_args=args, effective_cwd=eff_cwd)
