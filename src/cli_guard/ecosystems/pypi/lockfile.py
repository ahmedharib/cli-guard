"""Python dependency/lockfile parsers: requirements.txt, uv.lock, poetry.lock, Pipfile.lock, and pylock.toml."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from packaging.requirements import InvalidRequirement, Requirement

from cli_guard.ecosystems.npm.lockfile import LockedPackage
from cli_guard.ecosystems.pypi.registry import normalize_pypi_name

STANDARD_PYPI_HOSTS: frozenset[str] = frozenset(
    {
        "pypi.org",
        "pypi.python.org",
        "files.pythonhosted.org",
        "test.pypi.org",
        "test-files.pythonhosted.org",
    }
)

PYPI_LOCKFILE_NAMES: tuple[str, ...] = (
    "uv.lock",
    "poetry.lock",
    "Pipfile.lock",
    "pylock.toml",
    "requirements.txt",
    "requirements-dev.txt",
    "requirements-prod.txt",
)

_PINNED_EQ_RE = re.compile(r"^==\s*([^,\s;]+)$")


def _check_pypi_url(url: str) -> str | None:
    if not url:
        return None
    if url.startswith(("git+", "hg+", "svn+", "bzr+", "git://", "ssh://", "file:")):
        return f"Non-PyPI resolved origin in lockfile: {url}"
    if url.startswith("http://"):
        return f"Insecure unencrypted HTTP PyPI URL in lockfile: {url}"
    if url.startswith("https://"):
        host = (urlparse(url).hostname or "").lower()
        if host and host not in STANDARD_PYPI_HOSTS:
            return f"Non-standard PyPI host in lockfile: {host} ({url})"
    return None


def parse_requirements_txt(path: Path, *, _visited: set[Path] | None = None) -> list[LockedPackage]:
    """Parse pip `requirements.txt` (including nested `-r`, `-e`, hashes, and custom index URLs)."""
    resolved_self = path.resolve()
    visited = _visited if _visited is not None else set()
    if resolved_self in visited or not path.is_file():
        return []
    visited.add(resolved_self)

    raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    # Join backslash-continued lines
    merged: list[str] = []
    buf = ""
    for line in raw_lines:
        stripped = line.strip()
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            merged.append((buf + stripped).strip())
            buf = ""
    if buf.strip():
        merged.append(buf.strip())

    results: list[LockedPackage] = []
    seen: set[tuple[str, str]] = set()
    file_level_warnings: list[str] = []

    for line in merged:
        if not line or line.startswith("#"):
            continue
        # Strip inline comment
        if " #" in line:
            line = line.split(" #", 1)[0].strip()
        if not line:
            continue

        # Follow nested `-r` / `--requirement` files safely
        if line.startswith(("-r ", "--requirement ", "--requirement=")):
            req_target = (
                line.split("=", 1)[1].strip()
                if line.startswith("--requirement=")
                else line.split(None, 1)[1].strip()
            )
            nested_path = Path(req_target)
            if not nested_path.is_absolute():
                nested_path = path.parent / nested_path
            for sub_pkg in parse_requirements_txt(nested_path, _visited=visited):
                key = (sub_pkg.name, sub_pkg.version)
                if key not in seen:
                    seen.add(key)
                    results.append(sub_pkg)
            continue

        # Check index directives (`--index-url`, `--extra-index-url`, `-i`, `--find-links`)
        if line.startswith(("-i ", "--index-url", "--extra-index-url", "-f ", "--find-links")):
            parts = re.split(r"[\s=]+", line, maxsplit=1)
            if len(parts) == 2:
                url_warn = _check_pypi_url(parts[1].strip())
                if url_warn:
                    file_level_warnings.append(f"Directive `{parts[0]}`: {url_warn}")
            continue
        if line.startswith(("-c ", "--constraint", "--hash", "--")):
            continue

        # Strip inline `--hash=...` tokens before parsing PEP 508 requirement
        hashes = re.findall(r"--hash=([^\s]+)", line)
        req_text = re.sub(r"\s+--hash=[^\s]+", "", line).strip()
        is_editable = False
        if req_text.startswith(("-e ", "--editable ")):
            is_editable = True
            req_text = req_text.split(None, 1)[1].strip()
        if not req_text:
            continue

        if req_text.startswith(("http://", "https://", "git+", "hg+", "svn+", "ssh://", "file:", "./", "../", "/")) or is_editable:
            warn = _check_pypi_url(req_text) or f"Non-PyPI path/editable entry in {path.name}: {req_text}"
            results.append(
                LockedPackage(
                    name=req_text,
                    version="*",
                    resolved_url=req_text,
                    source_file=path.name,
                    warnings=[warn],
                )
            )
            continue

        try:
            req = Requirement(req_text)
        except InvalidRequirement:
            continue

        name = normalize_pypi_name(req.name)
        spec_str = str(req.specifier).strip()
        m_pin = _PINNED_EQ_RE.match(spec_str)
        version = m_pin.group(1) if m_pin else (spec_str or "*")
        key = (name, version)
        if key in seen:
            continue
        seen.add(key)

        warnings: list[str] = []
        resolved = str(req.url or "")
        url_warn = _check_pypi_url(resolved)
        if url_warn:
            warnings.append(url_warn)

        results.append(
            LockedPackage(
                name=name,
                version=version,
                integrity=hashes[0] if hashes else "",
                resolved_url=resolved,
                source_file=path.name,
                warnings=warnings,
            )
        )

    # Apply file-level directives (e.g. `--extra-index-url` placed at bottom) to ALL rows
    if file_level_warnings:
        if results:
            for pkg in results:
                for fw in file_level_warnings:
                    if fw not in pkg.warnings:
                        pkg.warnings.append(fw)
        else:
            results.append(
                LockedPackage(
                    name=path.name,
                    version="*",
                    source_file=path.name,
                    warnings=file_level_warnings,
                )
            )

    return results


def parse_uv_lock(path: Path) -> list[LockedPackage]:
    """Parse `uv.lock` TOML lockfile."""
    doc = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    results: list[LockedPackage] = []
    seen: set[tuple[str, str]] = set()

    for pkg in doc.get("package") or []:
        if not isinstance(pkg, dict):
            continue
        name = normalize_pypi_name(str(pkg.get("name") or ""))
        version = str(pkg.get("version") or "").strip()
        if not name or not version or (name, version) in seen:
            continue
        source = pkg.get("source") or {}
        if isinstance(source, dict) and (source.get("virtual") or source.get("editable")):
            continue
        seen.add((name, version))

        warnings: list[str] = []
        resolved = ""
        if isinstance(source, dict):
            for k in ("registry", "git", "url", "path", "directory"):
                if source.get(k):
                    resolved = str(source[k])
                    if k in {"git", "url", "path", "directory"}:
                        warnings.append(
                            _check_pypi_url(resolved)
                            or f"Non-PyPI uv.lock source ({k}): {resolved}"
                        )
                    else:
                        w = _check_pypi_url(resolved)
                        if w:
                            warnings.append(w)
                    break

        sdist = pkg.get("sdist") or {}
        integrity = str(sdist.get("hash") or "") if isinstance(sdist, dict) else ""
        if not integrity:
            wheels = pkg.get("wheels") or []
            if isinstance(wheels, list) and wheels and isinstance(wheels[0], dict):
                integrity = str(wheels[0].get("hash") or "")

        results.append(
            LockedPackage(
                name=name,
                version=version,
                integrity=integrity,
                resolved_url=resolved,
                source_file=path.name,
                warnings=warnings,
            )
        )
    return results


def parse_poetry_lock(path: Path) -> list[LockedPackage]:
    """Parse `poetry.lock` TOML lockfile."""
    doc = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    results: list[LockedPackage] = []
    seen: set[tuple[str, str]] = set()

    for pkg in doc.get("package") or []:
        if not isinstance(pkg, dict):
            continue
        name = normalize_pypi_name(str(pkg.get("name") or ""))
        version = str(pkg.get("version") or "").strip()
        if not name or not version or (name, version) in seen:
            continue
        seen.add((name, version))

        warnings: list[str] = []
        resolved = ""
        source = pkg.get("source")
        if isinstance(source, dict):
            stype = str(source.get("type") or "").lower()
            surl = str(source.get("url") or "")
            resolved = surl
            if stype in {"git", "directory", "file", "url"}:
                warnings.append(f"Non-PyPI poetry source ({stype}): {surl}")
            else:
                w = _check_pypi_url(surl)
                if w:
                    warnings.append(w)

        files = pkg.get("files") or []
        integrity = str(files[0].get("hash") or "") if (isinstance(files, list) and files and isinstance(files[0], dict)) else ""
        results.append(
            LockedPackage(
                name=name,
                version=version,
                integrity=integrity,
                resolved_url=resolved,
                source_file=path.name,
                warnings=warnings,
            )
        )
    return results


def parse_pipfile_lock(path: Path) -> list[LockedPackage]:
    """Parse `Pipfile.lock` JSON lockfile."""
    doc = json.loads(path.read_text(encoding="utf-8", errors="replace"))
    results: list[LockedPackage] = []
    seen: set[tuple[str, str]] = set()
    meta_warnings: list[str] = []
    for src in (doc.get("_meta") or {}).get("sources") or []:
        if isinstance(src, dict) and src.get("url"):
            w = _check_pypi_url(str(src["url"]))
            if w:
                meta_warnings.append(w)

    for section in ("default", "develop"):
        mapping = doc.get(section)
        if not isinstance(mapping, dict):
            continue
        for raw_name, entry in mapping.items():
            if not isinstance(entry, dict):
                continue
            name = normalize_pypi_name(str(raw_name))
            raw_ver = str(entry.get("version") or "").lstrip("=").strip()
            if not name:
                continue
            version = raw_ver or "*"
            if (name, version) in seen:
                continue
            seen.add((name, version))

            warnings = list(meta_warnings)
            resolved = str(entry.get("git") or entry.get("file") or entry.get("path") or "")
            if resolved:
                warnings.append(f"Non-PyPI Pipfile.lock origin: {resolved}")
            hashes = entry.get("hashes") or []
            integrity = str(hashes[0]) if isinstance(hashes, list) and hashes else ""

            results.append(
                LockedPackage(
                    name=name,
                    version=version,
                    integrity=integrity,
                    resolved_url=resolved,
                    source_file=path.name,
                    warnings=warnings,
                )
            )
    return results


def parse_pylock_toml(path: Path) -> list[LockedPackage]:
    """Parse PEP 751 `pylock.toml` lockfile."""
    doc = tomllib.loads(path.read_text(encoding="utf-8", errors="replace"))
    results: list[LockedPackage] = []
    seen: set[tuple[str, str]] = set()

    for pkg in doc.get("packages") or []:
        if not isinstance(pkg, dict):
            continue
        name = normalize_pypi_name(str(pkg.get("name") or ""))
        version = str(pkg.get("version") or "").strip()
        if not name or not version or (name, version) in seen:
            continue
        seen.add((name, version))

        warnings: list[str] = []
        resolved = ""
        for k in ("vcs", "directory", "archive"):
            if pkg.get(k):
                info = pkg[k]
                url = str(info.get("url") or info.get("path") or "") if isinstance(info, dict) else str(info)
                resolved = url
                w = _check_pypi_url(url) or f"Non-PyPI pylock.toml origin ({k}): {url}"
                warnings.append(w)
                break

        sdist = pkg.get("sdist") or {}
        hashes = sdist.get("hashes") if isinstance(sdist, dict) else None
        integrity = f"sha256:{hashes['sha256']}" if isinstance(hashes, dict) and hashes.get("sha256") else ""
        results.append(
            LockedPackage(
                name=name,
                version=version,
                integrity=integrity,
                resolved_url=resolved,
                source_file=path.name,
                warnings=warnings,
            )
        )
    return results


def parse_pypi_lockfile(path: Path) -> list[LockedPackage]:
    name = path.name
    if name == "uv.lock":
        return parse_uv_lock(path)
    if name == "poetry.lock":
        return parse_poetry_lock(path)
    if name == "Pipfile.lock":
        return parse_pipfile_lock(path)
    if name == "pylock.toml" or name.startswith("pylock.") and name.endswith(".toml"):
        return parse_pylock_toml(path)
    return parse_requirements_txt(path)


def discover_and_parse_pypi_lockfiles(target: Path) -> tuple[list[Path], list[LockedPackage]]:
    """Discover Python lockfiles/requirements under a file or directory and parse them."""
    if target.is_file():
        name = target.name
        if (
            name in PYPI_LOCKFILE_NAMES
            or name.startswith(("requirements", "pylock."))
            or (name.endswith((".txt", ".pip")) and "req" in name.lower())
        ):
            return [target], parse_pypi_lockfile(target)
        return [], []

    found: list[Path] = []
    for fname in PYPI_LOCKFILE_NAMES:
        cand = target / fname
        if cand.is_file():
            found.append(cand)

    all_pkgs: list[LockedPackage] = []
    seen: set[tuple[str, str]] = set()
    for lf in found:
        try:
            for pkg in parse_pypi_lockfile(lf):
                key = (pkg.name, pkg.version)
                if key not in seen:
                    seen.add(key)
                    all_pkgs.append(pkg)
        except Exception:
            continue
    return found, all_pkgs
