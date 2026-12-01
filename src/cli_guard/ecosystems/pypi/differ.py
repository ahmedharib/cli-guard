"""Version-diff engine for PyPI: compares current sdist/wheel against previous published version."""

from __future__ import annotations

import difflib

from cli_guard.core.advisories import is_shared_ci_publisher
from cli_guard.core.deobfuscate import split_lines_lf
from cli_guard.ecosystems.base import InMemoryArchive
from cli_guard.ecosystems.pypi.ast_scanner import scan_pypi_archive
from cli_guard.models import (
    CapabilityFinding,
    CapabilityKind,
    CapabilitySummary,
    PackageMetadata,
    VersionDiff,
)


def compute_pypi_version_diff(
    metadata: PackageMetadata,
    current_archive: InMemoryArchive,
    current_caps: CapabilitySummary,
    previous_archive: InMemoryArchive,
) -> VersionDiff:
    """Compute file, setup.py/pyproject.toml build-hook, AST capability, and provenance deltas."""
    prev_ver = metadata.previous_version or "unknown"
    prev_meta = PackageMetadata(
        ecosystem="pypi",
        name=metadata.name,
        version=prev_ver,
    )
    prev_caps = scan_pypi_archive(prev_meta, previous_archive)

    cur_files = set(current_archive.file_sizes.keys())
    prev_files = set(previous_archive.file_sizes.keys())

    added_files = sorted(cur_files - prev_files)
    removed_files = sorted(prev_files - cur_files)
    common_files = sorted(cur_files & prev_files)

    modified_files: list[str] = []
    for path in common_files:
        cur_txt = current_archive.text_files.get(path)
        prev_txt = previous_archive.text_files.get(path)
        if cur_txt is not None and prev_txt is not None:
            if cur_txt != prev_txt:
                modified_files.append(path)
        elif current_archive.file_sizes.get(path) != previous_archive.file_sizes.get(path):
            modified_files.append(path)

    # Track setup.py / pyproject.toml install-hook additions or modifications
    added_scripts: dict[str, str] = {}
    modified_scripts: dict[str, tuple[str, str]] = {}
    if "setup.py" in added_files:
        added_scripts["setup.py"] = "python setup.py"
    elif "setup.py" in modified_files:
        modified_scripts["setup.py"] = ("previous setup.py", "modified setup.py")
    if "pyproject.toml" in added_files and "build-backend" in metadata.scripts:
        added_scripts["build-backend"] = metadata.scripts["build-backend"]
    elif "pyproject.toml" in modified_files and metadata.scripts.get("build-backend") != prev_meta.scripts.get("build-backend"):
        if metadata.scripts.get("build-backend"):
            modified_scripts["build-backend"] = (
                prev_meta.scripts.get("build-backend", ""),
                metadata.scripts["build-backend"],
            )

    prev_kind_sym_set = {(f.kind, f.symbol, "install" in f.reachable_from) for f in prev_caps.findings}
    prev_kind_set = {f.kind for f in prev_caps.findings}
    changed_file_set = set(added_files) | set(modified_files) | {"setup.py", "pyproject.toml"}

    new_capabilities: list[CapabilityFinding] = []
    for f in current_caps.findings:
        key = (f.kind, f.symbol, "install" in f.reachable_from)
        is_new_in_install = "install" in f.reachable_from and f.file in changed_file_set
        if key not in prev_kind_sym_set:
            if f.kind not in prev_kind_set or f.file in changed_file_set or "install" in f.reachable_from:
                new_capabilities.append(f)
        elif is_new_in_install and f.kind in {
            CapabilityKind.EXEC,
            CapabilityKind.DYNAMIC_EXEC,
            CapabilityKind.NETWORK,
            CapabilityKind.SENSITIVE_READ,
            CapabilityKind.OBFUSCATION,
        }:
            new_capabilities.append(f)

    provenance_dropped = metadata.previous_has_provenance and not metadata.has_provenance

    prev_maint_set = {m.lower() for m in metadata.previous_maintainers}
    added_maintainers = [
        m
        for m in metadata.maintainers
        if prev_maint_set
        and m.lower() not in prev_maint_set
        and not is_shared_ci_publisher(m)
    ]
    maintainer_changed = bool(added_maintainers)

    diff_chunks: list[str] = []
    prioritized_diff_files: list[str] = []
    for manifest in ("setup.py", "pyproject.toml", "setup.cfg"):
        if manifest in modified_files or manifest in added_files:
            prioritized_diff_files.append(manifest)

    risky_files = {f.file for f in new_capabilities}
    for path in modified_files + added_files:
        if path in risky_files and path not in prioritized_diff_files:
            prioritized_diff_files.append(path)
    for path in modified_files:
        if path not in prioritized_diff_files and len(prioritized_diff_files) < 6:
            prioritized_diff_files.append(path)

    total_diff_chars = 0
    for path in prioritized_diff_files[:6]:
        cur_txt = current_archive.text_files.get(path)
        if cur_txt is None:
            continue
        prev_txt = previous_archive.text_files.get(path, "")
        diff_lines = list(
            difflib.unified_diff(
                split_lines_lf(prev_txt),
                split_lines_lf(cur_txt),
                fromfile=f"a/{path}",
                tofile=f"b/{path}",
                n=2,
                lineterm="",
            )
        )
        if not diff_lines:
            continue
        block = "\n".join(diff_lines[:80])
        if total_diff_chars + len(block) > 4500:
            break
        diff_chunks.append(block)
        total_diff_chars += len(block)

    return VersionDiff(
        previous_version=prev_ver,
        current_version=metadata.version,
        added_files=added_files,
        removed_files=removed_files,
        modified_files=modified_files,
        added_scripts=added_scripts,
        modified_scripts=modified_scripts,
        new_capabilities=new_capabilities,
        provenance_dropped=provenance_dropped,
        maintainer_changed=maintainer_changed,
        added_maintainers=added_maintainers,
        unified_diff_excerpt="\n\n".join(diff_chunks),
    )
