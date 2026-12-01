"""PyPI PEP 508 spec parsing, safe transitive dependency resolution, and EcosystemAdapter implementation."""

from __future__ import annotations

from collections import deque
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from cli_guard.config import Settings
from cli_guard.core.typosquat import find_typosquat_targets
from cli_guard.ecosystems.base import EcosystemAdapter, InMemoryArchive
from cli_guard.ecosystems.npm.registry import RegistryError
from cli_guard.ecosystems.pypi.ast_scanner import scan_pypi_archive
from cli_guard.ecosystems.pypi.differ import compute_pypi_version_diff
from cli_guard.ecosystems.pypi.registry import PyPIRegistryClient, normalize_pypi_name
from cli_guard.ecosystems.pypi.top_packages import TOP_PYPI_PACKAGES
from cli_guard.models import (
    CapabilitySummary,
    PackageMetadata,
    PackageSpec,
    VersionDiff,
)

_EXTERNAL_PREFIXES = (
    "http://",
    "https://",
    "git+",
    "hg+",
    "svn+",
    "bzr+",
    "git://",
    "file:",
)


def is_external_pypi_spec(spec_val: str) -> bool:
    s = spec_val.strip()
    return s.startswith(_EXTERNAL_PREFIXES)


def parse_pypi_spec(raw: str, *, is_exec_target: bool = False) -> PackageSpec:
    """Parse a PyPI / PEP 508 requirement string (or `name@version` shorthand) without executing code."""
    cleaned = raw.strip().strip("'\"")
    if cleaned.lower().startswith("pypi:"):
        cleaned = cleaned[5:].strip()
    if not cleaned:
        raise ValueError("Empty PyPI package specifier.")

    # Direct archive URL or VCS URL
    if cleaned.startswith(("http://", "https://")):
        return PackageSpec(
            ecosystem="pypi",
            name=cleaned,
            version=None,
            raw_spec=cleaned,
            is_exec_target=is_exec_target,
            spec_kind="tarball_url",
        )
    if cleaned.startswith(("git+", "hg+", "svn+", "bzr+", "git://")):
        return PackageSpec(
            ecosystem="pypi",
            name=cleaned,
            version=None,
            raw_spec=cleaned,
            is_exec_target=is_exec_target,
            spec_kind="git",
        )
    if (
        cleaned.startswith(("file:", "./", "../", "/"))
        or cleaned == "."
        or cleaned.endswith((".whl", ".tar.gz", ".tgz", ".zip"))
    ):
        return PackageSpec(
            ecosystem="pypi",
            name=cleaned,
            version=None,
            raw_spec=cleaned,
            is_exec_target=is_exec_target,
            spec_kind="file",
        )

    # Support `pkg@1.2.3` CLI convenience syntax alongside PEP 508 `pkg==1.2.3`
    # (while preserving PEP 508 direct URL syntax `pkg @ https://...`)
    if "@" in cleaned and " @ " not in cleaned and not any(op in cleaned for op in ("==", ">=", "<=", "~=", "!=", ">", "<")):
        pkg_part, ver_part = cleaned.rsplit("@", 1)
        if pkg_part and ver_part and not ver_part.startswith(("http://", "https://", "git+", "file:")):
            cleaned = f"{pkg_part}=={ver_part}"

    try:
        req = Requirement(cleaned)
    except InvalidRequirement as exc:
        raise ValueError(f"Invalid PyPI package specifier `{raw}`: {exc}") from exc

    norm_name = normalize_pypi_name(req.name)
    if req.url:
        if req.url.startswith(("git+", "hg+", "svn+", "bzr+", "git://")):
            kind = "git"
        elif req.url.startswith("file:"):
            kind = "file"
        else:
            kind = "tarball_url"
        return PackageSpec(
            ecosystem="pypi",
            name=req.url if kind == "tarball_url" else f"{norm_name} @ {req.url}",
            version=None,
            raw_spec=raw,
            is_exec_target=is_exec_target,
            spec_kind=kind,
        )

    spec_str = str(req.specifier) if req.specifier else None
    return PackageSpec(
        ecosystem="pypi",
        name=norm_name,
        version=spec_str,
        raw_spec=raw,
        is_exec_target=is_exec_target,
        spec_kind="registry",
        extras=sorted(str(e) for e in req.extras),
    )


class PyPIAdapter(EcosystemAdapter):
    """Complete PyPI ecosystem adapter supporting pip, pip3, pipx, uv, uvx, and poetry."""

    ecosystem_name = "pypi"

    def __init__(
        self,
        settings: Settings,
        registry: PyPIRegistryClient | None = None,
    ) -> None:
        self.settings = settings
        self.registry = registry or PyPIRegistryClient(
            registry_url=settings.pypi_registry_url,
            timeout=settings.http_timeout_seconds,
            max_tarball_bytes=settings.max_tarball_bytes,
            max_extracted_bytes=settings.max_extracted_bytes,
            max_extracted_files=settings.max_extracted_files,
        )

    def parse_spec(self, raw: str, *, is_exec_target: bool = False) -> PackageSpec:
        return parse_pypi_spec(raw, is_exec_target=is_exec_target)

    def fetch_metadata(self, spec: PackageSpec) -> PackageMetadata:
        if spec.spec_kind == "tarball_url":
            return PackageMetadata(
                ecosystem="pypi",
                name=spec.name,
                version="external-url",
                tarball_url=spec.name,
                integrity="",
            )
        return self.registry.fetch_metadata(spec)

    def download_archive(self, metadata: PackageMetadata) -> InMemoryArchive:
        archive = self.registry.download_archive(
            metadata.tarball_url,
            expected_integrity=metadata.integrity,
        )
        # Also inspect wheel when both sdist and wheel are published so wheel-only payloads are never missed
        if metadata.secondary_tarball_url:
            try:
                wheel_archive = self.registry.download_archive(
                    metadata.secondary_tarball_url,
                    expected_integrity=metadata.secondary_integrity,
                )
            except RegistryError as exc:
                archive.anomalous_files["wheel"] = (
                    f"Secondary wheel download failed ({exc}); split sdist/wheel check incomplete"
                )
                return archive

            for bpath in wheel_archive.binary_files:
                prefixed = bpath if bpath not in archive.binary_files else f"wheel/{bpath}"
                if prefixed not in archive.binary_files:
                    archive.binary_files.append(prefixed)
                archive.file_sizes.setdefault(prefixed, wheel_archive.file_sizes.get(bpath, 0))

            for wpath, wtext in wheel_archive.text_files.items():
                if wpath not in archive.text_files:
                    archive.text_files[wpath] = wtext
                    archive.file_sizes[wpath] = wheel_archive.file_sizes.get(wpath, len(wtext))
                elif wpath.endswith((".py", ".pyw", ".pth")):
                    sdist_text = archive.text_files[wpath]
                    if wtext.strip() != sdist_text.strip():
                        wheel_key = f"wheel/{wpath}"
                        archive.text_files[wheel_key] = wtext
                        archive.file_sizes[wheel_key] = len(wtext)
                        archive.anomalous_files[wheel_key] = (
                            f"Source divergence between sdist `{wpath}` and wheel `{wpath}`"
                        )
            for apath, areason in wheel_archive.anomalous_files.items():
                archive.anomalous_files.setdefault(f"wheel/{apath}", areason)
        return archive

    def scan_archive(
        self,
        metadata: PackageMetadata,
        archive: InMemoryArchive,
        *,
        is_exec_target: bool = False,
    ) -> CapabilitySummary:
        return scan_pypi_archive(metadata, archive, is_exec_target=is_exec_target)

    def compute_version_diff(
        self,
        metadata: PackageMetadata,
        current_archive: InMemoryArchive,
        current_caps: CapabilitySummary,
    ) -> VersionDiff | None:
        if not metadata.previous_version or not metadata.previous_tarball_url:
            return None
        try:
            prev_archive = self.registry.download_archive(metadata.previous_tarball_url)
        except RegistryError:
            return None
        return compute_pypi_version_diff(metadata, current_archive, current_caps, prev_archive)

    def detect_typosquat(self, name: str) -> list[str]:
        return find_typosquat_targets(normalize_pypi_name(name), TOP_PYPI_PACKAGES)

    def detect_phantom_and_external_deps(
        self, metadata: PackageMetadata
    ) -> tuple[list[str], list[str]]:
        """Detect unpublished/phantom PyPI dependencies and external URL/VCS dependencies."""
        phantom: list[str] = []
        external: list[str] = []
        checked = 0

        for dep_name, dep_spec in metadata.dependencies.items():
            cleaned = dep_spec.strip()
            if is_external_pypi_spec(cleaned):
                external.append(f"{dep_name} -> {dep_spec}")
                continue
            if checked >= 25:
                continue
            checked += 1
            exists = self.registry.package_exists(dep_name)
            if exists is False:
                phantom.append(f"{dep_name} ({dep_spec})")

        return phantom, external

    def resolve_transitive(
        self,
        roots: list[PackageSpec],
        *,
        max_packages: int = 300,
        max_depth: int = 10,
        cwd: Path | None = None,
    ) -> tuple[list[tuple[PackageSpec, PackageMetadata]], list[str]]:
        """Resolve direct and transitive PyPI dependencies via PyPI JSON `requires_dist` without running setup.py."""
        _ = cwd
        resolved: list[tuple[PackageSpec, PackageMetadata]] = []
        warnings: list[str] = []
        visited: set[tuple[str, str]] = set()
        queue: deque[tuple[PackageSpec, int]] = deque((spec, 0) for spec in roots)

        while queue and len(resolved) < max_packages:
            spec, depth = queue.popleft()
            if spec.spec_kind in {"git", "file"}:
                warnings.append(
                    f"Non-registry PyPI specifier `{spec.raw_spec}` ({spec.spec_kind}) cannot be verified via PyPI."
                )
                continue

            try:
                meta = self.fetch_metadata(spec)
            except RegistryError as exc:
                warnings.append(str(exc))
                continue

            key = (meta.name, meta.version)
            if key in visited:
                continue
            visited.add(key)
            resolved.append((spec, meta))

            if depth >= max_depth:
                if meta.dependencies:
                    warnings.append(
                        f"Transitive PyPI dependency tree truncated at depth {max_depth} (`{meta.name}=={meta.version}`)."
                    )
                continue

            for dep_name, dep_spec in meta.dependencies.items():
                if is_external_pypi_spec(dep_spec):
                    warnings.append(
                        f"{meta.name}=={meta.version} declares non-PyPI dependency `{dep_name} @ {dep_spec}`"
                    )
                    continue
                child_spec = PackageSpec(
                    ecosystem="pypi",
                    name=dep_name,
                    version=None if dep_spec == "*" else dep_spec,
                    raw_spec=f"{dep_name}{'' if dep_spec == '*' else dep_spec}",
                    direct=False,
                )
                queue.append((child_spec, depth + 1))

        if queue:
            warnings.append(
                f"Transitive PyPI dependency check capped at {max_packages} packages ({len(queue)} remaining)."
            )

        return resolved, warnings
