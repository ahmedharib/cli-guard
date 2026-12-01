"""Abstract ecosystem adapter contract shared across npm and future ecosystems (e.g., PyPI)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field

from cli_guard.core.deobfuscate import split_lines_lf
from cli_guard.models import (
    CapabilityKind,
    CapabilitySummary,
    PackageMetadata,
    PackageSpec,
    Severity,
    VersionDiff,
)
from cli_guard.models import CapabilityFinding


def strip_rel_prefix(path: str) -> str:
    """Strip leading `./` and `/` segments without eating legitimate dotfiles like `.evil.js`."""
    norm = path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def append_archive_anomalies(
    findings: list[CapabilityFinding], archive: InMemoryArchive
) -> None:
    """Surface unpacking anomalies (embedded NUL bytes, oversized/colliding files, sdist-wheel drift)."""
    for rel_path, reason in sorted(archive.anomalous_files.items()):
        findings.append(
            CapabilityFinding(
                kind=CapabilityKind.OBFUSCATION,
                severity=Severity.HIGH,
                file=rel_path,
                line=1,
                end_line=1,
                symbol="archive_anomaly",
                snippet=reason[:200],
                detail=reason,
            )
        )


@dataclass(slots=True)
class InMemoryArchive:
    """Strictly in-memory representation of an extracted package archive (never written to disk)."""

    text_files: dict[str, str] = field(default_factory=dict)
    binary_files: list[str] = field(default_factory=list)
    file_sizes: dict[str, int] = field(default_factory=dict)
    anomalous_files: dict[str, str] = field(default_factory=dict)

    @property
    def line_counts(self) -> dict[str, int]:
        counts = {path: len(split_lines_lf(text)) for path, text in self.text_files.items()}
        for bpath in self.binary_files:
            counts.setdefault(bpath, 1)
        return counts


class EcosystemAdapter(ABC):
    """Base contract implemented by each package ecosystem (`npm`, future `pypi`)."""

    ecosystem_name: str = "base"

    @abstractmethod
    def parse_spec(self, raw: str, *, is_exec_target: bool = False) -> PackageSpec:
        """Parse a raw CLI package spec (e.g. `lodash@^4.17.0`, `@scope/pkg@1.0.0`)."""

    @abstractmethod
    def fetch_metadata(self, spec: PackageSpec) -> PackageMetadata:
        """Fetch registry metadata for the resolved package version without running code."""

    @abstractmethod
    def download_archive(self, metadata: PackageMetadata) -> InMemoryArchive:
        """Download and safely unpack package archive strictly in memory."""

    @abstractmethod
    def scan_archive(
        self,
        metadata: PackageMetadata,
        archive: InMemoryArchive,
        *,
        is_exec_target: bool = False,
    ) -> CapabilitySummary:
        """Run static AST capability & reachability scanning over the archive."""

    @abstractmethod
    def compute_version_diff(
        self,
        metadata: PackageMetadata,
        current_archive: InMemoryArchive,
        current_caps: CapabilitySummary,
    ) -> VersionDiff | None:
        """Compare against the previous published version when available."""

    @abstractmethod
    def detect_typosquat(self, name: str) -> list[str]:
        """Return popular packages that `name` may be impersonating."""

    @abstractmethod
    def detect_phantom_and_external_deps(
        self, metadata: PackageMetadata
    ) -> tuple[list[str], list[str]]:
        """Return (phantom_missing_deps, external_non_registry_deps)."""
