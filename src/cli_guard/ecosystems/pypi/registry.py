"""PyPI JSON API client, PEP 440 version resolution, PEP 740 provenance, and safe in-memory sdist/wheel unpacking."""

from __future__ import annotations

import hashlib
import io
import posixpath
import re
import tarfile
import zipfile
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

import httpx
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from cli_guard.ecosystems.base import InMemoryArchive
from cli_guard.ecosystems.npm.registry import RegistryError
from cli_guard.models import PackageMetadata, PackageSpec

TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".pyi",
        ".pyw",
        ".pyx",
        ".pxd",
        ".toml",
        ".cfg",
        ".ini",
        ".txt",
        ".md",
        ".rst",
        ".json",
        ".yaml",
        ".yml",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".bat",
        ".cmd",
        ".c",
        ".h",
        ".cc",
        ".cpp",
        ".hpp",
        ".rs",
        ".js",
        ".ts",
        ".in",
    }
)
TEXT_BASENAMES: frozenset[str] = frozenset(
    {
        "METADATA",
        "PKG-INFO",
        "WHEEL",
        "RECORD",
        "entry_points.txt",
        "top_level.txt",
        "requires.txt",
        "MANIFEST.in",
        "Makefile",
        "LICENSE",
        "README",
    }
)


def normalize_pypi_name(name: str) -> str:
    """PEP 503 canonical package name normalization (lowercase, collapse [-_.]+ to '-')."""
    cleaned = name.strip()
    if not cleaned:
        return ""
    return str(canonicalize_name(cleaned))


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def _is_text_path(rel_path: str) -> bool:
    base = posixpath.basename(rel_path)
    if base in TEXT_BASENAMES:
        return True
    ext = posixpath.splitext(rel_path)[1].lower()
    return ext in TEXT_EXTENSIONS


def _safe_rel_path(raw_name: str, *, strip_top_dir: bool) -> str | None:
    cleaned = raw_name.replace("\\", "/").lstrip("/")
    if not cleaned:
        return None
    parts = [p for p in cleaned.split("/") if p not in {"", "."}]
    if any(p == ".." for p in parts):
        raise RegistryError(f"Blocked archive path traversal member: {raw_name!r}")
    if strip_top_dir and len(parts) > 1:
        parts = parts[1:]
    rel = posixpath.normpath("/".join(parts))
    if rel in {"", "."} or rel.startswith("../"):
        return None
    return rel


def verify_sha256_integrity(raw_bytes: bytes, expected_integrity: str) -> None:
    """Verify `sha256:<hex>` integrity string against downloaded archive bytes."""
    if not expected_integrity:
        return
    expected = expected_integrity.strip()
    if expected.startswith("sha256:"):
        want = expected.split(":", 1)[1].strip().lower()
    elif re.fullmatch(r"[0-9a-fA-F]{64}", expected):
        want = expected.lower()
    else:
        return
    actual = hashlib.sha256(raw_bytes).hexdigest().lower()
    if actual != want:
        raise RegistryError(
            f"PyPI archive SHA-256 integrity mismatch: expected {want[:16]}..., got {actual[:16]}..."
        )


def unpack_pypi_archive_bytes(
    raw_bytes: bytes,
    *,
    filename: str = "",
    max_extracted_bytes: int = 100 * 1024 * 1024,
    max_extracted_files: int = 5000,
    max_single_text_bytes: int = 4 * 1024 * 1024,
) -> InMemoryArchive:
    """Safely unpack a PyPI `.tar.gz`/`.tgz`/`.zip`/`.whl` strictly in memory."""
    text_files: dict[str, str] = {}
    binary_files: list[str] = []
    file_sizes: dict[str, int] = {}
    total_bytes = 0
    file_count = 0

    low_name = filename.lower()
    is_zip = low_name.endswith((".whl", ".zip")) or raw_bytes[:4] == b"PK\x03\x04"

    if is_zip:
        # Wheels unpack directly into site-packages (no outer pkg-ver/ wrapper dir);
        # source zips usually wrap in a single top-level directory.
        strip_top = not low_name.endswith(".whl")
        try:
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                infos = zf.infolist()
                if strip_top:
                    top_dirs = {
                        i.filename.replace("\\", "/").split("/", 1)[0]
                        for i in infos
                        if "/" in i.filename.replace("\\", "/")
                    }
                    strip_top = len(top_dirs) == 1
                for info in infos:
                    if info.is_dir():
                        continue
                    rel = _safe_rel_path(info.filename, strip_top_dir=strip_top)
                    if not rel:
                        continue
                    file_count += 1
                    if file_count > max_extracted_files:
                        raise RegistryError(
                            f"Archive exceeds max extracted file limit ({max_extracted_files})."
                        )
                    size = max(0, info.file_size)
                    total_bytes += size
                    if total_bytes > max_extracted_bytes:
                        raise RegistryError(
                            f"Archive exceeds max extracted size limit ({max_extracted_bytes} bytes)."
                        )
                    file_sizes[rel] = size
                    if _is_text_path(rel) and size <= max_single_text_bytes:
                        data = zf.read(info)
                        if b"\x00" in data[:2048]:
                            binary_files.append(rel)
                        else:
                            text_files[rel] = data.decode("utf-8", errors="replace")
                    else:
                        binary_files.append(rel)
        except zipfile.BadZipFile as exc:
            raise RegistryError(f"Failed unpacking PyPI zip/wheel archive: {exc}") from exc
        return InMemoryArchive(
            text_files=text_files,
            binary_files=binary_files,
            file_sizes=file_sizes,
        )

    # Otherwise unpack tar archive (.tar.gz / .tgz / .tar.bz2 / .tar.xz)
    try:
        with tarfile.open(fileobj=io.BytesIO(raw_bytes), mode="r:*") as tf:
            for member in tf.getmembers():
                if not member.isfile():
                    continue
                rel = _safe_rel_path(member.name, strip_top_dir=True)
                if not rel:
                    continue
                file_count += 1
                if file_count > max_extracted_files:
                    raise RegistryError(
                        f"Archive exceeds max extracted file limit ({max_extracted_files})."
                    )
                size = max(0, member.size)
                total_bytes += size
                if total_bytes > max_extracted_bytes:
                    raise RegistryError(
                        f"Archive exceeds max extracted size limit ({max_extracted_bytes} bytes)."
                    )
                file_sizes[rel] = size
                if _is_text_path(rel) and size <= max_single_text_bytes:
                    fh = tf.extractfile(member)
                    if fh is None:
                        continue
                    data = fh.read()
                    if b"\x00" in data[:2048]:
                        binary_files.append(rel)
                    else:
                        text_files[rel] = data.decode("utf-8", errors="replace")
                else:
                    binary_files.append(rel)
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise RegistryError(f"Failed unpacking PyPI sdist tarball: {exc}") from exc

    return InMemoryArchive(
        text_files=text_files,
        binary_files=binary_files,
        file_sizes=file_sizes,
    )


def pick_best_pypi_file(
    release_files: list[dict[str, Any]],
    *,
    prefer_sdist: bool = True,
) -> dict[str, Any] | None:
    """Pick the best distribution artifact to inspect.

    Prefers sdist (`.tar.gz`/`.zip`) by default because sdists contain `setup.py` and full
    build hooks that execute during `pip install`, falling back to a pure-Python or platform wheel.
    """
    if not release_files:
        return None
    sdists = [
        f
        for f in release_files
        if str(f.get("packagetype", "")).lower() == "sdist" and f.get("url")
    ]
    wheels = [
        f
        for f in release_files
        if str(f.get("packagetype", "")).lower() == "bdist_wheel" and f.get("url")
    ]
    if prefer_sdist and sdists:
        return sdists[0]
    if wheels:
        # Prefer pure-Python wheel (`py3-none-any`) when inspecting a wheel
        pure = [w for w in wheels if "none-any.whl" in str(w.get("filename", "")).lower()]
        return pure[0] if pure else wheels[0]
    if sdists:
        return sdists[0]
    for f in release_files:
        if f.get("url"):
            return f
    return None


def resolve_pypi_version(
    releases: dict[str, list[dict[str, Any]]],
    spec_str: str | None,
    *,
    fallback_latest: str | None = None,
) -> str | None:
    """Resolve a PEP 440 version specifier against available non-yanked PyPI releases."""
    valid_versions: list[tuple[Version, str]] = []
    for ver_str, files in releases.items():
        if not files:
            continue
        if all(bool(f.get("yanked")) for f in files):
            continue
        try:
            valid_versions.append((Version(ver_str), ver_str))
        except InvalidVersion:
            continue

    if not valid_versions:
        return fallback_latest

    cleaned = (spec_str or "").strip()
    if not cleaned or cleaned in {"*", "latest"}:
        stable = [v for v in valid_versions if not v[0].is_prerelease and not v[0].is_devrelease]
        pool = stable or valid_versions
        pool.sort(key=lambda item: item[0], reverse=True)
        return pool[0][1]

    # Exact pinned version (e.g. `1.2.3` or `==1.2.3`)
    if cleaned.startswith("=="):
        exact = cleaned[2:].strip()
        if exact in releases:
            return exact
    elif not any(op in cleaned for op in ("<", ">", "=", "!", "~")):
        if cleaned in releases:
            return cleaned
        cleaned = f"=={cleaned}"

    try:
        spec_set = SpecifierSet(cleaned)
    except InvalidSpecifier:
        return fallback_latest

    matched = [(v, raw) for v, raw in valid_versions if spec_set.contains(v, prereleases=True)]
    if not matched:
        return None
    stable = [m for m in matched if not m[0].is_prerelease and not m[0].is_devrelease]
    pool = stable or matched
    pool.sort(key=lambda item: item[0], reverse=True)
    return pool[0][1]


def find_previous_pypi_version(
    releases: dict[str, list[dict[str, Any]]],
    current_version: str,
) -> str | None:
    """Find the immediately preceding PEP 440 release version before `current_version`."""
    try:
        cur_v = Version(current_version)
    except InvalidVersion:
        return None
    older: list[tuple[Version, str]] = []
    for ver_str, files in releases.items():
        if not files or ver_str == current_version:
            continue
        if all(bool(f.get("yanked")) for f in files):
            continue
        try:
            v = Version(ver_str)
        except InvalidVersion:
            continue
        if v < cur_v:
            older.append((v, ver_str))
    if not older:
        return None
    older.sort(key=lambda item: item[0], reverse=True)
    return older[0][1]


def _parse_requires_dist(raw_reqs: list[str] | None) -> tuple[dict[str, str], dict[str, str]]:
    """Split PEP 508 `requires_dist` entries into (required_deps, optional_extra_deps)."""
    from packaging.requirements import InvalidRequirement, Requirement

    deps: dict[str, str] = {}
    opt_deps: dict[str, str] = {}
    for entry in raw_reqs or []:
        if not isinstance(entry, str) or not entry.strip():
            continue
        try:
            req = Requirement(entry)
        except InvalidRequirement:
            continue
        name = normalize_pypi_name(req.name)
        spec_val = str(req.url) if req.url else (str(req.specifier) or "*")
        is_extra = req.marker is not None and "extra" in str(req.marker)
        if is_extra:
            opt_deps.setdefault(name, spec_val)
        else:
            deps.setdefault(name, spec_val)
    return deps, opt_deps


class PyPIRegistryClient:
    """HTTP client for the official PyPI JSON API and archive downloads."""

    def __init__(
        self,
        *,
        registry_url: str = "https://pypi.org",
        timeout: float = 30.0,
        max_tarball_bytes: int = 50 * 1024 * 1024,
        max_extracted_bytes: int = 100 * 1024 * 1024,
        max_extracted_files: int = 5000,
    ) -> None:
        self.registry_url = registry_url.rstrip("/")
        self.timeout = timeout
        self.max_tarball_bytes = max_tarball_bytes
        self.max_extracted_bytes = max_extracted_bytes
        self.max_extracted_files = max_extracted_files
        self._pkg_cache: dict[str, dict[str, Any]] = {}
        self._exists_cache: dict[str, bool] = {}

    def _trust_env(self, url: str) -> bool:
        return not url.startswith(("http://127.0.0.1", "http://localhost"))

    def fetch_project_json(self, name: str, *, version: str | None = None) -> dict[str, Any]:
        norm = normalize_pypi_name(name)
        cache_key = f"{norm}@{version}" if version else norm
        if cache_key in self._pkg_cache:
            return self._pkg_cache[cache_key]
        encoded = quote(norm, safe="")
        url = (
            f"{self.registry_url}/pypi/{encoded}/{quote(version, safe='')}/json"
            if version
            else f"{self.registry_url}/pypi/{encoded}/json"
        )
        try:
            with httpx.Client(
                timeout=self.timeout,
                follow_redirects=True,
                trust_env=self._trust_env(url),
            ) as client:
                resp = client.get(url, headers={"Accept": "application/json"})
        except httpx.HTTPError as exc:
            raise RegistryError(f"HTTP error fetching PyPI metadata for `{name}`: {exc}") from exc

        if resp.status_code == 404:
            raise RegistryError(f"PyPI package `{name}`{f'=={version}' if version else ''} not found (404).")
        if resp.status_code >= 400:
            raise RegistryError(f"PyPI returned HTTP {resp.status_code} for `{name}`.")
        data = resp.json()
        self._pkg_cache[cache_key] = data
        return data

    def package_exists(self, name: str) -> bool | None:
        norm = normalize_pypi_name(name)
        if not norm:
            return None
        if norm in self._exists_cache:
            return self._exists_cache[norm]
        url = f"{self.registry_url}/pypi/{quote(norm, safe='')}/json"
        try:
            with httpx.Client(
                timeout=min(10.0, self.timeout),
                follow_redirects=True,
                trust_env=self._trust_env(url),
            ) as client:
                resp = client.head(url)
                if resp.status_code == 405:
                    resp = client.get(url)
            if resp.status_code == 200:
                self._exists_cache[norm] = True
                return True
            if resp.status_code == 404:
                self._exists_cache[norm] = False
                return False
            return None
        except httpx.HTTPError:
            return None

    def _has_pep740_provenance(self, norm_name: str, version: str, filename: str) -> bool:
        """Check PyPI PEP 740 attestation endpoint (returns 200 when Trusted Publisher signed)."""
        if not filename:
            return False
        url = (
            f"{self.registry_url}/integrity/"
            f"{quote(norm_name, safe='')}/{quote(version, safe='')}/{quote(filename, safe='')}/provenance"
        )
        try:
            with httpx.Client(
                timeout=min(6.0, self.timeout),
                follow_redirects=True,
                trust_env=self._trust_env(url),
            ) as client:
                resp = client.head(url)
                if resp.status_code == 405:
                    resp = client.get(url)
            return resp.status_code == 200
        except httpx.HTTPError:
            return False

    def fetch_metadata(self, spec: PackageSpec) -> PackageMetadata:
        project_doc = self.fetch_project_json(spec.name)
        info = project_doc.get("info") or {}
        releases = project_doc.get("releases") or {}
        latest_ver = str(info.get("version") or "")
        norm_name = normalize_pypi_name(str(info.get("name") or spec.name))

        resolved_ver = resolve_pypi_version(releases, spec.version, fallback_latest=latest_ver)
        if not resolved_ver:
            raise RegistryError(
                f"No PyPI release of `{norm_name}` satisfies version spec `{spec.version}`."
            )

        # Fetch version-specific metadata when inspecting a non-latest release
        ver_info = info
        ver_files = releases.get(resolved_ver) or []
        if resolved_ver != latest_ver:
            try:
                ver_doc = self.fetch_project_json(norm_name, version=resolved_ver)
                ver_info = ver_doc.get("info") or info
                ver_files = ver_doc.get("urls") or ver_files
            except RegistryError:
                pass

        chosen_file = pick_best_pypi_file(ver_files, prefer_sdist=True)
        if not chosen_file:
            raise RegistryError(f"No downloadable sdist or wheel found for `{norm_name}=={resolved_ver}`.")

        tarball_url = str(chosen_file.get("url") or "")
        filename = str(chosen_file.get("filename") or "")
        sha256_hex = str((chosen_file.get("digests") or {}).get("sha256") or "")
        integrity = f"sha256:{sha256_hex}" if sha256_hex else ""

        published_at = _parse_iso(
            str(chosen_file.get("upload_time_iso_8601") or chosen_file.get("upload_time") or "")
        )
        age_hours: float | None = None
        if published_at is not None:
            age_hours = max(0.0, (datetime.now(UTC) - published_at).total_seconds() / 3600.0)

        # Previous version for diffing
        prev_ver = find_previous_pypi_version(releases, resolved_ver)
        prev_url: str | None = None
        prev_has_prov = False
        if prev_ver:
            prev_files = releases.get(prev_ver) or []
            prev_file = pick_best_pypi_file(prev_files, prefer_sdist=True)
            if prev_file:
                prev_url = str(prev_file.get("url") or "") or None
                prev_fname = str(prev_file.get("filename") or "")
                prev_has_prov = bool(prev_file.get("provenance")) or (
                    self._has_pep740_provenance(norm_name, prev_ver, prev_fname)
                    if prev_fname and self.registry_url.startswith("https://pypi.org")
                    else False
                )

        has_prov = bool(chosen_file.get("provenance")) or (
            self._has_pep740_provenance(norm_name, resolved_ver, filename)
            if filename and self.registry_url.startswith("https://pypi.org")
            else False
        )

        # Authors/maintainers from PyPI JSON info
        maintainers: list[str] = []
        for field_name in ("maintainer", "maintainer_email", "author", "author_email"):
            val = str(ver_info.get(field_name) or "").strip()
            if val and val not in maintainers:
                maintainers.append(val)

        project_urls = ver_info.get("project_urls") or {}
        repo_url = ""
        if isinstance(project_urls, dict):
            for k, v in project_urls.items():
                if any(tok in str(k).lower() for tok in ("source", "repo", "github", "gitlab", "code")):
                    repo_url = str(v or "")
                    break
        if not repo_url:
            repo_url = str(ver_info.get("home_page") or "")

        deps, opt_deps = _parse_requires_dist(ver_info.get("requires_dist"))
        yanked = bool(ver_info.get("yanked") or chosen_file.get("yanked"))
        yanked_reason = str(ver_info.get("yanked_reason") or chosen_file.get("yanked_reason") or "")

        return PackageMetadata(
            ecosystem="pypi",
            name=norm_name,
            version=resolved_ver,
            tarball_url=tarball_url,
            integrity=integrity,
            published_at=published_at,
            age_hours=age_hours,
            previous_version=prev_ver,
            previous_tarball_url=prev_url,
            maintainers=maintainers,
            publisher=maintainers[0] if maintainers else None,
            has_provenance=has_prov,
            previous_has_provenance=prev_has_prov,
            repository_url=repo_url or None,
            dependencies=deps,
            optional_dependencies=opt_deps,
            deprecated=f"yanked: {yanked_reason}" if yanked else None,
        )

    def download_archive(
        self,
        url: str,
        *,
        expected_integrity: str = "",
    ) -> InMemoryArchive:
        if not url:
            raise RegistryError("Missing PyPI distribution download URL.")
        try:
            with httpx.Client(
                timeout=self.timeout,
                follow_redirects=True,
                trust_env=self._trust_env(url),
            ) as client:
                with client.stream("GET", url) as resp:
                    if resp.status_code >= 400:
                        raise RegistryError(f"Failed downloading PyPI archive ({resp.status_code}): {url}")
                    chunks: list[bytes] = []
                    total = 0
                    for chunk in resp.iter_bytes():
                        total += len(chunk)
                        if total > self.max_tarball_bytes:
                            raise RegistryError(
                                f"PyPI archive exceeds max download size ({self.max_tarball_bytes} bytes)."
                            )
                        chunks.append(chunk)
        except httpx.HTTPError as exc:
            raise RegistryError(f"HTTP error downloading PyPI archive {url}: {exc}") from exc

        raw = b"".join(chunks)
        verify_sha256_integrity(raw, expected_integrity)
        filename = url.rsplit("/", 1)[-1].split("?", 1)[0]
        return unpack_pypi_archive_bytes(
            raw,
            filename=filename,
            max_extracted_bytes=self.max_extracted_bytes,
            max_extracted_files=self.max_extracted_files,
        )
