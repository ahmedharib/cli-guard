"""Python AST capability scanner and static setup.py / pyproject.toml / console_scripts reachability analyzer."""

from __future__ import annotations

import ast
import configparser
import posixpath
import re
import tomllib
import warnings
from collections import deque
from typing import Any

from cli_guard.core.deobfuscate import (
    detect_invisible_unicode,
    shannon_entropy,
    split_lines_lf,
    static_deobfuscate,
)
from cli_guard.ecosystems.base import (
    InMemoryArchive,
    append_archive_anomalies,
    strip_rel_prefix,
)
from cli_guard.ecosystems.npm.ast_scanner import (
    PROMPT_INJECTION_PATTERNS,
    SENSITIVE_PATH_PATTERNS,
)
from cli_guard.models import (
    CapabilityFinding,
    CapabilityKind,
    CapabilitySummary,
    PackageMetadata,
    ReachabilityGraph,
    Severity,
)

PY_EXTENSIONS: tuple[str, ...] = (".py", ".pyw")

PY_EXEC_MODULES: frozenset[str] = frozenset({"subprocess", "pty", "shlex", "commands"})
PY_NETWORK_MODULES: frozenset[str] = frozenset(
    {
        "urllib",
        "urllib.request",
        "http",
        "http.client",
        "socket",
        "ssl",
        "ftplib",
        "smtplib",
        "xmlrpc",
        "xmlrpc.client",
        "requests",
        "httpx",
        "aiohttp",
        "urllib3",
        "websockets",
        "paramiko",
    }
)
STANDARD_PEP517_BACKENDS: frozenset[str] = frozenset(
    {
        "setuptools.build_meta",
        "setuptools.build_meta:__legacy__",
        "hatchling.build",
        "flit_core.buildapi",
        "poetry.core.masonry.api",
        "pdm.backend",
        "maturin",
        "mesonpy",
        "scikit_build_core.build",
        "whey",
        "enscons.api",
    }
)
PY_SENSITIVE_PATH_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\.pypirc", re.IGNORECASE), "PyPI auth token file (.pypirc)"),
    (re.compile(r"\.netrc", re.IGNORECASE), "netrc credentials file (.netrc)"),
    (re.compile(r"\.npmrc", re.IGNORECASE), "npm auth token file (.npmrc)"),
    (re.compile(r"(?:^|[/\\])\.ssh(?:[/\\]|$)"), "SSH keys directory (.ssh)"),
    (re.compile(r"(?:^|[/\\])\.aws(?:[/\\]|$)"), "AWS credentials directory (.aws)"),
    (re.compile(r"(?:^|[/\\])\.kube(?:[/\\]|$)"), "Kubernetes config (.kube)"),
    (re.compile(r"\.git-credentials"), "Git credentials file"),
    (re.compile(r"/etc/(?:passwd|shadow)"), "System passwd/shadow file"),
    (
        re.compile(r"(?:\bmetamask\b|\bphantom\b|\bexodus\b|\belectrum\b|wallet\.dat|seed\s*phrase)", re.IGNORECASE),
        "Crypto wallet path/material",
    ),
    (
        re.compile(r"(?:Login Data|Local State|discord[\\/].*leveldb)", re.IGNORECASE),
        "Browser/Discord credential store",
    ),
)

PY_EXEC_ATTRS: frozenset[str] = frozenset(
    {
        "os.system",
        "os.popen",
        "os.startfile",
        "os.posix_spawn",
        "os.posix_spawnp",
        "os.execv",
        "os.execve",
        "os.execvp",
        "os.execvpe",
        "os.execl",
        "os.execlp",
        "os.spawnv",
        "os.spawnl",
        "subprocess.Popen",
        "subprocess.run",
        "subprocess.call",
        "subprocess.check_call",
        "subprocess.check_output",
        "subprocess.getoutput",
        "subprocess.getstatusoutput",
        "pty.spawn",
        "ctypes.CDLL",
        "ctypes.WinDLL",
        "ctypes.OleDLL",
        "ctypes.windll.shell32.ShellExecuteW",
        "ctypes.windll.shell32.ShellExecuteA",
        "webbrowser.open",
    }
)
PY_DYNAMIC_EXEC_CALLS: frozenset[str] = frozenset(
    {"eval", "exec", "compile", "builtins.eval", "builtins.exec", "builtins.compile"}
)
PY_COMPUTED_IMPORT_CALLS: frozenset[str] = frozenset(
    {"__import__", "importlib.import_module"}
)
PY_DECODE_CALLS: frozenset[str] = frozenset(
    {
        "base64.b64decode",
        "base64.b32decode",
        "base64.b85decode",
        "base64.a85decode",
        "b64decode",
        "zlib.decompress",
        "marshal.loads",
        "pickle.loads",
        "codecs.decode",
        "bytes.fromhex",
    }
)
PY_NETWORK_CALLS: frozenset[str] = frozenset(
    {
        "urllib.request.urlopen",
        "urllib.request.urlretrieve",
        "http.client.HTTPConnection",
        "http.client.HTTPSConnection",
        "xmlrpc.client.ServerProxy",
        "urlopen",
        "urlretrieve",
        "requests.get",
        "requests.post",
        "requests.put",
        "requests.request",
        "httpx.get",
        "httpx.post",
        "httpx.request",
        "socket.create_connection",
        "socket.socket",
    }
)
_PIPE_SHELL_RE = re.compile(r"\b(?:curl|wget)\b.*\|\s*(?:sh|bash|zsh|python3?)", re.IGNORECASE)
_POWERSHELL_ENC_RE = re.compile(
    r"\b(?:powershell|pwsh)\b.*(?:-enc|-encodedcommand|iex|invoke-expression|downloadstring)",
    re.IGNORECASE,
)


def _attr_chain(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _attr_chain(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    return ""


def _resolve_py_import(
    from_file: str,
    module_name: str,
    level: int,
    available_files: set[str],
) -> str | None:
    """Resolve a local Python import to a file path inside the archive."""
    if level > 0:
        base_dir = posixpath.dirname(from_file)
        for _ in range(level - 1):
            base_dir = posixpath.dirname(base_dir)
        parts = [p for p in module_name.split(".") if p] if module_name else []
        joined = strip_rel_prefix(posixpath.normpath(posixpath.join(base_dir, *parts)))
    else:
        parts = [p for p in module_name.split(".") if p]
        if not parts:
            return None
        joined = "/".join(parts)

    candidates = [
        f"{joined}.py",
        posixpath.join(joined, "__init__.py"),
        posixpath.join("src", f"{joined}.py"),
        posixpath.join("src", joined, "__init__.py"),
    ]
    for cand in candidates:
        if cand in available_files:
            return cand
    return None


def _extract_pypi_entrypoints(
    archive: InMemoryArchive,
) -> tuple[list[str], list[str], list[str], dict[str, str]]:
    """Return (install_entrypoints, bin_entrypoints, main_entrypoints, discovered_scripts)."""
    available = set(archive.text_files.keys()) | set(archive.binary_files)
    install_entries: list[str] = []
    bin_entries: list[str] = []
    main_entries: list[str] = []
    scripts: dict[str, str] = {}

    if "setup.py" in available:
        install_entries.append("setup.py")
        scripts["setup.py"] = "python setup.py"

    # Parse pyproject.toml for custom in-tree build backends and console scripts
    pyproject_raw = archive.text_files.get("pyproject.toml")
    if pyproject_raw:
        try:
            doc = tomllib.loads(pyproject_raw)
        except Exception:
            doc = {}
        build_sys = doc.get("build-system")
        if isinstance(build_sys, dict):
            backend_path = build_sys.get("backend-path")
            backend = str(build_sys.get("build-backend") or "").strip()
            if backend_path and backend:
                scripts["build-backend"] = backend
                mod_name = backend.split(":", 1)[0]
                bp_list = backend_path if isinstance(backend_path, list) else [str(backend_path)]
                for bp in bp_list:
                    rel_base = strip_rel_prefix(posixpath.normpath(posixpath.join(str(bp), *mod_name.split("."))))
                    for cand in (f"{rel_base}.py", posixpath.join(rel_base, "__init__.py")):
                        if cand in available and cand not in install_entries:
                            install_entries.append(cand)
            elif backend and backend not in STANDARD_PEP517_BACKENDS:
                scripts["build-backend"] = backend
                resolved_be = _resolve_py_import("pyproject.toml", backend.split(":", 1)[0], 0, available)
                if resolved_be and resolved_be not in install_entries:
                    install_entries.append(resolved_be)
                elif "pyproject.toml" not in install_entries:
                    install_entries.append("pyproject.toml")
        proj = doc.get("project")
        if isinstance(proj, dict):
            proj_scripts = proj.get("scripts")
            if isinstance(proj_scripts, dict):
                for target in proj_scripts.values():
                    if isinstance(target, str) and ":" in target:
                        mod_part = target.split(":", 1)[0].strip()
                        resolved = _resolve_py_import("pyproject.toml", mod_part, 0, available)
                        if resolved and resolved not in bin_entries:
                            bin_entries.append(resolved)

    # Parse wheel *.dist-info/entry_points.txt or egg-info/entry_points.txt for console_scripts
    for path, content in archive.text_files.items():
        if posixpath.basename(path) == "entry_points.txt":
            cp = configparser.ConfigParser(interpolation=None)
            try:
                cp.read_string(content)
            except Exception:
                continue
            for section in ("console_scripts", "gui_scripts"):
                if cp.has_section(section):
                    for _, target in cp.items(section):
                        mod_part = target.split(":", 1)[0].strip()
                        resolved = _resolve_py_import(path, mod_part, 0, available)
                        if resolved and resolved not in bin_entries:
                            bin_entries.append(resolved)

    # Top-level `.pth` startup files in wheels execute `import ...` lines on every Python launch
    for path, content in archive.text_files.items():
        if path.lower().endswith(".pth"):
            for raw_ln in split_lines_lf(content):
                stripped = raw_ln.strip()
                if stripped.startswith(("import ", "import\t")) and path not in install_entries:
                    install_entries.append(path)
                    scripts[posixpath.basename(path)] = stripped[:160]
                    break

    # Top-level __init__.py files as main entrypoints
    for path in sorted(available):
        if path.endswith("/__init__.py") and path.count("/") <= 2:
            main_entries.append(path)

    return install_entries, bin_entries, main_entries, scripts


def _bfs_reachable(starts: list[str], edges: dict[str, list[str]]) -> list[str]:
    visited: list[str] = []
    seen: set[str] = set()
    q: deque[str] = deque(starts)
    while q:
        curr = q.popleft()
        if curr in seen:
            continue
        seen.add(curr)
        visited.append(curr)
        for nxt in edges.get(curr, []):
            if nxt not in seen:
                q.append(nxt)
    return visited


def _walk_python_ast(
    rel_path: str,
    text: str,
    available_files: set[str],
    *,
    is_setup_file: bool = False,
) -> tuple[list[CapabilityFinding], list[str], bool]:
    """Scan a Python source file using stdlib `ast`. Returns (findings, local_imports, has_computed_import)."""
    findings: list[CapabilityFinding] = []
    local_imports: list[str] = []
    has_computed = False
    lines = split_lines_lf(text)

    def _snippet(lineno: int) -> str:
        if 1 <= lineno <= len(lines):
            return lines[lineno - 1].strip()[:220]
        return ""

    def _add(
        kind: CapabilityKind,
        severity: Severity,
        lineno: int,
        end_lineno: int,
        symbol: str,
        detail: str,
        *,
        det_crit: bool = False,
    ) -> None:
        findings.append(
            CapabilityFinding(
                kind=kind,
                severity=severity,
                file=rel_path,
                line=max(1, lineno),
                end_line=max(max(1, lineno), end_lineno),
                symbol=symbol,
                snippet=_snippet(lineno),
                detail=detail,
                deterministic_critical=det_crit,
            )
        )

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            tree = ast.parse(text, filename=rel_path)
    except SyntaxError:
        # Fallback regex scan for Python 2 / malformed setup.py files
        return _walk_python_regex_fallback(rel_path, text, available_files)

    # Pass 1: collect all import aliases first (avoids ast.walk BFS order issues & submodule overwrites)
    import_aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                if alias.asname:
                    import_aliases[alias.asname] = mod
                elif "." in mod:
                    import_aliases[mod] = mod
                else:
                    import_aliases.setdefault(mod, mod)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                full = f"{mod}.{alias.name}" if mod else alias.name
                as_name = alias.asname or alias.name
                import_aliases[as_name] = full

    def _resolve_chain(raw_chain: str) -> str:
        parts = raw_chain.split(".") if raw_chain else []
        for idx in range(len(parts), 0, -1):
            prefix = ".".join(parts[:idx])
            if prefix in import_aliases:
                rest = ".".join(parts[idx:])
                return f"{import_aliases[prefix]}.{rest}" if rest else import_aliases[prefix]
        return raw_chain

    for node in ast.walk(tree):
        lineno = getattr(node, "lineno", 1)
        end_lineno = getattr(node, "end_lineno", lineno) or lineno

        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                root_mod = mod.split(".")[0]
                if mod in PY_EXEC_MODULES or root_mod in PY_EXEC_MODULES:
                    _add(CapabilityKind.EXEC, Severity.HIGH, lineno, end_lineno, mod, f"Imports process execution module `{mod}`")
                elif mod in PY_NETWORK_MODULES or root_mod in PY_NETWORK_MODULES:
                    _add(CapabilityKind.NETWORK, Severity.MEDIUM, lineno, end_lineno, mod, f"Imports network module `{mod}`")
                else:
                    resolved = _resolve_py_import(rel_path, mod, 0, available_files)
                    if resolved and resolved not in local_imports:
                        local_imports.append(resolved)

        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            root_mod = mod.split(".")[0]
            for alias in node.names:
                full = f"{mod}.{alias.name}" if mod else alias.name
                if full in PY_EXEC_ATTRS:
                    _add(CapabilityKind.EXEC, Severity.HIGH, lineno, end_lineno, full, f"Imports process execution function `{full}`")
                elif full in {"os.environ", "os.getenv"}:
                    _add(CapabilityKind.SENSITIVE_READ, Severity.MEDIUM, lineno, end_lineno, full, f"Imports environment reader `{full}`")
                elif full in {"http.client", "xmlrpc.client"}:
                    _add(CapabilityKind.NETWORK, Severity.MEDIUM, lineno, end_lineno, full, f"Imports network submodule `{full}`")
            if mod in PY_EXEC_MODULES or root_mod in PY_EXEC_MODULES:
                _add(CapabilityKind.EXEC, Severity.HIGH, lineno, end_lineno, mod, f"Imports from execution module `{mod}`")
            elif mod in PY_NETWORK_MODULES or root_mod in PY_NETWORK_MODULES:
                _add(CapabilityKind.NETWORK, Severity.MEDIUM, lineno, end_lineno, mod, f"Imports from network module `{mod}`")
            else:
                resolved = _resolve_py_import(rel_path, mod, node.level, available_files)
                if resolved and resolved not in local_imports:
                    local_imports.append(resolved)

        elif isinstance(node, ast.Call):
            raw_callee = _attr_chain(node.func)
            resolved_callee = _resolve_chain(raw_callee)
            parts = resolved_callee.split(".") if resolved_callee else []

            # Resolve `getattr(__builtins__/os/subprocess, "exec"/"system")`
            if resolved_callee == "getattr" and len(node.args) >= 2:
                obj_name = _resolve_chain(_attr_chain(node.args[0]))
                if isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str):
                    attr_target = f"{obj_name}.{node.args[1].value}" if obj_name else node.args[1].value
                    if obj_name in {"__builtins__", "builtins"} and node.args[1].value in {"exec", "eval", "compile", "__import__"}:
                        _add(CapabilityKind.DYNAMIC_EXEC, Severity.HIGH, lineno, end_lineno, attr_target, f"Dynamic lookup `{attr_target}` via getattr()")
                    elif attr_target in PY_EXEC_ATTRS:
                        _add(CapabilityKind.EXEC, Severity.HIGH, lineno, end_lineno, attr_target, f"Dynamic lookup `{attr_target}` via getattr()")

            if resolved_callee in PY_EXEC_ATTRS or resolved_callee.startswith("ctypes.windll"):
                # Check for curl|sh or encoded PowerShell inside string/list/kwarg args
                det_crit = False
                arg_nodes = list(node.args) + [kw.value for kw in node.keywords]
                for a in arg_nodes:
                    str_vals: list[str] = []
                    if isinstance(a, ast.Constant) and isinstance(a.value, str):
                        str_vals.append(a.value)
                    elif isinstance(a, (ast.List, ast.Tuple)):
                        for elt in a.elts:
                            if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                str_vals.append(elt.value)
                    joined_args = " ".join(str_vals)
                    if joined_args and (_PIPE_SHELL_RE.search(joined_args) or _POWERSHELL_ENC_RE.search(joined_args)):
                        det_crit = True
                _add(
                    CapabilityKind.EXEC,
                    Severity.CRITICAL if det_crit else Severity.HIGH,
                    lineno,
                    end_lineno,
                    resolved_callee,
                    f"Process/shell execution call `{resolved_callee}(...)`",
                    det_crit=det_crit,
                )

            elif resolved_callee in PY_DYNAMIC_EXEC_CALLS:
                # `exec(base64.b64decode(...))` or `exec(zlib.decompress(...))` in setup.py is deterministic critical!
                nested_decode = any(
                    isinstance(sub, ast.Call) and _resolve_chain(_attr_chain(sub.func)) in PY_DECODE_CALLS
                    for sub in ast.walk(node)
                    if sub is not node
                )
                det_crit = bool(nested_decode and is_setup_file)
                _add(
                    CapabilityKind.DYNAMIC_EXEC,
                    Severity.CRITICAL if det_crit else Severity.HIGH,
                    lineno,
                    end_lineno,
                    resolved_callee,
                    f"Dynamic code execution via `{resolved_callee}(...)`"
                    + (" with nested encoded payload decoder" if nested_decode else ""),
                    det_crit=det_crit,
                )

            elif resolved_callee in PY_COMPUTED_IMPORT_CALLS:
                is_static_str = (
                    bool(node.args)
                    and isinstance(node.args[0], ast.Constant)
                    and isinstance(node.args[0].value, str)
                )
                if not is_static_str:
                    has_computed = True
                    _add(
                        CapabilityKind.COMPUTED_REQUIRE,
                        Severity.HIGH,
                        lineno,
                        end_lineno,
                        f"{resolved_callee}(dynamic)",
                        f"Dynamic/computed `{resolved_callee}(...)` hides target module from static graphs",
                    )
                else:
                    target_mod = str(node.args[0].value)
                    if target_mod in PY_EXEC_MODULES:
                        _add(CapabilityKind.EXEC, Severity.HIGH, lineno, end_lineno, target_mod, f"Dynamic import of `{target_mod}`")
                    elif target_mod in PY_NETWORK_MODULES:
                        _add(CapabilityKind.NETWORK, Severity.MEDIUM, lineno, end_lineno, target_mod, f"Dynamic import of `{target_mod}`")

            elif resolved_callee in PY_NETWORK_CALLS:
                _add(
                    CapabilityKind.NETWORK,
                    Severity.MEDIUM,
                    lineno,
                    end_lineno,
                    resolved_callee,
                    f"Outbound network call `{resolved_callee}(...)`",
                )

            elif resolved_callee in PY_DECODE_CALLS or (parts and parts[-1] in {"b64decode", "decompress", "fromhex"}):
                decoded_preview = ""
                if node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, (str, bytes)):
                    raw_val = (
                        node.args[0].value.decode("utf-8", errors="replace")
                        if isinstance(node.args[0].value, bytes)
                        else node.args[0].value
                    )
                    decoded = static_deobfuscate(raw_val)
                    if decoded:
                        decoded_preview = f" -> {decoded[0].decoded[:80]!r}"
                _add(
                    CapabilityKind.OBFUSCATION,
                    Severity.HIGH if resolved_callee in {"marshal.loads", "pickle.loads"} else Severity.MEDIUM,
                    lineno,
                    end_lineno,
                    resolved_callee or parts[-1],
                    f"Encoded/serialized payload decoding via `{resolved_callee}`{decoded_preview}",
                )

        elif isinstance(node, ast.Attribute):
            chain = _resolve_chain(_attr_chain(node))
            if chain in {"os.environ", "os.getenv"}:
                _add(
                    CapabilityKind.SENSITIVE_READ,
                    Severity.MEDIUM,
                    lineno,
                    end_lineno,
                    chain,
                    f"Reads environment variables (`{chain}`)",
                )

        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            val = node.value
            if len(val) >= 4:
                for rx, label in PY_SENSITIVE_PATH_PATTERNS:
                    if rx.search(val):
                        _add(
                            CapabilityKind.SENSITIVE_READ,
                            Severity.HIGH,
                            lineno,
                            end_lineno,
                            val[:60],
                            f"References sensitive credential path: {label}",
                        )
                        break
                if (
                    len(val) >= 96
                    and " " not in val[:80]
                    and not val.startswith(("data:", "http://", "https://", "-----BEGIN"))
                    and shannon_entropy(val) >= 5.0
                ):
                    _add(
                        CapabilityKind.OBFUSCATION,
                        Severity.MEDIUM,
                        lineno,
                        end_lineno,
                        "high_entropy_literal",
                        f"High-entropy opaque string literal (len={len(val)}, H={shannon_entropy(val):.2f})",
                    )

    return findings, local_imports, has_computed


def _walk_python_regex_fallback(
    rel_path: str,
    text: str,
    available_files: set[str],
) -> tuple[list[CapabilityFinding], list[str], bool]:
    findings: list[CapabilityFinding] = []
    imports: list[str] = []
    has_computed = False
    for line_no, line in enumerate(split_lines_lf(text), start=1):
        if re.search(r"\b(?:os\.system|subprocess\.(?:Popen|run|call|check_output))\s*\(", line):
            findings.append(
                CapabilityFinding(
                    kind=CapabilityKind.EXEC,
                    severity=Severity.HIGH,
                    file=rel_path,
                    line=line_no,
                    end_line=line_no,
                    symbol="subprocess/os.system",
                    snippet=line.strip()[:200],
                    detail="Process/shell execution call",
                )
            )
        if re.search(r"\b(?:eval|exec)\s*\(", line):
            findings.append(
                CapabilityFinding(
                    kind=CapabilityKind.DYNAMIC_EXEC,
                    severity=Severity.HIGH,
                    file=rel_path,
                    line=line_no,
                    end_line=line_no,
                    symbol="eval/exec",
                    snippet=line.strip()[:200],
                    detail="Dynamic code execution",
                )
            )
        if "__import__(" in line:
            has_computed = True
            findings.append(
                CapabilityFinding(
                    kind=CapabilityKind.COMPUTED_REQUIRE,
                    severity=Severity.HIGH,
                    file=rel_path,
                    line=line_no,
                    end_line=line_no,
                    symbol="__import__(dynamic)",
                    snippet=line.strip()[:200],
                    detail="Dynamic `__import__(...)`",
                )
            )
        if "os.environ" in line:
            findings.append(
                CapabilityFinding(
                    kind=CapabilityKind.SENSITIVE_READ,
                    severity=Severity.MEDIUM,
                    file=rel_path,
                    line=line_no,
                    end_line=line_no,
                    symbol="os.environ",
                    snippet=line.strip()[:200],
                    detail="Reads `os.environ`",
                )
            )
    _ = available_files
    return findings, imports, has_computed


def scan_pypi_archive(
    metadata: PackageMetadata,
    archive: InMemoryArchive,
    *,
    is_exec_target: bool = False,
) -> CapabilitySummary:
    """Scan an in-memory PyPI sdist or wheel archive with Python AST, reachability, and steganography checks."""
    install_entries, bin_entries, main_entries, discovered_scripts = _extract_pypi_entrypoints(archive)
    if discovered_scripts and not metadata.scripts:
        metadata.scripts = dict(discovered_scripts)

    available = set(archive.text_files.keys()) | set(archive.binary_files)
    all_findings: list[CapabilityFinding] = []
    edges: dict[str, list[str]] = {}
    computed_req_files: list[str] = []
    py_count = 0
    has_invisible = False
    has_prompt_inj = False

    has_install_scripts = bool(install_entries)
    for entry in install_entries:
        all_findings.append(
            CapabilityFinding(
                kind=CapabilityKind.INSTALL_SCRIPT,
                severity=Severity.MEDIUM,
                file=entry,
                line=1,
                end_line=1,
                symbol=posixpath.basename(entry),
                snippet=f"Install-time Python build hook: {entry}",
                detail=f"Defines install-time Python build hook `{entry}`",
                reachable_from=[f"script:{posixpath.basename(entry)}"],
            )
        )

    if is_exec_target and bin_entries:
        for bfile in bin_entries:
            all_findings.append(
                CapabilityFinding(
                    kind=CapabilityKind.BIN_ENTRYPOINT,
                    severity=Severity.LOW,
                    file=bfile,
                    line=1,
                    end_line=1,
                    symbol="console_scripts",
                    snippet=bfile,
                    detail="Immediate CLI console_scripts execution target (`pipx`/`uvx`)",
                    reachable_from=["bin"],
                )
            )

    # Embedded native binaries / shared libs
    for bin_file in archive.binary_files:
        ext = posixpath.splitext(bin_file)[1].lower()
        if ext in {".pyd", ".so", ".dll", ".dylib", ".exe", ".wasm"}:
            all_findings.append(
                CapabilityFinding(
                    kind=CapabilityKind.NATIVE_BINARY,
                    severity=Severity.MEDIUM if ext in {".pyd", ".so", ".dylib"} else Severity.HIGH,
                    file=bin_file,
                    line=1,
                    end_line=1,
                    symbol=ext,
                    snippet=bin_file,
                    detail=f"Ships prebuilt binary asset `{bin_file}`",
                )
            )

    # Walk text files: Python AST + Invisible Unicode + Prompt Injection
    for rel_path, text in sorted(archive.text_files.items()):
        ext = posixpath.splitext(rel_path)[1].lower()

        if ext in PY_EXTENSIONS or ext in {".sh", ".ps1"} or rel_path in {"pyproject.toml", "setup.cfg"}:
            inv_hits = detect_invisible_unicode(text)
            if inv_hits:
                has_invisible = True
                first = inv_hits[0]
                total_chars = sum(h.count for h in inv_hits)
                cats = sorted({c for h in inv_hits for c in h.categories})
                all_findings.append(
                    CapabilityFinding(
                        kind=CapabilityKind.INVISIBLE_UNICODE,
                        severity=Severity.CRITICAL if total_chars >= 10 else Severity.HIGH,
                        file=rel_path,
                        line=first.line,
                        end_line=inv_hits[-1].line,
                        symbol=",".join(cats),
                        snippet=f"{total_chars} invisible Unicode characters across {len(inv_hits)} line(s)",
                        detail=f"Detected invisible/bidi Unicode characters ({', '.join(cats)})",
                        deterministic_critical=False,
                    )
                )

        for rx in PROMPT_INJECTION_PATTERNS:
            m = rx.search(text)
            if m:
                has_prompt_inj = True
                line_no = text[: m.start()].count("\n") + 1
                all_findings.append(
                    CapabilityFinding(
                        kind=CapabilityKind.PROMPT_INJECTION,
                        severity=Severity.HIGH,
                        file=rel_path,
                        line=line_no,
                        end_line=line_no,
                        symbol="prompt_injection",
                        snippet=m.group(0)[:180],
                        detail="Adversarial reviewer-targeted prompt-injection phrasing detected",
                    )
                )
                break

        if ext in PY_EXTENSIONS:
            py_count += 1
            is_setup = rel_path in install_entries
            file_findings, imports, has_comp = _walk_python_ast(
                rel_path, text, available, is_setup_file=is_setup
            )
            all_findings.extend(file_findings)
            if imports:
                edges[rel_path] = imports
            if has_comp:
                computed_req_files.append(rel_path)
        elif ext == ".pth" and rel_path in install_entries:
            py_count += 1
            pth_import_lines = [
                ln if ln.lstrip().startswith(("import ", "import\t")) else f"# {ln}"
                for ln in split_lines_lf(text)
            ]
            file_findings, imports, has_comp = _walk_python_ast(
                rel_path, "\n".join(pth_import_lines), available, is_setup_file=True
            )
            all_findings.extend(file_findings)
            if imports:
                edges[rel_path] = imports
            if has_comp:
                computed_req_files.append(rel_path)

    append_archive_anomalies(all_findings, archive)

    reachable_install = _bfs_reachable(install_entries, edges)
    reachable_bin = _bfs_reachable(bin_entries, edges)
    install_set = set(reachable_install)
    bin_set = set(reachable_bin)

    for finding in all_findings:
        if finding.file in install_set and "install" not in finding.reachable_from:
            finding.reachable_from.append("install")
            if finding.kind in {
                CapabilityKind.EXEC,
                CapabilityKind.DYNAMIC_EXEC,
                CapabilityKind.COMPUTED_REQUIRE,
                CapabilityKind.SENSITIVE_READ,
            } and finding.severity == Severity.MEDIUM:
                finding.severity = Severity.HIGH
        if finding.file in bin_set and "bin" not in finding.reachable_from:
            finding.reachable_from.append("bin")

    counts: dict[str, int] = {}
    for f in all_findings:
        counts[f.kind.value] = counts.get(f.kind.value, 0) + 1

    _ = SENSITIVE_PATH_PATTERNS
    return CapabilitySummary(
        total_files=len(archive.file_sizes),
        js_ts_files=py_count,
        binary_files=sorted(archive.binary_files),
        reachability=ReachabilityGraph(
            install_entrypoints=install_entries,
            bin_entrypoints=bin_entries,
            main_entrypoints=main_entries,
            reachable_at_install=reachable_install,
            reachable_at_bin=reachable_bin,
            computed_require_files=computed_req_files,
            edges=edges,
        ),
        findings=all_findings,
        capability_counts=counts,
        has_install_scripts=has_install_scripts,
        has_computed_require=bool(computed_req_files),
        has_invisible_unicode=has_invisible,
        has_prompt_injection_pattern=has_prompt_inj,
    )
