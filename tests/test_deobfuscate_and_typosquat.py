"""Tests for pure-static deobfuscation, invisible Unicode detection, and typosquatting."""

from cli_guard.core.deobfuscate import (
    detect_invisible_unicode,
    shannon_entropy,
    split_lines_lf,
    static_deobfuscate,
)
from cli_guard.core.typosquat import damerau_levenshtein, find_typosquat_targets
from cli_guard.ecosystems.npm.top_packages import TOP_NPM_PACKAGES


def test_static_deobfuscate_concat_base64_hex_charcode() -> None:
    snippet = """
    const a = 'ch' + 'ild_' + 'process';
    const b = Buffer.from('aHR0cHM6Ly9ldmlsLmV4YW1wbGUuY29tL2V4Zmls', 'base64').toString();
    const c = Buffer.from('6368696c645f70726f63657373', 'hex').toString();
    const d = String.fromCharCode(101, 120, 101, 99, 83, 121, 110, 99);
    """
    artifacts = static_deobfuscate(snippet)
    decoded_values = {a.decoded for a in artifacts}
    assert "child_process" in decoded_values
    assert "https://evil.example.com/exfil" in decoded_values
    assert "execSync" in decoded_values


def test_detect_invisible_unicode_bidi_and_variation_selectors() -> None:
    trojan = "const ok = true;\nconst hidden = '\u202e\u200b\u200c\U000e0100\U000e0101';"
    hits = detect_invisible_unicode(trojan)
    assert len(hits) == 1
    assert hits[0].line == 2
    assert hits[0].count == 5
    assert "bidi-override-trojan-source" in hits[0].categories
    assert "variation-selector-supplement" in hits[0].categories


def test_split_lines_lf_matches_tree_sitter_with_unicode_line_separators() -> None:
    js = "const sep = '\\u2028\u2028\u2029\\r';\nconst x = 1;\neval(x);\n"
    lines = split_lines_lf(js)
    assert len(lines) == 3
    assert lines[2] == "eval(x);"
    hits = detect_invisible_unicode("const ok = '\u2028\u2029';\nconst z = '\u202e';\n")
    assert [h.line for h in hits] == [2]


def test_invisible_unicode_ignores_isolated_emojis_and_i18n_punctuation() -> None:
    benign = (
        'console.log("🗑️  Files removed ⚡️ ℹ️ 🛡️ ☺️");\n'
        'const fa = "انتخاب همه\u200cی موارد";\n'
        'const km = "ផ្លាស់ទី\u200bរាង\u200bលឿន";\n'
        'const ar = "فشل النسخ الاحتياطي \u200e.tldr";\n'
        'const mention = "$1\u2060@";\n'
        'el.textContent = `${v}\u200b`;\n'
    )
    assert detect_invisible_unicode(benign) == []
    # Consecutive runs, bidi isolates (\u2066), or Trojan Source overrides are still caught
    assert len(detect_invisible_unicode("const s = '\u200b\u200b\u200b';\n")) == 1
    assert len(detect_invisible_unicode("const s = '\u2060\u2060';\n")) == 1
    assert len(detect_invisible_unicode("const s = '\u2066';\n")) == 1
    assert len(detect_invisible_unicode("const s = '\ufe0f\ufe0f';\n")) == 1


def test_shannon_entropy_distinguishes_plain_vs_encoded() -> None:
    assert shannon_entropy("aaaaaaaaaaaa") == 0.0
    assert shannon_entropy("aB3$kP9!zQ2@mX7#vL5%nR8^wT1&yF4*cJ6(hD0)") > 5.0


def test_typosquat_detection() -> None:
    assert damerau_levenshtein("lodash", "lodahs") == 1
    assert "lodash" in find_typosquat_targets("lodahs", TOP_NPM_PACKAGES)
    assert "lodash" in find_typosquat_targets("1odash", TOP_NPM_PACKAGES)
    assert "chalk" in find_typosquat_targets("chalk-js", TOP_NPM_PACKAGES)
    assert "lodash" in find_typosquat_targets("@evilscope/lodash", TOP_NPM_PACKAGES)
    assert "@angular/core" in find_typosquat_targets("@angulra/core", TOP_NPM_PACKAGES)
    # Exact popular package and unrelated org scoped generic subpackages should NOT flag
    assert find_typosquat_targets("lodash", TOP_NPM_PACKAGES) == []
    assert find_typosquat_targets("@cicord/react", TOP_NPM_PACKAGES) == []
    assert find_typosquat_targets("@cicord/client", TOP_NPM_PACKAGES) == []
    assert find_typosquat_targets("@kalangu/core", TOP_NPM_PACKAGES) == []
    assert find_typosquat_targets("@pmndre/pine", TOP_NPM_PACKAGES) == []
