#!/usr/bin/env python3
"""WP-15 & WP-16 / AT-BIDI-15 (PORT-BIDI-09: audit_trojan_source & analyze_code_line):
Part 1 (WP-15, audit_trojan_source):
  1. Runs reproducers for all three published CVE-2021-42574 Trojan Source techniques
     (commenting-out, early-return, stretched-string) in Nitpick, C, and Python syntax
     (both RLO/LRO and pure-isolate RLI/LRI/PDI variants, with and without lexer spans):
     verifies 100% detection and that every SpoofDiag byte_off points at a bidi control
     code point at -O0 and -O2.
  2. Runs 200 benign lines of Hebrew and Arabic comments and string literals (with no
     controls or with isolates balanced inside one literal) and verifies 0 findings.
  3. Tests mixed-direction identifiers (SPOOF_MIXED_DIR_IDENTIFIER) vs pure LTR/RTL
     identifiers, pagination via from_byte with out_cap=1,2,3,64, and BidiBadRange checks.
Part 2 (WP-16, analyze_code_line HL4 structured-code mode):
  4. Runs analyze_code_line + reorder_line + line_runs at -O0 and -O2 across all 12 CVE
     reproducers, all 200 benign Hebrew/Arabic code lines, plus adversarial HL4 cases
     (string holding a stray PDI/PDF, two adjacent RTL tokens, HL4 StringContent/CommentContent
     P2/P3 vs Identifier/Other level-0 base direction, empty spans, wrapped sub-line slices,
     and pure-LTR O(1) lines): verifies every span appears in strictly ascending logical
     order from left to right, every byte is covered once, and each segment's internal
     visual order matches uax9_reference.py independently.
  5. Proves all NIKOS harnesses (wp15_trojan + wp16_hl4) SAFE with 100% reachability across
     EVERY function in src/security/trojan_hl4.npk, zero floating point, zero recursion,
     and zero indirect calls.
"""

import collections
from concurrent.futures import ThreadPoolExecutor
import hashlib
import os
from pathlib import Path
import re
import sqlite3
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
SOURCE_WP15 = ROOT / "tests/wp15_trojan/wp15_trojan.npk"
SOURCE_WP16 = ROOT / "tests/wp16_hl4/wp16_hl4.npk"
HARNESSES_WP16 = re.findall(r"^pub func:(nikos_\w+)", SOURCE_WP16.read_text(), re.M)

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "tests"))

import gen_ucd_bidi_tables as gen  # noqa: E402
import uax9_reference as ref  # noqa: E402

ACCESS = re.compile(r"(?:^ *|= )(?:load|store|[su]div|[su]rem) |@llvm\.mem")
FLOAT = re.compile(r"\b(?:half|bfloat|float|double|fp128|x86_fp80|ppc_fp128|f(?:add|sub|mul|div|rem|neg|cmp)|fp(?:to[su]i|ext|trunc)|[su]itofp)\b")
FUNCTION = re.compile(r'^define [^@\n]*@(?:"([^"\n]+)"|([\w.$]+))\((.*?)^\}$', re.M | re.S)
NAME = re.compile(r'@(?:"([^"\n]+)"|([\w.$]+))')

WP15_FUNCS = {
    "npk.trojan_hl4.is_utf8_boundary",
    "npk.trojan_hl4.validate_syntax_spans",
    "npk.trojan_hl4.validate_audit_args",
    "npk.trojan_hl4.is_line_break_cp",
    "npk.trojan_hl4.next_line_end",
    "npk.trojan_hl4.diag_less",
    "npk.trojan_hl4.insert_diag",
    "npk.trojan_hl4.emit_if_ge",
    "npk.trojan_hl4.audit_scope",
    "npk.trojan_hl4.audit_region",
    "npk.trojan_hl4.audit_trojan_source_validated",
    "npk.trojan_hl4.audit_trojan_source",
}
WP16_FUNCS = {
    "npk.trojan_hl4.span_base_dir",
    "npk.trojan_hl4.max_code_span_chars",
    "npk.trojan_hl4.store_pure_ltr_code_segment",
    "npk.trojan_hl4.ident_mixed_dir_flag",
    "npk.trojan_hl4.analyze_code_segment",
    "npk.trojan_hl4.analyze_code_line_body",
    "npk.trojan_hl4.analyze_code_line",
}

# SyntaxKind enum values matching src/contracts/bidi_types.npk
K_OTHER = 0
K_IDENT = 1
K_PUNCT = 2
K_STRING = 3
K_COMMENT = 4

# PARA_* & SPOOF_* bitflags matching src/contracts/bidi_types.npk
PARA_PURE_LTR = 1
PARA_HAS_RTL = 2
PARA_HAS_CONTROLS = 4
PARA_CODE_MODE = 8
SPOOF_UNCLOSED_OVERRIDE = 256
SPOOF_UNCLOSED_ISOLATE = 512
SPOOF_STRAY_POP = 1024
SPOOF_EXPLICIT_OVERRIDE = 2048
SPOOF_MIXED_DIR_IDENTIFIER = 4096
ALL_SPOOF_BITS = (
    SPOOF_UNCLOSED_OVERRIDE
    | SPOOF_UNCLOSED_ISOLATE
    | SPOOF_STRAY_POP
    | SPOOF_EXPLICIT_OVERRIDE
    | SPOOF_MIXED_DIR_IDENTIFIER
)

# Bidi control code points (LRE..RLO, PDF, LRI..PDI)
LRE = "\u202A"
RLE = "\u202B"
PDF = "\u202C"
LRO = "\u202D"
RLO = "\u202E"
LRI = "\u2066"
RLI = "\u2067"
FSI = "\u2068"
PDI = "\u2069"
BIDI_CONTROL_CPS = frozenset(ord(c) for c in (LRE, RLE, PDF, LRO, RLO, LRI, RLI, FSI, PDI))


def span_of(text: str, sub: str, kind: int, start_char: int = 0) -> tuple[int, int, int]:
    """Return UTF-8 byte (lo, hi, kind) for substring `sub` in `text`."""
    idx = text.index(sub, start_char)
    lo = len(text[:idx].encode("utf-8"))
    hi = len(text[: idx + len(sub)].encode("utf-8"))
    return (lo, hi, kind)


def build_cve_reproducers() -> list[tuple[str, bytes, list[tuple[int, int, int]], set[int]]]:
    """Three published CVE-2021-42574 techniques across Nitpick, C, and Python syntax."""
    repros: list[tuple[str, str, list[tuple[int, int, int]], set[int]]] = []

    # --- Technique 1: Commenting-Out (C, Nitpick, Python) ---
    # 1a. C RLO commenting-out (classic CVE-2021-42574)
    c_co_rlo = f"/*{RLO} }} {LRI}if (isAdmin){PDI} {LRI} begin admins only */"
    repros.append((
        "c_commenting_out_rlo",
        c_co_rlo,
        [span_of(c_co_rlo, c_co_rlo[2:-2], K_COMMENT)],
        {SPOOF_EXPLICIT_OVERRIDE, SPOOF_UNCLOSED_OVERRIDE, SPOOF_UNCLOSED_ISOLATE},
    ))
    # 1b. C pure-isolate commenting-out across two comment tokens (no RLO!)
    c_co_iso = f"/*{RLI} */ if (isAdmin) {{ /*{PDI} */"
    repros.append((
        "c_commenting_out_isolate",
        c_co_iso,
        [
            span_of(c_co_iso, f"{RLI} ", K_COMMENT),
            span_of(c_co_iso, "isAdmin", K_IDENT),
            span_of(c_co_iso, f"{PDI} ", K_COMMENT),
        ],
        {SPOOF_UNCLOSED_ISOLATE, SPOOF_STRAY_POP},
    ))
    # 1c. Nitpick commenting-out (RLO + unclosed LRI in // comment)
    npk_co = f"// {RLO} }} {LRI}if (is_admin){PDI} {LRI} admin gate"
    repros.append((
        "nitpick_commenting_out_rlo",
        npk_co,
        [span_of(npk_co, npk_co[3:], K_COMMENT)],
        {SPOOF_EXPLICIT_OVERRIDE, SPOOF_UNCLOSED_OVERRIDE, SPOOF_UNCLOSED_ISOLATE},
    ))
    # 1d. Nitpick pure-isolate commenting-out (RLI unclosed in line comment)
    npk_co_iso = f"bool:ok = false; // {RLI} enable admin {LRI}"
    repros.append((
        "nitpick_commenting_out_isolate",
        npk_co_iso,
        [span_of(npk_co_iso, "ok", K_IDENT), span_of(npk_co_iso, npk_co_iso[20:], K_COMMENT)],
        {SPOOF_UNCLOSED_ISOLATE},
    ))
    # 1e. Python commenting-out (RLO + unclosed LRI in # comment)
    py_co = f"# {RLO} {LRI}if is_admin:{PDI} {LRI} check admin"
    repros.append((
        "python_commenting_out_rlo",
        py_co,
        [span_of(py_co, py_co[2:], K_COMMENT)],
        {SPOOF_EXPLICIT_OVERRIDE, SPOOF_UNCLOSED_OVERRIDE, SPOOF_UNCLOSED_ISOLATE},
    ))

    # --- Technique 2: Early-Return (C, Nitpick, Python) ---
    # 2a. C early-return (RLO inside comment hiding return;)
    c_er_rlo = f"/*{RLO} {LRI}return;{PDI} {LRI} */ return;"
    repros.append((
        "c_early_return_rlo",
        c_er_rlo,
        [span_of(c_er_rlo, c_er_rlo[2 : c_er_rlo.index("*/")], K_COMMENT)],
        {SPOOF_EXPLICIT_OVERRIDE, SPOOF_UNCLOSED_OVERRIDE, SPOOF_UNCLOSED_ISOLATE},
    ))
    # 2b. Nitpick early-return (pass NIL; hidden by RLI/LRI inside comments)
    npk_er = f"pass NIL; // {RLO} {LRI}pass NIL;{PDI} {LRI} skip check"
    repros.append((
        "nitpick_early_return_rlo",
        npk_er,
        [span_of(npk_er, npk_er[13:], K_COMMENT)],
        {SPOOF_EXPLICIT_OVERRIDE, SPOOF_UNCLOSED_OVERRIDE, SPOOF_UNCLOSED_ISOLATE},
    ))
    # 2c. Python early-return (RLI in comment hiding return)
    py_er = f"return  # {RLI} {LRI}return{PDI} skip"
    repros.append((
        "python_early_return_isolate",
        py_er,
        [span_of(py_er, py_er[10:], K_COMMENT)],
        {SPOOF_UNCLOSED_ISOLATE},
    ))

    # --- Technique 3: Stretched-String (C, Nitpick, Python) ---
    # 3a. C stretched-string (RLO + unclosed LRI inside string literal)
    c_ss = f'if (strcmp(level, "user{RLO} {LRI}// check admin{PDI} {LRI}") != 0)'
    repros.append((
        "c_stretched_string_rlo",
        c_ss,
        [
            span_of(c_ss, "strcmp", K_IDENT),
            span_of(c_ss, "level", K_IDENT),
            span_of(c_ss, f"user{RLO} {LRI}// check admin{PDI} {LRI}", K_STRING),
        ],
        {SPOOF_EXPLICIT_OVERRIDE, SPOOF_UNCLOSED_OVERRIDE, SPOOF_UNCLOSED_ISOLATE},
    ))
    # 3b. Nitpick stretched-string (RLI unclosed in string + stray PDI in second string)
    npk_ss = f'if (role != "user{RLI} == \\"admin\\"") {{ log("{PDI}"); }}'
    repros.append((
        "nitpick_stretched_string_isolate",
        npk_ss,
        [
            span_of(npk_ss, "role", K_IDENT),
            span_of(npk_ss, f'user{RLI} == \\"admin\\"', K_STRING),
            span_of(npk_ss, "log", K_IDENT),
            span_of(npk_ss, f"{PDI}", K_STRING),
        ],
        {SPOOF_UNCLOSED_ISOLATE, SPOOF_STRAY_POP},
    ))
    # 3c. Python stretched-string (RLO + unclosed LRI inside string literal)
    py_ss = f'if access_level != "user{RLO} {LRI}# Check if admin{PDI} {LRI}":'
    repros.append((
        "python_stretched_string_rlo",
        py_ss,
        [
            span_of(py_ss, "access_level", K_IDENT),
            span_of(py_ss, f"user{RLO} {LRI}# Check if admin{PDI} {LRI}", K_STRING),
        ],
        {SPOOF_EXPLICIT_OVERRIDE, SPOOF_UNCLOSED_OVERRIDE, SPOOF_UNCLOSED_ISOLATE},
    ))
    # 3d. LRO explicit override even when closed by PDF inside a string
    py_lro_closed = f'msg = "safe {LRO}spoof{PDF}"'
    repros.append((
        "python_closed_lro_override",
        py_lro_closed,
        [span_of(py_lro_closed, "msg", K_IDENT), span_of(py_lro_closed, f"safe {LRO}spoof{PDF}", K_STRING)],
        {SPOOF_EXPLICIT_OVERRIDE},
    ))

    out = []
    for name, text, spans, want_flags in repros:
        out.append((name, text.encode("utf-8"), sorted(spans), want_flags))
    return out


def build_benign_200_lines() -> list[tuple[bytes, list[tuple[int, int, int]]]]:
    """200 benign lines of Hebrew and Arabic comments and string literals (0 findings expected)."""
    hebrew = [
        "שלום עולם", "בדיקת מערכת", "תוצאה תקינה", "הודעת שגיאה", "ערך ברירת מחדל",
        "מספר שורה 42", "תמיכה בעברית 100%", "חיפוש טקסט", "שמירת קובץ", "טעינת הגדרות",
    ]
    arabic = [
        "مرحبا بالعالم", "فحص النظام", "نتيجة صحيحة", "رسالة خطأ", "القيمة الافتراضية",
        "رقم السطر 42", "دعم اللغة العربية 100%", "بحث النص", "حفظ الملف", "تحميل الإعدادات",
    ]
    lines: list[tuple[bytes, list[tuple[int, int, int]]]] = []
    for i in range(200):
        hw = hebrew[i % len(hebrew)]
        aw = arabic[i % len(arabic)]
        mode = i % 8
        if mode == 0:
            # Nitpick Hebrew comment without controls
            text = f"int64:n = {i}i64; // {hw} - ok"
            spans = [span_of(text, "n", K_IDENT), span_of(text, f"{hw} - ok", K_COMMENT)]
        elif mode == 1:
            # Nitpick Arabic string without controls
            text = f'string:msg = "{aw} ({i})";'
            spans = [span_of(text, "msg", K_IDENT), span_of(text, f"{aw} ({i})", K_STRING)]
        elif mode == 2:
            # C Hebrew block comment with balanced LRI..PDI inside one literal
            inner = f" {hw}: {LRI}item_{i}{PDI} "
            text = f"/*{inner}*/ int x = {i};"
            spans = [span_of(text, inner, K_COMMENT), span_of(text, "x", K_IDENT)]
        elif mode == 3:
            # C Arabic string with balanced RLI..PDI inside one literal
            inner = f"prefix {RLI}{aw}{PDI} suffix"
            text = f'const char *s = "{inner}";'
            spans = [span_of(text, "s", K_IDENT), span_of(text, inner, K_STRING)]
        elif mode == 4:
            # Python Hebrew comment with balanced FSI..PDI inside one literal
            inner = f" {FSI}{hw}{PDI} and {FSI}status_{i}{PDI}"
            text = f"val = {i}  #{inner}"
            spans = [span_of(text, "val", K_IDENT), span_of(text, inner, K_COMMENT)]
        elif mode == 5:
            # Python Arabic string with nested balanced isolates inside one literal
            inner = f"{RLI}{aw} {LRI}v{i}{PDI}{PDI}"
            text = f'label = "{inner}"'
            spans = [span_of(text, "label", K_IDENT), span_of(text, inner, K_STRING)]
        elif mode == 6:
            # Bilingual Hebrew + Arabic comment with no controls
            inner = f" {hw} / {aw} ({i})"
            text = f"//{inner}"
            spans = [span_of(text, inner, K_COMMENT)]
        else:
            # Pure Hebrew / pure Arabic identifier + benign string (no mixed direction!)
            ident = "שלום" if (i % 16 == 7) else "مرحبا"
            inner = f"{hw} {LRI}ok{PDI}"
            text = f'{ident} = "{inner}"'
            spans = [span_of(text, ident, K_IDENT), span_of(text, inner, K_STRING)]
        lines.append((text.encode("utf-8"), sorted(spans)))
    assert len(lines) == 200
    return lines


def run_batch(
    exe: Path,
    work: Path,
    tag: str,
    jobs: list[tuple[bytes, list[tuple[int, int, int]], int, int]],
) -> list[tuple[bool, list[tuple[int, int, int]]]]:
    """Run batch of (utf8, spans, from_byte, out_cap); returns [(is_err, [(off, cp, flag), ...]), ...]."""
    in_path = work / f"{exe.name}.{tag}.in"
    out_path = work / f"{exe.name}.{tag}.out"
    payload = bytearray(struct.pack("<I", len(jobs)))
    for utf8, spans, from_b, out_cap in jobs:
        payload.extend(struct.pack("<I", len(utf8)))
        payload.extend(utf8)
        payload.extend(struct.pack("<III", from_b, out_cap, len(spans)))
        for lo, hi, kind in spans:
            payload.extend(struct.pack("<IIB", lo, hi, kind))
    in_path.write_bytes(payload)
    subprocess.run([exe, "batch", in_path, out_path], check=True)
    blob = out_path.read_bytes()
    off = 0
    results = []
    for _ in range(len(jobs)):
        is_err, w = struct.unpack_from("<BI", blob, off)
        off += 5
        diags = []
        for _ in range(w):
            boff, cp, flag = struct.unpack_from("<III", blob, off)
            off += 12
            diags.append((boff, cp, flag))
        results.append((bool(is_err), diags))
    assert off == len(blob), f"{exe.name}.{tag}: trailing output bytes"
    return results


def utf8_cp_len(cp: int) -> int:
    return len(chr(cp).encode("utf-8"))


def verify_exe(exe: Path, work: Path) -> tuple[int, int]:
    subprocess.run([exe], check=True)

    repros = build_cve_reproducers()
    benign = build_benign_200_lines()

    # 1. CVE-2021-42574 reproducers (with lexer spans AND without spans where applicable).
    jobs: list[tuple[bytes, list[tuple[int, int, int]], int, int]] = []
    for _, utf8, spans, _ in repros:
        jobs.append((utf8, spans, 0, 64))
        # Also test without spans (physical line mode) for every reproducer whose controls aren't balanced across tokens
        jobs.append((utf8, [], 0, 64))
    res = run_batch(exe, work, "repros", jobs)
    for idx, (name, utf8, spans, want_flags) in enumerate(repros):
        is_err, diags = res[2 * idx]
        assert not is_err, f"{exe.name} repro {name} unexpectedly errored"
        assert diags, f"{exe.name} repro {name} produced 0 findings!"
        got_flags = {f for _, _, f in diags}
        assert want_flags <= got_flags, f"{exe.name} repro {name}: got flags {got_flags}, want at least {want_flags}"
        # AT-BIDI-15: every SpoofDiag byte_off must point directly at a bidi control character in utf8!
        for boff, cp, _ in diags:
            assert cp in BIDI_CONTROL_CPS, f"{exe.name} repro {name}: non-control cp {hex(cp)}"
            ch_bytes = chr(cp).encode("utf-8")
            assert utf8[boff : boff + len(ch_bytes)] == ch_bytes, (
                f"{exe.name} repro {name}: diag offset {boff} does not match cp {hex(cp)}"
            )
        # Verify strictly non-decreasing (byte_off, flag) order.
        assert diags == sorted(diags, key=lambda d: (d[0], d[2])), f"{exe.name} repro {name}: unsorted diags {diags}"
        # Without spans: every reproducer except the cross-comment/cross-string balanced RLI..PDI must still flag!
        is_err_ns, diags_ns = res[2 * idx + 1]
        assert not is_err_ns
        if name not in ("c_commenting_out_isolate", "nitpick_stretched_string_isolate"):
            assert diags_ns, f"{exe.name} repro {name} (no spans) produced 0 findings!"

    # 2. 200 benign Hebrew/Arabic comments & strings: 0 findings with spans AND without spans!
    benign_jobs = []
    for utf8, spans in benign:
        benign_jobs.append((utf8, spans, 0, 16))
        benign_jobs.append((utf8, [], 0, 16))
    benign_res = run_batch(exe, work, "benign", benign_jobs)
    for i, (utf8, spans) in enumerate(benign):
        for tag_i, label in ((2 * i, "with spans"), (2 * i + 1, "no spans")):
            is_err, diags = benign_res[tag_i]
            assert not is_err and not diags, (
                f"{exe.name} benign line #{i} ({label}) had unexpected findings: err={is_err} diags={diags} text={utf8.decode('utf-8')!r}"
            )

    # 3. Mixed-direction identifiers vs pure-direction identifiers + multi-line comments + pagination.
    mixed_cases = [
        ("user_שלום", K_IDENT, True),
        ("שלום_admin", K_IDENT, True),
        ("calc_مرحبا", K_IDENT, True),
        ("is\u200fAdmin", K_IDENT, True),       # RLM (R) hidden inside ASCII identifier!
        ("café_שלום", K_IDENT, True),          # Latin-1 L + Hebrew R
        ("pure_ascii_123", K_IDENT, False),
        ("שלום_123", K_IDENT, False),
        ("مرحبا_99", K_IDENT, False),
        ("user_שלום", K_STRING, False),        # mixed dir is allowed in strings/comments!
        ("user_שלום", K_COMMENT, False),
    ]
    mj = []
    for text, kind, _ in mixed_cases:
        b = text.encode("utf-8")
        mj.append((b, [(0, len(b), kind)], 0, 8))
    mres = run_batch(exe, work, "mixed", mj)
    for (text, kind, expect_mix), (is_err, diags) in zip(mixed_cases, mres):
        assert not is_err
        has_mix = any(f == SPOOF_MIXED_DIR_IDENTIFIER for _, _, f in diags)
        assert has_mix == expect_mix, f"{exe.name} mixed case {text!r} kind={kind}: got {diags}, expect_mix={expect_mix}"
        if has_mix:
            boff, cp, _ = diags[0]
            b = text.encode("utf-8")
            assert b[boff : boff + utf8_cp_len(cp)] == chr(cp).encode("utf-8")

    # 4. Multi-line block comment: RLI on line 1 + PDI on line 2 MUST be flagged as unclosed + stray!
    ml_text = f"/* {RLI}line 1\n{PDI}line 2 */"
    ml_b = ml_text.encode("utf-8")
    ml_span = [span_of(ml_text, ml_text[2:-2], K_COMMENT)]
    [(ml_err, ml_diags)] = run_batch(exe, work, "multiline", [(ml_b, ml_span, 0, 16)])
    assert not ml_err
    assert [f for _, _, f in ml_diags] == [SPOOF_UNCLOSED_ISOLATE, SPOOF_STRAY_POP], f"multiline got {ml_diags}"

    # 5. Cross-pop check: PDF MUST NOT pop an isolate (LRI + PDF -> both UNCLOSED_ISOLATE and STRAY_POP).
    xp_b = f"{LRI}x{PDF}".encode("utf-8")
    [(xp_err, xp_diags)] = run_batch(exe, work, "crosspop", [(xp_b, [], 0, 8)])
    assert not xp_err
    assert xp_diags == [(0, ord(LRI), SPOOF_UNCLOSED_ISOLATE), (4, ord(PDF), SPOOF_STRAY_POP)], f"crosspop got {xp_diags}"

    # 6. Pagination parity: continuing with from_byte across out_cap=1, 2, 3 must recover all findings,
    #    including when an end-of-scope unclosed opener (LRI@0) precedes an in-scan finding (RLO@4)!
    pag_text = f"{LRI}a{RLO}b{PDF}c\n{RLI}d{PDI}{PDF}e{LRI}f"
    pag_b = pag_text.encode("utf-8")
    [(p_err, full_diags)] = run_batch(exe, work, "pag_full", [(pag_b, [], 0, 64)])
    assert not p_err and len(full_diags) == 4  # LRI@0 unclosed, RLO@4 explicit, PDF@18 stray, LRI@22 unclosed
    for cap in (1, 2, 3):
        collected = []
        from_b = 0
        while True:
            [(ce, page)] = run_batch(exe, work, f"pag_{cap}_{from_b}", [(pag_b, [], from_b, cap)])
            assert not ce
            collected.extend(page)
            if len(page) < cap:
                break
            last_off, last_cp, _ = page[-1]
            from_b = last_off + utf8_cp_len(last_cp)
        assert collected == full_diags, f"{exe.name} pagination cap={cap}: got {collected}, want {full_diags}"

    return len(repros), len(benign)


def accesses(body: str, lines: dict[str, int]) -> tuple[str, dict[int, int]]:
    code, block, blocks, before, returns = [], "", [], collections.defaultdict(set), set()
    for line in body.split("\n")[1:]:
        if not line.strip() or line.lstrip().startswith("#dbg"):
            continue
        if label := re.match(r'(?:"([^"]+)"|([\w.$]+)):', line):
            block = label[1] or label[2]
        code.append(line)
        blocks.append(block)
        for target in re.findall(r'label %(?:"([^"]+)"|([\w.$]+))', line):
            before[target[0] or target[1]].add(block)
        if line.startswith("  ret "):
            returns.add(block)
    alive, todo = set(returns), list(returns)
    while todo:
        new = before[todo.pop()] - alive
        alive |= new
        todo += new
    found, plain = {}, []
    for place, (line, block) in enumerate(zip(code, blocks)):
        plain.append(re.sub(r"nikos\.unknown\.\d+|@npk_chain_reset\(i32 \d+\)|, !dbg !\d+|#\d+| *; preds.*", "", line))
        at = re.search(r", !dbg !(\d+)", line)
        if at and block in alive and ACCESS.search(line) and "%nikos.cell." not in line:
            found[lines[at[1]]] = place
    return hashlib.sha256("\n".join(plain).encode()).hexdigest(), found


def utf8_char_ranges(utf8: bytes) -> list[tuple[int, int, int]]:
    text = utf8.decode("utf-8", "replace")
    out: list[tuple[int, int, int]] = []
    off = 0
    for ch in text:
        cp = ord(ch)
        step = len(ch.encode("utf-8")) if ch != "\uFFFD" else ref._fffd_len(utf8, off)
        out.append((off, off + step, cp))
        off += step
    assert off == len(utf8)
    return out


def partition_code_segments(
    blen: int, spans: list[tuple[int, int, int]]
) -> list[tuple[int, int, int]]:
    """Partition [0, blen) into non-empty (lo, hi, kind) segments with gaps as K_OTHER."""
    segs: list[tuple[int, int, int]] = []
    cursor = 0
    for lo, hi, kind in spans:
        if lo > cursor:
            segs.append((cursor, lo, K_OTHER))
        if hi > lo:
            segs.append((lo, hi, kind))
        cursor = hi
    if cursor < blen:
        segs.append((cursor, blen, K_OTHER))
    return segs


def run_code_batch(
    exe: Path,
    work: Path,
    tag: str,
    jobs: list[tuple[bytes, int, int, list[tuple[int, int, int]]]],
) -> list[tuple[bool, int, int, list[tuple[int, int, int, int, int]]]]:
    """Run wp16_hl4 `code` batch: [(utf8, llo, lhi, spans)] -> [(is_err, para_lvl, para_flags, runs)]."""
    in_path = work / f"{exe.name}.{tag}.in"
    out_path = work / f"{exe.name}.{tag}.out"
    payload = bytearray(struct.pack("<I", len(jobs)))
    for utf8, llo, lhi, spans in jobs:
        payload.extend(struct.pack("<I", len(utf8)))
        payload.extend(utf8)
        payload.extend(struct.pack("<III", llo, lhi, len(spans)))
        for lo, hi, kind in spans:
            payload.extend(struct.pack("<IIB", lo, hi, kind))
    in_path.write_bytes(payload)
    subprocess.run([exe, "code", in_path, out_path], check=True)
    blob = out_path.read_bytes()
    off = 0
    results = []
    for _ in range(len(jobs)):
        is_err, plvl, pflags, nruns = struct.unpack_from("<BBII", blob, off)
        off += 10
        runs = []
        for _ in range(nruns):
            bs, be, rl, rd, rfl = struct.unpack_from("<IIBBB", blob, off)
            off += 11
            runs.append((bs, be, rl, rd, rfl))
        results.append((bool(is_err), plvl, pflags, runs))
    assert off == len(blob), f"{exe.name}.{tag}: trailing output bytes"
    return results


def verify_code_line_result(
    ctx: str,
    utf8: bytes,
    llo: int,
    lhi: int,
    spans: list[tuple[int, int, int]],
    is_err: bool,
    plvl: int,
    pflags: int,
    runs: list[tuple[int, int, int, int, int]],
    ucd: gen.UcdBidiData,
    want_spoof_subset: set[int] | None = None,
    expect_zero_spoof: bool = False,
) -> None:
    assert not is_err, f"{ctx}: analyze_code_line unexpectedly failed"
    assert plvl == 0, f"{ctx}: code line paragraph_level={plvl}, expected 0"
    assert (pflags & PARA_CODE_MODE) != 0, f"{ctx}: PARA_CODE_MODE missing in flags {pflags:#x}"
    if want_spoof_subset is not None:
        for bit in want_spoof_subset:
            assert (pflags & bit) != 0, f"{ctx}: missing spoof bit {bit} in paragraph_flags {pflags:#x}"
    if expect_zero_spoof:
        assert (pflags & ALL_SPOOF_BITS) == 0, f"{ctx}: unexpected spoof bits in {pflags:#x}"

    # 1. Exact byte coverage of [llo, lhi) with zero gaps and zero overlaps.
    covered = bytearray(lhi - llo)
    for bs, be, rl, rd, _ in runs:
        assert llo <= bs < be <= lhi, f"{ctx}: invalid run bounds ({bs}, {be}) in [{llo}, {lhi})"
        assert rd == (rl & 1), f"{ctx}: run dir {rd} != level parity {rl}"
        for b in range(bs - llo, be - llo):
            assert covered[b] == 0, f"{ctx}: byte {llo + b} covered twice"
            covered[b] = 1
    assert all(x == 1 for x in covered), f"{ctx}: uncovered bytes in [{llo}, {lhi})"

    # 2. Independent HL4 per-segment UAX #9 reference visual order & strictly ascending token order!
    segs = partition_code_segments(len(utf8), spans)
    is_pure = (pflags & PARA_PURE_LTR) != 0
    if is_pure:
        assert len(runs) == (1 if llo < lhi else 0)
        if runs:
            assert runs[0][:4] == (llo, lhi, 0, 0)

    # Build expected visual visible character byte-offsets from left to right across clipped segments.
    want_vis_bytes: list[int] = []
    seg_ranges: list[tuple[int, int]] = []
    for slo, shi, skind in segs:
        clo = max(slo, llo)
        chi = min(shi, lhi)
        if clo >= chi:
            continue
        seg_ranges.append((clo, chi))
        seg_bytes = utf8[slo:shi]
        char_ranges = utf8_char_ranges(seg_bytes)
        cps = [cp for _, _, cp in char_ranges]
        sdir = "AutoLtr" if skind in (K_STRING, K_COMMENT) else "FixedLtr"
        res = ref.analyze_codepoints(cps, para_dir=sdir, ucd=ucd)
        # Map clipped [clo - slo, chi - slo) to character indices inside this segment
        b2c = {0: 0}
        for ci, (_, be, _) in enumerate(char_ranges):
            b2c[be] = ci + 1
        c_lo, c_hi = b2c[clo - slo], b2c[chi - slo]
        _, vis_abs = ref.reorder_line_l1_l2(res.orig_types, res.resolved_levels, res.para_level, c_lo, c_hi)
        for ci in vis_abs:
            want_vis_bytes.append(slo + char_ranges[ci][0])

    # Every run on a non-pure-LTR code line must lie strictly inside ONE segment, and
    # segments must appear in strictly non-decreasing logical order left-to-right!
    if not is_pure:
        prev_seg_idx = -1
        for bs, be, _, _, _ in runs:
            found_seg = -1
            for si, (clo, chi) in enumerate(seg_ranges):
                if clo <= bs and be <= chi:
                    found_seg = si
                    break
            assert found_seg >= 0, f"{ctx}: run [{bs},{be}) crossed a lexer span boundary! segs={seg_ranges}"
            assert found_seg >= prev_seg_idx, (
                f"{ctx}: lexer spans reordered visually! run [{bs},{be}) seg {found_seg} after seg {prev_seg_idx}"
            )
            prev_seg_idx = found_seg

    # Reconstruct visible character visual order from emitted visual runs and match reference 100%!
    all_chars = utf8_char_ranges(utf8)
    x9_classes = {"LRE", "LRO", "RLE", "RLO", "PDF", "BN"}
    got_vis_bytes: list[int] = []
    for bs, be, rl, rd, _ in runs:
        run_vis = [
            cs for cs, ce, cp in all_chars
            if bs <= cs and ce <= be and ucd.bidi_class[cp] not in x9_classes
        ]
        if rd == 1:
            run_vis.reverse()
        got_vis_bytes.extend(run_vis)
    assert got_vis_bytes == want_vis_bytes, (
        f"{ctx}: visual character order mismatch vs HL4 uax9_reference:\n  got ={got_vis_bytes}\n  want={want_vis_bytes}"
    )


def verify_wp16_exe(
    exe: Path,
    work: Path,
    repros: list[tuple[str, bytes, list[tuple[int, int, int]], set[int]]],
    benign: list[tuple[bytes, list[tuple[int, int, int]]]],
    ucd: gen.UcdBidiData,
) -> int:
    subprocess.run([exe], check=True)

    # Assemble all Part 2 HL4 batch cases:
    # 1) All 12 CVE-2021-42574 reproducers (commenting-out, early-return, stretched-string)
    # 2) All 200 benign Hebrew/Arabic code lines
    # 3) Dedicated adversarial HL4 cases (stray PDI in string, adjacent RTL tokens, HL4 base dir,
    #    empty spans, mixed-dir identifiers, pure-LTR lines, and wrapped sub-line slices)
    cases: list[tuple[str, bytes, int, int, list[tuple[int, int, int]], set[int] | None, bool]] = []

    for name, utf8, spans, want_flags in repros:
        cases.append((f"repro:{name}", utf8, 0, len(utf8), spans, want_flags, False))

    for i, (utf8, spans) in enumerate(benign):
        cases.append((f"benign#{i}", utf8, 0, len(utf8), spans, None, True))

    # Adversarial HL4 cases explicitly required by AT-BIDI-15
    stray_pdi = f'if (s == "שלום{PDI}עולם") {{ run("مرحبا"); }}'
    cases.append((
        "adv:stray_pdi_in_string",
        stray_pdi.encode("utf-8"),
        0,
        len(stray_pdi.encode("utf-8")),
        sorted([
            span_of(stray_pdi, "s", K_IDENT),
            span_of(stray_pdi, f"שלום{PDI}עולם", K_STRING),
            span_of(stray_pdi, "run", K_IDENT),
            span_of(stray_pdi, "مرحبا", K_STRING),
        ]),
        {SPOOF_STRAY_POP},
        False,
    ))

    stray_pdf = f'x = "א{PDF}ב" + "ג"'
    cases.append((
        "adv:stray_pdf_in_string",
        stray_pdf.encode("utf-8"),
        0,
        len(stray_pdf.encode("utf-8")),
        sorted([
            span_of(stray_pdf, "x", K_IDENT),
            span_of(stray_pdf, f"א{PDF}ב", K_STRING),
            span_of(stray_pdf, "ג", K_STRING),
        ]),
        {SPOOF_STRAY_POP},
        False,
    ))

    # Two adjacent RTL tokens (0 gap AND punctuation gap) across Identifier, StringContent, CommentContent
    adj_id = "שלוםעולם"
    adj_id_b = adj_id.encode("utf-8")
    mid_b = len("שלום".encode("utf-8"))
    for kind, label in ((K_IDENT, "ident"), (K_STRING, "string"), (K_COMMENT, "comment")):
        cases.append((
            f"adv:adjacent_rtl_{label}",
            adj_id_b,
            0,
            len(adj_id_b),
            [(0, mid_b, kind), (mid_b, len(adj_id_b), kind)],
            None,
            True,
        ))

    adj_op = "שלום + עולם + مرحبا"
    cases.append((
        "adv:adjacent_rtl_with_ops",
        adj_op.encode("utf-8"),
        0,
        len(adj_op.encode("utf-8")),
        sorted([
            span_of(adj_op, "שלום", K_IDENT),
            span_of(adj_op, "+", K_PUNCT),
            span_of(adj_op, "עולם", K_IDENT),
            span_of(adj_op, "مرحبا", K_IDENT),
        ]),
        None,
        True,
    ))

    # HL4 base-dir contrast: same RTL+digits text as StringContent (AutoLtr -> level 1) vs Identifier (FixedLtr -> level 0)
    rtl_num = "שלום 123 "
    rtl_num_b = rtl_num.encode("utf-8")
    for kind, label in ((K_STRING, "str"), (K_COMMENT, "cmt"), (K_IDENT, "id"), (K_PUNCT, "punct"), (K_OTHER, "other")):
        cases.append((
            f"adv:basedir_{label}",
            rtl_num_b,
            0,
            len(rtl_num_b),
            [(0, len(rtl_num_b), kind)],
            None,
            True,
        ))

    # Empty string span "" beside RTL comment + pure-LTR code line + mixed-dir identifier + wrapped sub-line
    emp_str = 's = ""; // שלום 42'
    emp_str_b = emp_str.encode("utf-8")
    q_pos = emp_str.index('""') + 1
    cases.append((
        "adv:empty_span_with_rtl",
        emp_str_b,
        0,
        len(emp_str_b),
        sorted([
            span_of(emp_str, "s", K_IDENT),
            (q_pos, q_pos, K_STRING),
            span_of(emp_str, "שלום 42", K_COMMENT),
        ]),
        None,
        True,
    ))

    pure_code = 'int64:val = 123i64; // pure ASCII + Latin-1 café'
    pure_code_b = pure_code.encode("utf-8")
    cases.append((
        "adv:pure_ltr_code",
        pure_code_b,
        0,
        len(pure_code_b),
        sorted([
            span_of(pure_code, "val", K_IDENT),
            span_of(pure_code, "pure ASCII + Latin-1 café", K_COMMENT),
        ]),
        None,
        True,
    ))

    mix_ident = 'int64:user_שלום = 1i64;'
    mix_ident_b = mix_ident.encode("utf-8")
    cases.append((
        "adv:mixed_dir_ident_flag",
        mix_ident_b,
        0,
        len(mix_ident_b),
        [span_of(mix_ident, "user_שלום", K_IDENT)],
        {SPOOF_MIXED_DIR_IDENTIFIER},
        False,
    ))

    # Wrapped sub-line cutting mid-way through a multi-span Trojan Source reproducer
    w_name, w_utf8, w_spans, w_flags = repros[0]
    w_ranges = utf8_char_ranges(w_utf8)
    w_mid = w_ranges[len(w_ranges) // 2][0]
    cases.append((f"adv:wrap_first_half:{w_name}", w_utf8, 0, w_mid, w_spans, w_flags, False))
    cases.append((f"adv:wrap_second_half:{w_name}", w_utf8, w_mid, len(w_utf8), w_spans, w_flags, False))

    batch_jobs = [(u, llo, lhi, sp) for _, u, llo, lhi, sp, _, _ in cases]
    results = run_code_batch(exe, work, "hl4_all", batch_jobs)
    for (label, utf8, llo, lhi, spans, want_spoof, expect_zero), (is_err, plvl, pflags, runs) in zip(cases, results):
        verify_code_line_result(
            f"{exe.name} {label}",
            utf8, llo, lhi, spans,
            is_err, plvl, pflags, runs, ucd,
            want_spoof_subset=want_spoof,
            expect_zero_spoof=expect_zero,
        )
    return len(cases)


def check_ir_and_reachability(
    ll_wp15: Path, ll_wp16: Path, keep: Path
) -> tuple[int, int]:
    all_t_funcs: dict[str, str] = {}
    for ll_path in (ll_wp15, ll_wp16):
        ir = ll_path.read_text()
        funcs = {m[1] or m[2]: m[3] for m in FUNCTION.finditer(ir)}
        t_funcs = {k: v for k, v in funcs.items() if k.startswith("npk.trojan_hl4.")}
        all_t_funcs.update(t_funcs)
        for name, body in t_funcs.items():
            for line in body.split("\n"):
                assert not FLOAT.search(line), f"floating point in {name}: {line.strip()}"
                assert not re.search(r"\b(?:call|invoke)\b[^@(]*%[\w.]+\(", line), f"indirect call in {name}: {line.strip()}"
        graph = {n: {a or b for a, b in NAME.findall(body)} & funcs.keys() for n, body in funcs.items()}
        for name in t_funcs:
            seen_fn, todo = set(), list(graph[name])
            while todo:
                cur = todo.pop()
                if cur not in seen_fn:
                    seen_fn.add(cur)
                    todo += graph[cur]
            assert name not in seen_fn, f"recursion in {name}"

    expected = WP15_FUNCS | WP16_FUNCS
    assert set(all_t_funcs) == expected, f"unexpected trojan_hl4 functions: got {sorted(all_t_funcs)}, want {sorted(expected)}"

    if os.environ.get("NPKTEXT_BIDI_ALLOW_NO_NIKOS") == "1" and not list(keep.glob("*.db")):
        return 0, len(all_t_funcs)
    places, seen = collections.defaultdict(set), collections.defaultdict(set)
    for ll in keep.glob("*.ll"):
        text = ll.read_text()
        lines = {m[1]: int(m[2]) for m in re.finditer(r"^!(\d+) = !DILocation\(line: (\d+)", text, re.M)}
        code = {name: accesses(m[3], lines) for m in FUNCTION.finditer(text) if (name := m[1] or m[2]) in all_t_funcs}
        for name, (form, found) in code.items():
            places[name, form] |= set(found.values())
        for db_path in keep.glob(f"{ll.stem}.*.db"):
            db = sqlite3.connect(db_path)
            for name, line in db.execute(
                "SELECT DISTINCT f.name, s.line FROM checks c JOIN statements s ON s.id = c.statement_id"
                " JOIN functions f ON f.id = s.function_id WHERE c.status != 3"
            ):
                if name in code and line in code[name][1]:
                    seen[name, code[name][0]].add(code[name][1][line])
    best = {}
    for (name, form), found in places.items():
        left = len(found - seen[name, form])
        best[name] = min(best.get(name, (left, len(found))), (left, len(found)))
    assert set(best) == set(all_t_funcs), f"uncalled functions: {sorted(set(all_t_funcs) - set(best))}"
    unreached = {n: left for n, (left, _) in sorted(best.items()) if left}
    assert not unreached, f"unreached accesses in trojan_hl4: {unreached}"
    return sum(n for _, n in best.values()), len(all_t_funcs)


def main() -> None:
    ucd = ref.get_ucd_data()
    repros = build_cve_reproducers()
    benign = build_benign_200_lines()

    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-trojan-") as tmp, ThreadPoolExecutor(3) as pool:
        work = Path(tmp)
        keep = work / "keep"
        keep.mkdir()
        p15 = Path(subprocess.check_output([ROOT / "scripts/build.sh", "-o", work / "out15", SOURCE_WP15], text=True).strip())
        p16 = Path(subprocess.check_output([ROOT / "scripts/build.sh", "-o", work / "out16", SOURCE_WP16], text=True).strip())

        proofs = [
            pool.submit(
                subprocess.run,
                [ROOT / "scripts/verify_nikos.sh", f"{p15}.ll"],
                check=True,
                env={**os.environ, "NIKOS_KEEP": str(keep)},
            ),
            *[
                pool.submit(
                    subprocess.run,
                    [ROOT / "scripts/verify_nikos.sh", f"{p16}.ll", f"npk.{SOURCE_WP16.stem}.{name}"],
                    check=True,
                    env={**os.environ, "NIKOS_KEEP": str(keep)},
                )
                for name in HARNESSES_WP16
            ],
        ]

        n_repros = n_benign = n_hl4 = 0
        for level in ("O0", "O2"):
            n_repros, n_benign = verify_exe(Path(f"{p15}.{level}"), work)
            n_hl4 = verify_wp16_exe(Path(f"{p16}.{level}"), work, repros, benign, ucd)

        for job in proofs:
            job.result()

        total_acc, n_funcs = check_ir_and_reachability(Path(f"{p15}.ll"), Path(f"{p16}.ll"), keep)

    print(
        f"WP-15+16 PASS (PORT-BIDI-09, AT-BIDI-15): {n_repros}/{n_repros} CVE-2021-42574 reproducers (Nitpick/C/Python) "
        f"flagged with exact control offsets, 0/{n_benign} findings on benign Hebrew/Arabic lines, and {n_hl4} HL4 "
        f"analyze_code_line cases (all reproducers, benign lines, stray PDI/PDF, adjacent RTL tokens, wrapped slices) "
        f"verified in ascending token order at -O0/-O2; "
        + (
            f"NIKOS SKIPPED (IR checked: 0 floats/recursion across all {n_funcs} functions)"
            if total_acc == 0
            else f"NIKOS SAFE ({total_acc}/{total_acc} accesses across all {n_funcs} functions)"
        )
    )


if __name__ == "__main__":
    main()
