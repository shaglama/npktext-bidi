#!/usr/bin/env python3
"""WP-15 / AT-BIDI-15 (Part 1: audit_trojan_source):
1. Runs reproducers for all three published CVE-2021-42574 Trojan Source techniques
   (commenting-out, early-return, stretched-string) in Nitpick, C, and Python syntax
   (both RLO/LRO and pure-isolate RLI/LRI/PDI variants, with and without lexer spans):
   verifies 100% detection and that every SpoofDiag byte_off points at a bidi control
   code point at -O0 and -O2.
2. Runs 200 benign lines of Hebrew and Arabic comments and string literals (with no
   controls or with isolates balanced inside one literal) and verifies 0 findings.
3. Tests mixed-direction identifiers (SPOOF_MIXED_DIR_IDENTIFIER) vs pure LTR/RTL
   identifiers, pagination via from_byte with out_cap=1,2,3,64, and BidiBadRange checks.
4. Proves the NIKOS harness SAFE with 100% reachability across src/security/trojan_hl4.npk,
   zero floating point, zero recursion, and zero indirect calls.

WP-16 extends this suite with Part 2 (`analyze_code_line` HL4 span ordering).
"""

import collections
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
SOURCE = ROOT / "tests/wp15_trojan/wp15_trojan.npk"

ACCESS = re.compile(r"(?:^ *|= )(?:load|store|[su]div|[su]rem) |@llvm\.mem")
FLOAT = re.compile(r"\b(?:half|bfloat|float|double|fp128|x86_fp80|ppc_fp128|f(?:add|sub|mul|div|rem|neg|cmp)|fp(?:to[su]i|ext|trunc)|[su]itofp)\b")
FUNCTION = re.compile(r'^define [^@\n]*@(?:"([^"\n]+)"|([\w.$]+))\((.*?)^\}$', re.M | re.S)
NAME = re.compile(r'@(?:"([^"\n]+)"|([\w.$]+))')

# SyntaxKind enum values matching src/contracts/bidi_types.npk
K_OTHER = 0
K_IDENT = 1
K_PUNCT = 2
K_STRING = 3
K_COMMENT = 4

# SPOOF_* bitflags matching src/contracts/bidi_types.npk
SPOOF_UNCLOSED_OVERRIDE = 256
SPOOF_UNCLOSED_ISOLATE = 512
SPOOF_STRAY_POP = 1024
SPOOF_EXPLICIT_OVERRIDE = 2048
SPOOF_MIXED_DIR_IDENTIFIER = 4096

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


def check_ir_and_reachability(ll_path: Path, keep: Path) -> tuple[int, int]:
    ir = ll_path.read_text()
    funcs = {m[1] or m[2]: m[3] for m in FUNCTION.finditer(ir)}
    t_funcs = {k: v for k, v in funcs.items() if k.startswith("npk.trojan_hl4.")}
    assert len(t_funcs) == 12, f"unexpected trojan_hl4 functions: {sorted(t_funcs)}"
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

    if os.environ.get("NPKTEXT_BIDI_ALLOW_NO_NIKOS") == "1" and not list(keep.glob("*.db")):
        return 0, len(t_funcs)
    places, seen = collections.defaultdict(set), collections.defaultdict(set)
    for ll in keep.glob("*.ll"):
        text = ll.read_text()
        lines = {m[1]: int(m[2]) for m in re.finditer(r"^!(\d+) = !DILocation\(line: (\d+)", text, re.M)}
        code = {name: accesses(m[3], lines) for m in FUNCTION.finditer(text) if (name := m[1] or m[2]) in t_funcs}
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
    assert set(best) == set(t_funcs), f"uncalled functions: {sorted(set(t_funcs) - set(best))}"
    unreached = {n: left for n, (left, _) in sorted(best.items()) if left}
    assert not unreached, f"unreached accesses in trojan_hl4: {unreached}"
    return sum(n for _, n in best.values()), len(t_funcs)


def main() -> None:
    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-wp15-") as tmp:
        work = Path(tmp)
        keep = work / "keep"
        keep.mkdir()
        prefix = Path(subprocess.check_output([ROOT / "scripts/build.sh", "-o", work / "out", SOURCE], text=True).strip())

        n_repros = n_benign = 0
        for level in ("O0", "O2"):
            n_repros, n_benign = verify_exe(Path(f"{prefix}.{level}"), work)

        subprocess.run(
            [ROOT / "scripts/verify_nikos.sh", f"{prefix}.ll"],
            check=True,
            env={**os.environ, "NIKOS_KEEP": str(keep)},
        )
        total_acc, n_funcs = check_ir_and_reachability(Path(f"{prefix}.ll"), keep)

    print(
        f"WP-15 PASS (AT-BIDI-15 Part 1): {n_repros}/{n_repros} CVE-2021-42574 reproducers (Nitpick/C/Python) flagged "
        f"with exact control offsets, 0/{n_benign} findings on benign Hebrew/Arabic lines, mixed-dir identifiers & "
        f"pagination verified at -O0/-O2; "
        + (f"NIKOS SKIPPED (IR checked: 0 floats/recursion in {n_funcs} functions)" if total_acc == 0 else f"NIKOS SAFE ({total_acc}/{total_acc} accesses in {n_funcs} functions)")
    )


if __name__ == "__main__":
    main()
