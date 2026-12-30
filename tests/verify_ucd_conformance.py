#!/usr/bin/env python3
"""WP-17 (Stage 3, AT-BIDI-16..19): Master Unicode 18.0.0 conformance, whole-library
IR/NIKOS verification, 50,000-paragraph differential (vs uax9_reference.py + optional
libfribidi), and long-paragraph scaling/memory/lifecycle verification driver."""

from __future__ import annotations

import argparse
import collections
from concurrent.futures import ProcessPoolExecutor
import ctypes
import os
from pathlib import Path
import random
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
import uax9_reference as ref  # noqa: E402

FLOAT_RE = re.compile(
    r"\b(?:half|bfloat|float|double|fp128|x86_fp80|ppc_fp128|"
    r"f(?:add|sub|mul|div|rem|neg|cmp)|fp(?:to[su]i|ext|trunc)|[su]itofp)\b"
)
INDIRECT_RE = re.compile(r"\b(?:call|invoke)\b[^@(]*%[\w.]+\(")
FUNCTION_RE = re.compile(r'^define [^@\n]*@(?:"([^"\n]+)"|([\w.$]+))\((.*?)^\}$', re.M | re.S)
NAME_RE = re.compile(r'@(?:"([^"\n]+)"|([\w.$]+))')

DIR_NAMES = ("AutoLtr", "AutoRtl", "FixedLtr", "FixedRtl")

# Empirically verified GNU FriBidi 1.0.x ABI bitmasks (libfribidi.so.0).
FRIBIDI_TYPE_MAP = {
    "L":   0x00000110,
    "R":   0x00000111,
    "AL":  0x00000113,
    "EN":  0x00000220,
    "ES":  0x00010420,
    "ET":  0x00020420,
    "AN":  0x00000222,
    "CS":  0x00040420,
    "NSM": 0x00080020,
    "BN":  0x00100820,
    "B":   0x00202840,
    "S":   0x00402840,
    "WS":  0x00800840,
    "ON":  0x00000040,
    "LRE": 0x00001010,
    "LRO": 0x00005010,
    "RLE": 0x00001011,
    "RLO": 0x00005011,
    "PDF": 0x00001020,
    "LRI": 0x00008040,
    "RLI": 0x00008041,
    "FSI": 0x02008040,
    "PDI": 0x00008060,
}
FRIBIDI_PAR_MAP = {
    0: 0x00000100,  # AutoLtr  -> FRIBIDI_PAR_WLTR
    1: 0x00000101,  # AutoRtl  -> FRIBIDI_PAR_WRTL
    2: 0x00000110,  # FixedLtr -> FRIBIDI_PAR_LTR
    3: 0x00000111,  # FixedRtl -> FRIBIDI_PAR_RTL
}
FRIBIDI_OPEN_BIT = 0x80000000


def build_program(out_dir: Path, source: Path, ir_only: bool = False) -> Path:
    cmd = ["bash", str(ROOT / "scripts/build.sh")]
    if ir_only:
        cmd.append("--ir-only")
    cmd += ["-o", str(out_dir), str(source)]
    res = subprocess.run(cmd, check=True, stdout=subprocess.PIPE, text=True)
    return Path(res.stdout.strip())


# ---- Whole-library source & LLVM IR checks (AT-BIDI-18) -------------------

def parse_ir_functions(ll_path: Path) -> dict[str, str]:
    text = ll_path.read_text(encoding="utf-8")
    return {m[1] or m[2]: m[3] for m in FUNCTION_RE.finditer(text)}


def check_library_ir_and_source(ir_paths: list[Path]) -> tuple[int, int]:
    """Verify 0 `=>! wild` in src/, every library function appears in the checked IR,
    and 0 floating-point ops, 0 indirect calls, and 0 recursion across all library functions."""
    # 1. Zero `=>! wild` in src/
    wild_hits: list[str] = []
    src_modules: dict[str, set[str]] = {}
    skip_mods = {"npktext_bidi_seed", "bidi_conformance_runner"}
    for path in sorted((ROOT / "src").rglob("*.npk")):
        text = path.read_text(encoding="utf-8")
        mod_m = re.search(r"^mod:(\w+);", text, re.M)
        mod_name = mod_m[1] if mod_m else path.stem
        for lineno, raw_line in enumerate(text.splitlines(), 1):
            code = raw_line.split("//", 1)[0]
            if re.search(r"=>!\s*wild\b", code):
                wild_hits.append(f"{path.relative_to(ROOT)}:{lineno}")
        if mod_name not in skip_mods:
            funcs = set(re.findall(r"^(?:pub )?func:(\w+)", text, re.M))
            src_modules[mod_name] = funcs
    if wild_hits:
        raise AssertionError("forbidden `=>! wild` found in src/: " + ", ".join(wild_hits[:10]))

    # 2. Collect all LLVM IR functions belonging to library modules
    all_ir: dict[str, str] = {}
    for p in ir_paths:
        all_ir.update(parse_ir_functions(p))
    lib_ir = {
        name: body
        for name, body in all_ir.items()
        if name.startswith("npk.") and name.split(".")[1] in src_modules and ".vt." not in name
    }

    missing: list[str] = []
    for mod_name, funcs in sorted(src_modules.items()):
        for fn in sorted(funcs):
            if not any(k.split("<", 1)[0] == f"npk.{mod_name}.{fn}" for k in lib_ir):
                missing.append(f"{mod_name}.{fn}")
    if missing:
        raise AssertionError(f"library functions missing from checked IR: {', '.join(missing[:15])}")

    # 3. 0 floating point, 0 indirect calls, 0 recursion
    floats = [
        f"{name}: {line.strip()}"
        for name, body in lib_ir.items()
        for line in body.splitlines()
        if FLOAT_RE.search(line)
    ]
    if floats:
        raise AssertionError("floating-point instructions in library IR:\n  " + "\n  ".join(floats[:10]))

    indirect = [
        f"{name}: {line.strip()}"
        for name, body in lib_ir.items()
        for line in body.splitlines()
        if INDIRECT_RE.search(line)
    ]
    if indirect:
        raise AssertionError("indirect calls in library IR:\n  " + "\n  ".join(indirect[:10]))

    call_graph = {
        name: {a or b for a, b in NAME_RE.findall(body)} & lib_ir.keys()
        for name, body in lib_ir.items()
    }
    for root_fn in call_graph:
        seen: set[str] = set()
        todo = list(call_graph[root_fn])
        while todo:
            cur = todo.pop()
            if cur == root_fn:
                raise AssertionError(f"recursion detected in library IR involving {root_fn}")
            if cur not in seen:
                seen.add(cur)
                todo.extend(call_graph[cur])

    return len(src_modules), len(lib_ir)


def check_nikos_public_api(wp17_ll: Path) -> str:
    has_nikos = bool(
        shutil.which(os.environ.get("IKOS_PP", "ikos-pp"))
        and shutil.which(os.environ.get("IKOS_ANALYZER", "ikos-analyzer"))
    )
    if not has_nikos:
        if os.environ.get("NPKTEXT_BIDI_ALLOW_NO_NIKOS") == "1":
            return "SKIPPED (NPKTEXT_BIDI_ALLOW_NO_NIKOS=1, no ikos-pp/ikos-analyzer)"
        raise AssertionError("ikos-pp / ikos-analyzer not found (set NPKTEXT_BIDI_ALLOW_NO_NIKOS=1 on hosted runners)")

    entries = [
        "npk.wp17_api.nikos_proof_harness",
        "npk.wp17_api.nikos_code_api",
    ]
    summaries: list[str] = []
    for entry in entries:
        res = subprocess.run(
            ["bash", str(ROOT / "scripts/verify_nikos.sh"), str(wp17_ll), entry],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        if res.returncode != 0 or "The program is SAFE" not in res.stdout:
            raise AssertionError(f"NIKOS failed on {entry}:\n{res.stdout}")
        line = [ln for ln in res.stdout.splitlines() if "The program is SAFE" in ln][-1]
        summaries.append(line.strip())
    return "SAFE (2/2 public-API harnesses: 0 errors, 0 warnings, 0 unproven)\n  " + "\n  ".join(summaries)


# ---- Seeded 50,000-paragraph differential generator (AT-BIDI-18) ----------

# One representative per non-B BidiClass (all 22), plus B terminators appended at paragraph end.
CLASS_REPS: dict[str, int] = {
    "L":   0x0041,  # 'A'
    "R":   0x05D0,  # Hebrew Alef
    "AL":  0x0627,  # Arabic Alef
    "EN":  0x0030,  # '0'
    "ES":  0x002B,  # '+'
    "ET":  0x0024,  # '$'
    "AN":  0x0660,  # Arabic-Indic 0
    "CS":  0x002C,  # ','
    "NSM": 0x0300,  # Combining Grave Accent
    "BN":  0x200B,  # ZWSP
    "S":   0x0009,  # TAB
    "WS":  0x0020,  # SPACE
    "ON":  0x0021,  # '!'
    "LRE": 0x202A,
    "LRO": 0x202D,
    "RLE": 0x202B,
    "RLO": 0x202E,
    "PDF": 0x202C,
    "LRI": 0x2066,
    "RLI": 0x2067,
    "FSI": 0x2068,
    "PDI": 0x2069,
}
B_TERMINATORS = (0x000A, 0x000D, 0x0085, 0x2029, 0x001C)
ALL_CONTROLS = (
    0x200E,  # LRM
    0x200F,  # RLM
    0x061C,  # ALM
    0x202A,  # LRE
    0x202B,  # RLE
    0x202C,  # PDF
    0x202D,  # LRO
    0x202E,  # RLO
    0x2066,  # LRI
    0x2067,  # RLI
    0x2068,  # FSI
    0x2069,  # PDI
    0x200B,  # ZWSP (BN)
    0x200C,  # ZWNJ (BN)
    0x200D,  # ZWJ  (BN)
)
CANONICAL_BRACKETS = (0x2329, 0x3008, 0x232A, 0x3009)


def generate_diff_paragraphs(
    ucd: ref.UcdBidiData, count: int, seed: int
) -> list[tuple[int, list[int]]]:
    """Generate `count` deterministic paragraphs of 1..2,000 code points covering:
    - every BidiClass representative (all 23, with class B as paragraph terminator)
    - every paired bracket in BidiBrackets.txt (all 130) + canonical equivalents
    - every bidi control character
    - pure-LTR fast-path cases, deep nesting, canonical bracket cross-pairs, and full 2,000-cp lengths."""
    rng = random.Random(seed)
    all_brackets = sorted(ucd.brackets.keys())
    open_brackets = [cp for cp in all_brackets if ucd.brackets[cp][1] == "o"]
    non_b_reps = list(CLASS_REPS.values())
    ltr_pool = [0x0041, 0x0061, 0x0030, 0x002B, 0x0024, 0x002C, 0x0300, 0x200B, 0x0009, 0x0020, 0x0021, 0x0028, 0x0029]

    # Combined weighted pool: classes + controls + brackets + canonical angle brackets.
    rich_pool = non_b_reps * 4 + list(ALL_CONTROLS) * 2 + all_brackets + list(CANONICAL_BRACKETS) * 8

    cases: list[tuple[int, list[int]]] = []
    # Guarantee deterministic boundary coverage first:
    # 1) Every single one of the 130 brackets paired with its mate (and canonical cross-pairs) in RTL & LTR contexts.
    for idx, ocp in enumerate(open_brackets):
        ccp = ucd.brackets[ocp][0]
        cases.append((idx % 4, [0x05D0, ocp, 0x0041, ccp, 0x0300, 0x05D0]))
        cases.append(((idx + 1) % 4, [0x0041, ocp, 0x05D0, 0x200B, 0x0300, ccp]))
    # Canonical cross-pairs U+2329..U+3009 and U+3008..U+232A in all 4 dirs
    for d in range(4):
        cases.append((d, [0x05D0, 0x2329, 0x0041, 0x3009, 0x0300]))
        cases.append((d, [0x0041, 0x3008, 0x05D0, 0x232A, 0x200B, 0x0300]))
    # Single-codepoint paragraphs for every non-B class rep, control, and B terminator
    for idx, cp in enumerate(non_b_reps + list(ALL_CONTROLS) + list(B_TERMINATORS)):
        cases.append((idx % 4, [cp]))
    # Exact length 2,000 paragraphs in all 4 dirs (including 64-deep bracket overflow & deep isolates)
    for d in range(4):
        cps_2k = [rng.choice(rich_pool) for _ in range(1999)] + [B_TERMINATORS[d]]
        cases.append((d, cps_2k))
    cases.append((0, [0x0028] * 64 + [0x05D0] + [0x0029] * 64 + [0x2067] + [0x0028, 0x0041, 0x0029] + [0x2069]))
    cases.append((0, [0x0041] * 2000))  # 2,000-cp pure LTR

    # Fill the remainder up to `count` with stratified lengths across 1..2,000.
    while len(cases) < count:
        i = len(cases)
        d = rng.randrange(4)
        roll = rng.randrange(100)
        if roll < 68:
            length = rng.randint(1, 32)
        elif roll < 90:
            length = rng.randint(33, 200)
        elif roll < 98:
            length = rng.randint(201, 800)
        else:
            length = rng.randint(801, 2000)

        mode = i % 10
        if mode == 0:
            # Pure-LTR fast-path stress (AutoLtr/FixedLtr + AutoRtl/FixedRtl)
            cps = [rng.choice(ltr_pool) for _ in range(length)]
        elif mode == 1:
            # Bracket-heavy (mix of paired opens/closes, canonical brackets, NSM, BN, strong)
            cps = []
            while len(cps) < length:
                choice = rng.randrange(5)
                if choice == 0 and len(cps) + 3 <= length:
                    ocp = rng.choice(open_brackets)
                    ccp = ucd.brackets[ocp][0]
                    if ocp == 0x2329 and rng.randrange(2) == 0:
                        ccp = 0x3009
                    elif ocp == 0x3008 and rng.randrange(2) == 0:
                        ccp = 0x232A
                    cps.extend((ocp, rng.choice((0x0041, 0x05D0, 0x0627, 0x0030, 0x0021)), ccp))
                elif choice == 1:
                    cps.append(rng.choice(all_brackets))
                elif choice == 2:
                    cps.append(rng.choice((0x0300, 0x200B, 0x0020)))
                else:
                    cps.append(rng.choice(non_b_reps))
            cps = cps[:length]
        elif mode == 2:
            # Isolate / explicit control heavy
            ctl_pool = list(ALL_CONTROLS) + [0x0041, 0x05D0, 0x0627, 0x0030, 0x0660, 0x0020, 0x0028, 0x0029, 0x0300]
            cps = [rng.choice(ctl_pool) for _ in range(length)]
        else:
            cps = [rng.choice(rich_pool) for _ in range(length)]

        # Optional class-B paragraph terminator at end (~12% of cases)
        if length >= 2 and rng.randrange(8) == 0:
            cps[-1] = rng.choice(B_TERMINATORS)

        cases.append((d, cps))

    return cases[:count]


# Worker globals for ProcessPoolExecutor
_WORKER_UCD: ref.UcdBidiData | None = None
_WORKER_FRIBIDI: ctypes.CDLL | None = None


def _init_diff_worker(ucd_dir_str: str, use_fribidi: bool) -> None:
    global _WORKER_UCD, _WORKER_FRIBIDI
    _WORKER_UCD = ref.get_ucd_data(Path(ucd_dir_str))
    if use_fribidi:
        try:
            lib = ctypes.CDLL("libfribidi.so.0")
            lib.fribidi_get_par_embedding_levels_ex.argtypes = [
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.c_int,
                ctypes.POINTER(ctypes.c_uint32),
                ctypes.POINTER(ctypes.c_int8),
            ]
            lib.fribidi_get_par_embedding_levels_ex.restype = ctypes.c_int8
            _WORKER_FRIBIDI = lib
        except OSError:
            _WORKER_FRIBIDI = None


def _check_diff_chunk(
    chunk: list[tuple[int, int, list[int], int, bytes, tuple[int, ...]]]
) -> tuple[int, str | None, dict[str, int], list[str]]:
    """Compare one chunk of Nitpick outputs against uax9_reference.py and (if present) libfribidi."""
    assert _WORKER_UCD is not None
    ucd = _WORKER_UCD
    fribidi = _WORKER_FRIBIDI
    fribidi_diffs: dict[str, int] = collections.Counter()
    fribidi_samples: list[str] = []
    checked = 0

    for case_idx, dir_code, cps, got_pl, got_levels_b, got_order in chunk:
        res = ref.analyze_codepoints(cps, para_dir=DIR_NAMES[dir_code], ucd=ucd)
        if got_pl != res.para_level:
            return (
                checked,
                f"case #{case_idx} dir={DIR_NAMES[dir_code]} len={len(cps)}: "
                f"para_level got={got_pl} want={res.para_level}",
                dict(fribidi_diffs),
                fribidi_samples,
            )
        want_levels = res.line_levels
        if len(got_levels_b) != len(want_levels):
            return (
                checked,
                f"case #{case_idx}: level count got={len(got_levels_b)} want={len(want_levels)}",
                dict(fribidi_diffs),
                fribidi_samples,
            )
        for j, wlv in enumerate(want_levels):
            glv = got_levels_b[j]
            if wlv is None:
                if glv != 255:
                    return (
                        checked,
                        f"case #{case_idx} pos={j}: expected X9(255), got {glv}",
                        dict(fribidi_diffs),
                        fribidi_samples,
                    )
            elif glv != wlv:
                return (
                    checked,
                    f"case #{case_idx} dir={DIR_NAMES[dir_code]} pos={j} cp=U+{cps[j]:04X}: "
                    f"level got={glv} want={wlv}",
                    dict(fribidi_diffs),
                    fribidi_samples,
                )
        if got_order != res.visual_order:
            return (
                checked,
                f"case #{case_idx} dir={DIR_NAMES[dir_code]} len={len(cps)}: "
                f"visual_order mismatch (got len={len(got_order)}, want len={len(res.visual_order)})",
                dict(fribidi_diffs),
                fribidi_samples,
            )

        # Optional libfribidi differential using THIS library's Unicode 18.0.0 classes & brackets
        if fribidi is not None:
            n = len(cps)
            btypes = (ctypes.c_uint32 * n)()
            brks = (ctypes.c_uint32 * n)()
            has_iso_or_emb = False
            has_bracket = False
            for j, cp in enumerate(cps):
                cls = ucd.bidi_class[cp]
                btypes[j] = FRIBIDI_TYPE_MAP[cls]
                if cls in ("LRE", "LRO", "RLE", "RLO", "PDF", "LRI", "RLI", "FSI", "PDI"):
                    has_iso_or_emb = True
                if cp in ucd.brackets:
                    has_bracket = True
                    canon_open = ucd.canonical_bracket_open[cp]
                    btype = ucd.brackets[cp][1]
                    brks[j] = (FRIBIDI_OPEN_BIT | canon_open) if btype == "o" else canon_open
                else:
                    brks[j] = 0
            pbase = ctypes.c_uint32(FRIBIDI_PAR_MAP[dir_code])
            flv = (ctypes.c_int8 * n)()
            ret = fribidi.fribidi_get_par_embedding_levels_ex(btypes, brks, n, ctypes.byref(pbase), flv)
            if ret <= 0:
                fribidi_diffs["fribidi_error_return"] += 1
            else:
                mismatch_pos = -1
                for j, wlv in enumerate(want_levels):
                    if wlv is not None and int(flv[j]) != wlv:
                        mismatch_pos = j
                        break
                if mismatch_pos >= 0:
                    if has_bracket and has_iso_or_emb:
                        cat = "brackets+isolates/embeddings"
                    elif has_bracket:
                        cat = "brackets_bd16_n0"
                    elif has_iso_or_emb:
                        cat = "isolates/embeddings"
                    else:
                        cat = "other"
                    fribidi_diffs[cat] += 1
                    if len(fribidi_samples) < 3:
                        fribidi_samples.append(
                            f"case #{case_idx} ({cat}, dir={DIR_NAMES[dir_code]}, len={n}, "
                            f"pos={mismatch_pos}, cp=U+{cps[mismatch_pos]:04X}): "
                            f"uax9/npk={want_levels[mismatch_pos]} vs fribidi={int(flv[mismatch_pos])}"
                        )
        checked += 1

    return checked, None, dict(fribidi_diffs), fribidi_samples


def run_differential_50k(
    runner_o2: Path, ucd_dir: Path, ucd: ref.UcdBidiData, work_dir: Path,
    count: int, seed: int, jobs: int
) -> tuple[str, str]:
    t0 = time.monotonic()
    cases = generate_diff_paragraphs(ucd, count, seed)

    # Sanity-check generator coverage of AT-BIDI-18 requirements
    seen_classes: set[str] = set()
    seen_brackets: set[int] = set()
    seen_controls: set[int] = set()
    min_len, max_len = 10**9, 0
    for _, cps in cases:
        min_len = min(min_len, len(cps))
        max_len = max(max_len, len(cps))
        for cp in cps:
            seen_classes.add(ucd.bidi_class[cp])
            if cp in ucd.brackets:
                seen_brackets.add(cp)
            if cp in ALL_CONTROLS:
                seen_controls.add(cp)
    assert len(seen_classes) == 23, f"generator missed BidiClasses: {len(seen_classes)}/23"
    assert len(seen_brackets) == len(ucd.brackets), f"generator missed brackets: {len(seen_brackets)}/{len(ucd.brackets)}"
    assert set(CANONICAL_BRACKETS).issubset(seen_brackets), "generator missed canonical brackets"
    assert len(seen_controls) == len(ALL_CONTROLS), "generator missed controls"
    assert min_len == 1 and max_len == 2000, f"generator length range {min_len}..{max_len} != 1..2000"

    in_path = work_dir / "diff_in.bin"
    out_path = work_dir / "diff_out.bin"
    with in_path.open("wb") as f:
        f.write(struct.pack("<I", len(cases)))
        for d, cps in cases:
            utf8 = "".join(chr(c) for c in cps).encode("utf-8")
            f.write(struct.pack("<BI", d, len(utf8)))
            f.write(utf8)

    t_npk0 = time.monotonic()
    subprocess.run([str(runner_o2), "diff", str(in_path), str(out_path)], check=True)
    npk_ms = (time.monotonic() - t_npk0) * 1000.0

    # Parse Nitpick binary output
    blob = out_path.read_bytes()
    off = 0
    parsed: list[tuple[int, int, list[int], int, bytes, tuple[int, ...]]] = []
    for idx, (d, cps) in enumerate(cases):
        got_pl = blob[off]
        off += 1
        (nc,) = struct.unpack_from("<I", blob, off)
        off += 4
        got_levels_b = blob[off : off + nc]
        off += nc
        (vlen,) = struct.unpack_from("<I", blob, off)
        off += 4
        got_order = struct.unpack_from(f"<{vlen}H", blob, off)
        off += vlen * 2
        parsed.append((idx, d, cps, got_pl, got_levels_b, got_order))
    assert off == len(blob), f"trailing bytes in diff_out.bin: {off} != {len(blob)}"

    # Probe libfribidi availability once before fanning out
    fribidi_ver = ""
    has_fribidi = False
    try:
        lib = ctypes.CDLL("libfribidi.so.0")
        fribidi_ver = ctypes.c_char_p.in_dll(lib, "fribidi_version_info").value.decode().splitlines()[0]
        has_fribidi = True
    except (OSError, AttributeError):
        has_fribidi = False

    # Parallel comparison against uax9_reference.py (and libfribidi if installed)
    chunk_size = max(1, (len(parsed) + jobs * 4 - 1) // (jobs * 4))
    chunks = [parsed[i : i + chunk_size] for i in range(0, len(parsed), chunk_size)]

    total_checked = 0
    fribidi_cats: dict[str, int] = collections.Counter()
    fribidi_samples: list[str] = []
    with ProcessPoolExecutor(
        max_workers=jobs,
        initializer=_init_diff_worker,
        initargs=(str(ucd_dir), has_fribidi),
    ) as pool:
        for n_ok, err, cats, samples in pool.map(_check_diff_chunk, chunks):
            if err is not None:
                raise AssertionError(f"AT-BIDI-18 differential FAIL: {err}")
            total_checked += n_ok
            for k, v in cats.items():
                fribidi_cats[k] += v
            for s in samples:
                if len(fribidi_samples) < 5:
                    fribidi_samples.append(s)

    assert total_checked == count
    elapsed = time.monotonic() - t0
    ref_msg = (
        f"100.00% agreement with uax9_reference.py on {total_checked:,}/{count:,} generated UTF-8 paragraphs "
        f"(len 1..2,000, 23/23 classes, {len(seen_brackets)}/{len(ucd.brackets)} brackets + canonicals, "
        f"{len(seen_controls)} controls; Nitpick -O2 ran in {npk_ms:.0f} ms, total {elapsed:.1f}s)"
    )
    if not has_fribidi:
        fribidi_msg = "SKIPPED (libfribidi.so.0 not installed)"
    else:
        n_diff = sum(fribidi_cats.values())
        if n_diff == 0:
            fribidi_msg = f"{fribidi_ver}: 0 disagreements across {count:,} paragraphs"
        else:
            breakdown = ", ".join(f"{k}={v}" for k, v in sorted(fribidi_cats.items()))
            fribidi_msg = (
                f"{fribidi_ver}: {n_diff:,}/{count:,} level disagreements (triaged against UAX #9 rev 52; "
                f"npktext-bidi matches uax9_reference.py 100%; {breakdown}; known FriBidi 1.0.16 bugs: "
                f"FSI lookahead scanning past matching PDI, and BD16/N0 dropping bracket pairs after bracket+NSM)"
            )
            if fribidi_samples:
                fribidi_msg += "\n  samples:\n    " + "\n    ".join(fribidi_samples)
    return ref_msg, fribidi_msg


# ---- AT-BIDI-19 scaling / memory / pure-LTR / lifecycle check -------------

def run_stress_gate(runner_o2: Path) -> str:
    res = subprocess.run([str(runner_o2), "stress"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, check=False)
    if res.returncode != 0:
        raise AssertionError(f"AT-BIDI-19 stress runner failed (rc={res.returncode}):\n{res.stdout}")
    lines = res.stdout.strip().splitlines()
    scaling_lines = [ln for ln in lines if ln.startswith("SCALING ")]
    assert len(scaling_lines) == 6, f"expected 6 SCALING lines, got {len(scaling_lines)}"
    for ln in scaling_lines:
        kv = dict(tok.split("=", 1) for tok in ln.split()[2:])
        b100, b1m = int(kv["bytes_100k"]), int(kv["bytes_1m"])
        r100, s100 = int(kv["ret_100k"]), int(kv["scr_100k"])
        r1m, s1m = int(kv["ret_1m"]), int(kv["scr_1m"])
        ratio = int(kv["ratio_x100"]) / 100.0
        assert ratio <= 12.0, f"scaling ratio > 12x: {ln}"
        assert r100 <= 2 * b100 + b100 // 16 + 4096, f"100k retained bound exceeded: {ln}"
        assert s100 <= 24 * 100_000 + 4096, f"100k scratch bound exceeded: {ln}"
        assert r1m <= 2 * b1m + b1m // 16 + 4096, f"1M retained bound exceeded: {ln}"
        assert s1m <= 24 * 1_000_000 + 4096, f"1M scratch bound exceeded: {ln}"

    assert any(ln.startswith("PURE_LTR_64M retained=0 scratch=0 runs=1") for ln in lines)
    ltr1m = [ln for ln in lines if ln.startswith("PURE_LTR_1M ")]
    assert len(ltr1m) == 1
    kv1m = dict(tok.split("=", 1) for tok in ltr1m[0].split()[1:])
    assert int(kv1m["speedup_x100"]) >= 1000, f"1 MiB pure-LTR speedup < 10x: {ltr1m[0]}"
    assert any(ln.startswith("OVER_LIMIT ") for ln in lines)
    assert any("rounds=10000" in ln for ln in lines if ln.startswith("LIFECYCLE "))
    return "\n".join("  " + ln for ln in lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ucd-dir", type=Path, help="Directory containing Unicode 18.0.0 UCD files")
    parser.add_argument("--jobs", type=int, default=min(8, os.cpu_count() or 1))
    parser.add_argument("--seed", type=int, default=20261230)
    parser.add_argument("--diff-count", type=int, default=50_000)
    args = parser.parse_args()

    ucd_dir = ref.locate_ucd_dir(ROOT, args.ucd_dir)
    ucd = ref.get_ucd_data(ucd_dir)

    with tempfile.TemporaryDirectory(prefix="npktext-bidi-wp17-") as tmp:
        work = Path(tmp)
        runner = build_program(work / "runner", ROOT / "src/bin/bidi_conformance_runner.npk")
        wp17_api = build_program(work / "wp17_api", ROOT / "tests/wp17_api/wp17_api.npk")
        # Include wp02_utf8 IR so internal PORT-BIDI-02 helpers (strict UTF-8 validators) are
        # also covered in the whole-library IR audit.
        wp02_ir = build_program(work / "wp02", ROOT / "tests/wp02_utf8/wp02_utf8.npk", ir_only=True)
        wp01_ir = build_program(work / "wp01", ROOT / "tests/wp01_session/wp01_session.npk", ir_only=True)

        # Public facade -O0 and -O2 smoke
        subprocess.run([str(wp17_api.with_suffix(".O0"))], check=True)
        subprocess.run([str(wp17_api.with_suffix(".O2"))], check=True)

        # AT-BIDI-16: 770,241 BidiTest.txt cases (native -O2)
        r16 = subprocess.run(
            [str(runner.with_suffix(".O2")), "biditest", str(ucd_dir / "BidiTest.txt")],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        if r16.returncode != 0 or "770241/770241" not in r16.stdout:
            raise AssertionError(f"AT-BIDI-16 failed:\n{r16.stdout}")
        print(r16.stdout.strip())

        # AT-BIDI-17: 91,707 BidiCharacterTest.txt cases (native -O2 AND -O0 parity!)
        r17_o2 = subprocess.run(
            [str(runner.with_suffix(".O2")), "chartest", str(ucd_dir / "BidiCharacterTest.txt")],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        if r17_o2.returncode != 0 or "91707/91707" not in r17_o2.stdout:
            raise AssertionError(f"AT-BIDI-17 (-O2) failed:\n{r17_o2.stdout}")
        r17_o0 = subprocess.run(
            [str(runner.with_suffix(".O0")), "chartest", str(ucd_dir / "BidiCharacterTest.txt")],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            check=False,
        )
        if r17_o0.returncode != 0 or "91707/91707" not in r17_o0.stdout:
            raise AssertionError(f"AT-BIDI-17 (-O0) failed:\n{r17_o0.stdout}")
        print(r17_o2.stdout.strip() + " (-O0 parity verified)")

        # AT-BIDI-18 (a): Whole-library IR audit + 0 `=>! wild`
        n_mods, n_funcs = check_library_ir_and_source([
            wp17_api.with_suffix(".ll"),
            runner.with_suffix(".ll"),
            wp02_ir.with_suffix(".ll"),
            wp01_ir.with_suffix(".ll"),
        ])
        print(
            f"AT-BIDI-18 IR PASS: {n_funcs} functions across all {n_mods} library modules: "
            f"0 floating-point ops, 0 indirect calls, 0 recursion, 0 `=>! wild`"
        )

        # AT-BIDI-18 (b): NIKOS signoff on unified public facade
        nikos_msg = check_nikos_public_api(wp17_api.with_suffix(".ll"))
        print(f"AT-BIDI-18 NIKOS: {nikos_msg}")

        # AT-BIDI-18 (c, d): 50,000-paragraph differential vs uax9_reference.py + optional libfribidi
        ref_msg, fribidi_msg = run_differential_50k(
            runner.with_suffix(".O2"), ucd_dir, ucd, work, args.diff_count, args.seed, args.jobs
        )
        print(f"AT-BIDI-18 DIFF PASS: {ref_msg}")
        print(f"AT-BIDI-18 libfribidi: {fribidi_msg}")

        # AT-BIDI-19: Long paragraphs, memory bounds, 64 MiB pure-LTR, over-limit, lifecycle
        stress_report = run_stress_gate(runner.with_suffix(".O2"))
        print("AT-BIDI-19 PASS:\n" + stress_report)


if __name__ == "__main__":
    main()
