#!/usr/bin/env python3
"""Plain, unoptimised Python transcription of UAX #9 (Revision 52, Unicode 18.0.0) P1..L4.

Serves as the independent test oracle for AT-BIDI-06..12, AT-BIDI-14, and AT-BIDI-18,
and self-checks 100% conformance across all 770,241 BidiTest.txt + 91,707 BidiCharacterTest.txt
cases (861,948 / 861,948) when run as a script.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

from gen_ucd_bidi_tables import UcdBidiData, load_ucd_bidi_data, locate_ucd_dir  # noqa: E402

UAX9_MAX_DEPTH = 125
UAX9_MAX_BRACKET_DEPTH = 63

ISOLATE_INITIATORS = frozenset(("LRI", "RLI", "FSI"))
X9_REMOVED = frozenset(("RLE", "LRE", "RLO", "LRO", "PDF", "BN"))
L1_RESET_TYPES = frozenset(("WS", "FSI", "LRI", "RLI", "PDI"))
NEUTRAL_AND_ISOLATE = frozenset(("B", "S", "WS", "ON", "FSI", "LRI", "RLI", "PDI"))
STRONG_P2 = frozenset(("L", "R", "AL"))


@dataclass(frozen=True)
class ParagraphResult:
    """Result of UAX #9 P2..I2 (pre-L1) plus whole-paragraph L1/L2."""

    para_level: int
    orig_types: tuple[str, ...]
    # Pre-L1 resolved levels (after I1/I2); X9-removed slots are None.
    resolved_levels: tuple[int | None, ...]
    # Post-L1 levels over the whole paragraph; X9-removed slots are None.
    line_levels: tuple[int | None, ...]
    # Post-L2 visual ordering of non-X9 indices across the whole paragraph.
    visual_order: tuple[int, ...]


@lru_cache(maxsize=2)
def get_ucd_data(ucd_dir: Path | None = None) -> UcdBidiData:
    resolved = locate_ucd_dir(ROOT, ucd_dir)
    return load_ucd_bidi_data(resolved)


def _next_odd(level: int) -> int:
    return (level + 1) | 1


def _next_even(level: int) -> int:
    return (level + 2) & ~1


def _strong_n_dir(cls: str) -> str | None:
    if cls == "L":
        return "L"
    if cls in ("R", "EN", "AN"):
        return "R"
    return None


def split_paragraphs_p1(types: list[str], codepoints: list[int] | None = None) -> list[tuple[int, int]]:
    """UAX #9 P1: split a sequence into [lo, hi) paragraphs after class B (keeping CR LF together)."""
    n = len(types)
    if n == 0:
        return []
    out: list[tuple[int, int]] = []
    start = 0
    i = 0
    while i < n:
        if types[i] == "B":
            if (
                codepoints is not None
                and codepoints[i] == 0x0D
                and i + 1 < n
                and codepoints[i + 1] == 0x0A
            ):
                i += 1
            out.append((start, i + 1))
            start = i + 1
        i += 1
    if start < n:
        out.append((start, n))
    return out


def next_paragraph_break_utf8(utf8: bytes, from_byte: int = 0) -> int:
    """P1 byte offset just past the next class-B character (CR LF kept together), or len(utf8)."""
    n = len(utf8)
    if from_byte < 0:
        from_byte = 0
    if from_byte >= n:
        return n
    text = utf8[from_byte:].decode("utf-8", "replace")
    off = from_byte
    i = 0
    tlen = len(text)
    while i < tlen:
        ch = text[i]
        cp = ord(ch)
        step = len(ch.encode("utf-8")) if ch != "\uFFFD" else _fffd_len(utf8, off)
        off += step
        if cp == 0x0D:
            if off < n and utf8[off] == 0x0A:
                return off + 1
            return off
        if cp in (0x0A, 0x1C, 0x1D, 0x1E, 0x85, 0x2029):
            return off
        i += 1
    return n


def _fffd_len(utf8: bytes, pos: int) -> int:
    """Length of one maximal subpart (or valid 3-byte U+FFFD) at pos."""
    if utf8[pos : pos + 3] == b"\xef\xbf\xbd":
        return 3
    # Find the shortest prefix 1..3 whose replacement decode is still a single U+FFFD.
    b0 = utf8[pos]
    rem = len(utf8) - pos
    if 0xE0 <= b0 <= 0xEF and rem >= 2:
        lo1 = 0xA0 if b0 == 0xE0 else 0x80
        hi1 = 0x9F if b0 == 0xED else 0xBF
        if lo1 <= utf8[pos + 1] <= hi1:
            return 2
    if 0xF0 <= b0 <= 0xF4 and rem >= 2:
        lo1 = 0x90 if b0 == 0xF0 else 0x80
        hi1 = 0x8F if b0 == 0xF4 else 0xBF
        if lo1 <= utf8[pos + 1] <= hi1:
            if rem >= 3 and (utf8[pos + 2] & 0xC0) == 0x80:
                return 3
            return 2
    return 1


def determine_paragraph_level_p2_p3(orig_types: list[str], default_level: int = 0) -> int:
    """UAX #9 P2/P3 (with HL1 fallback default_level 0 or 1): first strong outside isolates."""
    depth = 0
    for cls in orig_types:
        if cls in ISOLATE_INITIATORS:
            depth += 1
        elif cls == "PDI":
            if depth > 0:
                depth -= 1
        elif depth == 0:
            if cls == "L":
                return 0
            if cls in ("R", "AL"):
                return 1
    return default_level


def _fsi_level_x5c(orig_types: list[str], fsi_index: int) -> int:
    """UAX #9 X5c: P2/P3 inside the isolate opened at fsi_index up to its matching PDI."""
    depth = 0
    for j in range(fsi_index + 1, len(orig_types)):
        cls = orig_types[j]
        if cls in ISOLATE_INITIATORS:
            depth += 1
        elif cls == "PDI":
            if depth == 0:
                return 0
            depth -= 1
        elif depth == 0:
            if cls == "L":
                return 0
            if cls in ("R", "AL"):
                return 1
    return 0


def resolve_explicit_x1_x8(orig_types: list[str], para_level: int) -> tuple[list[str], list[int]]:
    """UAX #9 X1..X8: returns (types_after_x8, levels_after_x8)."""
    n = len(orig_types)
    types = list(orig_types)
    levels = [para_level] * n

    # Stack entries: (embedding_level, override_status: None|'L'|'R', is_isolate: bool)
    stack: list[tuple[int, str | None, bool]] = [(para_level, None, False)]
    overflow_isolate = 0
    overflow_embedding = 0
    valid_isolate = 0

    for i, t in enumerate(orig_types):
        top_lvl, top_ovr, _ = stack[-1]
        if t in ("RLE", "LRE", "RLO", "LRO"):
            new_lvl = _next_odd(top_lvl) if t in ("RLE", "RLO") else _next_even(top_lvl)
            new_ovr = "R" if t == "RLO" else ("L" if t == "LRO" else None)
            if new_lvl <= UAX9_MAX_DEPTH and overflow_isolate == 0 and overflow_embedding == 0:
                stack.append((new_lvl, new_ovr, False))
            elif overflow_isolate == 0:
                overflow_embedding += 1
        elif t in ISOLATE_INITIATORS:
            levels[i] = top_lvl
            if top_ovr is not None:
                types[i] = top_ovr
            eff_rtl = (t == "RLI") or (t == "FSI" and _fsi_level_x5c(orig_types, i) == 1)
            new_lvl = _next_odd(top_lvl) if eff_rtl else _next_even(top_lvl)
            if new_lvl <= UAX9_MAX_DEPTH and overflow_isolate == 0 and overflow_embedding == 0:
                valid_isolate += 1
                stack.append((new_lvl, None, True))
            else:
                overflow_isolate += 1
        elif t == "PDI":
            if overflow_isolate > 0:
                overflow_isolate -= 1
            elif valid_isolate > 0:
                overflow_embedding = 0
                while not stack[-1][2]:
                    stack.pop()
                stack.pop()
                valid_isolate -= 1
            top_lvl, top_ovr, _ = stack[-1]
            levels[i] = top_lvl
            if top_ovr is not None:
                types[i] = top_ovr
        elif t == "PDF":
            if overflow_isolate > 0:
                pass
            elif overflow_embedding > 0:
                overflow_embedding -= 1
            elif not stack[-1][2] and len(stack) >= 2:
                stack.pop()
        elif t == "B":
            levels[i] = para_level
            stack = [(para_level, None, False)]
            overflow_isolate = 0
            overflow_embedding = 0
            valid_isolate = 0
        elif t == "BN":
            pass
        else:
            # X6
            levels[i] = top_lvl
            if top_ovr is not None:
                types[i] = top_ovr

    return types, levels


def build_isolating_run_sequences_x10(
    orig_types: list[str],
    levels: list[int],
    para_level: int,
) -> list[tuple[list[int], int, str, str]]:
    """UAX #9 X9 + X10 (BD7/BD9/BD13): returns list of (char_indices, irs_level, sos, eos)."""
    visible = [i for i, t in enumerate(orig_types) if t not in X9_REMOVED]
    if not visible:
        return []

    # BD9: match isolate initiators with PDIs across visible characters.
    match_pdi: dict[int, int] = {}
    iso_stack: list[int] = []
    for idx in visible:
        t = orig_types[idx]
        if t in ISOLATE_INITIATORS:
            iso_stack.append(idx)
        elif t == "PDI" and iso_stack:
            match_pdi[iso_stack.pop()] = idx

    # BD7: partition visible characters into maximal same-level runs.
    runs: list[tuple[int, int]] = []
    vlen = len(visible)
    r_start = 0
    while r_start < vlen:
        lvl = levels[visible[r_start]]
        r_end = r_start + 1
        while r_end < vlen and levels[visible[r_end]] == lvl:
            r_end += 1
        runs.append((r_start, r_end))
        r_start = r_end

    # BD13: link run A to run B when A ends with an isolate initiator whose matching PDI starts B.
    run_starting_at = {visible[a]: r_idx for r_idx, (a, _) in enumerate(runs)}
    next_run = [-1] * len(runs)
    has_prev = [False] * len(runs)
    for r_idx, (_, b) in enumerate(runs):
        last_char = visible[b - 1]
        pdi_char = match_pdi.get(last_char)
        if pdi_char is not None:
            target = run_starting_at.get(pdi_char)
            if target is not None and target != r_idx:
                next_run[r_idx] = target
                has_prev[target] = True

    sequences: list[tuple[list[int], int, str, str]] = []
    for r_idx in range(len(runs)):
        if has_prev[r_idx]:
            continue
        first_run = runs[r_idx]
        irs_level = levels[visible[first_run[0]]]
        seq: list[int] = []
        cur = r_idx
        last_run = first_run
        while cur != -1:
            a, b = runs[cur]
            seq.extend(visible[a:b])
            last_run = (a, b)
            cur = next_run[cur]

        prev_lvl = para_level if first_run[0] == 0 else levels[visible[first_run[0] - 1]]
        sos = "R" if (max(irs_level, prev_lvl) & 1) else "L"

        last_char = visible[last_run[1] - 1]
        if orig_types[last_char] in ISOLATE_INITIATORS or last_run[1] == vlen:
            next_lvl = para_level
        else:
            next_lvl = levels[visible[last_run[1]]]
        eos = "R" if (max(irs_level, next_lvl) & 1) else "L"

        sequences.append((seq, irs_level, sos, eos))
    return sequences


def resolve_weak_w1_w7(types: list[str], seq: list[int], sos: str) -> None:
    """UAX #9 W1..W7 in-place on `types` for one Isolating Run Sequence `seq`."""
    m = len(seq)
    if m == 0:
        return

    # W1: NSM takes previous type (or sos at 0), except ON after isolate initiator or PDI.
    for k in range(m):
        idx = seq[k]
        if types[idx] == "NSM":
            if k == 0:
                types[idx] = sos
            else:
                prev = types[seq[k - 1]]
                types[idx] = "ON" if (prev in ISOLATE_INITIATORS or prev == "PDI") else prev

    # W2: EN -> AN when last strong in {R, L, AL, sos} is AL.
    last_strong = sos
    for idx in seq:
        t = types[idx]
        if t in STRONG_P2:
            last_strong = t
        elif t == "EN" and last_strong == "AL":
            types[idx] = "AN"

    # W3: AL -> R.
    for idx in seq:
        if types[idx] == "AL":
            types[idx] = "R"

    # W4: single ES between EN..EN -> EN; single CS between same number type -> that type.
    for k in range(1, m - 1):
        idx = seq[k]
        t = types[idx]
        if t == "ES":
            if types[seq[k - 1]] == "EN" and types[seq[k + 1]] == "EN":
                types[idx] = "EN"
        elif t == "CS":
            prev_t = types[seq[k - 1]]
            if prev_t in ("EN", "AN") and prev_t == types[seq[k + 1]]:
                types[idx] = prev_t

    # W5: ET runs adjacent (before or after) to EN -> EN.
    k = 0
    while k < m:
        if types[seq[k]] != "ET":
            k += 1
            continue
        end = k + 1
        while end < m and types[seq[end]] == "ET":
            end += 1
        before_en = k > 0 and types[seq[k - 1]] == "EN"
        after_en = end < m and types[seq[end]] == "EN"
        if before_en or after_en:
            for j in range(k, end):
                types[seq[j]] = "EN"
        k = end

    # W6: remaining ES, ET, CS -> ON.
    for idx in seq:
        if types[idx] in ("ES", "ET", "CS"):
            types[idx] = "ON"

    # W7: EN -> L when last strong in {L, R, sos} is L.
    last_strong = sos
    for idx in seq:
        t = types[idx]
        if t in ("L", "R"):
            last_strong = t
        elif t == "EN" and last_strong == "L":
            types[idx] = "L"


def identify_bracket_pairs_bd16(
    types: list[str],
    seq: list[int],
    bracket_types: list[str] | None,
    canonical_opens: list[int] | None,
) -> list[tuple[int, int]]:
    """UAX #9 BD16 (rev 52): 63-slot per-IRS bracket pairing; stack overflow returns []."""
    if bracket_types is None or canonical_opens is None:
        return []
    stack: list[tuple[int, int]] = []
    pairs: list[tuple[int, int]] = []
    for k, idx in enumerate(seq):
        if types[idx] != "ON":
            continue
        bpt = bracket_types[idx]
        if bpt == "o":
            if len(stack) == UAX9_MAX_BRACKET_DEPTH:
                return []
            stack.append((k, canonical_opens[idx]))
        elif bpt == "c":
            want = canonical_opens[idx]
            for s in range(len(stack) - 1, -1, -1):
                if stack[s][1] == want:
                    pairs.append((stack[s][0], k))
                    del stack[s:]
                    break
    pairs.sort(key=lambda pair: pair[0])
    return pairs


def resolve_neutrals_n0_n2(
    types: list[str],
    orig_types: list[str],
    seq: list[int],
    irs_level: int,
    sos: str,
    eos: str,
    bracket_types: list[str] | None = None,
    canonical_opens: list[int] | None = None,
) -> None:
    """UAX #9 N0, N1, N2 in-place on `types` for one Isolating Run Sequence `seq`."""
    m = len(seq)
    if m == 0:
        return
    e = "R" if (irs_level & 1) else "L"
    o = "L" if e == "R" else "R"

    # N0: Paired brackets.
    pairs = identify_bracket_pairs_bd16(types, seq, bracket_types, canonical_opens)
    for open_pos, close_pos in pairs:
        has_e = False
        has_o = False
        for j in range(open_pos + 1, close_pos):
            d = _strong_n_dir(types[seq[j]])
            if d == e:
                has_e = True
                break
            if d == o:
                has_o = True
        resolved: str | None = None
        if has_e:
            resolved = e
        elif has_o:
            prev_strong = sos
            for j in range(open_pos - 1, -1, -1):
                d = _strong_n_dir(types[seq[j]])
                if d is not None:
                    prev_strong = d
                    break
            resolved = o if prev_strong == o else e
        if resolved is not None:
            for bpos in (open_pos, close_pos):
                types[seq[bpos]] = resolved
                j = bpos + 1
                while j < m and orig_types[seq[j]] == "NSM":
                    types[seq[j]] = resolved
                    j += 1

    # N1 & N2: Remaining neutral and isolate formatting types.
    k = 0
    while k < m:
        if types[seq[k]] not in NEUTRAL_AND_ISOLATE:
            k += 1
            continue
        end = k + 1
        while end < m and types[seq[end]] in NEUTRAL_AND_ISOLATE:
            end += 1
        left = sos if k == 0 else _strong_n_dir(types[seq[k - 1]])
        right = eos if end == m else _strong_n_dir(types[seq[end]])
        fill = left if (left is not None and left == right) else e
        for j in range(k, end):
            types[seq[j]] = fill
        k = end


def resolve_implicit_i1_i2(types: list[str], levels: list[int], seq: list[int]) -> None:
    """UAX #9 I1 & I2 in-place on `levels` for one Isolating Run Sequence `seq`."""
    for idx in seq:
        lvl = levels[idx]
        t = types[idx]
        if (lvl & 1) == 0:
            if t == "R":
                levels[idx] = lvl + 1
            elif t in ("AN", "EN"):
                levels[idx] = lvl + 2
        else:
            if t in ("L", "AN", "EN"):
                levels[idx] = lvl + 1


def reorder_line_l1_l2(
    orig_types: list[str] | tuple[str, ...],
    resolved_levels: list[int | None] | tuple[int | None, ...],
    para_level: int,
    line_lo: int = 0,
    line_hi: int | None = None,
) -> tuple[list[int | None], list[int]]:
    """UAX #9 L1 & L2 over a wrapped line slice [line_lo, line_hi).

    Returns (line_levels, visual_order) where `line_levels` has length `line_hi - line_lo`
    (None at X9-removed slots) and `visual_order` holds paragraph-relative indices of non-X9
    characters in visual left-to-right order. Does not mutate `resolved_levels`.
    """
    if line_hi is None:
        line_hi = len(orig_types)
    line_len = line_hi - line_lo
    line_levels: list[int | None] = list(resolved_levels[line_lo:line_hi])

    # L1 clauses 1..3: reset S, B, and preceding WS/isolate runs (bridging X9-removed chars).
    for rel in range(line_len):
        t = orig_types[line_lo + rel]
        if t in ("S", "B"):
            line_levels[rel] = para_level
            j = rel - 1
            while j >= 0:
                tj = orig_types[line_lo + j]
                if tj in L1_RESET_TYPES:
                    line_levels[j] = para_level
                elif tj not in X9_REMOVED:
                    break
                j -= 1

    # L1 clause 4: trailing WS/isolate run at the end of the wrapped line (bridging X9-removed).
    j = line_len - 1
    while j >= 0:
        tj = orig_types[line_lo + j]
        if tj in L1_RESET_TYPES:
            line_levels[j] = para_level
        elif tj not in X9_REMOVED:
            break
        j -= 1

    # L2: reverse maximal contiguous spans of level >= lvl from max_lvl down to min_odd.
    order = [line_lo + rel for rel in range(line_len) if orig_types[line_lo + rel] not in X9_REMOVED]
    if order:
        lvls = [line_levels[idx - line_lo] for idx in order]
        max_lvl = max(lvls)  # type: ignore[type-var]
        odd = [lvl for lvl in lvls if lvl is not None and (lvl & 1)]
        if odd:
            min_odd = min(odd)
            olen = len(order)
            for target in range(max_lvl, min_odd - 1, -1):
                i = 0
                while i < olen:
                    if line_levels[order[i] - line_lo] >= target:  # type: ignore[operator]
                        end = i + 1
                        while end < olen and line_levels[order[end] - line_lo] >= target:  # type: ignore[operator]
                            end += 1
                        order[i:end] = reversed(order[i:end])
                        i = end
                    else:
                        i += 1
    return line_levels, order


def analyze_classes(
    orig_types: list[str],
    para_dir: str | int = "AutoLtr",
    bracket_types: list[str] | None = None,
    canonical_opens: list[int] | None = None,
) -> ParagraphResult:
    """Run UAX #9 P2..L2 on a single paragraph given as BidiClass names.

    `para_dir`: 'AutoLtr' (or 2), 'AutoRtl', 'FixedLtr' (or 0), 'FixedRtl' (or 1).
    """
    if para_dir in ("FixedLtr", 0):
        para_level = 0
    elif para_dir in ("FixedRtl", 1):
        para_level = 1
    elif para_dir in ("AutoLtr", 2):
        para_level = determine_paragraph_level_p2_p3(orig_types, default_level=0)
    elif para_dir == "AutoRtl":
        para_level = determine_paragraph_level_p2_p3(orig_types, default_level=1)
    else:
        raise ValueError(f"unknown para_dir: {para_dir!r}")

    types, levels = resolve_explicit_x1_x8(orig_types, para_level)
    sequences = build_isolating_run_sequences_x10(orig_types, levels, para_level)
    for seq, irs_level, sos, eos in sequences:
        resolve_weak_w1_w7(types, seq, sos)
        resolve_neutrals_n0_n2(types, orig_types, seq, irs_level, sos, eos, bracket_types, canonical_opens)
        resolve_implicit_i1_i2(types, levels, seq)

    resolved: list[int | None] = [
        None if orig_types[i] in X9_REMOVED else levels[i]
        for i in range(len(orig_types))
    ]
    line_levels, visual_order = reorder_line_l1_l2(orig_types, resolved, para_level)
    return ParagraphResult(
        para_level=para_level,
        orig_types=tuple(orig_types),
        resolved_levels=tuple(resolved),
        line_levels=tuple(line_levels),
        visual_order=tuple(visual_order),
    )


def analyze_codepoints(
    codepoints: list[int],
    para_dir: str | int = "AutoLtr",
    ucd: UcdBidiData | None = None,
) -> ParagraphResult:
    """Run UAX #9 P2..L2 on a single paragraph of Unicode code points."""
    data = ucd or get_ucd_data()
    orig_types = [data.bidi_class[cp] for cp in codepoints]
    bpt = [data.brackets[cp][1] if cp in data.brackets else "" for cp in codepoints]
    canon = [data.canonical_bracket_open.get(cp, 0) for cp in codepoints]
    return analyze_classes(orig_types, para_dir=para_dir, bracket_types=bpt, canonical_opens=canon)


def analyze_utf8(
    utf8: bytes,
    para_dir: str = "AutoLtr",
    ucd: UcdBidiData | None = None,
) -> ParagraphResult:
    """Decode UTF-8 in WHATWG replacement mode and run UAX #9 P2..L2 (single paragraph)."""
    cps = [ord(ch) for ch in utf8.decode("utf-8", "replace")]
    return analyze_codepoints(cps, para_dir=para_dir, ucd=ucd)


def mirror_cp_l4(cp: int, ucd: UcdBidiData | None = None) -> int:
    """UAX #9 L4: return the Bidi_Mirroring_Glyph code point, or cp itself when none exists."""
    data = ucd or get_ucd_data()
    return data.mirror_map.get(cp, cp)


def verify_bidi_test(ucd_dir: Path) -> int:
    """Verify all 770,241 cases of Unicode 18.0.0 BidiTest.txt."""
    path = ucd_dir / "BidiTest.txt"
    expected_levels: list[int | None] = []
    expected_order: list[int] = []
    checked = 0

    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("@Levels:"):
            toks = line[len("@Levels:") :].strip().split()
            expected_levels = [None if tok == "x" else int(tok) for tok in toks]
            continue
        if line.startswith("@Reorder:"):
            toks = line[len("@Reorder:") :].strip().split()
            expected_order = [int(tok) for tok in toks]
            continue
        seq_s, bitset_s = (part.strip() for part in line.split(";", 1))
        orig_types = seq_s.split()
        bitset = int(bitset_s, 16)
        for bit, mode in ((1, "AutoLtr"), (2, "FixedLtr"), (4, "FixedRtl")):
            if not (bitset & bit):
                continue
            res = analyze_classes(orig_types, para_dir=mode)
            if list(res.line_levels) != expected_levels or list(res.visual_order) != expected_order:
                raise AssertionError(
                    f"BidiTest.txt:{lineno} mode={mode} input={orig_types}\n"
                    f"  got  levels={list(res.line_levels)} order={list(res.visual_order)}\n"
                    f"  want levels={expected_levels} order={expected_order}"
                )
            checked += 1

    if checked != 770241:
        raise AssertionError(f"BidiTest.txt checked {checked} cases, expected 770241")
    return checked


def verify_bidi_character_test(ucd_dir: Path, ucd: UcdBidiData) -> int:
    """Verify all 91,707 cases of Unicode 18.0.0 BidiCharacterTest.txt."""
    path = ucd_dir / "BidiCharacterTest.txt"
    checked = 0

    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        f0, f1, f2, f3, f4 = (part.strip() for part in line.split(";"))
        cps = [int(x, 16) for x in f0.split()]
        para_dir = int(f1)
        want_para_lvl = int(f2)
        want_levels = [None if tok == "x" else int(tok) for tok in f3.split()]
        want_order = [int(tok) for tok in f4.split()] if f4 else []

        res = analyze_codepoints(cps, para_dir=para_dir, ucd=ucd)
        if (
            res.para_level != want_para_lvl
            or list(res.line_levels) != want_levels
            or list(res.visual_order) != want_order
        ):
            raise AssertionError(
                f"BidiCharacterTest.txt:{lineno} dir={para_dir} cps={[hex(c) for c in cps]}\n"
                f"  got  para={res.para_level} levels={list(res.line_levels)} order={list(res.visual_order)}\n"
                f"  want para={want_para_lvl} levels={want_levels} order={want_order}"
            )
        checked += 1

    if checked != 91707:
        raise AssertionError(f"BidiCharacterTest.txt checked {checked} cases, expected 91707")
    return checked


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ucd-dir", type=Path, help="Directory with Unicode 18.0.0 UCD files")
    args = parser.parse_args()

    ucd_dir = locate_ucd_dir(ROOT, args.ucd_dir)
    ucd = get_ucd_data(ucd_dir)
    n_char = verify_bidi_character_test(ucd_dir, ucd)
    n_bidi = verify_bidi_test(ucd_dir)
    print(
        f"uax9_reference PASS: {n_bidi:,}/770,241 BidiTest.txt + {n_char:,}/91,707 BidiCharacterTest.txt "
        f"= {n_bidi + n_char:,}/861,948 Unicode 18.0.0 conformance cases passed"
    )


if __name__ == "__main__":
    main()
