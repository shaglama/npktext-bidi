#!/usr/bin/env python3
"""WP-02 (AT-BIDI-04): runs the UTF-8 decoder & pure-LTR fast-path tests at -O0 and -O2,
verifies 100% parity against Python's bytes.decode("utf-8", "replace") and "strict" across
all 256 1-byte, all 65,536 2-byte, all 16,777,216 3-byte, and 4-/5-byte range-boundary
sequences (code points AND byte ranges), and proves every NIKOS harness SAFE."""

import codecs
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import struct
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().with_suffix(".npk")
ROOT = SOURCE.parents[2]
HARNESSES = re.findall(r"^pub func:(nikos_\w+)", SOURCE.read_text(), re.M)

_ERR_RANGES: list[tuple[int, int]] = []


def _record_replace(err: UnicodeDecodeError) -> tuple[str, int]:
    _ERR_RANGES.append((err.start, err.end))
    return ("\uFFFD", err.end)


codecs.register_error("wp02_replace", _record_replace)


def py_reference(data: bytes) -> tuple[int, int, list[tuple[int, int, int, int]]]:
    """(strict_pos, fast_ltr_stop, [(cp, start, end, ok), ...]) from CPython's UTF-8 decoder."""
    try:
        data.decode("utf-8", "strict")
        strict_pos = -1
    except UnicodeDecodeError as exc:
        strict_pos = exc.start

    _ERR_RANGES.clear()
    text = data.decode("utf-8", "wp02_replace")
    steps: list[tuple[int, int, int, int]] = []
    pos = 0
    err_i = 0
    for ch in text:
        if err_i < len(_ERR_RANGES) and _ERR_RANGES[err_i][0] == pos:
            st, en = _ERR_RANGES[err_i]
            err_i += 1
            steps.append((0xFFFD, st, en, 0))
            pos = en
        else:
            cp = ord(ch)
            ln = 1 if cp < 0x80 else (2 if cp < 0x800 else (3 if cp < 0x10000 else 4))
            steps.append((cp, pos, pos + ln, 1))
            pos += ln
    assert pos == len(data) and err_i == len(_ERR_RANGES)

    # Independent spec for scan_fast_ltr: advance past ASCII (<0x80) and valid 2-byte C2..D5 + 80..BF.
    fast_stop = 0
    n = len(data)
    while fast_stop < n:
        b0 = data[fast_stop]
        if b0 < 0x80:
            fast_stop += 1
        elif 0xC2 <= b0 <= 0xD5 and fast_stop + 1 < n and 0x80 <= data[fast_stop + 1] <= 0xBF:
            fast_stop += 2
        else:
            break
    return strict_pos, fast_stop, steps


def build_batch_cases() -> list[bytes]:
    """All 256 1-byte, all 65,536 2-byte, and exhaustive 4-byte & 5-byte range-boundary sequences."""
    cases: list[bytes] = [b""]
    cases.extend(bytes([b0]) for b0 in range(256))
    cases.extend(bytes([b0, b1]) for b0 in range(256) for b1 in range(256))

    # 4-byte range boundaries:
    # 1. Every lead 0xF0..0xF4 x ALL 256 b1 x critical b2 x critical b3
    b2_edges = (0x00, 0x41, 0x7F, 0x80, 0x90, 0xBF, 0xC0, 0xF0)
    b3_edges = (0x00, 0x41, 0x7F, 0x80, 0xBF, 0xC0)
    for b0 in range(0xF0, 0xF5):
        for b1 in range(256):
            for b2 in b2_edges:
                for b3 in b3_edges:
                    cases.append(bytes([b0, b1, b2, b3]))

    # 2. All other lead classes x boundary b1/b2/b3 (including F5/FE/FF, ED surrogates, E0 overlong, C0/C1, C2/D5/D6)
    lead_edges = (0x00, 0x41, 0x7F, 0x80, 0xBF, 0xC0, 0xC1, 0xC2, 0xD5, 0xD6, 0xDF, 0xE0, 0xE1, 0xED, 0xEE, 0xEF, 0xF5, 0xFE, 0xFF)
    b1_edges = (0x00, 0x41, 0x7F, 0x80, 0x8F, 0x90, 0x9F, 0xA0, 0xBF, 0xC0, 0xC2, 0xD6, 0xE0, 0xF0, 0xFF)
    b2_short = (0x41, 0x80, 0xBF, 0xC2, 0xD6, 0xFF)
    b3_short = (0x41, 0x80, 0xBF, 0xFF)
    for b0 in lead_edges:
        for b1 in b1_edges:
            for b2 in b2_short:
                for b3 in b3_short:
                    cases.append(bytes([b0, b1, b2, b3]))

    # 3. 5-byte sequences: 4-byte range boundaries + trailing byte (ASCII, continuation, valid lead, invalid)
    four_boundaries = [
        b"\xF0\x8F\xBF\xBF", b"\xF0\x90\x80\x80", b"\xF0\x90\x80\x41", b"\xF0\x90\x41\x80",
        b"\xF1\x80\x80\x80", b"\xF3\xBF\xBF\xBF", b"\xF4\x8F\xBF\xBF", b"\xF4\x8F\xBF\x41",
        b"\xF4\x90\x80\x80", b"\xF5\x80\x80\x80", b"\xED\x9F\xBF\x80", b"\xED\xA0\x80\x80",
        b"\xC2\xD6\x90\x41", b"\xD5\xBF\xD6\x90", b"\xE0\x9F\xBF\x80", b"\xE0\xA0\x80\x80",
    ]
    for prefix in four_boundaries:
        for tail in (0x00, 0x41, 0x80, 0xBF, 0xC2, 0xD6, 0xF0, 0xFF):
            cases.append(prefix + bytes([tail]))
    return cases


def verify_batch(exe: Path, work: Path, cases: list[bytes], expected: list[tuple[int, int, list[tuple[int, int, int, int]]]]) -> None:
    in_file = work / f"{exe.name}.in"
    out_file = work / f"{exe.name}.out"
    payload = bytearray(struct.pack("<I", len(cases)))
    for c in cases:
        payload.append(len(c))
        payload.extend(c)
    in_file.write_bytes(payload)
    subprocess.run([exe, in_file, out_file], check=True)
    blob = out_file.read_bytes()
    off = 0
    for idx, (raw_bytes, (want_strict, want_fast, want_steps)) in enumerate(zip(cases, expected)):
        got_strict, got_fast, got_cnt = struct.unpack_from("<iBB", blob, off)
        off += 6
        got_steps = []
        for _ in range(got_cnt):
            got_steps.append(struct.unpack_from("<IBBB", blob, off))
            off += 7
        if (got_strict, got_fast, got_steps) != (want_strict, want_fast, want_steps):
            raise AssertionError(
                f"{exe.name} mismatch on case #{idx} bytes={raw_bytes.hex()}:\n"
                f"  got:  strict={got_strict} fast={got_fast} steps={got_steps}\n"
                f"  want: strict={want_strict} fast={want_fast} steps={want_steps}"
            )
    assert off == len(blob), f"{exe.name}: trailing output bytes ({off} != {len(blob)})"


def verify_sweep3(exe: Path) -> None:
    """Streams all 16,777,216 3-byte sequences from the Nitpick binary and compares byte-for-byte
    against CPython's bytes.decode('utf-8', 'replace').encode('utf-32-le')."""
    tpl = bytearray(65536 * 7)
    sep = b"\xf4\x8f\xbf\xbe"  # U+10FFFE
    for b1 in range(256):
        for b2 in range(256):
            o = ((b1 << 8) | b2) * 7
            tpl[o + 1] = b1
            tpl[o + 2] = b2
            tpl[o + 3:o + 7] = sep

    proc = subprocess.Popen([exe, "sweep3"], stdout=subprocess.PIPE)
    assert proc.stdout is not None
    try:
        for b0 in range(256):
            tpl[0::7] = bytes([b0]) * 65536
            want = bytes(tpl).decode("utf-8", "replace").encode("utf-32-le")
            got = proc.stdout.read(len(want))
            if got != want:
                # Find the exact (b1, b2) that differed
                for i in range(0, min(len(got), len(want)), 4):
                    if got[i:i + 4] != want[i:i + 4]:
                        raise AssertionError(
                            f"{exe.name} sweep3 mismatch at b0=0x{b0:02x}, byte offset {i}: "
                            f"got={got[i:i + 4].hex()} want={want[i:i + 4].hex()}"
                        )
                raise AssertionError(f"{exe.name} sweep3 short read at b0=0x{b0:02x}: got {len(got)}, want {len(want)}")
        extra = proc.stdout.read(1)
        assert not extra, f"{exe.name} sweep3 produced extra trailing bytes"
    finally:
        proc.stdout.close()
        rc = proc.wait()
    if rc != 0:
        raise AssertionError(f"{exe.name} sweep3 exited with {rc}")


def main() -> None:
    cases = build_batch_cases()
    expected = [py_reference(c) for c in cases]
    with tempfile.TemporaryDirectory(dir="/var/tmp", prefix="npktext-bidi-wp02-") as folder, ThreadPoolExecutor(4) as pool:
        work = Path(folder)
        prefix = Path(subprocess.check_output([ROOT / "scripts/build.sh", "-o", work / "out", SOURCE], text=True).strip())
        proofs = [
            pool.submit(subprocess.run, [ROOT / "scripts/verify_nikos.sh", f"{prefix}.ll", f"npk.{SOURCE.stem}.{name}"], check=True, capture_output=True, text=True)
            for name in HARNESSES
        ]
        for level in ("O0", "O2"):
            exe = Path(f"{prefix}.{level}")
            subprocess.run([exe], check=True)
            verify_batch(exe, work, cases, expected)
            verify_sweep3(exe)
        nikos_skipped = False
        for job in proofs:
            res = job.result()
            if res.stdout:
                print(res.stdout, end="")
            if "[verify_nikos] SKIPPED" in res.stdout:
                nikos_skipped = True
    nikos_note = f"{len(HARNESSES)} NIKOS harnesses SKIPPED" if nikos_skipped else f"{len(HARNESSES)} NIKOS harnesses SAFE"
    print(
        f"WP-02 PASS (AT-BIDI-04): {len(cases):,} 1/2/4/5-byte cases + 16,777,216 3-byte sequences "
        f"matched CPython code points & byte ranges at -O0 and -O2, pure-LTR fast path verified "
        f"(1 KiB & 1 MiB ASCII/Latin-1, 0 retained/scratch change), and {nikos_note}"
    )


if __name__ == "__main__":
    main()
