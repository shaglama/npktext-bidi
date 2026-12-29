#!/usr/bin/env python3
"""WP-01: runs the contract and session tests at -O0 and -O2 and has NIKOS prove the harnesses."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

SOURCE = Path(__file__).resolve().with_suffix(".npk")
ROOT = SOURCE.parents[2]
HARNESSES = re.findall(r"^pub func:(nikos_\w+)", SOURCE.read_text(), re.M)
GENERATIONS = "LAST_GENERATION = 2147483647i64;"


def run(source: Path, out: Path, *arguments: str) -> str:
    prefix = subprocess.check_output([ROOT / "scripts/build.sh", "-o", out, source], text=True).strip()
    for level in ("O0", "O2"):
        subprocess.run([f"{prefix}.{level}", *arguments], check=True)
    return prefix


def retire(copy: Path) -> None:
    """A slot that has used up its generations is retired. That takes 2^31 paragraphs, so this copy has three."""
    shutil.copytree(ROOT / "src", copy / "src")
    test = copy / "tests/wp01_session" / SOURCE.name
    test.parent.mkdir(parents=True)
    shutil.copy(SOURCE, test)
    session = copy / "src/session/bidi_session.npk"
    text = session.read_text()
    assert text.count(GENERATIONS) == 1, f"{session.name} no longer has `{GENERATIONS}`"
    session.write_text(text.replace(GENERATIONS, "LAST_GENERATION = 3i64;"))
    run(test, copy / "out", "retire")


with tempfile.TemporaryDirectory() as folder, ThreadPoolExecutor(4) as pool:
    retired = pool.submit(retire, Path(folder, "copy"))
    prefix = run(SOURCE, Path(folder, "out"))
    proofs = [pool.submit(subprocess.run, [ROOT / "scripts/verify_nikos.sh", f"{prefix}.ll", f"npk.{SOURCE.stem}.{name}"], check=True, capture_output=True, text=True)
              for name in HARNESSES]
    retired.result()
    nikos_skipped = False
    for job in proofs:
        res = job.result()
        if res.stdout:
            print(res.stdout, end="")
        if "[verify_nikos] SKIPPED" in res.stdout:
            nikos_skipped = True
nikos_note = f"{len(HARNESSES)} NIKOS harnesses SKIPPED" if nikos_skipped else f"{len(HARNESSES)} NIKOS harnesses"
print(f"WP-01 PASS: contracts, session memory, handles and lines at -O0 and -O2, retired slots, and {nikos_note}")
