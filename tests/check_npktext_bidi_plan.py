#!/usr/bin/env python3
"""AT-BIDI-02. Checks the work packages of the blueprint (section 5.2): each path has one owner, or the two in the
stated order that share it, no track writes in the folders of another one (section 5.1), and each port has the
owner that section 3.2 names. And BidiClass in src/ has the values that DerivedBidiClass.txt uses, each once."""

import argparse
import collections
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BLUEPRINT = ROOT / "research/NPKTEXT-BIDI-MASTER-BLUEPRINT.md"
WPS, PORTS, SHARED, CLASSES = 18, 9, 3, 23


def rows(text: str, prefix: str, numbers: range) -> dict[str, list[str]]:
    """The table rows with these keys. Only the leading columns, since later ones can contain pipes."""
    found = {}
    for line in text.splitlines():
        if re.match(rf"\| `{prefix}\d+` \|", line):
            key, *cells = (cell.strip() for cell in line.split("|", 6)[1:6])
            key = key.strip("`")
            if key in found:
                raise ValueError(f"{key} has two rows")
            found[key] = cells
    expected = {f"{prefix}{number:02}" for number in numbers}
    if found.keys() != expected:
        raise ValueError(f"missing or unexpected rows: {', '.join(sorted(found.keys() ^ expected))}")
    return found


def check_owners(text: str, packages: dict[str, list[str]]) -> int:
    folders = {track: re.findall(r"`([^`]+)/\*`", names)
               for track, names in re.findall(r"^\s*- \*\*Track ([A-Z]) \(([^)]+)\)\*\*", text, re.M)}
    shared = {path: [first, second] for path, first, second in re.findall(r"`([^`]+)` \(`(WP-\d\d)`, then `(WP-\d\d)`\)", text)}
    if len(shared) != SHARED:
        raise ValueError(f"section 5.2 names {len(shared)} shared files, not {SHARED}")

    owners, tracks, stages, parts = collections.defaultdict(list), {}, {}, {}
    for wp, (stage, _, paths, _) in packages.items():
        where = re.fullmatch(r"`Stage (?:([03])|([12]) / Track ([A-Z]))`", stage)
        if not where or (where[3] and where[3] not in folders):
            raise ValueError(f"{wp} has an invalid stage or track: {stage}")
        stages[wp], tracks[wp] = int(where[1] or where[2]), where[3]
        entry = r"`([^`]+)`(?: \(Part (\d): [^)]+\))?"
        if not re.fullmatch(rf"{entry}(?:, {entry})*", paths):
            raise ValueError(f"{wp} has malformed owned paths: {paths}")
        for name, part in re.findall(entry, paths):
            path = PurePosixPath(name)
            if path.is_absolute() or ".." in path.parts:
                raise ValueError(f"{wp} has an invalid owned path: {name}")
            owners[name].append(wp)
            parts[name, wp] = part
            for track, own in folders.items():
                if track != tracks[wp] and any(path.is_relative_to(folder) for folder in own):
                    raise ValueError(f"{wp} writes {name}, in a folder of track {track}")

    for name, wps in owners.items():
        if name not in shared:
            if len(wps) > 1 or parts[name, wps[0]]:
                raise ValueError(f"{name} belongs to {' and '.join(wps)}, but section 5.2 does not name it as a shared file")
        elif wps != shared[name] or [parts[name, wp] for wp in wps] != ["1", "2"]:
            raise ValueError(f"{name} belongs to {', then '.join(wps)}, not to {', then '.join(shared[name])} as parts 1 and 2")
        elif tracks[wps[0]] != tracks[wps[1]] or stages[wps[0]] > stages[wps[1]]:
            raise ValueError(f"{name}: {wps[1]} cannot follow {wps[0]}")
        for other in owners:
            if name != other and PurePosixPath(name).is_relative_to(other):
                raise ValueError(f"{name} ({wps[0]}) lies inside {other} ({owners[other][0]})")
    if shared.keys() - owners.keys():
        raise ValueError(f"shared files without an owner: {', '.join(shared.keys() - owners.keys())}")
    return len(owners)


def check_ports(text: str, packages: dict[str, list[str]]) -> None:
    owner = {port: cells[1].strip("`") for port, cells in rows(text, "PORT-BIDI-", range(1, PORTS + 1)).items()}
    provider = {}
    for wp, (_, _, _, ports) in packages.items():
        flow = re.fullmatch(r"`.+ -> (NONE|PORT-BIDI-\d\d)`", ports)
        if not flow:
            raise ValueError(f"{wp} has a malformed Consumes -> Provides column: {ports}")
        if flow[1] in provider:
            raise ValueError(f"{flow[1]} is provided by {provider[flow[1]]} and {wp}")
        if flow[1] != "NONE":
            provider[flow[1]] = wp
    for port in sorted(owner.keys() | provider.keys()):
        if owner.get(port) != provider.get(port):
            raise ValueError(f"{port} belongs to {owner.get(port)}, but {provider.get(port)} provides it")


def check_classes(source: Path) -> None:
    ucd = subprocess.run([ROOT / "scripts/fetch_ucd_18_tests.sh", "--check"], stdout=subprocess.PIPE, text=True)
    if ucd.returncode:
        raise ValueError("the Unicode 18.0.0 files are not there")
    data = Path(ucd.stdout.strip(), "extracted/DerivedBidiClass.txt").read_text(encoding="utf-8")
    values = sorted(set(re.findall(r"^[0-9A-F.]+ *; *(\w+)", data, re.M)))
    enums = [(path, body) for path in sorted(source.rglob("*.npk"))
             for body in re.findall(r"^(?:pub )?enum:BidiClass = \{(.*?)\};", path.read_text(encoding="utf-8"), re.M | re.S)]
    if len(enums) != 1:
        raise ValueError(f"BidiClass is defined {len(enums)} times in src/: {', '.join(str(path) for path, _ in enums)}")
    names = sorted(re.findall(r"(\w+);", re.sub(r"//.*", "", enums[0][1])))
    if names != values or len(values) != CLASSES:
        raise ValueError(f"BidiClass has {len(names)} values and DerivedBidiClass.txt {len(values)}; "
                         f"they differ in {sorted(set(names) ^ set(values))}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("blueprint", type=Path, nargs="?", default=BLUEPRINT)
    parser.add_argument("--source", type=Path, default=ROOT / "src")
    args = parser.parse_args()
    try:
        text = args.blueprint.read_text(encoding="utf-8")
        packages = rows(text, "WP-", range(WPS))
        paths = check_owners(text, packages)
        check_ports(text, packages)
        check_classes(args.source)
    except (OSError, ValueError) as error:
        sys.exit(f"AT-BIDI-02 FAIL: {error}")
    print(f"AT-BIDI-02 PASS: {WPS} work packages own {paths} paths, {SHARED} of them shared in order, no track writes in another's "
          f"folders, {PORTS} ports with matching owners, and BidiClass has the {CLASSES} values of Unicode 18.0.0")


if __name__ == "__main__":
    main()
