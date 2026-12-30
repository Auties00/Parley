#!/usr/bin/env python3
"""Writes the ABNF modules of the SDP grammar oracle from the RFC text files.

usage: extract-abnf.py <directory of rfcNNNN.txt files> [<errata.json>]

Reads tools/sdp/abnf-sources.tsv and tools/sdp/abnf-errata.tsv and writes
src/test/resources/com/github/auties00/parley/harness/sdp/abnf/<module>.abnf. Each range is copied verbatim except for
the page breaks of the RFC text format (the footer with the page number, the running header and the form feed), and
dedented by its smallest indentation, so a rule starts in the first column and its continuation lines stay indented as
RFC 5234 requires. The RFC files are those of https://www.rfc-editor.org/rfc/rfcNNNN.txt; their SHA-256 is written in
the header of each module, so a change of source is visible in the diff.

The verified errata of abnf-errata.tsv are written to errata.abnf, with the corrected text of each from the RFC
Editor's errata.json (https://www.rfc-editor.org/errata.json) when it is given, else from the table.
"""
import hashlib
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SOURCES = ROOT / "tools" / "sdp" / "abnf-sources.tsv"
ERRATA = ROOT / "tools" / "sdp" / "abnf-errata.tsv"
OUTPUT = ROOT / "src" / "test" / "resources" / "com" / "github" / "auties00" / "parley" / "harness" / "sdp" / "abnf"

FOOTER = re.compile(r"^\S.*\[Page \d+\]\s*$")
HEADER = re.compile(r"^RFC \d{4}\s.*\s\d{4}\s*$")


def rows(path):
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        yield line.split("\t")


def block(lines):
    # A page break is the blank lines before the footer, the footer, the form feed and running header, and the blank
    # lines after it; all of it goes, so a rule broken across two pages reads as one rule
    kept = []
    index = 0
    while index < len(lines):
        line = lines[index]
        if FOOTER.match(line):
            while kept and not kept[-1].strip():
                kept.pop()
            index += 1
            while index < len(lines) and (not lines[index].replace("\f", "").strip()
                                          or HEADER.match(lines[index].replace("\f", ""))):
                index += 1
            continue
        kept.append(line.replace("\f", ""))
        index += 1
    while kept and not kept[0].strip():
        kept.pop(0)
    while kept and not kept[-1].strip():
        kept.pop()
    collapsed = [line.rstrip() for line in kept]
    indent = min(len(line) - len(line.lstrip()) for line in collapsed if line.strip())
    return [line[indent:] if line.strip() else "" for line in collapsed]


def main():
    directory = pathlib.Path(sys.argv[1])
    errata_json = pathlib.Path(sys.argv[2]) if len(sys.argv) > 2 else None
    modules = {}
    for module, rfc, section, first, last, uses, *rest in rows(SOURCES):
        name = rest[0] if rest else ""
        path = directory / f"rfc{rfc}.txt"
        data = path.read_bytes()
        # splitlines() would also split at the form feeds, which are not line ends of the RFC text format
        text = data.decode("utf-8").replace("\r\n", "\n").split("\n")
        lines = block(text[int(first) - 1:int(last)])
        if name:
            # The RFC leaves the first production of the range unnamed
            lines[0] = f"{name} = {lines[0]}"
        entry = modules.setdefault(module, {"uses": uses, "sources": {}, "blocks": []})
        if entry["uses"] != uses:
            raise SystemExit(f"{module}: rows disagree on uses ({entry['uses']} and {uses})")
        entry["sources"][rfc] = hashlib.sha256(data).hexdigest()
        header = f"; RFC {rfc} section {section}, lines {first}-{last}"
        if name:
            header += f"; the RFC leaves the first production unnamed and this file names it {name}"
        entry["blocks"].append([header] + lines)
    OUTPUT.mkdir(parents=True, exist_ok=True)
    for module, entry in modules.items():
        out = [f";@module {module}"]
        if entry["uses"] != "-":
            for use in entry["uses"].split(","):
                out.append(f";@{'refines' if use.startswith('refines:') else 'uses'} {use.removeprefix('refines:')}")
        for rfc, digest in sorted(entry["sources"].items()):
            out.append(f";@source rfc{rfc}.txt sha256 {digest}")
        out.append("; Written by tools/sdp/extract-abnf.py from tools/sdp/abnf-sources.tsv; do not edit.")
        for lines in entry["blocks"]:
            out.append("")
            out.extend(lines)
        (OUTPUT / f"{module}.abnf").write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")
    corrections = json.loads(errata_json.read_text(encoding="utf-8")) if errata_json else []
    by_id = {str(item["errata_id"]): item for item in corrections}
    out = [";@module errata",
           "; Verified errata of the RFCs above that change their ABNF, from tools/sdp/abnf-errata.tsv. Each rule",
           "; replaces the rule of the same name in the module named by its ;@errata line.",
           "; Written by tools/sdp/extract-abnf.py; do not edit."]
    for module, errata_id, status, rule, text in rows(ERRATA):
        if errata_id in by_id and by_id[errata_id]["errata_status_code"] != status:
            raise SystemExit(f"erratum {errata_id} is {by_id[errata_id]['errata_status_code']}, not {status}")
        out.append("")
        out.append(f";@errata {module} {rule} {errata_id} {status}")
        out.extend(text.replace("\\n", "\n").split("\n"))
    (OUTPUT / "errata.abnf").write_text("\n".join(out) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
