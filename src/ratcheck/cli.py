"""Command line entry point for rat-check."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import webbrowser
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .heuristics import Finding
from .heuristics import run_all as run_pe_checks
from .jar import Jar, JarParseError, looks_like_jar, open_jar
from .jar_checks import run_jar_checks
from .opinions import Opinion, ask_virustotal, links
from .pe import PeParseError
from .pe import parse as parse_pe

FILE_TYPES = (".jar", ".exe", ".dll")

VERDICTS = {
    "known": "RAT. This is known malware, delete it.",
    "high": "LOOKS LIKE A RAT. Don't run it.",
    "medium": "NOT SURE. Something here needs a closer look.",
    "": "NOTHING FOUND. That does not prove it is safe.",
}


@dataclass
class Report:
    path: str
    sha256: str
    about: str
    findings: list[Finding]
    opinions: list[Opinion] = field(default_factory=list)

    @property
    def level(self) -> str:
        if any(f.check == "known_malware" for f in self.findings):
            return "known"
        seen = {f.severity for f in self.findings} | {o.severity for o in self.opinions}
        return next((level for level in ("high", "medium") if level in seen), "")


def clean(text: str) -> str:
    """Names come from the file being checked, so strip anything that could move the
    cursor or recolour the terminal and fake a result."""
    return "".join(c if c.isprintable() else "?" for c in text)


def _about_jar(jar: Jar) -> str:
    info = jar.info
    title = " ".join(part for part in (info.name or info.mod_id, info.version) if part)
    kind = f"{info.loader} mod" if info.loader else "Java archive"
    inside = sum(len(part.classes) for part in jar.walk())
    return f"{kind}{f' {title!r}' if title else ''}, {inside} classes"


def check_bytes(data: bytes, path: str) -> Report:
    """Check one file. Raises JarParseError or PeParseError if it cannot be read."""
    sha256 = hashlib.sha256(data).hexdigest()
    if looks_like_jar(data):
        jar = open_jar(data, path)
        return Report(path, sha256, _about_jar(jar), run_jar_checks(jar, data))
    if data[:2] == b"MZ":
        return Report(path, sha256, "Windows program", run_pe_checks(parse_pe(data), data))
    raise JarParseError("not a mod (.jar) or a Windows program (.exe, .dll)")


def find_files(paths: Iterable[Path]) -> list[Path]:
    """Files as given, and every checkable file inside folders."""
    found: list[Path] = []
    for path in paths:
        if path.is_dir():
            inside = (p for p in path.rglob("*") if p.suffix.lower() in FILE_TYPES and p.is_file())
            found.extend(sorted(inside))
        else:
            found.append(path)
    return found


def render(report: Report, show_links: bool = True) -> str:
    lines = [clean(report.path), f"  {VERDICTS[report.level]}", f"  {clean(report.about)}"]
    if report.findings:
        lines.append("")
        lines.extend(f"  [{f.severity:<6}] {clean(f.message)}" for f in report.findings)
    if report.opinions or show_links:
        lines.append("")
    lines.extend(f"  {o.source} {o.answer}" for o in report.opinions)
    if show_links:
        lines.append("  Other opinions on this exact file:")
        lines.extend(f"    {url}" for url in links(report.sha256).values())
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rat-check",
        description="Check a Minecraft mod or a Windows program for signs of a RAT or stealer. "
        "Nothing is run and nothing is uploaded.",
    )
    parser.add_argument("paths", nargs="+", type=Path, help="files, or folders such as mods")
    parser.add_argument("--open", action="store_true", help="open the other scanners' pages")
    parser.add_argument("--offline", action="store_true", help="do not ask VirusTotal")
    parser.add_argument("--json", action="store_true", dest="as_json", help="print JSON")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")

    files = find_files(args.paths)
    single = len(files) == 1
    key = "" if args.offline else os.environ.get("VT_API_KEY", "")
    results: list[dict] = []
    counts = dict.fromkeys(VERDICTS, 0)
    failed = 0

    for path in files:
        try:
            report = check_bytes(path.read_bytes(), str(path))
        except (JarParseError, PeParseError, OSError) as error:
            failed += 1
            if args.as_json:
                results.append({"path": str(path), "error": str(error)})
            else:
                print(f"{clean(str(path))}: could not check: {clean(str(error))}", file=sys.stderr)
            continue

        # The free key allows few lookups, so in a folder spend them on odd files only.
        if key and (single or report.level):
            report.opinions.append(ask_virustotal(report.sha256, key))
        counts[report.level] += 1
        if args.open and single:
            for url in links(report.sha256).values():
                webbrowser.open(url)

        if args.as_json:
            results.append(
                {
                    "path": report.path,
                    "sha256": report.sha256,
                    "about": report.about,
                    "level": report.level or "nothing_found",
                    "findings": [asdict(f) for f in report.findings],
                    "opinions": [asdict(o) for o in report.opinions],
                    "links": links(report.sha256),
                }
            )
        elif single or report.level:
            print(render(report) + "\n")

    if args.as_json:
        print(json.dumps(results, indent=2))
    elif not single:
        bad = counts["known"] + counts["high"]
        print(
            f"{len(files)} files checked: {bad} look bad, {counts['medium']} not sure, "
            f"{counts['']} nothing found, {failed} could not be checked"
        )

    if failed:
        return 2
    return 1 if counts["known"] + counts["high"] + counts["medium"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
