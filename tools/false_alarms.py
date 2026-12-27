"""How often does rat-check flag mods that are fine?

Downloads the most popular Fabric and Forge mods from Modrinth into memory, checks
them and prints a table. Runs on GitHub through the "False alarms" workflow.
"""

import json
import sys
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from ratcheck.cli import check_bytes, clean
from ratcheck.jar import JarParseError

API = "https://api.modrinth.com/v2"
AGENT = {"User-Agent": "mod-false-alarm-test/1.0"}


def get(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=AGENT), timeout=60) as reply:
        return reply.read()


def popular(loader: str, count: int, skip: int) -> list[dict]:
    facets = json.dumps([["project_type:mod"], [f"categories:{loader}"]])
    query = {"facets": facets, "index": "downloads", "limit": count, "offset": skip}
    return json.loads(get(f"{API}/search?{urllib.parse.urlencode(query)}"))["hits"]


def newest_file(project: str, loader: str) -> dict | None:
    query = urllib.parse.urlencode({"loaders": json.dumps([loader])})
    versions = json.loads(get(f"{API}/project/{project}/version?{query}"))
    files = versions[0]["files"] if versions else []
    return next((f for f in files if f["primary"]), files[0] if files else None)


def check(job: tuple[str, str, str]) -> tuple[str, str, str, list]:
    title, project, loader = job
    file = newest_file(project, loader)
    if not file:
        return title, "", "none", []
    try:
        report = check_bytes(get(file["url"]), file["filename"])
    except JarParseError as error:
        return title, file["url"], "broken", [("could not check", str(error))]
    notes = [(f.severity, f.message) for f in report.findings if f.severity != "low"]
    return title, file["url"], report.level, notes


def main(count: int, skip: int) -> None:
    jobs = [
        (hit["title"], hit["project_id"], loader)
        for loader in ("fabric", "forge")
        for hit in popular(loader, count, skip)
    ]
    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(check, jobs))
    # The same file can serve both loaders. Count it once.
    unique = {url: (title, level, notes) for title, url, level, notes in results if url}
    levels = [level for _, level, _ in unique.values()]

    print(f"{len(unique)} popular mods checked, starting at number {skip + 1}\n")
    print("| Answer | Mods |\n|---|---|")
    print(f"| Looks like a rat (wrong) | {levels.count('high') + levels.count('known')} |")
    print(f"| Not sure | {levels.count('medium')} |")
    print(f"| Nothing found (right) | {levels.count('')} |")
    print(f"| Could not be read | {levels.count('broken')} |\n")
    print("| Mod | Level | Why |\n|---|---|---|")
    for title, _, notes in unique.values():
        for note in notes:
            print(
                "| " + " | ".join(clean(c).replace("|", "/")[:200] for c in (title, *note)) + " |"
            )


if __name__ == "__main__":
    main(int(sys.argv[1]), int(sys.argv[2]))
