"""How often does rat-check flag mods that are fine?

Downloads the most popular Fabric and Forge mods from Modrinth into memory, checks
them and prints a table. Runs on GitHub through the "False alarms" workflow.
"""

import json
import sys
import time
import urllib.parse
import urllib.request

from ratcheck.cli import check_bytes
from ratcheck.jar import JarParseError

API = "https://api.modrinth.com/v2"
AGENT = {"User-Agent": "mod-false-alarm-test/1.0"}


def get(url: str) -> bytes:
    with urllib.request.urlopen(urllib.request.Request(url, headers=AGENT), timeout=60) as reply:
        return reply.read()


def popular(loader: str, count: int) -> list[dict]:
    facets = json.dumps([["project_type:mod"], [f"categories:{loader}"]])
    query = urllib.parse.urlencode({"facets": facets, "index": "downloads", "limit": count})
    return json.loads(get(f"{API}/search?{query}"))["hits"]


def main(count: int) -> None:
    levels: dict[str, int] = {"known": 0, "high": 0, "medium": 0, "": 0}
    rows, seen, broken = [], set(), 0
    for loader in ("fabric", "forge"):
        for hit in popular(loader, count):
            query = urllib.parse.urlencode({"loaders": json.dumps([loader])})
            versions = json.loads(get(f"{API}/project/{hit['project_id']}/version?{query}"))
            files = versions[0]["files"] if versions else []
            file = next((f for f in files if f["primary"]), files[0] if files else None)
            if not file or file["url"] in seen:
                continue
            seen.add(file["url"])
            try:
                report = check_bytes(get(file["url"]), file["filename"])
            except JarParseError as error:
                broken += 1
                rows.append((hit["title"], "could not check", str(error)))
                continue
            levels[report.level] += 1
            rows.extend(
                (hit["title"], f.severity, f.message)
                for f in report.findings
                if f.severity != "low"
            )
            time.sleep(0.3)

    total = sum(levels.values())
    print(f"{total} popular mods checked\n")
    print("| Answer | Mods |\n|---|---|")
    print(f"| Looks like a rat (wrong) | {levels['known'] + levels['high']} |")
    print(f"| Not sure | {levels['medium']} |")
    print(f"| Nothing found (right) | {levels['']} |")
    print(f"| Could not be read | {broken} |\n")
    print("| Mod | Level | Why |\n|---|---|---|")
    for row in rows:
        print("| " + " | ".join(cell.replace("|", "/")[:200] for cell in row) + " |")


if __name__ == "__main__":
    main(int(sys.argv[1]) if len(sys.argv) > 1 else 100)
