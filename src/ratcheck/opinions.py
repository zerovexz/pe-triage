"""Second opinions from other scanners, by fingerprint only.

The file itself never leaves the computer. VirusTotal is asked through its API if
you give a free key. isthisarat.com is only linked, because its terms do not allow
reading its results with a script outside its own API.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass

VT_API = "https://www.virustotal.com/api/v3/files/"
# One or two engines out of sixty is usually a false alarm. This many is not.
VT_SURE = 5


@dataclass(frozen=True)
class Opinion:
    source: str
    answer: str
    severity: str = ""  # "high", "medium" or empty when it says nothing against the file


def links(sha256: str) -> dict[str, str]:
    return {
        "VirusTotal": f"https://www.virustotal.com/gui/file/{sha256}",
        "isthisarat": f"https://isthisarat.com/score/{sha256}",
    }


def ask_virustotal(
    sha256: str, key: str, fetch: Callable[..., object] = urllib.request.urlopen
) -> Opinion:
    request = urllib.request.Request(VT_API + sha256, headers={"x-apikey": key})
    try:
        with fetch(request, timeout=15) as reply:
            stats = json.load(reply)["data"]["attributes"]["last_analysis_stats"]
        bad = int(stats.get("malicious", 0))
        voted = bad + sum(int(stats.get(k, 0)) for k in ("suspicious", "undetected", "harmless"))
    except urllib.error.HTTPError as error:
        reasons = {
            404: "has never seen this file",
            401: "did not accept the key",
            429: "is out of free lookups for now",
        }
        return Opinion("VirusTotal", reasons.get(error.code, f"answered with error {error.code}"))
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return Opinion("VirusTotal", "could not be reached")
    severity = "high" if bad >= VT_SURE else "medium" if bad else ""
    return Opinion("VirusTotal", f"{bad} of {voted} antivirus engines call it malware", severity)
