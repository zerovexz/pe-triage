import io
import json
import urllib.error

import pytest

from ratcheck.opinions import ask_virustotal, links


def reply(**stats):
    body = json.dumps({"data": {"attributes": {"last_analysis_stats": stats}}}).encode()
    return lambda request, timeout: io.BytesIO(body)


@pytest.mark.parametrize(("bad", "severity"), [(20, "high"), (5, "high"), (1, "medium"), (0, "")])
def test_votes_become_a_severity(bad, severity):
    opinion = ask_virustotal("ab", "k", reply(malicious=bad, undetected=44))
    assert opinion.severity == severity
    assert opinion.answer == f"{bad} of {bad + 44} antivirus engines call it malware"


def test_only_the_fingerprint_and_key_are_sent():
    seen = []

    def fetch(request, timeout):
        seen.append(request)
        return reply(malicious=0)(request, timeout)

    ask_virustotal("ab" * 32, "secret", fetch)
    assert seen[0].full_url.endswith("/files/" + "ab" * 32)
    assert seen[0].data is None
    assert "secret" not in seen[0].full_url


@pytest.mark.parametrize(
    ("code", "text"), [(404, "never seen"), (401, "key"), (429, "free lookups"), (500, "500")]
)
def test_errors_never_count_for_or_against(code, text):
    def fetch(request, timeout):
        raise urllib.error.HTTPError(request.full_url, code, "", None, None)

    opinion = ask_virustotal("ab", "k", fetch)
    assert text in opinion.answer
    assert opinion.severity == ""


def test_no_network_and_nonsense_replies_are_handled():
    def offline(request, timeout):
        raise OSError("no network")

    assert ask_virustotal("ab", "k", offline).severity == ""
    assert ask_virustotal("ab", "k", lambda r, timeout: io.BytesIO(b"[]")).severity == ""


def test_links_use_the_fingerprint():
    assert all(url.endswith("/ab") for url in links("ab").values())
