import json

import pytest

from ratcheck import cli
from ratcheck.cli import main
from ratcheck.opinions import Opinion

from .builder import simple_exe
from .jar_builder import build_jar, jar_of, weedhack_shape


@pytest.fixture(autouse=True)
def no_key(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)


def write(folder, name, data):
    path = folder / name
    path.write_bytes(data)
    return path


CLEAN = jar_of(("a/B", [], []))


def test_clean_mod(tmp_path, capsys):
    assert main([str(write(tmp_path, "a.jar", CLEAN))]) == 0
    out = capsys.readouterr().out
    assert "NOTHING FOUND. That does not prove it is safe." in out
    assert "isthisarat.com/score/" in out


def test_stealer_shaped_mod(tmp_path, capsys):
    assert main([str(write(tmp_path, "a.jar", weedhack_shape()))]) == 1
    out = capsys.readouterr().out
    assert "LOOKS LIKE A RAT" in out
    assert "Fabric mod 'Hide Item Frame 1.0.22'" in out


def test_known_malware(tmp_path, capsys):
    data = jar_of(("dev/majanito/Main", [], []))
    main([str(write(tmp_path, "a.jar", data))])
    assert "  RAT. This is known malware" in capsys.readouterr().out


def test_type_is_decided_by_content_not_name(tmp_path, capsys):
    assert main([str(write(tmp_path, "mod.jar", simple_exe()))]) == 1
    assert "Windows program" in capsys.readouterr().out


def test_unreadable_and_missing_files(tmp_path, capsys):
    assert main([str(write(tmp_path, "a.jar", b"hello"))]) == 2
    assert main([str(tmp_path / "gone.jar")]) == 2
    assert "could not check" in capsys.readouterr().err


def test_folder_lists_only_odd_files_and_a_summary(tmp_path, capsys):
    write(tmp_path, "good.jar", CLEAN)
    write(tmp_path, "bad.jar", weedhack_shape())
    write(tmp_path, "notes.txt", b"skip me")
    assert main([str(tmp_path)]) == 1
    out = capsys.readouterr().out
    assert "good.jar" not in out
    assert "2 files checked: 1 look bad, 0 not sure, 1 nothing found, 0 could not" in out


def test_virustotal_can_change_the_answer(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("VT_API_KEY", "k")
    monkeypatch.setattr(cli, "ask_virustotal", lambda h, k: Opinion("VirusTotal", "20", "high"))
    path = str(write(tmp_path, "a.jar", CLEAN))
    assert main([path]) == 1
    assert "LOOKS LIKE A RAT" in capsys.readouterr().out


def test_no_key_or_offline_means_no_request(tmp_path, monkeypatch):
    def boom(*args):
        raise AssertionError("made a request")

    monkeypatch.setattr(cli, "ask_virustotal", boom)
    path = str(write(tmp_path, "a.jar", CLEAN))
    assert main([path]) == 0
    monkeypatch.setenv("VT_API_KEY", "k")
    assert main([path, "--offline"]) == 0


def test_mod_name_cannot_control_the_terminal(tmp_path, capsys):
    data = build_jar(mod={"id": "x", "name": "\x1b[2J\rNOTHING FOUND"})
    main([str(write(tmp_path, "a.jar", data))])
    out = capsys.readouterr().out
    assert "\x1b" not in out
    assert "\r" not in out


def test_json(tmp_path, capsys):
    paths = [str(write(tmp_path, "a.jar", weedhack_shape())), str(write(tmp_path, "b.jar", b"x"))]
    assert main([*paths, "--json"]) == 2
    first, second = json.loads(capsys.readouterr().out)
    assert first["level"] == "high"
    assert first["findings"][0]["severity"] == "high"
    assert "error" in second
