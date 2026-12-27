import base64

import pytest

from ratcheck.jar import open_jar
from ratcheck.jar_checks import run_jar_checks

from .builder import simple_exe
from .jar_builder import DECODE, HTTP, TOKEN, build_jar, jar_of, weedhack_shape


def found(data):
    return {f.check: f.severity for f in run_jar_checks(open_jar(data), data)}


def test_plain_mod_has_no_findings():
    render = ("net/minecraft/class_332", "method_25300")
    assert found(jar_of(("cool/Mod", [render], ["cool mod loaded"]))) == {}


def test_weedhack_shape_is_caught_without_any_readable_text():
    assert found(weedhack_shape()) == {
        "login_token_sent": "high",
        "downloads_and_runs_code": "high",
        "hidden_text": "medium",
        "odd_entrypoint": "medium",
    }


@pytest.mark.parametrize(
    "token",
    [
        ("net/minecraft/class_320", "method_1674"),
        ("net/minecraft/client/User", "m_92547_"),
        ("net/minecraft/client/User", "getAccessToken"),
        ("net/minecraft/util/Session", "func_148254_d"),
    ],
)
def test_login_token_is_known_under_every_naming_scheme(token):
    assert found(jar_of(("a/B", [token, HTTP], []))) == {"login_token_sent": "high"}


def test_reading_the_token_alone_is_only_medium():
    data = jar_of(("a/Reader", [TOKEN], []), ("a/Updater", [HTTP], []))
    assert found(data) == {"login_token_read": "medium"}


def test_opening_a_local_url_next_to_the_token_is_not_sending():
    # A normal multiplayer mod did exactly this and used to be called a stealer.
    data = jar_of(("a/Helpers", [TOKEN, ("java/net/URL", "openStream")], []))
    assert found(data) == {"login_token_read": "medium"}


def test_sending_the_token_to_mojang_is_not_sure():
    # Skin mods do this. A stealer could name Mojang too, so it is never "nothing found".
    address = "https://api.minecraftservices.com/minecraft/profile/skins"
    assert found(jar_of(("a/Skin", [TOKEN, HTTP], [address]))) == {"login_token_sent": "medium"}
    fake = "https://api.minecraftservices.com.evil.example/"
    assert found(jar_of(("a/Skin", [TOKEN, HTTP], [fake]))) == {"login_token_sent": "high"}


def test_mojang_in_one_class_does_not_excuse_another():
    address = "https://api.minecraftservices.com/minecraft/profile/skins"
    data = jar_of(("a/Skin", [TOKEN, HTTP], [address]), ("a/Bad", [TOKEN, HTTP], []))
    assert found(data) == {"login_token_sent": "high"}


def test_loading_single_classes_from_an_address_is_not_sure():
    calls = [("a/Viewer", "defineClass"), ("java/net/URL", "openConnection")]
    data = jar_of(("a/Viewer", calls, [], {"parent": "java/lang/ClassLoader"}))
    assert found(data) == {"downloads_and_runs_code": "medium"}


def test_class_loader_without_network_is_fine():
    loader = ("a/Loader", [("a/Loader", "defineClass")], [], {"parent": "java/lang/ClassLoader"})
    assert found(jar_of(loader)) == {}


@pytest.mark.parametrize(
    ("text", "check", "severity"),
    [
        ("https://discord.com/api/webhooks/1/x", "discord_webhook", "high"),
        ("https://discordapp.com/api/v9/webhooks/1/x", "discord_webhook", "high"),
        ("https://api.telegram.org/bot1:x/sendDocument", "telegram_bot", "high"),
        ("https://abc.someone.workers.dev/up", "throwaway_host", "medium"),
        ('{"method":"eth_call"}', "blockchain_lookup", "high"),
        ("\\Google\\Chrome\\User Data\\Default\\Login Data", "login_files", "medium"),
        ("powershell Add-MpPreference -ExclusionPath C:\\", "defence_tampering", "high"),
        ("0x1280a841Fbc1F883365d3C83122260E0b2995B74", "known_malware", "high"),
    ],
)
def test_text_checks_work_plain_and_in_base64(text, check, severity):
    assert found(jar_of(("a/B", [], [text])))[check] == severity
    padded = text + " " * (-len(text) % 3)
    encoded = base64.b64encode(padded.encode()).decode()
    assert found(jar_of(("a/B", [], [encoded])))[check] == severity


def test_two_kinds_of_login_file_are_high():
    data = jar_of(("a/B", [], ["cookies.sqlite", "launcher_accounts.json"]))
    assert found(data) == {"login_files": "high"}


def test_throwaway_address_is_printed_so_it_cannot_be_clicked():
    data = jar_of(("a/B", [], ["https://abc.someone.workers.dev/up"]))
    message = run_jar_checks(open_jar(data), data)[0].message
    assert "hxxps://abc[.]someone[.]workers[.]dev/up" in message


def test_decoder_used_by_one_class_or_taking_bytes_is_fine():
    own = ("com/example/Helper", [], [])
    assert found(jar_of(own, ("a/B", [DECODE], []))) == {}
    hashing = ("com/example/Helper", "md5", "([BLjava/lang/String;)Ljava/lang/String;")
    assert found(jar_of(own, ("a/B", [hashing], []), ("a/C", [hashing], []))) == {}


def test_known_package_inside_a_nested_archive():
    inner = jar_of(("dev/majanito/Main", [], []))
    data = build_jar(files={"META-INF/jars/x.jar": inner})
    findings = run_jar_checks(open_jar(data), data)
    assert findings[0].check == "known_malware"
    assert findings[0].message.startswith("in META-INF/jars/x.jar: ")


def test_windows_program_hidden_as_a_picture():
    data = build_jar(files={"assets/icon.png": simple_exe()})
    assert found(data)["disguised_program"] == "high"


@pytest.mark.parametrize("name", ["lwjgl.dll", "win32/liblz4-java.so"])
def test_normal_native_library_is_fine(name):
    assert found(build_jar(files={name: simple_exe()})) == {}


def test_archive_hidden_as_data():
    assert found(build_jar(files={"assets/lang.dat": jar_of(("a/B", [], []))})) == {
        "disguised_archive": "medium"
    }


def test_damaged_class_is_reported():
    data = build_jar(files={"a/B.class": b"\xca\xfe\xba\xbe broken"})
    assert found(data) == {"not_fully_checked": "medium"}
