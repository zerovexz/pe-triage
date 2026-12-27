import io
import zipfile

import pytest

from ratcheck import jar as jar_module
from ratcheck.classfile import ClassParseError, parse_class
from ratcheck.jar import JarParseError, open_jar

from .jar_builder import build_class, build_jar, jar_of


def test_class_reader_gets_names_calls_and_text():
    cls = parse_class(build_class("a/B", [("x/Y", "run", "(I)V")], ["hello"], natives=2))
    assert (cls.name, cls.parent, cls.strings) == ("a/B", "java/lang/Object", ("hello",))
    assert [(c.owner, c.name, c.descriptor) for c in cls.calls] == [("x/Y", "run", "(I)V")]
    assert (cls.method_count, cls.native_count) == (2, 2)


def test_class_reader_never_reads_past_the_end():
    whole = build_class("a/B", [("x/Y", "run")], ["hello"], natives=1)
    for size in range(len(whole)):
        with pytest.raises(ClassParseError):
            parse_class(whole[:size])


def test_mod_details_come_from_fabric_json():
    data = build_jar(
        mod={
            "id": "m",
            "name": "My Mod",
            "version": "2",
            "entrypoints": {"main": ["a.B", {"value": "c.D::start"}]},
        }
    )
    info = open_jar(data).info
    assert (info.loader, info.name, info.version) == ("Fabric", "My Mod", "2")
    assert info.entrypoints == ("a.B", "c.D")


def test_mod_details_come_from_forge_toml():
    toml = 'modId="m"\nversion="3"\ndisplayName="Forge One"\n'
    info = open_jar(build_jar(files={"META-INF/mods.toml": toml})).info
    assert (info.loader, info.name, info.version) == ("Forge", "Forge One", "3")


@pytest.mark.parametrize("text", ["", "[]", "not json", '{"entrypoints": 5}', "[" * 5000])
def test_broken_mod_json_is_not_fatal(text):
    assert open_jar(build_jar(files={"fabric.mod.json": text})).info.name == ""


def test_archives_inside_archives_are_opened():
    inner = jar_of(("a/B", [], []))
    outer = open_jar(build_jar(files={"META-INF/jars/inner.jar": inner}))
    assert [len(part.classes) for part in outer.walk()] == [0, 1]


def test_nesting_stops_at_the_limit():
    data = jar_of(("a/B", [], []))
    for _ in range(jar_module.MAX_DEPTH + 2):
        data = build_jar(files={"inner.jar": data})
    parts = open_jar(data).walk()
    assert len(parts) == jar_module.MAX_DEPTH
    assert parts[-1].unread == ["inner.jar"]


def test_zip_bomb_is_refused(monkeypatch):
    monkeypatch.setattr(jar_module, "MAX_ENTRY_BYTES", 1000)
    with pytest.raises(JarParseError, match="unpacks past"):
        open_jar(build_jar(files={"big.bin": b"\0" * 5000}))


def test_total_size_limit_counts_nested_archives(monkeypatch):
    monkeypatch.setattr(jar_module, "MAX_TOTAL_BYTES", 6000)
    inner = build_jar(files={"a": b"\0" * 4000})
    with pytest.raises(JarParseError, match="in total"):
        open_jar(build_jar(files={"1.jar": inner, "2.jar": inner}))


def test_too_many_entries_is_refused(monkeypatch):
    monkeypatch.setattr(jar_module, "MAX_ENTRIES", 5)
    with pytest.raises(JarParseError, match="entries"):
        open_jar(build_jar(files={str(i): b"" for i in range(9)}))


def test_damaged_entry_is_listed_not_fatal():
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        archive.writestr("a.txt", b"A" * 200)
    broken = out.getvalue().replace(b"A" * 200, b"B" * 200)
    assert open_jar(broken).unread == ["a.txt"]


def test_garbage_is_not_an_archive():
    with pytest.raises(JarParseError):
        open_jar(b"PK\x03\x04 nope")
