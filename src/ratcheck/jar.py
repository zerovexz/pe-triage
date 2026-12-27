"""Open a mod archive without running anything in it.

The archive is treated as hostile: entry count, unpacked size and nesting are all
capped, so a zip bomb stops the scan instead of filling memory.
"""

from __future__ import annotations

import io
import json
import re
import warnings
import zipfile
import zlib
from dataclasses import dataclass, field

from .classfile import MAGIC, ClassFile, ClassParseError, parse_class

MAX_ENTRIES = 250_000
MAX_ENTRY_BYTES = 64 * 1024 * 1024
MAX_TOTAL_BYTES = 768 * 1024 * 1024
MAX_DEPTH = 4

_ZIP_MAGIC = b"PK\x03\x04"
_ARCHIVE_SUFFIXES = (".jar", ".zip")
_PROGRAM_MAGICS = {
    b"MZ": "Windows",
    b"\x7fELF": "Linux",
    b"\xcf\xfa\xed\xfe": "macOS",
    b"\xce\xfa\xed\xfe": "macOS",
}


class JarParseError(Exception):
    """The file is not a readable archive, or it breaks a safety limit."""


@dataclass(frozen=True)
class Program:
    """A native program or library packed inside the archive."""

    path: str
    system: str
    data: bytes


@dataclass(frozen=True)
class ModInfo:
    loader: str = ""
    mod_id: str = ""
    name: str = ""
    version: str = ""
    entrypoints: tuple[str, ...] = ()


@dataclass
class Jar:
    path: str
    info: ModInfo = field(default_factory=ModInfo)
    classes: list[ClassFile] = field(default_factory=list)
    broken_classes: list[str] = field(default_factory=list)
    texts: dict[str, str] = field(default_factory=dict)
    programs: list[Program] = field(default_factory=list)
    disguised: list[str] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)
    nested: list[Jar] = field(default_factory=list)

    def walk(self) -> list[Jar]:
        """This archive and every archive inside it."""
        found = [self]
        for child in self.nested:
            found.extend(child.walk())
        return found


@dataclass
class _Budget:
    entries: int
    total: int


def looks_like_jar(data: bytes) -> bool:
    return data[:4] == _ZIP_MAGIC


def open_jar(data: bytes, path: str = "") -> Jar:
    """Read an archive and everything nested inside it."""
    return _open(data, path, 0, _Budget(MAX_ENTRIES, MAX_TOTAL_BYTES))


def _open(data: bytes, path: str, depth: int, budget: _Budget) -> Jar:
    jar = Jar(path)
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except (zipfile.BadZipFile, ValueError, OSError, NotImplementedError) as error:
        raise JarParseError(f"not a readable archive: {error}") from error

    with archive:
        for item in archive.infolist():
            budget.entries -= 1
            if budget.entries < 0:
                raise JarParseError(f"more than {MAX_ENTRIES} entries; refusing to unpack")
            if item.is_dir():
                continue
            body = _read_entry(archive, item, budget)
            if body is None:
                jar.unread.append(item.filename)
                continue
            _file_entry(jar, item.filename, body, depth, budget)
    jar.info = _mod_info(jar.texts)
    return jar


def _read_entry(archive: zipfile.ZipFile, item: zipfile.ZipInfo, budget: _Budget) -> bytes | None:
    """Unpack one entry, or None if it cannot be read. The size in the header is
    chosen by whoever built the file, so the cap is enforced on real bytes."""
    try:
        with warnings.catch_warnings():
            # Python warns about overlapping entries. The byte budget covers that.
            warnings.simplefilter("ignore")
            with archive.open(item) as stream:
                body = stream.read(MAX_ENTRY_BYTES + 1)
    except (zipfile.BadZipFile, zlib.error, RuntimeError, OSError, EOFError, ValueError):
        return None
    if len(body) > MAX_ENTRY_BYTES:
        raise JarParseError(f"{item.filename!r} unpacks past {MAX_ENTRY_BYTES} bytes")
    budget.total -= len(body)
    if budget.total < 0:
        raise JarParseError(f"unpacks past {MAX_TOTAL_BYTES} bytes in total")
    return body


def _file_entry(jar: Jar, name: str, body: bytes, depth: int, budget: _Budget) -> None:
    if body[:4] == MAGIC and name.lower().endswith((".class", ".class/")):
        try:
            jar.classes.append(parse_class(body))
        except ClassParseError:
            jar.broken_classes.append(name)
        return

    if body[:4] == _ZIP_MAGIC:
        if not name.lower().endswith(_ARCHIVE_SUFFIXES):
            jar.disguised.append(name)
        if depth + 1 >= MAX_DEPTH:
            jar.unread.append(name)
            return
        try:
            jar.nested.append(_open(body, name, depth + 1, budget))
        except JarParseError:
            if budget.entries < 0 or budget.total < 0:
                raise
            jar.unread.append(name)
        return

    for magic, system in _PROGRAM_MAGICS.items():
        if body.startswith(magic) and len(body) > 256:
            jar.programs.append(Program(name, system, body))
            return

    if name.lower().endswith((".json", ".toml", ".info", ".mf")) and len(body) < 1_000_000:
        jar.texts[name] = body.decode("utf-8", "replace")


def _mod_info(texts: dict[str, str]) -> ModInfo:
    if "fabric.mod.json" in texts:
        meta = _json_object(texts["fabric.mod.json"])
        return ModInfo(
            "Fabric",
            _word(meta.get("id")),
            _word(meta.get("name")),
            _word(meta.get("version")),
            _fabric_entrypoints(meta.get("entrypoints")),
        )
    for path, loader in (
        ("META-INF/neoforge.mods.toml", "NeoForge"),
        ("META-INF/mods.toml", "Forge"),
    ):
        if path in texts:
            return ModInfo(
                loader,
                _toml_value(texts[path], "modId"),
                _toml_value(texts[path], "displayName"),
                _toml_value(texts[path], "version"),
            )
    if "mcmod.info" in texts:
        meta = _json_object(texts["mcmod.info"])
        return ModInfo(
            "Forge", _word(meta.get("modid")), _word(meta.get("name")), _word(meta.get("version"))
        )
    return ModInfo()


def _json_object(text: str) -> dict:
    try:
        value = json.loads(text, strict=False)
    except (ValueError, RecursionError):
        return {}
    if isinstance(value, dict) and isinstance(value.get("modList"), list):
        value = value["modList"]
    if isinstance(value, list):
        value = value[0] if value else {}
    return value if isinstance(value, dict) else {}


def _fabric_entrypoints(value: object) -> tuple[str, ...]:
    found: list[str] = []
    if isinstance(value, dict):
        for targets in value.values():
            for target in targets if isinstance(targets, list) else [targets]:
                if isinstance(target, dict):
                    target = target.get("value")
                if isinstance(target, str):
                    found.append(target.split("::")[0])
    return tuple(dict.fromkeys(found))


def _toml_value(text: str, key: str) -> str:
    match = re.search(rf'^\s*{key}\s*=\s*["\']([^"\'\n]*)["\']', text, re.MULTILINE)
    return match.group(1) if match else ""


def _word(value: object) -> str:
    return value if isinstance(value, str) else ""
