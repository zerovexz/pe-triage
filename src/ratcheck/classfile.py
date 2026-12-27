"""Bounds-checked reader for Java class files.

Only what triage needs: the class name and parent, the text constants, the
methods it calls and how many of its own methods are native. Malware can encrypt
its text, but the names of the methods it calls have to stay readable or Java
could not run it. That is why the mod checks lean on calls more than on text.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

MAGIC = b"\xca\xfe\xba\xbe"
ACC_NATIVE = 0x0100

# Payload size of each constant pool tag. Tag 1 (text) is variable and handled apart.
_TAG_SIZES = {
    3: 4,  # int
    4: 4,  # float
    5: 8,  # long
    6: 8,  # double
    7: 2,  # class
    8: 2,  # string
    9: 4,  # field reference
    10: 4,  # method reference
    11: 4,  # interface method reference
    12: 4,  # name and type
    15: 3,  # method handle
    16: 2,  # method type
    17: 4,  # dynamic
    18: 4,  # invoke dynamic
    19: 2,  # module
    20: 2,  # package
}


class ClassParseError(Exception):
    """The bytes are not a readable class file."""


@dataclass(frozen=True)
class MethodRef:
    owner: str
    name: str
    descriptor: str


@dataclass(frozen=True)
class ClassFile:
    name: str
    parent: str
    strings: tuple[str, ...]
    calls: frozenset[MethodRef]
    method_count: int
    native_count: int


class _Reader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.at = 0

    def take(self, size: int) -> bytes:
        end = self.at + size
        if size < 0 or end > len(self.data):
            raise ClassParseError(f"file ends inside a {size}-byte field at offset {self.at}")
        chunk = self.data[self.at : end]
        self.at = end
        return chunk

    def u1(self) -> int:
        return self.take(1)[0]

    def u2(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u4(self) -> int:
        return struct.unpack(">I", self.take(4))[0]


def _read_pool(reader: _Reader) -> list[tuple[int, bytes] | None]:
    count = reader.u2()
    pool: list[tuple[int, bytes] | None] = [None] * max(count, 1)
    index = 1
    while index < count:
        tag = reader.u1()
        if tag == 1:
            pool[index] = (tag, reader.take(reader.u2()))
        elif tag in _TAG_SIZES:
            pool[index] = (tag, reader.take(_TAG_SIZES[tag]))
        else:
            raise ClassParseError(f"unknown constant tag {tag}")
        # Longs and doubles take two slots, a quirk of the format.
        index += 2 if tag in (5, 6) else 1
    return pool


def _skip_attributes(reader: _Reader) -> None:
    for _ in range(reader.u2()):
        reader.u2()
        reader.take(reader.u4())


def parse_class(data: bytes) -> ClassFile:
    """Read one class file. Raises ClassParseError if it is malformed."""
    reader = _Reader(data)
    if reader.take(4) != MAGIC:
        raise ClassParseError("missing the CAFEBABE marker")
    reader.take(4)  # version
    pool = _read_pool(reader)

    def entry(index: int, *tags: int) -> bytes:
        item = pool[index] if 0 < index < len(pool) else None
        if item is None or item[0] not in tags:
            raise ClassParseError(f"constant {index} is missing or the wrong kind")
        return item[1]

    def text(index: int) -> str:
        return entry(index, 1).decode("utf-8", "replace")

    def pair(raw: bytes) -> tuple[int, int]:
        return struct.unpack(">HH", raw)

    def class_name(index: int) -> str:
        return text(struct.unpack(">H", entry(index, 7))[0])

    strings = []
    calls = set()
    for item in pool:
        if item is None:
            continue
        tag, raw = item
        if tag == 8:
            strings.append(text(struct.unpack(">H", raw)[0]))
        elif tag in (10, 11):
            owner_index, signature_index = pair(raw)
            name_index, descriptor_index = pair(entry(signature_index, 12))
            calls.add(MethodRef(class_name(owner_index), text(name_index), text(descriptor_index)))

    reader.u2()  # access flags
    name = class_name(reader.u2())
    parent_index = reader.u2()
    parent = class_name(parent_index) if parent_index else ""
    reader.take(2 * reader.u2())  # interfaces

    for _ in range(reader.u2()):  # fields
        reader.take(6)
        _skip_attributes(reader)

    method_count = reader.u2()
    native_count = 0
    for _ in range(method_count):
        if reader.u2() & ACC_NATIVE:
            native_count += 1
        reader.take(4)
        _skip_attributes(reader)
    _skip_attributes(reader)

    return ClassFile(name, parent, tuple(strings), frozenset(calls), method_count, native_count)
