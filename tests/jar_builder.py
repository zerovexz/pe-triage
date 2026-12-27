"""Builds class files and mod archives in memory.

The class files hold only names: which methods a class calls and what text it has.
They contain no code at all, so there is nothing in here that could run.
"""

import io
import json
import struct
import zipfile


def build_class(name, calls=(), strings=(), parent="java/lang/Object", natives=0):
    pool, index = [], {}

    def add(key, raw):
        if key not in index:
            pool.append(raw)
            index[key] = len(pool)
        return index[key]

    def text(value):
        raw = value.encode()
        return add(("t", value), b"\x01" + struct.pack(">H", len(raw)) + raw)

    def cls(value):
        at = text(value)
        return add(("c", value), b"\x07" + struct.pack(">H", at))

    for value in strings:
        at = text(value)
        add(("s", value), b"\x08" + struct.pack(">H", at))
    for owner, method, *rest in calls:
        descriptor = rest[0] if rest else "()V"
        signature = struct.pack(">HH", text(method), text(descriptor))
        pair = add(("n", method, descriptor), b"\x0c" + signature)
        ref = struct.pack(">HH", cls(owner), pair)
        add(("m", owner, method, descriptor), b"\x0a" + ref)

    this_at, parent_at = cls(name), cls(parent)
    method_name, method_type = text("n"), text("()V")
    body = struct.pack(">HHHH", 0x21, this_at, parent_at, 0)
    body += struct.pack(">H", 0)
    body += struct.pack(">H", natives)
    body += struct.pack(">HHHH", 0x0101, method_name, method_type, 0) * natives
    body += struct.pack(">H", 0)
    header = b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 65, len(pool) + 1)
    return header + b"".join(pool) + body


def build_jar(classes=(), files=None, mod=None):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        if mod is not None:
            archive.writestr("fabric.mod.json", json.dumps(mod))
        for data, name in classes:
            archive.writestr(f"{name}.class", data)
        for name, data in (files or {}).items():
            archive.writestr(name, data)
    return out.getvalue()


def jar_of(*specs, **kwargs):
    """Each spec is (class name, calls, strings) with optional extra keywords."""
    classes = []
    for name, calls, strings, *extra in specs:
        options = extra[0] if extra else {}
        classes.append((build_class(name, calls, strings, **options), name))
    return build_jar(classes, **kwargs)


HTTP = ("java/net/http/HttpClient", "send")
TOKEN = ("net/minecraft/class_320", "method_1674", "()Ljava/lang/String;")
DECODE = ("com/example/Helper", "load", "([I[III)Ljava/lang/String;")


def weedhack_shape():
    """Same class names, parents and calls as WeedHack's first stage, taken from the
    source in the weedhack-breakdown repo. It has no code and no readable text, like
    the real one, where every string is encrypted."""
    return jar_of(
        ("com/example/ExampleMod", [HTTP, TOKEN, DECODE], ["Mod init state: M0"]),
        ("com/example/FabricAdapter", [HTTP, DECODE], []),
        (
            "com/example/Helper",
            [
                HTTP,
                DECODE,
                ("java/util/jar/JarInputStream", "<init>"),
                ("com/example/ExampleMixin", "<init>"),
            ],
            ["Resource state: S0"],
        ),
        (
            "com/example/ExampleMixin",
            [("com/example/ExampleMixin", "defineClass")],
            [],
            {"parent": "java/lang/ClassLoader"},
        ),
        ("cc/rshift/RShiftClient", [], []),
        mod={
            "id": "grshiftcart",
            "name": "Hide Item Frame",
            "version": "1.0.22",
            "entrypoints": {
                "client": ["cc.rshift.RShiftClient"],
                "main": ["com.example.ExampleMod"],
            },
        },
    )
