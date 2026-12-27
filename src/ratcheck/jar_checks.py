"""Checks for malware hidden in Minecraft mods.

Every check works on parsed data and never runs anything. The behaviour checks
come from a real loader, WeedHack, taken apart here:
https://github.com/zerovexz/weedhack-breakdown
It encrypts all its text, so the important checks look at which Java methods a
class calls, and at two suspicious things happening in the same class.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Callable, Iterable

from .classfile import ClassFile, MethodRef
from .heuristics import _SEVERITY_ORDER, Finding
from .heuristics import run_all as run_pe_checks
from .jar import Jar
from .pe import PeParseError
from .pe import parse as parse_pe

# Session.getAccessToken under each naming scheme a mod can be shipped with.
TOKEN_CALLS = frozenset(
    {
        ("net/minecraft/class_320", "method_1674"),  # Fabric
        ("net/minecraft/client/User", "m_92547_"),  # Forge 1.17 to 1.20
        ("net/minecraft/client/User", "getAccessToken"),  # NeoForge and newer
        ("net/minecraft/util/Session", "func_148254_d"),  # Forge 1.8 to 1.12
    }
)

SEND_OWNERS = frozenset(
    {
        "java/net/http/HttpClient",
        "java/net/HttpURLConnection",
        "javax/net/ssl/HttpsURLConnection",
        "java/net/Socket",
        "okhttp3/OkHttpClient",
        "org/apache/http/client/HttpClient",
        "org/apache/http/impl/client/CloseableHttpClient",
    }
)
URL_CALLS = frozenset({"openConnection", "openStream"})
CLASS_LOADERS = frozenset(
    {"java/lang/ClassLoader", "java/net/URLClassLoader", "java/security/SecureClassLoader"}
)
ARCHIVE_READERS = frozenset({"java/util/jar/JarInputStream", "java/util/zip/ZipInputStream"})

WEBHOOK = re.compile(r"discord(?:app)?\.com/api/(?:v\d+/)?webhooks/", re.IGNORECASE)
TELEGRAM = re.compile(r"api\.telegram\.org/bot", re.IGNORECASE)
THROWAWAY_HOST = re.compile(
    r"https?://[\w.-]*(?:\.workers\.dev|\.trycloudflare\.com|\.ngrok(?:-free)?\.(?:io|app|dev)"
    r"|\.duckdns\.org|pastebin\.com/raw|webhook\.site)[^\s\"'\x00-\x1f]*",
    re.IGNORECASE,
)

# Mojang's own services, which skin and account mods have a reason to log in to.
MOJANG = re.compile(
    r"https?://(?:api|sessionserver|authserver)\.(?:minecraftservices|mojang)\.com(?:/|$)"
)

# Files where launchers, browsers, chat apps and wallets keep logins.
LOGIN_FILES = {
    "launcher_accounts": "Minecraft launcher logins",
    "login data": "browser passwords",
    "cookies.sqlite": "browser cookies",
    "logins.json": "browser passwords",
    "local storage\\leveldb": "Discord or browser logins",
    "local storage/leveldb": "Discord or browser logins",
    "\\telegram desktop\\tdata": "Telegram login",
    "\\exodus\\exodus.wallet": "crypto wallet",
    "nkbihfbeogaeaoehlefnkodbefgpgknn": "MetaMask wallet",
}
DEFENCE_TAMPERING = {
    "add-mppreference": "adds Windows Defender exclusions",
    "set-mppreference": "changes Windows Defender settings",
    "disableantispyware": "turns off Windows Defender",
    "cmstp": "uses cmstp.exe, a known way around the Windows admin prompt",
    "fodhelper": "uses fodhelper.exe, a known way around the Windows admin prompt",
}

# Some libraries name every system's file .so, Windows ones included.
PROGRAM_SUFFIXES = (".dll", ".exe", ".sys", ".scr", ".so", ".dylib", ".jnilib")

KNOWN_FILES = {
    "2c35516cc63322142b89ec6dd3feab357005f4390b276880d5a61d4fd8e76242": "WeedHack stage 1",
    "91b150fa49060acb1efd67cfe5e952580a36953d53c75491781cd8f0556e5508": "WeedHack stage 2",
}
KNOWN_TEXT = {
    "0x1280a841fbc1f883365d3c83122260e0b2995b74": "WeedHack's Ethereum contract",
    "2fbff058-173d-4ba3-adaf-95a757636fc5": "a WeedHack campaign ID",
    "43072760-0388-4d20-83c3-edcc17b3391a": "WeedHack's packed native code",
    "whnewreceive.ru": "a WeedHack server",
    "initializeweedhack": "WeedHack's start method",
    "4129806.synapsedin.workers.dev": "a reported stealer server",
    "kxuqiwra.edinmclol.workers.dev": "a reported stealer server",
}
KNOWN_PACKAGE = "dev/majanito/"

_BASE64 = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
# Takes a list of numbers plus something else, gives back text. Byte lists are left
# out on purpose: ordinary hashing and encoding libraries look the same.
_DECODER = re.compile(r"\((?=[^)]*\[[IJ])(?:\[?[IBCJ]|Ljava/lang/String;){2,}\)Ljava/lang/String;")


def calls(cls: ClassFile, owner: str, *names: str) -> bool:
    return any(c.owner == owner and (not names or c.name in names) for c in cls.calls)


def reads_token(cls: ClassFile) -> bool:
    return any((c.owner, c.name) in TOKEN_CALLS for c in cls.calls)


def sends_data(cls: ClassFile) -> bool:
    return any(c.owner in SEND_OWNERS for c in cls.calls)


def uses_network(cls: ClassFile) -> bool:
    """Also counts opening a plain URL, which can fetch but is often a local file."""
    return sends_data(cls) or calls(cls, "java/net/URL", *URL_CALLS)


def runs_programs(cls: ClassFile) -> bool:
    return calls(cls, "java/lang/Runtime", "exec") or calls(cls, "java/lang/ProcessBuilder")


def defines_classes(cls: ClassFile) -> bool:
    return cls.parent in CLASS_LOADERS and any(c.name == "defineClass" for c in cls.calls)


def texts(cls: ClassFile) -> Iterable[str]:
    """Every text constant, plus the decoded form of any that is Base64."""
    for value in cls.strings:
        yield value
        if len(value) % 4 == 0 and _BASE64.fullmatch(value):
            try:
                decoded = base64.b64decode(value.replace("-", "+").replace("_", "/"), validate=True)
                plain = decoded.decode("ascii")
            except (binascii.Error, ValueError):
                continue
            if plain.isprintable():
                yield plain


def _names(items: Iterable[str], limit: int = 3) -> str:
    ordered = sorted(set(items))
    extra = f" and {len(ordered) - limit} more" if len(ordered) > limit else ""
    return ", ".join(ordered[:limit]) + extra


def _classes(items: Iterable[ClassFile]) -> str:
    return _names(c.name.replace("/", ".") for c in items)


def check_known(jar: Jar) -> list[Finding]:
    """Exact matches for things already documented."""
    hits = set()
    for cls in jar.classes:
        if cls.name.startswith(KNOWN_PACKAGE):
            hits.add("WeedHack's own code package")
        for value in [*texts(cls), *(c.name for c in cls.calls)]:
            lowered = value.lower()
            hits.update(label for marker, label in KNOWN_TEXT.items() if marker in lowered)
    for body in jar.texts.values():
        lowered = body.lower()
        hits.update(label for marker, label in KNOWN_TEXT.items() if marker in lowered)
    return [Finding("known_malware", "high", f"contains {_names(hits, 6)}")] if hits else []


def check_token(jar: Jar) -> list[Finding]:
    """Minecraft login token read, and whether the same class can send it away."""
    readers = [c for c in jar.classes if reads_token(c)]
    senders = [c for c in readers if sends_data(c)]
    others = [c for c in senders if not any(MOJANG.search(value) for value in texts(c))]
    if others:
        return [
            Finding(
                "login_token_sent",
                "high",
                f"{_classes(others)} reads your Minecraft login token and makes network "
                f"requests in the same class; that is how accounts are stolen",
            )
        ]
    if senders:
        return [
            Finding(
                "login_token_sent",
                "medium",
                f"{_classes(senders)} reads your Minecraft login token and goes online; it "
                f"names Mojang's own servers, which skin and account mods need",
            )
        ]
    if readers:
        return [
            Finding(
                "login_token_read",
                "medium",
                f"{_classes(readers)} reads your Minecraft login token; account and "
                f"multiplayer mods can have a reason to, most mods do not",
            )
        ]
    return []


def check_remote_code(jar: Jar) -> list[Finding]:
    """Downloads an archive and runs it from memory, so it never touches the disk."""
    loaders = {c.name for c in jar.classes if defines_classes(c)}
    archives, single = [], []
    for cls in jar.classes:
        if not uses_network(cls):
            continue
        makes_loader = any(
            c.name == "<init>" and (c.owner in loaders or c.owner == "java/net/URLClassLoader")
            for c in cls.calls
        )
        unpacks = any(c.owner in ARCHIVE_READERS for c in cls.calls)
        if unpacks and (makes_loader or cls.name in loaders):
            archives.append(cls)
        elif cls.name in loaders:
            single.append(cls)
    if archives:
        message = (
            f"{_classes(archives)} downloads code and loads it straight into the game, so "
            f"what runs is not in this file"
        )
        return [Finding("downloads_and_runs_code", "high", message)]
    if single:
        message = f"{_classes(single)} can load code from an address"
        return [Finding("downloads_and_runs_code", "medium", message)]
    return []


def check_drop_points(jar: Jar) -> list[Finding]:
    """Places stolen data is usually sent, written into the mod."""
    webhooks, bots, hosts = [], [], set()
    for cls in jar.classes:
        for value in texts(cls):
            if WEBHOOK.search(value):
                webhooks.append(cls)
            if TELEGRAM.search(value):
                bots.append(cls)
            hosts.update(m.group(0) for m in THROWAWAY_HOST.finditer(value))
    found = []
    if webhooks:
        message = f"{_classes(webhooks)} contains a Discord webhook address"
        found.append(Finding("discord_webhook", "high", message))
    if bots:
        message = f"{_classes(bots)} contains a Telegram bot address"
        found.append(Finding("telegram_bot", "high", message))
    if hosts:
        shown = _names(h.replace("http", "hxxp", 1).replace(".", "[.]") for h in hosts)
        found.append(Finding("throwaway_host", "medium", f"connects to a throwaway host: {shown}"))
    return found


def check_chain_lookup(jar: Jar) -> list[Finding]:
    """Asks a blockchain contract something, as stealers do to find their server."""
    found = [c for c in jar.classes if any("eth_call" in value for value in texts(c))]
    if not found:
        return []
    return [
        Finding(
            "blockchain_lookup",
            "high",
            f"{_classes(found)} reads a smart contract; stealers do this to find their "
            f"current server, so taking down one domain does not stop them",
        )
    ]


def check_login_files(jar: Jar) -> list[Finding]:
    """Paths where other programs keep passwords, cookies and wallets."""
    hits = {
        label
        for cls in jar.classes
        for value in texts(cls)
        for marker, label in LOGIN_FILES.items()
        if marker in value.lower()
    }
    if not hits:
        return []
    severity = "high" if len(hits) > 1 else "medium"
    return [Finding("login_files", severity, f"looks for {_names(hits, 6)}")]


def check_defence_tampering(jar: Jar) -> list[Finding]:
    hits = {
        label
        for cls in jar.classes
        for value in texts(cls)
        for marker, label in DEFENCE_TAMPERING.items()
        if marker in value.lower()
    }
    return [Finding("defence_tampering", "high", _names(hits, 6))] if hits else []


def check_hidden_text(jar: Jar) -> list[Finding]:
    """A decoder method that several classes call to turn number lists into text."""
    own = {c.name for c in jar.classes}
    users: dict[MethodRef, set[str]] = {}
    for cls in jar.classes:
        for call in cls.calls:
            if call.owner in own and _DECODER.fullmatch(call.descriptor):
                users.setdefault(call, set()).add(cls.name)
    decoders = {f"{m.owner}.{m.name}" for m, names in users.items() if len(names) > 1}
    if not decoders:
        return []
    shown = _names(d.replace("/", ".") for d in decoders)
    message = f"text looks scrambled and is decoded while running by {shown}"
    return [Finding("hidden_text", "medium", message)]


def check_native_wrapper(jar: Jar) -> list[Finding]:
    """JNIC turns Java into native code, which hides it from Java tools."""
    if not any(c.name.startswith("dev/jnic/") for c in jar.classes):
        return []
    message = "code was compiled to native with JNIC, which hides it from Java tools"
    return [Finding("native_wrapper", "medium", message)]


def check_entrypoints(jar: Jar) -> list[Finding]:
    """A start class still in the example package next to one that is not."""
    names = jar.info.entrypoints
    example = [n for n in names if n.startswith(("com.example.", "net.fabricmc.example."))]
    if not example:
        return []
    mixed = len(example) < len(names)
    message = f"starts {_names(example)}, a leftover example name"
    if mixed:
        message += ", next to normally named ones; code may have been added to a real mod"
    return [Finding("odd_entrypoint", "medium" if mixed else "low", message)]


def check_programs(jar: Jar) -> list[Finding]:
    """Native programs packed in the mod. Windows ones go through the PE checks."""
    found = []
    for program in jar.programs:
        lowered = program.path.lower()
        if program.system == "Windows" and not lowered.endswith(PROGRAM_SUFFIXES):
            message = f"{program.path} is a Windows program under another file type"
            found.append(Finding("disguised_program", "high", message))
        elif lowered.endswith((".exe", ".scr")):
            message = f"{program.path} is a Windows program packed inside the mod"
            found.append(Finding("packed_program", "medium", message))
        if program.system == "Windows":
            try:
                inner = run_pe_checks(parse_pe(program.data), program.data)
            except PeParseError:
                continue
            found.extend(
                # Profilers ship libraries that look like this, so it is not proof here.
                Finding(f.check, "medium", f"{program.path}: {f.message}")
                for f in inner
                if f.severity == "high"
            )
    return found


def check_disguised_archives(jar: Jar) -> list[Finding]:
    if not jar.disguised:
        return []
    message = f"{_names(jar.disguised)} is an archive under another file type"
    return [Finding("disguised_archive", "medium", message)]


def check_unreadable(jar: Jar) -> list[Finding]:
    parts = []
    if jar.broken_classes:
        parts.append(f"{len(jar.broken_classes)} damaged class files")
    if jar.unread:
        parts.append(f"{len(jar.unread)} entries that would not open")
    if not parts:
        return []
    message = f"{' and '.join(parts)}; these were not checked"
    return [Finding("not_fully_checked", "medium", message)]


def check_runs_programs(jar: Jar) -> list[Finding]:
    found = [c for c in jar.classes if runs_programs(c)]
    if not found:
        return []
    return [Finding("runs_programs", "low", f"{_classes(found)} can start other programs")]


ALL_JAR_CHECKS: tuple[Callable[[Jar], list[Finding]], ...] = (
    check_known,
    check_token,
    check_remote_code,
    check_drop_points,
    check_chain_lookup,
    check_login_files,
    check_defence_tampering,
    check_hidden_text,
    check_native_wrapper,
    check_entrypoints,
    check_programs,
    check_disguised_archives,
    check_unreadable,
    check_runs_programs,
)


def run_jar_checks(jar: Jar, data: bytes = b"") -> list[Finding]:
    """Check an archive and everything inside it, most severe first."""
    findings = []
    label = KNOWN_FILES.get(hashlib.sha256(data).hexdigest()) if data else None
    if label:
        findings.append(Finding("known_malware", "high", f"this exact file is {label}"))
    for part in jar.walk():
        prefix = "" if part is jar else f"in {part.path}: "
        for check in ALL_JAR_CHECKS:
            findings.extend(Finding(f.check, f.severity, prefix + f.message) for f in check(part))
    return sorted(findings, key=lambda f: (_SEVERITY_ORDER.get(f.severity, 9), f.check))
