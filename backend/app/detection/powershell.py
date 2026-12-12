from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field

_ENC = re.compile(
    r"(?i)(?:^|\s)[-/–—](?:e|ec|en|enc|enco|encod|encode|encoded|encodedc\w*)\s+"
    r"[\"']?(?P<b64>[A-Za-z0-9+/=]{8,})"
)

FAMILIES: dict[str, tuple[int, re.Pattern]] = {
    "hidden_window": (10, re.compile(r"(?i)[-/]w\w*\s+(?:h\w*|1)\b")),
    "policy_bypass": (10, re.compile(r"(?i)[-/](?:ep|ex\w*)\s+(?:bypass|unrestricted)\b")),
    "download_cradle": (35, re.compile(
        r"(?i)downloadstring|downloadfile|downloaddata|net\.webclient|invoke-webrequest|\biwr\b"
        r"|invoke-restmethod|\birm\b|start-bitstransfer|bitsadmin|\bcurl(?:\.exe)?\s+https?://|\bwget\s+https?://")),
    "invoke_expression": (25, re.compile(r"(?i)\biex\b|invoke-expression|\|\s*&?\s*\(?\s*iex")),
    "reflection_b64": (20, re.compile(r"(?i)frombase64string|reflection\.assembly|\[system\.reflection|::load\(")),
    "account_manipulation": (40, re.compile(
        r"(?i)\bnet1?(?:\.exe)?\s+user\s+\S+\s+\S+\s+/add|\bnet1?(?:\.exe)?\s+localgroup\s+administrators\s+\S+\s+/add"
        r"|new-localuser|add-localgroupmember")),
    "amsi_tamper": (50, re.compile(r"(?i)amsiutils|amsiinitfailed|amsi\.dll")),
    "defender_tamper": (40, re.compile(r"(?i)set-mppreference\s+.*-disable|add-mppreference\s+.*-exclusion")),
}
ENCODED_WEIGHT = 30

TECHNIQUES = {
    "encoded": ["T1027", "T1140"],
    "download_cradle": ["T1105"],
    "account_manipulation": ["T1136.001", "T1098"],
    "amsi_tamper": ["T1562.001"],
    "defender_tamper": ["T1562.001"],
}


@dataclass
class PowerShellFinding:
    score: int = 0
    families: list[str] = field(default_factory=list)
    decoded: str | None = None
    techniques: list[str] = field(default_factory=list)


def decode_encoded_command(b64: str) -> str | None:
    s = b64.strip()
    s += "=" * (-len(s) % 4)
    try:
        raw = base64.b64decode(s, validate=False)
    except (binascii.Error, ValueError):
        return None
    for enc in ("utf-16-le", "utf-8"):
        try:
            text = raw.decode(enc)
        except UnicodeDecodeError:
            continue
        printable = sum(ch.isprintable() or ch.isspace() for ch in text)
        if text and printable / len(text) > 0.9:
            return text.replace("\x00", "")
    return None


def analyze(text: str) -> PowerShellFinding:
    f = PowerShellFinding()
    if not text:
        return f
    corpus = text
    if "`" in corpus:
        corpus += "\n" + corpus.replace("`", "")
    m = _ENC.search(text)
    if m:
        f.families.append("encoded")
        f.score += ENCODED_WEIGHT
        f.techniques += TECHNIQUES["encoded"]
        decoded = decode_encoded_command(m.group("b64"))
        if decoded:
            f.decoded = decoded[:4000]
            corpus += "\n" + decoded + "\n" + decoded.replace("`", "")
    for name, (weight, pattern) in FAMILIES.items():
        if pattern.search(corpus):
            f.families.append(name)
            f.score += weight
            f.techniques += TECHNIQUES.get(name, [])
    f.score = min(f.score, 100)
    f.techniques = list(dict.fromkeys(["T1059.001", *f.techniques]))
    return f


def severity_for(score: int) -> str | None:
    if score >= 80:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 30:
        return "medium"
    return None
