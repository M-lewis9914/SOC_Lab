from __future__ import annotations

import math
import re
from collections import Counter

from app.core.util import basename

FEATURE_NAMES = [
    "length", "entropy", "base64_tokens", "n_args", "has_url", "has_ip_literal", "obfuscation_chars",
    "concat_quotes", "pair_rarity", "user_writable_image", "upper_ratio",
]
B64_TOKEN = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
URL = re.compile(r"(?i)https?://")
IP_LITERAL = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
USER_WRITABLE = re.compile(r"(?i)\\(users|temp|programdata|appdata|public)\\")


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def pair_key(parent: str | None, image: str | None) -> str:
    return f"{basename(parent)}>{basename(image)}"


def cmdline_features(cmd: str | None, parent: str | None, image: str | None, pair_counts: dict[str, int],
                     total_pairs: int) -> list[float]:
    c = cmd or ""
    letters = [ch for ch in c if ch.isalpha()]
    pc = pair_counts.get(pair_key(parent, image), 0)
    rarity = -math.log((pc + 1) / (total_pairs + len(pair_counts) + 1))
    return [
        math.log1p(len(c)),
        shannon_entropy(c),
        float(len(B64_TOKEN.findall(c))),
        float(min(len(c.split()), 60)),
        1.0 if URL.search(c) else 0.0,
        1.0 if IP_LITERAL.search(c) else 0.0,
        float(c.count("^") + c.count("`")),
        float(len(re.findall(r"['\"]\s*\+\s*['\"]", c))),
        rarity,
        1.0 if USER_WRITABLE.search(image or "") else 0.0,
        (sum(ch.isupper() for ch in letters) / len(letters)) if letters else 0.0,
    ]
