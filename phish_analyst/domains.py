"""Domain helpers: registrable domain, lookalike detection, free-mail lists."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from urllib.parse import urlsplit

# Two-level public suffixes we care about. Not the full Public Suffix List, but
# enough for UK and common international mail. Add more in config if needed.
_TWO_LEVEL = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "ltd.uk", "plc.uk", "me.uk", "net.uk", "nhs.uk", "police.uk",
    "com.au", "net.au", "org.au", "co.nz", "co.za", "com.br", "co.in", "co.jp", "com.cn", "com.tr",
}

FREEMAIL = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "hotmail.co.uk", "live.com", "live.co.uk",
    "yahoo.com", "yahoo.co.uk", "aol.com", "icloud.com", "me.com", "proton.me", "protonmail.com",
    "gmx.com", "mail.com", "yandex.com", "zoho.com",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "rb.gy", "tiny.cc", "s.id", "t.ly", "lnkd.in",
}

# Free file hosts and site builders that attackers use to host phishing pages.
ABUSED_HOSTS = {
    "firebasestorage.googleapis.com", "storage.googleapis.com", "web.app", "pages.dev", "workers.dev",
    "netlify.app", "vercel.app", "github.io", "glitch.me", "repl.co", "weebly.com", "wixsite.com",
    "000webhostapp.com", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "blogspot.com", "sites.google.com",
    "forms.gle", "docs.google.com", "dropboxusercontent.com", "ipfs.io",
}

_HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "7": "t", "8": "b", "@": "a"})


def registrable(domain: str) -> str:
    """'mail.login.northbank.co.uk' -> 'northbank.co.uk' (best effort)."""
    d = (domain or "").lower().strip(".")
    if not d or is_ip(d):
        return d
    parts = d.split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else d


def label(domain: str) -> str:
    """The name part of a registrable domain: 'northbank.co.uk' -> 'northbank'."""
    return registrable(domain).split(".")[0]


def same_org(a: str, b: str) -> bool:
    return bool(a) and bool(b) and registrable(a) == registrable(b)


def is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def host_of(url: str) -> str:
    u = url.strip()
    if u.lower().startswith("hxxp"):
        u = "http" + u[4:]
    if "://" not in u and not u.lower().startswith(("mailto:", "tel:")):
        u = "http://" + u
    try:
        host = urlsplit(u).hostname or ""
    except ValueError:
        host = ""
    return host.lower()


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def normalise(name: str) -> str:
    return name.lower().translate(_HOMOGLYPHS).replace("rn", "m").replace("vv", "w").replace("-", "")


def load_brands(path: str | Path | None = None) -> dict[str, list[str]]:
    """Brand name -> list of that brand's real domains."""
    p = Path(path) if path else Path(__file__).parent / "data" / "brands.json"
    return json.loads(p.read_text())


def lookalike(domain: str, brands: dict[str, list[str]]) -> tuple[str, str, str] | None:
    """If `domain` imitates a protected brand, return (brand, real_domain, reason)."""
    if not domain:
        return None
    reg = registrable(domain)
    for brand, real_domains in brands.items():
        if any(same_org(reg, r) for r in real_domains):
            return None  # it IS the real brand
    name = label(domain)
    full = domain.lower()
    for brand, real_domains in brands.items():
        for real in real_domains:
            real_name = label(real)
            if len(real_name) < 4:
                continue
            if domain.startswith("xn--") or ".xn--" in domain:
                if normalise(name) == normalise(real_name):
                    return brand, real, "uses look-alike international characters (punycode)"
            if name == real_name:
                return brand, real, f"same name as {real} but a different ending"
            if normalise(name) == normalise(real_name):
                return brand, real, f"swaps look-alike characters to imitate {real}"
            if len(name) >= 5 and levenshtein(name, real_name) <= (1 if len(real_name) < 7 else 2):
                return brand, real, f"one or two letters away from {real}"
            if len(real_name) >= 6 and real_name in normalise(full.replace(".", "-")):
                return brand, real, f"contains '{real_name}' but is not {real}"
    return None


def brand_in_text(text: str, brands: dict[str, list[str]]) -> list[str]:
    t = (text or "").lower()
    return [b for b in brands if b.lower() in t]
