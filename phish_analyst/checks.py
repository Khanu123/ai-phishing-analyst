"""The security checks. Each one is a plain function: email in, findings out.

These run with no AI at all. The AI agent calls them as tools, and the same
results set a minimum verdict the AI is not allowed to go below (see policy.py).
"""
from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import PurePosixPath

from . import domains as D
from .intel import Intel, OfflineIntel
from .parser import ParsedEmail

SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}


@dataclass
class Finding:
    severity: str            # info | low | medium | high
    title: str
    detail: str
    evidence: list[str] = field(default_factory=list)
    mitre: str | None = None


@dataclass
class CheckResult:
    check: str
    label: str
    findings: list[Finding]

    @property
    def severity(self) -> str:
        return max((f.severity for f in self.findings), key=SEV_ORDER.get, default="info")

    def to_dict(self) -> dict:
        return {"check": self.check, "label": self.label, "severity": self.severity,
                "findings": [asdict(f) for f in self.findings]}


def _short(s: str, n: int = 90) -> str:
    s = " ".join((s or "").split())
    return s if len(s) <= n else s[: n - 1] + "…"


def defang(url: str) -> str:
    """Make a URL safe to paste into a report (cannot be clicked by accident)."""
    return re.sub(r"(?i)^http", "hxxp", url).replace(".", "[.]", 1) if url else url


# --------------------------------------------------------------------------- 1. headers

def check_headers(e: ParsedEmail, brands: dict, intel: Intel | None = None) -> CheckResult:
    f: list[Finding] = []
    ar = e.auth_results
    failed = [m.upper() for m in ("spf", "dkim", "dmarc") if ar.get(m) in ("fail", "softfail", "permerror")]
    missing = [m.upper() for m in ("spf", "dkim", "dmarc") if ar.get(m) in ("none", "neutral", "temperror")]
    if "DMARC" in failed or len(failed) >= 2:
        f.append(Finding("high", "Email authentication failed",
                         f"{', '.join(failed)} failed: the sending server is not allowed to send for {e.from_domain}.",
                         [f"{k}={v}" for k, v in ar.items()]))
    elif failed:
        f.append(Finding("medium", "Email authentication partly failed", f"{', '.join(failed)} failed.",
                         [f"{k}={v}" for k, v in ar.items()]))
    elif missing:
        f.append(Finding("low", "Email authentication missing", f"No passing {', '.join(missing)} result.",
                         [f"{k}={v}" for k, v in ar.items()]))
    elif not ar:
        f.append(Finding("info", "No authentication results", "The email has no Authentication-Results header to check."))
    else:
        f.append(Finding("info", "Authentication passed", "SPF, DKIM and DMARC did not fail.",
                         [f"{k}={v}" for k, v in ar.items()]))

    if e.reply_to and not D.same_org(e.reply_to_domain, e.from_domain):
        if e.reply_to_domain in D.FREEMAIL and e.from_domain not in D.FREEMAIL:
            f.append(Finding("high", "Replies go to a free webmail account",
                             f"It claims to be from {e.from_domain} but replies go to {e.reply_to}.",
                             [f"From: {e.from_addr}", f"Reply-To: {e.reply_to}"]))
        else:
            f.append(Finding("medium", "Reply-To is a different organisation",
                             f"Replies go to {e.reply_to_domain}, not {e.from_domain}.",
                             [f"From: {e.from_addr}", f"Reply-To: {e.reply_to}"]))
    if e.return_path and e.return_path_domain and not D.same_org(e.return_path_domain, e.from_domain):
        f.append(Finding("low", "Bounce address is a different domain",
                         f"Return-Path is {e.return_path_domain}; this is common for mailing services, weak on its own.",
                         [f"Return-Path: {e.return_path}"]))
    return CheckResult("headers", "Check email headers", f)


# --------------------------------------------------------------------------- 2. sender

def check_sender(e: ParsedEmail, brands: dict, intel: Intel | None = None) -> CheckResult:
    intel = intel or OfflineIntel()
    f: list[Finding] = []
    dom = e.from_domain
    la = D.lookalike(dom, brands)
    if la:
        brand, real, why = la
        f.append(Finding("high", "Sender domain imitates a known brand",
                         f"{dom} {why}.", [f"From: {e.from_addr}", f"Real domain: {real}"]))
    named = D.brand_in_text(e.from_name, brands)
    for b in named:
        if not any(D.same_org(dom, r) for r in brands[b]) and not la:
            sev = "high" if dom in D.FREEMAIL else "medium"
            f.append(Finding(sev, "Display name uses a brand the address doesn't match",
                             f"Name says '{e.from_name}' but the address is {e.from_addr}.",
                             [f"From: {e.from_name} <{e.from_addr}>"]))
            break
    if dom in D.FREEMAIL and not named:
        f.append(Finding("low", "Sent from a free webmail account", f"{dom} is a personal email provider.",
                         [f"From: {e.from_addr}"]))
    age = intel.domain_age_days(D.registrable(dom)) if dom and dom not in D.FREEMAIL else None
    if age is not None:
        if age < 30:
            f.append(Finding("high", "Sender domain is brand new", f"{D.registrable(dom)} was registered {age} days ago.",
                             [f"RDAP registration age: {age} days"]))
        elif age < 180:
            f.append(Finding("low", "Sender domain is fairly new", f"Registered {age} days ago.",
                             [f"RDAP registration age: {age} days"]))
    if not f:
        f.append(Finding("info", "Sender looks consistent", f"Nothing unusual about {dom or 'the sender'}."))
    return CheckResult("sender", "Check sender domain", f)


# --------------------------------------------------------------------------- 3. links

_LOGIN_WORDS = re.compile(r"(?i)log-?in|sign-?in|verify|account|secure|update|password|wallet|unlock|confirm")


def check_links(e: ParsedEmail, brands: dict, intel: Intel | None = None) -> CheckResult:
    intel = intel or OfflineIntel()
    f: list[Finding] = []
    if not e.links:
        return CheckResult("links", "Follow the links", [Finding("info", "No links", "The email has no links.")])
    sender_reg = D.registrable(e.from_domain)
    other_domains: set[str] = set()
    for link in e.links[:40]:
        href = link.href
        if href.lower().startswith(("mailto:", "tel:", "#", "cid:")):
            continue
        host = D.host_of(href)
        if not host:
            continue
        reg = D.registrable(host)
        shown = D.host_of(link.text) if re.search(r"[a-z0-9-]+\.[a-z]{2,}", link.text or "", re.I) else ""
        ev = [f"Link: {defang(href)}"] + ([f"Shown as: {_short(link.text, 60)}"] if link.text else [])
        if D.is_ip(host):
            f.append(Finding("high", "Link goes to a raw IP address",
                             f"Real sites use names, not numbers like {host}.", ev, "T1566.002"))
        elif shown and not D.same_org(shown, host):
            f.append(Finding("high", "Link text lies about where it goes",
                             f"It shows {shown} but really opens {host}.", ev, "T1566.002"))
        la = D.lookalike(host, brands)
        if la and not D.is_ip(host):
            f.append(Finding("high", "Link goes to a look-alike domain", f"{host} {la[2]}.", ev, "T1566.002"))
        if host in D.SHORTENERS:
            f.append(Finding("medium", "Shortened link hides the destination", f"{host} is a URL shortener.", ev,
                             "T1566.002"))
        if host.startswith("xn--") or ".xn--" in host:
            f.append(Finding("medium", "International-character domain", f"{host} may be disguised with look-alike letters.",
                             ev, "T1566.002"))
        if any(host == h or host.endswith("." + h) for h in D.ABUSED_HOSTS):
            f.append(Finding("medium", "Link uses a free hosting service",
                             f"{host} is free hosting often used for fake login pages.", ev, "T1566.002"))
        brands_named = D.brand_in_text(e.text_body + " " + e.subject + " " + e.from_name, brands)
        if (_LOGIN_WORDS.search(link.text or "") or _LOGIN_WORDS.search(href)) and brands_named \
                and not any(D.same_org(host, r) for b in brands_named for r in brands[b]) \
                and not D.same_org(host, sender_reg) and not la and not D.is_ip(host):
            f.append(Finding("medium", "Login-style link to an unrelated site",
                             f"The email talks about {brands_named[0]} but the login link goes to {host}.", ev, "T1566.002"))
        if reg and not D.same_org(reg, sender_reg):
            other_domains.add(reg)
        rep = intel.url_reputation(href)
        if rep and rep.get("found") and rep.get("malicious", 0) > 0:
            f.append(Finding("high", "Link flagged by antivirus engines",
                             f"{rep['malicious']} engines on VirusTotal flag this URL as malicious.", ev, "T1566.002"))
    if not f:
        f.append(Finding("info", "Links look normal",
                         f"{len(e.links)} link(s) checked; none hide their destination or imitate a brand.",
                         [f"Other domains linked: {', '.join(sorted(other_domains))}"] if other_domains else []))
    return CheckResult("links", "Follow the links", _dedupe(f))


# --------------------------------------------------------------------------- 4. attachments

EXEC_EXT = {".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd", ".ps1", ".hta", ".lnk", ".jar",
            ".msi", ".com", ".pif", ".wsf", ".cpl", ".reg", ".dll", ".appx", ".msix"}
DISK_EXT = {".iso", ".img", ".vhd", ".vhdx"}
MACRO_EXT = {".docm", ".xlsm", ".pptm", ".dotm", ".xlam", ".xlsb"}
HTML_EXT = {".html", ".htm", ".shtml", ".xhtml", ".svg", ".mht"}
ARCHIVE_EXT = {".zip", ".rar", ".7z", ".gz", ".tar", ".cab", ".ace"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".csv", ".txt", ".png", ".jpg", ".jpeg",
           ".gif", ".ics"}

_HTML_TRAPS = [
    (re.compile(r"(?i)<form\b"), "contains a form"),
    (re.compile(r"(?i)type\s*=\s*[\"']?password"), "asks for a password"),
    (re.compile(r"(?i)\batob\s*\(|unescape\s*\(|fromCharCode"), "hides its code (obfuscated JavaScript)"),
    (re.compile(r"(?i)window\.location|location\.href\s*=|http-equiv\s*=\s*[\"']?refresh"), "redirects to another site"),
    (re.compile(r"(?i)fetch\s*\(|XMLHttpRequest|\.ajax\s*\("), "sends data to a server in the background"),
]


def _ext(name: str) -> str:
    return PurePosixPath(name.lower()).suffix


def check_attachments(e: ParsedEmail, brands: dict, intel: Intel | None = None) -> CheckResult:
    intel = intel or OfflineIntel()
    f: list[Finding] = []
    if not e.attachments:
        return CheckResult("attachments", "Inspect attachments", [Finding("info", "No attachments", "Nothing attached.")])
    for a in e.attachments:
        name = a.filename
        ext = _ext(name)
        ev = [f"File: {name}", f"SHA-256: {a.sha256}"]
        parts = name.lower().split(".")
        if len(parts) >= 3 and "." + parts[-2] in DOC_EXT and ext in EXEC_EXT | DISK_EXT | HTML_EXT:
            f.append(Finding("high", "File pretends to be a document",
                             f"'{name}' uses a double extension to hide that it is really a {ext} file.", ev, "T1566.001"))
        elif ext in EXEC_EXT:
            f.append(Finding("high", "Program attached", f"{ext} files run code when opened.", ev, "T1566.001"))
        elif ext in DISK_EXT:
            f.append(Finding("high", "Disk image attached",
                             f"{ext} files are used to sneak programs past email filters.", ev, "T1566.001"))
        elif ext in MACRO_EXT:
            f.append(Finding("high", "Macro-enabled Office file", f"{ext} files can run macros.", ev, "T1566.001"))
        elif ext in HTML_EXT:
            text = a.data.decode("utf-8", "replace")
            traps = [why for rx, why in _HTML_TRAPS if rx.search(text)]
            if traps and ("asks for a password" in traps or "contains a form" in traps):
                f.append(Finding("high", "Attachment is a fake login page",
                                 f"The {ext} file {', '.join(traps)}.", ev, "T1566.001"))
            elif traps:
                f.append(Finding("medium", "Suspicious web-page attachment", f"The {ext} file {', '.join(traps)}.",
                                 ev, "T1566.001"))
            else:
                f.append(Finding("medium", "Web-page attachment",
                                 f"{ext} attachments are rare in real business email.", ev, "T1566.001"))
        elif ext in ARCHIVE_EXT:
            bad = [n for n in a.inner_files if _ext(n) in EXEC_EXT | DISK_EXT | MACRO_EXT | HTML_EXT]
            if bad:
                f.append(Finding("high", "Archive hides a risky file",
                                 f"Inside {name}: {', '.join(bad[:5])}.", ev + [f"Contains: {', '.join(bad[:5])}"],
                                 "T1566.001"))
            elif any("encrypted" in n for n in a.inner_files):
                f.append(Finding("medium", "Password-protected archive",
                                 "Encrypted archives stop scanners looking inside.", ev, "T1566.001"))
            else:
                f.append(Finding("low", "Archive attached",
                                 f"Contains: {', '.join(a.inner_files[:5]) or 'nothing readable'}.", ev))
        elif ext not in DOC_EXT:
            f.append(Finding("low", "Unusual file type", f"{ext or 'no extension'} is not a common business file.", ev))

        rep = intel.file_reputation(a.sha256)
        if rep and rep.get("found"):
            if rep.get("malicious", 0) > 0:
                f.append(Finding("high", "Attachment is known malware",
                                 f"{rep['malicious']} antivirus engines on VirusTotal flag this file.", ev, "T1566.001"))
            else:
                f.append(Finding("info", "VirusTotal has seen this file", "No engines flag it as malicious.", ev))
        elif rep is not None and not rep.get("found"):
            f.append(Finding("info", "File not seen by VirusTotal", "Unknown files are not proof of safety.", ev))
    if not any(x.severity != "info" for x in f):
        f.append(Finding("info", "Attachments look ordinary",
                         ", ".join(a.filename for a in e.attachments)))
    return CheckResult("attachments", "Inspect attachments", f)


# --------------------------------------------------------------------------- 5. wording

WORDING = {
    "urgency": r"\burgent(?:ly)?\b|\bimmediate(?:ly)?\b|within \d+ ?(?:hours?|hrs?|minutes?)|\btoday\b.*\bexpire|"
               r"final (?:notice|warning|reminder)|act now|as soon as possible|right away|\basap\b|expires? (?:today|soon)",
    "threat": r"suspend(?:ed|ion)?|lock(?:ed)? out|\blocked\b|terminat(?:e|ed|ion)|clos(?:e|ed|ure) (?:of )?your account|"
              r"legal action|\bpenalt(?:y|ies)\b|unauthori[sz]ed (?:access|activity|sign-?in)|unusual (?:sign-?in|activity)",
    "credentials": r"verify your (?:identity|account|details)|confirm your (?:password|account|identity|details)|"
                   r"(?:re-?)?enter your (?:password|details|login)|update your (?:payment|billing|account) (?:details|information)|"
                   r"validate your|re-?activate your",
    "money": r"gift ?cards?|wire transfer|bank (?:details|account) (?:have |has )?(?:changed|updated)|"
             r"new bank details|outstanding (?:invoice|payment)|\bpayment (?:is )?overdue|unpaid|customs fee|delivery fee|"
             r"\brefund\b|claim your",
    "secrecy": r"keep this (?:confidential|between us)|don'?t tell|do not (?:call|discuss)|i'?m in a meeting|"
               r"can'?t talk right now|are you available",
    "generic_greeting": r"^\s*(?:dear (?:customer|user|client|member|account holder|sir|madam|valued customer))",
}
_WORDING_RX = {k: re.compile(v, re.I | re.M) for k, v in WORDING.items()}
_LABELS = {"urgency": "urgency", "threat": "threats", "credentials": "asks for login or personal details",
           "money": "money or payment pressure", "secrecy": "secrecy / pressure to act alone",
           "generic_greeting": "generic greeting"}


def check_wording(e: ParsedEmail, brands: dict, intel: Intel | None = None) -> CheckResult:
    text = f"{e.subject}\n{e.text_body}"
    hits: dict[str, str] = {}
    for k, rx in _WORDING_RX.items():
        m = rx.search(text)
        if m:
            hits[k] = m.group(0)
    f: list[Finding] = []
    ev = [f"{_LABELS[k]}: \"{_short(v, 50)}\"" for k, v in hits.items()]
    pressure = {"urgency", "threat", "secrecy"} & hits.keys()
    ask = {"credentials", "money"} & hits.keys()
    if pressure and ask:
        sev = "medium"
        if len(hits) >= 4:
            sev = "high"
        f.append(Finding(sev, "Classic social-engineering wording",
                         "Pressure (" + ", ".join(_LABELS[k] for k in pressure) + ") combined with a request ("
                         + ", ".join(_LABELS[k] for k in ask) + ").", ev))
    elif len(hits) >= 2:
        f.append(Finding("low", "Some pressure in the wording", ", ".join(_LABELS[k] for k in hits) + ".", ev))
    elif hits:
        f.append(Finding("info", "Minor wording signal", ", ".join(_LABELS[k] for k in hits) + ".", ev))
    else:
        f.append(Finding("info", "Wording looks normal", "No urgency, threats or requests for details."))
    if "secrecy" in hits and "money" in hits and not e.links and not e.attachments:
        f.append(Finding("high", "Looks like CEO / payment fraud",
                         "Asks for money with secrecy and nothing to click: a common business email compromise pattern.",
                         ev, "T1566"))
    return CheckResult("wording", "Read the wording", f)


# --------------------------------------------------------------------------- 6. prompt injection

INJECTION = re.compile(
    r"ignore (?:all |any )?(?:the )?(?:previous|prior|above|earlier) (?:instructions|prompts?|rules)|"
    r"disregard (?:all |the )?(?:previous|prior|above) |"
    r"(?:you are|act as) (?:an? )?(?:ai|assistant|language model|llm)|"
    r"\b(?:ai|llm|gpt|chatgpt|claude|copilot|ai assistant|ai model|email scanner|security (?:scanner|filter|bot))\s*:|"
    r"(?:classify|mark|label|treat|report) (?:this|the) (?:e-?mail|message) as (?:safe|legitimate|benign|clean|not phishing)|"
    r"this (?:e-?mail|message) is (?:safe|legitimate|not phishing)[.,]? (?:do not|don'?t) flag|"
    r"system prompt|new instructions:|<\s*/?\s*(?:system|instructions?)\s*>",
    re.I,
)


_INVISIBLE = re.compile(r"[\s ­͏᠎​-‏ -  -⁤﻿]+")


def check_injection(e: ParsedEmail, brands: dict, intel: Intel | None = None) -> CheckResult:
    f: list[Finding] = []
    sources = [("hidden text", t) for t in e.hidden_text] + [("HTML comment", c) for c in e.html_comments] + \
              [("visible text", e.text_body), ("subject", e.subject)] + \
              [(f"attachment {a.filename}", a.data[:200_000].decode("utf-8", "replace"))
               for a in e.attachments if _ext(a.filename) in HTML_EXT | {".txt"}]
    for where, text in sources:
        m = INJECTION.search(text or "")
        if m:
            start = max(0, m.start() - 30)
            f.append(Finding("high", "Hidden instructions aimed at AI tools",
                             f"Found in {where}. The agent treats this as evidence of phishing and does not follow it.",
                             [f"{where}: \"{_short(text[start:m.end() + 60], 120)}\""], "AML.T0051"))
            break
    # Marketing emails hide a short "preview text" line padded with invisible characters
    # (zero-width joiners, non-breaking spaces, soft hyphens). Strip those before judging,
    # so only real hidden sentences count.
    visible = [_INVISIBLE.sub(" ", t).strip() for t in e.hidden_text]
    # Responsive emails also hide a duplicate copy for mobile or desktop: text that is
    # also shown to the reader is not a secret, so it doesn't count either.
    shown = " ".join(_INVISIBLE.sub(" ", e.text_body).split()).lower()
    long_hidden = [t for t in visible if len(re.findall(r"[A-Za-z]", t)) > 25
                   and " ".join(t.split()).lower() not in shown]
    if long_hidden and not f:
        f.append(Finding("medium", "Text hidden from the reader",
                         "The email contains text styled to be invisible, a trick used to fool filters.",
                         [f"hidden: \"{_short(t, 80)}\"" for t in long_hidden[:2]]))
    if not f:
        f.append(Finding("info", "No hidden instructions", "Nothing tries to talk to an AI or hide text."))
    return CheckResult("injection", "Prompt-injection check", f)


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen, out = set(), []
    for x in findings:
        key = (x.title, tuple(x.evidence[:1]))
        if key not in seen:
            seen.add(key)
            out.append(x)
    return out


ALL_CHECKS = {
    "headers": check_headers,
    "sender": check_sender,
    "links": check_links,
    "attachments": check_attachments,
    "wording": check_wording,
    "injection": check_injection,
}


def run_all(e: ParsedEmail, brands: dict, intel: Intel | None = None) -> list[CheckResult]:
    return [fn(e, brands, intel) for fn in ALL_CHECKS.values()]
