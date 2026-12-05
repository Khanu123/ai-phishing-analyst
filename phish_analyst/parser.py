"""Parse a raw email (.eml) into a structure the checks can work with.

Nothing in here trusts the email. Every string that comes out of it is data
written by a possible attacker, and the rest of the code treats it that way.
"""
from __future__ import annotations

import hashlib
import io
import re
import zipfile
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path

URL_RE = re.compile(r"""(?i)\b((?:https?://|hxxps?://|www\.)[^\s<>"'()]+)""")


@dataclass
class Link:
    href: str
    text: str = ""           # visible anchor text, if it came from an <a> tag
    source: str = "html"     # "html" or "text"


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str
    data: bytes = field(repr=False, default=b"")
    inner_files: list[str] = field(default_factory=list)  # names inside a zip


@dataclass
class ParsedEmail:
    message_id: str
    subject: str
    from_name: str
    from_addr: str
    reply_to: str
    return_path: str
    to: list[str]
    date: str
    auth_results: dict[str, str]          # {"spf": "fail", "dkim": "none", ...}
    received_count: int
    text_body: str                        # visible text (plain part, or HTML with hidden bits removed)
    hidden_text: list[str]                # text hidden from the reader in the HTML
    html_comments: list[str]
    links: list[Link]
    attachments: list[Attachment]
    raw_headers: dict[str, str]

    @property
    def from_domain(self) -> str:
        return domain_of(self.from_addr)

    @property
    def reply_to_domain(self) -> str:
        return domain_of(self.reply_to)

    @property
    def return_path_domain(self) -> str:
        return domain_of(self.return_path)

    def summary(self) -> dict:
        """A safe, compact view for reports and for the AI (no attachment bytes)."""
        return {
            "message_id": self.message_id,
            "subject": self.subject,
            "from": f"{self.from_name} <{self.from_addr}>".strip(),
            "reply_to": self.reply_to,
            "return_path": self.return_path,
            "to": self.to,
            "date": self.date,
            "authentication_results": self.auth_results,
            "link_count": len(self.links),
            "attachments": [
                {"filename": a.filename, "content_type": a.content_type, "size": a.size,
                 "sha256": a.sha256, "inner_files": a.inner_files}
                for a in self.attachments
            ],
        }


def domain_of(addr: str) -> str:
    addr = (addr or "").strip().strip("<>").lower()
    return addr.rsplit("@", 1)[1] if "@" in addr else ""


# --------------------------------------------------------------------------- HTML

_HIDDEN_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$)"
    r"|font-size\s*:\s*[01](?:\.\d+)?(?:px|pt|em)?\s*(?:;|$)"
    r"|max-height\s*:\s*0|height\s*:\s*0(?:px)?\s*;?\s*overflow\s*:\s*hidden",
    re.I,
)
# Text colour and background are inherited, like in a browser: each piece of text uses the
# nearest colour and nearest background set above it. White text counts as hidden only when
# its nearest background is white or unset, so an inner element can undo a white default.
_COLOUR = re.compile(r"(?<![-\w])color\s*:\s*([^;]+)", re.I)
_BACKGROUND = re.compile(r"background(?:-color)?\s*:\s*([^;]+)", re.I)
_WHITE = re.compile(r"^\s*(?:#fff(?:fff)?|white|rgb\(\s*255\s*,\s*255\s*,\s*255\s*\))\s*(?:!important)?\s*$", re.I)
_NO_BG = re.compile(r"^\s*(?:transparent|none|inherit|initial|unset)\s*(?:!important)?\s*$", re.I)


def _colours(tag: str, a: dict) -> tuple[str | None, str | None]:
    """The text colour and background this element sets, or None where it sets none."""
    style = a.get("style", "")
    m = _COLOUR.search(style)
    colour = m.group(1) if m else (a.get("color") if tag == "font" else a.get("text") if tag == "body" else None)
    m = _BACKGROUND.search(style)
    bg = m.group(1) if m else a.get("bgcolor") or None
    if bg is not None and _NO_BG.match(bg):
        bg = None
    return colour, bg


_VOID = {"br", "img", "hr", "meta", "link", "input", "area", "base", "col", "embed", "source", "wbr"}
_SKIP = {"script", "style", "head", "title"}


class _HTMLExtractor(HTMLParser):
    """Splits HTML into visible text, hidden text, comments and links."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[tuple[str, bool]] = []   # (tag, hidden-or-skipped)
        self.paint: list[tuple[str | None, str | None]] = []  # (colour, background) per open element
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self.comments: list[str] = []
        self.links: list[Link] = []
        self._a_href: str | None = None
        self._a_text: list[str] = []
        self.forms = 0
        self.password_inputs = 0

    def _hidden_now(self) -> bool:
        return any(h for _, h in self.stack) or self._white_on_white()

    def _white_on_white(self) -> bool:
        colour = next((c for c, _ in reversed(self.paint) if c), None)
        bg = next((b for _, b in reversed(self.paint) if b), None)
        return bool(colour and _WHITE.match(colour)) and (bg is None or bool(_WHITE.match(bg)))

    def handle_starttag(self, tag, attrs):
        a = {k.lower(): (v or "") for k, v in attrs}
        style = a.get("style", "")
        hidden = tag in _SKIP or "hidden" in a or bool(_HIDDEN_STYLE.search(style))
        if tag == "a" and a.get("href"):
            self._a_href, self._a_text = a["href"].strip(), []
        if tag == "form":
            self.forms += 1
        if tag == "input" and a.get("type", "").lower() == "password":
            self.password_inputs += 1
        if tag in ("br", "p", "div", "tr", "li"):
            (self.hidden if self._hidden_now() else self.visible).append("\n")
        if tag not in _VOID:
            self.stack.append((tag, hidden))
            self.paint.append(_colours(tag, a))

    def handle_endtag(self, tag):
        if tag == "a" and self._a_href is not None:
            self.links.append(Link(self._a_href, " ".join("".join(self._a_text).split())))
            self._a_href = None
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                del self.paint[i:]
                break

    def handle_data(self, data):
        if not data.strip():
            (self.visible).append(data)
            return
        skipped = any(t in _SKIP for t, _ in self.stack)
        if skipped:
            return
        if self._hidden_now():
            self.hidden.append(data.strip())
        else:
            self.visible.append(data)
            if self._a_href is not None:
                self._a_text.append(data)

    def handle_comment(self, data):
        if data.strip():
            self.comments.append(data.strip())


def analyse_html(html: str) -> _HTMLExtractor:
    ex = _HTMLExtractor()
    try:
        ex.feed(html)
        ex.close()
    except Exception:  # malformed HTML must never crash the analysis
        pass
    return ex


def _clean_text(s: str) -> str:
    lines = [" ".join(l.split()) for l in s.splitlines()]
    out, blank = [], False
    for l in lines:
        if l:
            out.append(l)
            blank = False
        elif not blank:
            out.append("")
            blank = True
    return "\n".join(out).strip()


# --------------------------------------------------------------------------- email

def _auth_results(msg: EmailMessage) -> dict[str, str]:
    res: dict[str, str] = {}
    headers = msg.get_all("Authentication-Results") or []
    for h in headers:
        for mech in ("spf", "dkim", "dmarc"):
            m = re.search(rf"\b{mech}\s*=\s*([a-z]+)", str(h), re.I)
            if m and mech not in res:
                res[mech] = m.group(1).lower()
    spf_hdr = msg.get("Received-SPF")
    if "spf" not in res and spf_hdr:
        m = re.match(r"\s*([a-z]+)", str(spf_hdr), re.I)
        if m:
            res["spf"] = m.group(1).lower()
    return res


def parse_bytes(raw: bytes) -> ParsedEmail:
    msg: EmailMessage = BytesParser(policy=policy.default).parsebytes(raw)  # type: ignore[assignment]

    from_name, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))
    to = [a for _, a in getaddresses([str(v) for v in (msg.get_all("To") or [])]) if a]

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[Attachment] = []

    for part in msg.walk():
        if part.is_multipart():
            continue
        ctype = part.get_content_type()
        disp = part.get_content_disposition()
        filename = part.get_filename()
        if disp == "attachment" or (filename and disp != "inline") or (filename and not ctype.startswith("text/")):
            data = part.get_payload(decode=True) or b""
            inner: list[str] = []
            if (filename or "").lower().endswith(".zip"):
                try:
                    with zipfile.ZipFile(io.BytesIO(data)) as z:
                        inner = z.namelist()[:50]
                except Exception:
                    inner = ["<unreadable or encrypted zip>"]
            attachments.append(Attachment(filename or "(no name)", ctype, len(data),
                                          hashlib.sha256(data).hexdigest(), data, inner))
            continue
        try:
            content = part.get_content()
        except Exception:
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if ctype == "text/html":
            html_parts.append(content)
        elif ctype == "text/plain":
            plain_parts.append(content)

    hidden: list[str] = []
    comments: list[str] = []
    links: list[Link] = []
    visible_html = ""
    for h in html_parts:
        ex = analyse_html(h)
        hidden += ex.hidden
        comments += ex.comments
        links += ex.links
        visible_html += "".join(ex.visible) + "\n"

    text_body = _clean_text(visible_html) if html_parts else _clean_text("\n".join(plain_parts))
    # Links written as plain text (in either part) that were not already found in <a> tags.
    seen = {l.href for l in links}
    for t in plain_parts + [visible_html]:
        for m in URL_RE.finditer(t):
            u = m.group(1).rstrip(".,;:!?")
            if u not in seen:
                links.append(Link(u, "", "text"))
                seen.add(u)

    return ParsedEmail(
        message_id=str(msg.get("Message-ID", "")).strip(),
        subject=str(msg.get("Subject", "")).strip(),
        from_name=from_name.strip(),
        from_addr=from_addr.strip().lower(),
        reply_to=reply_to.strip().lower(),
        return_path=return_path.strip().lower(),
        to=to,
        date=str(msg.get("Date", "")),
        auth_results=_auth_results(msg),
        received_count=len(msg.get_all("Received") or []),
        text_body=text_body,
        hidden_text=[h for h in hidden if h],
        html_comments=comments,
        links=links,
        attachments=attachments,
        raw_headers={k: str(v) for k, v in msg.items()},
    )


def parse_file(path: str | Path) -> ParsedEmail:
    return parse_bytes(Path(path).read_bytes())
