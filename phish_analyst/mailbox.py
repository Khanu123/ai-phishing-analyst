"""Watch a phishing-report mailbox over IMAP and analyse each new email.

Typical setup: staff forward suspicious emails (as attachments) to
phishing@yourcompany, or use the "Report phishing" button that sends them there.
This module logs in to that ONE mailbox, read-only by default, and analyses
anything unseen.

Settings (environment variables):
  IMAP_HOST, IMAP_USER, IMAP_PASSWORD   (use an app password, never your main one)
  IMAP_FOLDER (default INBOX)
"""
from __future__ import annotations

import imaplib
import os
import time
from email import policy
from email.parser import BytesParser
from typing import Callable, Iterator


def _reported_messages(raw: bytes) -> list[bytes]:
    """If the report wraps the original as an attached .eml, analyse the original, not the wrapper."""
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    inner = []
    for part in msg.walk():
        if part.get_content_type() == "message/rfc822":
            payload = part.get_payload()
            if isinstance(payload, list) and payload:
                inner.append(bytes(payload[0]))
        elif (part.get_filename() or "").lower().endswith(".eml"):
            inner.append(part.get_payload(decode=True) or b"")
    return inner or [raw]


def fetch_unseen(host: str, user: str, password: str, folder: str = "INBOX",
                 mark_seen: bool = False) -> Iterator[tuple[str, bytes]]:
    with imaplib.IMAP4_SSL(host) as imap:
        imap.login(user, password)
        imap.select(folder, readonly=not mark_seen)
        typ, data = imap.search(None, "UNSEEN")
        for num in (data[0] or b"").split():
            typ, msg_data = imap.fetch(num, "(BODY.PEEK[])" if not mark_seen else "(RFC822)")
            for item in msg_data:
                if isinstance(item, tuple):
                    for i, original in enumerate(_reported_messages(item[1])):
                        yield f"imap:{folder}:{num.decode()}:{i}", original


def watch(handle: Callable[[str, bytes], None], interval: int = 60, once: bool = False,
          mark_seen: bool = True) -> None:
    host, user, pw = os.environ.get("IMAP_HOST"), os.environ.get("IMAP_USER"), os.environ.get("IMAP_PASSWORD")
    if not (host and user and pw):
        raise SystemExit("Set IMAP_HOST, IMAP_USER and IMAP_PASSWORD first (see .env.example).")
    folder = os.environ.get("IMAP_FOLDER", "INBOX")
    while True:
        for source, raw in fetch_unseen(host, user, pw, folder, mark_seen=mark_seen):
            handle(source, raw)
        if once:
            return
        time.sleep(interval)
