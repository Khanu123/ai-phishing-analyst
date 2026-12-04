"""Turns check results into a verdict, and keeps the AI honest.

Two layers:
  1. score_checks()  - a rule-based score from the evidence. Works with no AI.
  2. apply_policy()  - takes the AI's verdict and makes sure it never goes below
                       what the hard evidence supports. An attacker who tricks
                       the AI into saying "safe" still can't get the email through.
"""
from __future__ import annotations

from dataclasses import dataclass, field

from .checks import CheckResult

WEIGHTS = {"high": 35, "medium": 14, "low": 4, "info": 0}
RANK = {"benign": 0, "suspicious": 1, "phishing": 2}
PHISHING_AT = 50
SUSPICIOUS_AT = 20
STRONG_EVIDENCE_AT = 85   # at or above this, even the AI can't call it less than phishing


@dataclass
class Verdict:
    verdict: str                     # phishing | suspicious | benign
    risk_score: int                  # 0-100 from the evidence
    confidence: float                # 0-1
    mitre: list[str]
    actions: list[dict]
    summary: str
    decided_by: str                  # "rules", "ai", or "ai+policy"
    policy_notes: list[str] = field(default_factory=list)
    ai_verdict: str | None = None

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def score_checks(results: list[CheckResult]) -> int:
    total = 0
    for r in results:
        for f in r.findings:
            total += WEIGHTS.get(f.severity, 0)
    return min(100, total)


def verdict_from_score(score: int) -> str:
    if score >= PHISHING_AT:
        return "phishing"
    if score >= SUSPICIOUS_AT:
        return "suspicious"
    return "benign"


def floor_from_evidence(results: list[CheckResult], score: int) -> str:
    """The lowest verdict the evidence allows."""
    if score >= STRONG_EVIDENCE_AT:
        return "phishing"
    if any(f.severity == "high" for r in results for f in r.findings) or score >= SUSPICIOUS_AT:
        return "suspicious"
    return "benign"


MITRE_NAMES = {
    "T1566": "Phishing",
    "T1566.001": "Spearphishing Attachment",
    "T1566.002": "Spearphishing Link",
    "AML.T0051": "LLM Prompt Injection (MITRE ATLAS)",
}


def mitre_for(results: list[CheckResult], verdict: str) -> list[str]:
    if verdict == "benign":
        return []
    ids = []
    for r in results:
        for f in r.findings:
            if f.mitre and f.severity in ("high", "medium") and f.mitre not in ids:
                ids.append(f.mitre)
    if not any(i.startswith("T1566") for i in ids):
        ids.insert(0, "T1566")
    order = {"T1566.002": 0, "T1566.001": 1, "T1566": 2, "AML.T0051": 3}
    return [f"{i} {MITRE_NAMES.get(i, '')}".strip() for i in sorted(ids, key=lambda x: order.get(x, 9))]


def actions_for(verdict: str, email_summary: dict, results: list[CheckResult]) -> list[dict]:
    """Recommended actions. They are only recommendations: nothing runs until a human approves."""
    sender = email_summary.get("from", "")
    dom = sender.split("@")[-1].strip(">").strip() if "@" in sender else ""
    acts: list[dict] = []
    has_links = any(r.check == "links" and r.severity in ("medium", "high") for r in results)
    has_att = any(r.check == "attachments" and r.severity in ("medium", "high") for r in results)
    if verdict == "phishing":
        if dom:
            acts.append({"id": "block-sender", "action": f"Block sender domain {dom}", "target": dom})
        acts.append({"id": "purge", "action": "Remove this email from all mailboxes",
                     "target": email_summary.get("message_id", "")})
        if has_links:
            acts.append({"id": "block-urls", "action": "Block the email's malicious links at the web proxy / DNS filter",
                         "target": "links"})
        if has_att:
            acts.append({"id": "block-hash", "action": "Add the attachment hash to the endpoint blocklist",
                         "target": ",".join(a["sha256"][:16] for a in email_summary.get("attachments", []))})
        acts.append({"id": "check-clicks", "action": "Find who clicked or replied, and reset their passwords",
                     "target": "recipients"})
    elif verdict == "suspicious":
        acts.append({"id": "quarantine", "action": "Quarantine the email until an analyst reviews it",
                     "target": email_summary.get("message_id", "")})
        acts.append({"id": "manual-review", "action": "Analyst to review the flagged evidence", "target": ""})
    else:
        acts.append({"id": "release", "action": "Release the email and thank the reporter", "target": ""})
    for a in acts:
        a["status"] = "pending_approval"
    return acts


def rules_summary(results: list[CheckResult], verdict: str) -> str:
    flagged = [f for r in results for f in r.findings if f.severity in ("high", "medium")]
    if not flagged:
        return "No strong warning signs were found."
    bits = [f.title[:1].lower() + f.title[1:] for f in sorted(flagged, key=lambda f: f.severity != "high")[:4]]
    lead = {"phishing": "Phishing:", "suspicious": "Suspicious:", "benign": "Probably safe, but note:"}[verdict]
    return f"{lead} " + "; ".join(bits) + "."


def rules_verdict(results: list[CheckResult], email_summary: dict) -> Verdict:
    score = score_checks(results)
    v = verdict_from_score(score)
    if v == "phishing":
        conf = 0.6 + (score - PHISHING_AT) / 125
    elif v == "suspicious":
        conf = 0.5 + (score - SUSPICIOUS_AT) / 150
    else:
        conf = 0.95 - score / 50
    return Verdict(v, score, round(min(0.99, max(0.5, conf)), 2), mitre_for(results, v),
                   actions_for(v, email_summary, results), rules_summary(results, v), "rules")


def apply_policy(ai: dict, results: list[CheckResult], email_summary: dict) -> Verdict:
    """Combine the AI's answer with the evidence floor."""
    score = score_checks(results)
    floor = floor_from_evidence(results, score)
    ai_v = str(ai.get("verdict", "")).lower()
    notes: list[str] = []
    if ai_v not in RANK:
        notes.append(f"AI returned an invalid verdict ({ai_v!r}); using the rule-based verdict.")
        ai_v = verdict_from_score(score)
    final = ai_v
    if RANK[ai_v] < RANK[floor]:
        final = floor
        notes.append(f"AI said '{ai_v}' but the evidence requires at least '{floor}'. Policy raised the verdict.")
    injected = any(r.check == "injection" and r.severity == "high" for r in results)
    if injected and ai_v == "benign":
        notes.append("The email contains instructions aimed at AI tools and the AI answered 'benign': "
                     "treat the AI's reasoning for this email with suspicion.")
    try:
        conf = float(ai.get("confidence", 0.7))
    except (TypeError, ValueError):
        conf = 0.7
    if final != ai_v:
        conf = 0.6
    summary = str(ai.get("summary") or rules_summary(results, final))[:1200]
    return Verdict(final, score, round(max(0.0, min(1.0, conf)), 2), mitre_for(results, final),
                   actions_for(final, email_summary, results), summary,
                   "ai+policy" if notes else "ai", notes, ai_v)
