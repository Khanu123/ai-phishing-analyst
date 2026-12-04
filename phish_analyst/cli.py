"""Command line: analyse, evaluate, approve, watch.

  python -m phish_analyst analyze samples/p01_northbank_credential_harvest.eml
  python -m phish_analyst analyze suspicious.eml --ai anthropic --online
  python -m phish_analyst eval samples
  python -m phish_analyst approve <report-id> block-sender --by "Umar"
  python -m phish_analyst watch --ai ollama
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .agent import investigate
from .audit import AuditLog, now
from .domains import load_brands
from .intel import OfflineIntel, OnlineIntel
from .llm import make_llm
from .parser import parse_bytes, parse_file
from .report import to_html, to_markdown

COL = {"phishing": "\033[91m", "suspicious": "\033[93m", "benign": "\033[92m", "high": "\033[91m",
       "medium": "\033[93m", "low": "\033[37m", "info": "\033[90m"}
RESET = "\033[0m"


def _c(text: str, key: str) -> str:
    return f"{COL.get(key, '')}{text}{RESET}" if sys.stdout.isatty() else text


def load_env(path: str = ".env") -> None:
    p = Path(path)
    if not p.exists():
        return
    for line in p.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def save_report(report: dict, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    base = out_dir / report["id"]
    base.with_suffix(".json").write_text(json.dumps(report, indent=2, default=str))
    base.with_suffix(".md").write_text(to_markdown(report))
    base.with_suffix(".html").write_text(to_html(report))
    return base


def print_report(r: dict) -> None:
    v = r["verdict"]
    print()
    print(_c(f"  {v['verdict'].upper()}", v["verdict"]) +
          f"   risk {v['risk_score']}/100 · confidence {round(v['confidence'] * 100)}% · decided by {v['decided_by']}")
    print(f"  {r['email']['subject']}  —  {r['email']['from']}")
    print()
    for c in r["checks"]:
        print(f"  {_c('●', c['severity'])} {c['label']}")
        for f in c["findings"]:
            if f["severity"] != "info":
                print(f"      {_c(f['severity'].upper(), f['severity'])} {f['title']}: {f['detail']}")
    print()
    print("  Summary:", v["summary"])
    for n in v.get("policy_notes", []):
        print(_c("  Policy: " + n, "medium"))
    if v["mitre"]:
        print("  MITRE ATT&CK:", ", ".join(v["mitre"]))
    print("  Recommended actions (waiting for approval):")
    for a in v["actions"]:
        print(f"    [{a['id']}] {a['action']}")
    if r["agent"].get("error"):
        print(_c("  AI error: " + r["agent"]["error"], "medium"))
    print()


def _setup(args):
    load_env()
    brands = load_brands(args.brands) if args.brands else load_brands()
    intel = OnlineIntel() if args.online else OfflineIntel()
    return brands, intel


def cmd_analyze(args) -> int:
    brands, intel = _setup(args)
    out = Path(args.out)
    for path in args.files:
        llm = make_llm(args.ai, args.model)
        audit = AuditLog(out / "audit.jsonl")
        r = investigate(parse_file(path), llm=llm, intel=intel, brands=brands, audit=audit, source=path)
        base = save_report(r, out)
        if args.json:
            print(json.dumps(r, indent=2, default=str))
        else:
            print_report(r)
            print(f"  Report: {base}.html  (also .md and .json)  ·  ID {r['id']}\n")
    return 0


def cmd_eval(args) -> int:
    folder = Path(args.folder)
    if not args.brands and (folder / "brands.json").exists():
        args.brands = str(folder / "brands.json")
    brands, intel = _setup(args)
    labels = json.loads((folder / "labels.json").read_text())
    rows, cm = [], {}
    for name, label in sorted(labels.items()):
        r = investigate(parse_file(folder / name), llm=make_llm(args.ai, args.model), intel=intel, brands=brands,
                        source=name)
        got = r["verdict"]["verdict"]
        cm[(label, got)] = cm.get((label, got), 0) + 1
        rows.append((name, label, got, r["verdict"]["risk_score"], r["verdict"]["decided_by"]))
    phish = [x for x in rows if x[1] == "phishing"]
    benign = [x for x in rows if x[1] == "benign"]
    caught = sum(1 for x in phish if x[2] in ("phishing", "suspicious"))
    exact = sum(1 for x in phish if x[2] == "phishing")
    false_alarms = sum(1 for x in benign if x[2] != "benign")
    lines = [f"# Evaluation on {len(rows)} labelled emails ({folder}) · AI: {args.ai}", "",
             f"- Phishing caught (flagged phishing or suspicious): **{caught}/{len(phish)}**",
             f"- Phishing given the exact 'phishing' verdict: **{exact}/{len(phish)}**",
             f"- False alarms on legitimate email: **{false_alarms}/{len(benign)}**", "",
             "| Email | Label | Verdict | Risk | Decided by |", "|---|---|---|---:|---|"]
    lines += [f"| {n} | {l} | {g} | {s} | {d} |" for n, l, g, s, d in rows]
    lines += ["", "Confusion matrix (rows = true label, columns = verdict):", "",
              "| | phishing | suspicious | benign |", "|---|---:|---:|---:|"]
    for lab in ("phishing", "benign"):
        lines.append(f"| {lab} | " + " | ".join(str(cm.get((lab, g), 0)) for g in ("phishing", "suspicious", "benign")) + " |")
    lines += ["", f"_Run at {now()}. These samples were written for this project, so treat the numbers as a "
                  "smoke test, not proof of real-world accuracy._"]
    text = "\n".join(lines) + "\n"
    print(text)
    if args.save:
        Path(args.save).write_text(text)
        print(f"Saved to {args.save}")
    return 0 if false_alarms == 0 and caught == len(phish) else 1


def cmd_approve(args) -> int:
    out = Path(args.out)
    p = out / f"{args.report_id}.json"
    if not p.exists():
        print(f"No report {p}")
        return 2
    r = json.loads(p.read_text())
    match = [a for a in r["verdict"]["actions"] if a["id"] == args.action_id]
    if not match:
        print("Unknown action. Choices:", ", ".join(a["id"] for a in r["verdict"]["actions"]))
        return 2
    a = match[0]
    a["status"] = "rejected" if args.reject else "approved"
    a["decided_by"], a["decided_at"] = args.by, now()
    AuditLog(out / "audit.jsonl").write("action_" + a["status"], report_id=r["id"], action_id=a["id"],
                                        action=a["action"], by=args.by)
    save_report(r, out)
    print(f"{a['status'].capitalize()}: {a['action']} (by {args.by}).")
    if not args.reject:
        print("Note: this records the decision. Carrying it out (blocking, purging) needs a connector to your "
              "email gateway, e.g. the Microsoft Graph or Google Workspace admin API. See README.")
    return 0


def cmd_watch(args) -> int:
    from .mailbox import watch
    brands, intel = _setup(args)
    out = Path(args.out)

    def handle(source: str, raw: bytes) -> None:
        r = investigate(parse_bytes(raw), llm=make_llm(args.ai, args.model), intel=intel, brands=brands,
                        audit=AuditLog(out / "audit.jsonl"), source=source)
        save_report(r, out)
        print_report(r)

    print(f"Watching mailbox every {args.interval}s. Ctrl+C to stop.")
    watch(handle, interval=args.interval, once=args.once)
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="phish-analyst", description="AI phishing analyst agent")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p):
        p.add_argument("--ai", default="none", choices=["none", "anthropic", "openai", "ollama"],
                       help="AI model to drive the investigation (default: none = rules only)")
        p.add_argument("--model", help="Model name, e.g. claude-sonnet-5-5, gpt-4.1-mini, llama3.1")
        p.add_argument("--online", action="store_true", help="Allow threat-intel lookups (RDAP, VirusTotal)")
        p.add_argument("--brands", help="JSON file of brands to protect (default: built-in list)")
        p.add_argument("--out", default="reports", help="Folder for reports and the audit log")

    p = sub.add_parser("analyze", help="Analyse one or more .eml files")
    p.add_argument("files", nargs="+")
    p.add_argument("--json", action="store_true", help="Print the full JSON report")
    common(p)
    p.set_defaults(fn=cmd_analyze)

    p = sub.add_parser("eval", help="Score the agent on a folder of labelled emails")
    p.add_argument("folder")
    p.add_argument("--save", help="Write the results table to this Markdown file")
    common(p)
    p.set_defaults(fn=cmd_eval)

    p = sub.add_parser("approve", help="Approve or reject a recommended action")
    p.add_argument("report_id")
    p.add_argument("action_id")
    p.add_argument("--by", required=True, help="Name of the analyst making the decision")
    p.add_argument("--reject", action="store_true")
    p.add_argument("--out", default="reports")
    p.set_defaults(fn=cmd_approve)

    p = sub.add_parser("watch", help="Watch a phishing-report mailbox over IMAP")
    p.add_argument("--interval", type=int, default=60)
    p.add_argument("--once", action="store_true")
    common(p)
    p.set_defaults(fn=cmd_watch)

    args = ap.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
