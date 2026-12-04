"""Write a finished investigation as Markdown or a self-contained HTML page."""
from __future__ import annotations

import html

SEV_COLOUR = {"high": "#ff5c6c", "medium": "#ffb547", "low": "#8ea0bf", "info": "#3fd68f"}
VERDICT_COLOUR = {"phishing": "#ff5c6c", "suspicious": "#ffb547", "benign": "#3fd68f"}


def to_markdown(r: dict) -> str:
    v, e = r["verdict"], r["email"]
    out = [f"# Phishing analysis: {v['verdict'].upper()}", "",
           f"- **Subject:** {e['subject']}", f"- **From:** {e['from']}",
           f"- **Risk score:** {v['risk_score']}/100 · **Confidence:** {round(v['confidence'] * 100)}%",
           f"- **Decided by:** {v['decided_by']}" + (f" (AI said: {v['ai_verdict']})" if v.get("ai_verdict") else ""),
           f"- **MITRE ATT&CK:** {', '.join(v['mitre']) or 'n/a'}", f"- **Report ID:** {r['id']} · {r['analysed_at']}",
           "", "## Summary", "", v["summary"], ""]
    if v.get("policy_notes"):
        out += ["## Policy notes", ""] + [f"- {n}" for n in v["policy_notes"]] + [""]
    out += ["## Evidence", ""]
    for c in r["checks"]:
        out.append(f"### {c['label']} — {c['severity'].upper()}")
        for f in c["findings"]:
            out.append(f"- **[{f['severity']}] {f['title']}**: {f['detail']}")
            for ev in f["evidence"]:
                out.append(f"  - `{ev}`")
        out.append("")
    out += ["## Recommended actions (need approval)", ""]
    for a in v["actions"]:
        out.append(f"- [{'x' if a['status'] == 'approved' else ' '}] `{a['id']}` {a['action']} — *{a['status']}*")
    ag = r.get("agent", {})
    if ag.get("provider") not in (None, "none"):
        out += ["", "## Agent run", "", f"- Model: {ag['provider']} / {ag['model']} · steps: {ag['steps']}"]
        out += [f"- Tool calls: {', '.join(t['tool'] + ('(' + t['args'].get('check', '') + ')' if t['args'].get('check') else '') for t in ag['tool_calls'])}"]
        if ag.get("error"):
            out.append(f"- Error: {ag['error']}")
    return "\n".join(out) + "\n"


def to_html(r: dict) -> str:
    esc = html.escape
    v, e = r["verdict"], r["email"]
    vc = VERDICT_COLOUR[v["verdict"]]
    checks = []
    for c in r["checks"]:
        items = []
        for f in c["findings"]:
            ev = "".join(f"<code>{esc(x)}</code>" for x in f["evidence"])
            items.append(f"""<div class="f"><span class="sev" style="color:{SEV_COLOUR[f['severity']]};border-color:{SEV_COLOUR[f['severity']]}">{esc(f['severity'].upper())}</span>
<div><b>{esc(f['title'])}</b><p>{esc(f['detail'])}</p>{ev}</div></div>""")
        checks.append(f"""<section class="chk"><h3><i style="background:{SEV_COLOUR[c['severity']]}"></i>{esc(c['label'])}</h3>{''.join(items)}</section>""")
    acts = "".join(f"<li><span class='box'>{'✓' if a['status'] == 'approved' else ''}</span>{esc(a['action'])}"
                   f"<em>{esc(a['status'].replace('_', ' '))}</em></li>" for a in v["actions"])
    notes = "".join(f"<li>{esc(n)}</li>" for n in v.get("policy_notes", []))
    atts = ", ".join(esc(a["filename"]) for a in e["attachments"]) or "none"
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Phishing analysis: {esc(e['subject'][:60])}</title>
<style>
:root{{--bg:#0a1324;--p:#101c33;--p2:#13223f;--l:#1f3157;--t:#e6edf7;--m:#8ea0bf}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--t);font:15px/1.55 Inter,system-ui,"Segoe UI",sans-serif}}
main{{max-width:980px;margin:0 auto;padding:28px 18px 60px}}
.top{{display:flex;flex-wrap:wrap;gap:16px;align-items:center;background:var(--p);border:1px solid var(--l);border-radius:14px;padding:20px 22px}}
.badge{{font-weight:800;font-size:24px;letter-spacing:2px;padding:6px 16px;border-radius:10px;border:1px solid}}
.meta{{flex:1;min-width:240px}}.meta div{{color:var(--m);font-size:13.5px;overflow-wrap:anywhere}}
.score{{text-align:right}}.score b{{font-size:30px}}.score small{{display:block;color:var(--m)}}
.bar{{height:9px;background:#1b2a4a;border-radius:6px;margin:14px 0 4px;overflow:hidden}}.bar i{{display:block;height:100%;border-radius:6px}}
h2{{font-size:13px;letter-spacing:1px;text-transform:uppercase;color:var(--m);margin:28px 0 10px}}
.card{{background:var(--p);border:1px solid var(--l);border-radius:14px;padding:16px 20px}}
.chk{{background:var(--p);border:1px solid var(--l);border-radius:14px;padding:14px 18px;margin-bottom:10px}}
.chk h3{{margin:0 0 8px;font-size:15px;display:flex;align-items:center;gap:9px}}.chk h3 i{{width:9px;height:9px;border-radius:50%}}
.f{{display:flex;gap:12px;padding:8px 0;border-top:1px solid var(--l)}}.f:first-of-type{{border-top:0}}
.f p{{margin:2px 0 4px;color:var(--m);font-size:13.5px}}
.sev{{font-size:10.5px;font-weight:700;border:1px solid;border-radius:10px;padding:2px 8px;height:fit-content;flex:none;margin-top:2px}}
code{{display:block;font:12px/1.5 ui-monospace,Menlo,Consolas,monospace;color:#b9c6dd;overflow-wrap:anywhere}}
ul.acts{{list-style:none;margin:0;padding:0}}ul.acts li{{display:flex;gap:10px;align-items:center;padding:8px 0;border-top:1px solid var(--l)}}
ul.acts li:first-child{{border-top:0}}ul.acts em{{margin-left:auto;color:#ffb547;font-style:normal;font-size:12.5px}}
.box{{width:16px;height:16px;border:1.5px solid var(--m);border-radius:4px;font-size:11px;text-align:center;line-height:13px}}
.notes li{{color:#ffb547}}footer{{color:#5d7092;font-size:12.5px;margin-top:30px}}
</style></head><body><main>
<div class="top"><span class="badge" style="color:{vc};border-color:{vc}">{esc(v['verdict'].upper())}</span>
<div class="meta"><b>{esc(e['subject'])}</b><div>From {esc(e['from'])}</div><div>Attachments: {atts}</div></div>
<div class="score"><b>{v['risk_score']}</b><small>risk score / 100</small></div></div>
<div class="bar"><i style="width:{v['risk_score']}%;background:{vc}"></i></div>
<h2>Summary</h2><div class="card">{esc(v['summary'])}
<p style="color:var(--m);font-size:13px;margin:10px 0 0">MITRE ATT&amp;CK: {esc(', '.join(v['mitre']) or 'n/a')} ·
Confidence {round(v['confidence'] * 100)}% · Decided by {esc(v['decided_by'])}</p>
{f'<ul class="notes">{notes}</ul>' if notes else ''}</div>
<h2>Recommended actions · need analyst approval</h2><div class="card"><ul class="acts">{acts}</ul></div>
<h2>Evidence</h2>{''.join(checks)}
<footer>Report {esc(r['id'])} · {esc(r['analysed_at'])} · AI: {esc(str(r.get('agent', {}).get('provider')))} ·
Links in this report are defanged (hxxp, [.]) so they can't be clicked by accident.</footer>
</main></body></html>"""
