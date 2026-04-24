"""
HTML Report Generator
Produces a professional, self-contained HTML verdict report
with findings, risk scoring, and analyst recommendations.
"""

from datetime import datetime
import html


SEVERITY_COLORS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#2563eb",
    "info": "#6b7280",
}

VERDICT_STYLES = {
    "malicious": {"color": "#dc2626", "bg": "#dc26261a", "icon": "⛔", "label": "MALICIOUS"},
    "suspicious": {"color": "#ea580c", "bg": "#ea580c1a", "icon": "⚠️", "label": "SUSPICIOUS"},
    "clean": {"color": "#16a34a", "bg": "#16a34a1a", "icon": "✅", "label": "CLEAN"},
}


class ReportGenerator:
    """Generates self-contained HTML phishing analysis reports."""

    def generate(self, results, output_path):
        report = self._build_html(results)
        with open(output_path, "w") as f:
            f.write(report)

    def _build_html(self, results):
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        emails_html = ""
        for r in results:
            emails_html += self._render_email_result(r)

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Phish Scanner — Analysis Report</title>
<style>
    :root {{
        --bg: #0f172a;
        --surface: #1e293b;
        --surface2: #334155;
        --text: #e2e8f0;
        --text-muted: #94a3b8;
        --border: #475569;
        --accent: #06b6d4;
        --critical: #dc2626;
        --high: #ea580c;
        --medium: #ca8a04;
        --low: #2563eb;
        --info: #6b7280;
        --clean: #16a34a;
    }}
    * {{ margin: 0; padding: 0; box-sizing: border-box; }}
    body {{
        font-family: 'Segoe UI', -apple-system, BlinkMacSystemFont, sans-serif;
        background: var(--bg); color: var(--text); line-height: 1.6;
    }}
    .container {{ max-width: 1100px; margin: 0 auto; padding: 2rem; }}
    header {{
        border-bottom: 2px solid var(--accent);
        padding-bottom: 1.5rem; margin-bottom: 2rem;
    }}
    h1 {{ font-size: 2rem; color: var(--accent); }}
    h1 .name {{ color: #fff; }}
    .meta {{ color: var(--text-muted); margin-top: 0.5rem; font-size: 0.9rem; }}
    .verdict-box {{
        border-radius: 12px; padding: 1.5rem; margin-bottom: 2rem;
        text-align: center; border: 2px solid;
    }}
    .verdict-label {{ font-size: 1.8rem; font-weight: 800; letter-spacing: 0.1em; }}
    .verdict-score {{ font-size: 3rem; font-weight: 900; margin: 0.5rem 0; }}
    .verdict-summary {{ font-size: 1rem; max-width: 700px; margin: 0.5rem auto 0; }}
    .email-meta {{
        background: var(--surface); border-radius: 8px;
        padding: 1rem 1.25rem; margin-bottom: 1.5rem;
        display: grid; grid-template-columns: auto 1fr; gap: 0.25rem 1rem;
    }}
    .email-meta .label {{
        color: var(--text-muted); font-size: 0.85rem;
        font-weight: 600; text-transform: uppercase;
    }}
    .email-meta .value {{ font-size: 0.9rem; word-break: break-all; }}
    .risk-factors {{
        background: var(--surface); border-radius: 8px;
        padding: 1rem 1.25rem; margin-bottom: 1.5rem;
    }}
    .risk-factors h3 {{ font-size: 1rem; margin-bottom: 0.75rem; color: var(--accent); }}
    .risk-tag {{
        display: inline-block; background: var(--surface2); color: var(--text);
        padding: 0.2rem 0.6rem; border-radius: 4px; font-size: 0.8rem;
        margin: 0.15rem; border: 1px solid var(--border);
    }}
    .section-title {{
        font-size: 1.2rem; margin: 1.5rem 0 1rem;
        padding-bottom: 0.5rem; border-bottom: 1px solid var(--border);
    }}
    .finding {{
        background: var(--surface); border-radius: 8px;
        margin-bottom: 0.75rem; overflow: hidden;
    }}
    .finding-header {{
        padding: 0.75rem 1rem; display: flex;
        align-items: center; gap: 0.75rem;
    }}
    .severity-badge {{
        font-size: 0.7rem; font-weight: 700; text-transform: uppercase;
        padding: 0.15rem 0.5rem; border-radius: 4px; color: #fff;
        white-space: nowrap;
    }}
    .severity-badge.critical {{ background: var(--critical); }}
    .severity-badge.high {{ background: var(--high); }}
    .severity-badge.medium {{ background: var(--medium); }}
    .severity-badge.low {{ background: var(--low); }}
    .severity-badge.info {{ background: var(--info); }}
    .finding-indicator {{ font-weight: 600; flex: 1; }}
    .finding-score {{ color: var(--text-muted); font-size: 0.85rem; }}
    .finding-body {{ padding: 0 1rem 0.75rem; }}
    .finding-desc {{ font-size: 0.9rem; color: var(--text); margin-bottom: 0.5rem; }}
    .finding-evidence {{
        background: #0c0c0c; border: 1px solid var(--border);
        border-radius: 4px; padding: 0.5rem 0.75rem;
        font-family: 'Cascadia Code', 'Fira Code', monospace;
        font-size: 0.8rem; color: #a5f3fc;
        word-break: break-all; white-space: pre-wrap;
    }}
    .evidence-label {{ font-size: 0.75rem; color: var(--text-muted); margin-bottom: 0.25rem; }}
    details summary {{ list-style: none; cursor: pointer; }}
    details summary::-webkit-details-marker {{ display: none; }}
    .separator {{ border: none; border-top: 2px solid var(--border); margin: 2rem 0; }}
    footer {{
        text-align: center; color: var(--text-muted); font-size: 0.8rem;
        margin-top: 2rem; padding-top: 1rem; border-top: 1px solid var(--border);
    }}
    footer a {{ color: var(--accent); text-decoration: none; }}
</style>
</head>
<body>
<div class="container">
    <header>
        <h1>Phish<span class="name">Scanner</span> — Analysis Report</h1>
        <div class="meta">Generated: {now} &nbsp;|&nbsp; Emails analysed: {len(results)}</div>
    </header>
    {emails_html}
    <footer>
        Generated by <a href="https://github.com/Vin2993/phish-scanner">phish-scanner</a> v1.0.0
    </footer>
</div>
</body>
</html>"""

    def _render_email_result(self, result):
        email_data = result["email_data"]
        verdict = result["verdict"]
        findings = result["findings"]

        vs = VERDICT_STYLES.get(verdict["verdict"], VERDICT_STYLES["clean"])

        # Verdict box
        verdict_html = f"""
        <div class="verdict-box" style="border-color:{vs['color']};background:{vs['bg']};">
            <div class="verdict-label" style="color:{vs['color']};">{vs['icon']} {vs['label']}</div>
            <div class="verdict-score" style="color:{vs['color']};">{verdict['score']}/100</div>
            <div class="verdict-summary">{html.escape(verdict['summary'])}</div>
        </div>"""

        # Email metadata
        fields = [
            ("From", email_data.get("from", "N/A")),
            ("To", email_data.get("to", "N/A")),
            ("Subject", email_data.get("subject", "N/A")),
            ("Date", email_data.get("date", "N/A")),
            ("Reply-To", email_data.get("reply_to", "—")),
            ("Return-Path", email_data.get("return_path", "—")),
            ("Message-ID", email_data.get("message_id", "—")),
        ]
        meta_rows = ""
        for label, value in fields:
            meta_rows += f'<span class="label">{label}</span><span class="value">{html.escape(str(value))}</span>'

        meta_html = f'<div class="email-meta">{meta_rows}</div>'

        # Risk factors
        risk_html = ""
        if verdict.get("risk_factors"):
            tags = "".join(f'<span class="risk-tag">{html.escape(r)}</span>' for r in verdict["risk_factors"])
            risk_html = f"""
            <div class="risk-factors">
                <h3>Risk Factors</h3>
                {tags}
            </div>"""

        # Findings
        findings_html = ""
        # Sort: critical > high > medium > low > info
        sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        sorted_findings = sorted(findings, key=lambda f: sev_order.get(f.get("severity", "info"), 5))

        for f in sorted_findings:
            sev = f.get("severity", "info")
            findings_html += f"""
            <details class="finding" {"open" if sev in ("critical", "high") else ""}>
                <summary class="finding-header">
                    <span class="severity-badge {sev}">{sev}</span>
                    <span class="finding-indicator">{html.escape(f.get('indicator', ''))}</span>
                    <span class="finding-score">+{f.get('score', 0)} pts</span>
                </summary>
                <div class="finding-body">
                    <div class="finding-desc">{html.escape(f.get('description', ''))}</div>
                    <div class="evidence-label">Evidence</div>
                    <div class="finding-evidence">{html.escape(f.get('evidence', ''))}</div>
                </div>
            </details>"""

        return f"""
        <h2 class="section-title">📧 {html.escape(result.get('file', 'Email'))}</h2>
        {verdict_html}
        {meta_html}
        {risk_html}
        <h3 class="section-title">Findings ({len(findings)})</h3>
        {findings_html}
        <hr class="separator">"""
