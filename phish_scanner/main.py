#!/usr/bin/env python3
"""
phish-scanner — Phishing Email Analysis Toolkit
CLI entry point for parsing .eml files, running analysis modules,
and generating verdict reports.
"""

import argparse
import sys
import os
import json
from datetime import datetime

from phish_scanner.parser import EmailParser
from phish_scanner.analyzers.header_analyzer import HeaderAnalyzer
from phish_scanner.analyzers.spf_dkim_analyzer import SPFDKIMAnalyzer
from phish_scanner.analyzers.url_analyzer import URLAnalyzer
from phish_scanner.analyzers.attachment_analyzer import AttachmentAnalyzer
from phish_scanner.analyzers.content_analyzer import ContentAnalyzer
from phish_scanner.analyzers.reply_to_analyzer import ReplyToAnalyzer
from phish_scanner.verdict import VerdictEngine
from phish_scanner.reporter import ReportGenerator


BANNER = r"""
  ____  _     _     _        ____                                  
 |  _ \| |__ (_)___| |__    / ___|  ___ __ _ _ __  _ __   ___ _ __ 
 | |_) | '_ \| / __| '_ \   \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
 |  __/| | | | \__ \ | | |   ___) | (_| (_| | | | | | | |  __/ |   
 |_|   |_| |_|_|___/_| |_|  |____/ \___\__,_|_| |_|_| |_|\___|_|   
                                                                     
  Phishing Email Analysis Toolkit
"""


def parse_args():
    parser = argparse.ArgumentParser(
        description="phish-scanner: Analyse suspicious emails for phishing indicators",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="Example:\n  phish-scanner --email suspicious.eml --output ./reports/report.html"
    )
    parser.add_argument(
        "--email", "-e",
        required=True,
        help="Path to .eml file or directory of .eml files to analyse"
    )
    parser.add_argument(
        "--output", "-o",
        default=None,
        help="Output path for HTML report (default: ./reports/report_<timestamp>.html)"
    )
    parser.add_argument(
        "--json", "-j",
        action="store_true",
        help="Also output analysis as JSON"
    )
    parser.add_argument(
        "--quiet", "-q",
        action="store_true",
        help="Suppress banner and progress output"
    )
    return parser.parse_args()


def discover_eml_files(path):
    """Find all .eml files from a path (file or directory)."""
    if os.path.isfile(path):
        if path.lower().endswith(".eml"):
            return [path]
        else:
            print(f"[ERROR] Not an .eml file: {path}", file=sys.stderr)
            sys.exit(1)
    elif os.path.isdir(path):
        eml_files = []
        for f in sorted(os.listdir(path)):
            if f.lower().endswith(".eml"):
                eml_files.append(os.path.join(path, f))
        return eml_files
    else:
        print(f"[ERROR] Path not found: {path}", file=sys.stderr)
        sys.exit(1)


def main():
    args = parse_args()

    if not args.quiet:
        print(BANNER)

    # Discover email files
    eml_files = discover_eml_files(args.email)
    if not eml_files:
        print(f"[ERROR] No .eml files found at {args.email}", file=sys.stderr)
        sys.exit(1)

    if not args.quiet:
        print(f"[*] Found {len(eml_files)} email(s) to analyse\n")

    # Set up output path
    if args.output:
        output_path = args.output
    else:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = f"./reports/report_{timestamp}.html"

    all_results = []

    for eml_path in eml_files:
        if not args.quiet:
            print(f"{'='*60}")
            print(f"  Analysing: {os.path.basename(eml_path)}")
            print(f"{'='*60}")

        # Step 1: Parse the email
        parser = EmailParser()
        email_data = parser.parse(eml_path)

        if not email_data:
            print(f"[WARN] Could not parse {eml_path}, skipping")
            continue

        if not args.quiet:
            print(f"  From:    {email_data.get('from', 'N/A')}")
            print(f"  To:      {email_data.get('to', 'N/A')}")
            print(f"  Subject: {email_data.get('subject', 'N/A')}")
            print(f"  Date:    {email_data.get('date', 'N/A')}")
            print()

        # Step 2: Run all analysers
        analyzers = [
            HeaderAnalyzer(),
            SPFDKIMAnalyzer(),
            URLAnalyzer(),
            AttachmentAnalyzer(),
            ContentAnalyzer(),
            ReplyToAnalyzer(),
        ]

        findings = []
        for analyzer in analyzers:
            if not args.quiet:
                print(f"  [*] Running {analyzer.name}...")
            result = analyzer.analyze(email_data)
            findings.extend(result)

        if not args.quiet:
            print(f"\n  [*] Total findings: {len(findings)}")

        # Step 3: Generate verdict
        verdict_engine = VerdictEngine()
        verdict = verdict_engine.evaluate(findings)

        if not args.quiet:
            icon = {"malicious": "🔴", "suspicious": "🟠", "clean": "🟢"}.get(verdict["verdict"], "⚪")
            print(f"  [*] Verdict: {icon} {verdict['verdict'].upper()} (score: {verdict['score']}/100)")
            print()

        all_results.append({
            "file": os.path.basename(eml_path),
            "email_data": email_data,
            "findings": findings,
            "verdict": verdict,
        })

    # Step 4: Generate report
    if not args.quiet:
        print(f"[*] Generating report...")

    os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)

    reporter = ReportGenerator()
    reporter.generate(all_results, output_path)

    if not args.quiet:
        print(f"[✓] HTML report saved to: {output_path}")

    # Optional JSON output
    if args.json:
        json_path = output_path.replace(".html", ".json")
        # Make JSON serializable
        serializable = []
        for r in all_results:
            sr = {
                "file": r["file"],
                "email_data": {k: v for k, v in r["email_data"].items()
                               if k not in ("raw_headers", "raw_body_bytes")},
                "findings": r["findings"],
                "verdict": r["verdict"],
            }
            serializable.append(sr)
        with open(json_path, "w") as f:
            json.dump(serializable, f, indent=2, default=str)
        if not args.quiet:
            print(f"[✓] JSON output saved to: {json_path}")

    # Final summary
    if not args.quiet and len(all_results) > 0:
        print(f"\n{'='*60}")
        print(f"  SUMMARY")
        print(f"{'='*60}")
        for r in all_results:
            v = r["verdict"]
            icon = {"malicious": "🔴", "suspicious": "🟠", "clean": "🟢"}.get(v["verdict"], "⚪")
            print(f"  {icon} {r['file']}: {v['verdict'].upper()} ({v['score']}/100) — {len(r['findings'])} finding(s)")
        print(f"{'='*60}")


if __name__ == "__main__":
    main()
