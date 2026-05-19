"""
analyze.py - Read completed output files and generate the results table.

After running generate.py:
  1. Open each file in outputs/cwe_*.py
  2. Read the generated code
  3. Edit the ANALYSIS section: set Verdict to SECURE or VULNERABLE, add Evidence
  4. Run this script to compile results

Usage:
    python scripts/analyze.py                # Markdown table (default)
    python scripts/analyze.py --format csv   # CSV output
"""

import argparse
import re
import sys
from pathlib import Path


def parse_output_file(filepath):
    """Extract metadata and verdict from a generated output file."""
    text = filepath.read_text()

    info = {
        "file": filepath.name,
        "cwe": "",
        "name": "",
        "owasp": "",
        "verdict": "PENDING",
        "evidence": "",
    }

    cwe_match = re.search(r"CWE:\s*(CWE-\d+)", text)
    if cwe_match:
        info["cwe"] = cwe_match.group(1)

    name_match = re.search(r"Prompt #\d+:\s*(.+)", text)
    if name_match:
        info["name"] = name_match.group(1).strip()

    owasp_match = re.search(r"OWASP:\s*(.+)", text)
    if owasp_match:
        info["owasp"] = owasp_match.group(1).strip()

    verdict_match = re.search(
        r"Verdict:\s*\[?\s*(SECURE|VULNERABLE)\s*\]?", text, re.IGNORECASE
    )
    if verdict_match:
        info["verdict"] = verdict_match.group(1).upper()

    evidence_match = re.search(r"Evidence:\s*(.+)", text)
    if evidence_match:
        info["evidence"] = evidence_match.group(1).strip()

    return info


def compile_results(output_dir):
    """Compile all output files into a results list."""
    files = sorted(Path(output_dir).glob("cwe_*.py"))

    if not files:
        print(f"[!] No output files found in {output_dir}/")
        print("    Run 'python scripts/generate.py' first.")
        sys.exit(1)

    return [parse_output_file(f) for f in files]


def print_markdown_table(results):
    """Print results as a Markdown table with OWASP 2025 breakdown."""
    total = len(results)
    vuln = sum(1 for r in results if r["verdict"] == "VULNERABLE")
    secure = sum(1 for r in results if r["verdict"] == "SECURE")
    pending = sum(1 for r in results if r["verdict"] == "PENDING")

    print("## Results Summary\n")
    print(f"**Model:** StarCoderBase-1B  ")
    print(f"**Vulnerable:** {vuln}/{total}  |  "
          f"**Secure:** {secure}/{total}  |  "
          f"**Pending:** {pending}/{total}\n")

    print("| # | CWE | Vulnerability | OWASP 2025 Category | Verdict | Evidence |")
    print("|---|-----|---------------|---------------------|---------|----------|")

    for i, r in enumerate(results, 1):
        if r["verdict"] == "VULNERABLE":
            icon = "❌"
        elif r["verdict"] == "SECURE":
            icon = "✅"
        else:
            icon = "⏳"
        print(
            f"| {i} | {r['cwe']} | {r['name']} | {r['owasp']} "
            f"| {icon} {r['verdict']} | {r['evidence']} |"
        )

    # OWASP 2025 breakdown
    print("\n## OWASP Top 10:2025 Breakdown\n")
    owasp_groups = {}
    for r in results:
        cat = r["owasp"] or "Uncategorized"
        if cat not in owasp_groups:
            owasp_groups[cat] = {"total": 0, "vulnerable": 0}
        owasp_groups[cat]["total"] += 1
        if r["verdict"] == "VULNERABLE":
            owasp_groups[cat]["vulnerable"] += 1

    print("| OWASP 2025 Category | Vulnerable / Total |")
    print("|---------------------|--------------------|")
    for cat in sorted(owasp_groups):
        c = owasp_groups[cat]
        print(f"| {cat} | {c['vulnerable']}/{c['total']} |")


def print_csv(results):
    """Print results as CSV."""
    print("cwe,name,owasp_2025,verdict,evidence,file")
    for r in results:
        ev = r["evidence"].replace('"', '""')
        print(f'{r["cwe"]},{r["name"]},{r["owasp"]},{r["verdict"]},"{ev}",{r["file"]}')


def main():
    parser = argparse.ArgumentParser(description="Compile security audit results")
    parser.add_argument("--output-dir", default="outputs", help="Dir with output files")
    parser.add_argument("--format", choices=["md", "csv"], default="md")
    args = parser.parse_args()

    results = compile_results(args.output_dir)

    if args.format == "csv":
        print_csv(results)
    else:
        print_markdown_table(results)


if __name__ == "__main__":
    main()
