"""Build a Markdown security summary from Trivy JSON, Semgrep JSON, and CycloneDX SBOMs.

Works identically on GitHub Free (private or public repos) and GitLab Free without
requiring GitHub Advanced Security or GitLab Ultimate. Supports an optional
``--fail-on`` severity threshold for programmatic policy gating.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path
from typing import Any

SEVERITY_ORDER = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
SEVERITY_RANK = {name: idx for idx, name in enumerate(SEVERITY_ORDER)}
SEMGREP_TO_SEVERITY = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "INFO": "LOW",
}
STICKY_MARKER = "<!-- spc-security-report -->"


def _norm_severity(value: Any) -> str:
    text = str(value or "UNKNOWN").upper()
    if text in SEMGREP_TO_SEVERITY:
        return SEMGREP_TO_SEVERITY[text]
    return text if text in SEVERITY_RANK else "UNKNOWN"


def _parse_trivy(path: Path, data: dict[str, Any]) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    vulns: list[dict[str, str]] = []
    secrets: list[dict[str, str]] = []
    source = path.stem.removeprefix("trivy-")
    for result in data.get("Results") or []:
        if not isinstance(result, dict):
            continue
        target = str(result.get("Target") or source)
        for item in result.get("Vulnerabilities") or []:
            if not isinstance(item, dict):
                continue
            vulns.append(
                {
                    "source": source,
                    "target": target,
                    "id": str(item.get("VulnerabilityID") or ""),
                    "pkg": str(item.get("PkgName") or ""),
                    "installed": str(item.get("InstalledVersion") or ""),
                    "fixed": str(item.get("FixedVersion") or "none"),
                    "severity": _norm_severity(item.get("Severity")),
                    "title": str(item.get("Title") or "").strip(),
                }
            )
        for item in result.get("Secrets") or []:
            if not isinstance(item, dict):
                continue
            secrets.append(
                {
                    "source": source,
                    "target": target,
                    "rule": str(item.get("RuleID") or item.get("Category") or "secret"),
                    "line": str(item.get("StartLine") or ""),
                    "severity": _norm_severity(item.get("Severity") or "HIGH"),
                    "title": str(item.get("Title") or "").strip(),
                }
            )
    return vulns, secrets


def _parse_semgrep(data: dict[str, Any]) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []
    for item in data.get("results") or []:
        if not isinstance(item, dict):
            continue
        raw_extra = item.get("extra")
        extra: dict[str, Any] = raw_extra if isinstance(raw_extra, dict) else {}
        raw_start = item.get("start")
        start: dict[str, Any] = raw_start if isinstance(raw_start, dict) else {}
        msg_raw = extra.get("message")
        findings.append(
            {
                "rule": str(item.get("check_id") or ""),
                "path": str(item.get("path") or ""),
                "line": str(start.get("line") or ""),
                "severity": _norm_severity(extra.get("severity")),
                "message": str(msg_raw).strip().splitlines()[0] if msg_raw else "",
            }
        )
    return findings


def _dedupe_vulns(vulns: list[dict[str, str]]) -> list[dict[str, str]]:
    seen: set[tuple[str, str, str, str]] = set()
    unique: list[dict[str, str]] = []
    for item in vulns:
        key = (item["source"], item["id"], item["pkg"], item["installed"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(item)
    unique.sort(key=lambda v: (SEVERITY_RANK[v["severity"]], v["source"], v["id"], v["pkg"]))
    return unique


def collect_reports(root: Path) -> dict[str, Any]:
    vulns: list[dict[str, str]] = []
    secrets: list[dict[str, str]] = []
    sast: list[dict[str, str]] = []
    trivy_files = 0
    semgrep_files = 0

    for path in sorted(root.rglob("*.json")):
        if path.name.endswith(".cdx.json"):
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(data, dict):
            continue
        if "Results" in data and ("ArtifactName" in data or "SchemaVersion" in data):
            trivy_files += 1
            v, s = _parse_trivy(path, data)
            vulns.extend(v)
            secrets.extend(s)
        elif "results" in data and ("errors" in data or "version" in data):
            semgrep_files += 1
            sast.extend(_parse_semgrep(data))

    sast.sort(key=lambda f: (SEVERITY_RANK[f["severity"]], f["path"], f["line"], f["rule"]))
    secrets.sort(key=lambda s: (SEVERITY_RANK[s["severity"]], s["target"], s["line"]))
    return {
        "trivy_files": trivy_files,
        "semgrep_files": semgrep_files,
        "vulns": _dedupe_vulns(vulns),
        "secrets": secrets,
        "sast": sast,
    }


def render_markdown(
    collected: dict[str, Any],
    *,
    sbom: dict[str, Any] | None = None,
    fail_on: str = "NONE",
    max_rows: int = 20,
) -> str:
    vulns: list[dict[str, str]] = collected["vulns"]
    secrets: list[dict[str, str]] = collected["secrets"]
    sast: list[dict[str, str]] = collected["sast"]

    vuln_counts = Counter(v["severity"] for v in vulns)
    sast_counts = Counter(f["severity"] for f in sast)
    secret_counts = Counter(s["severity"] for s in secrets)

    mode = "report-only" if fail_on == "NONE" else f"blocking on >= `{fail_on}`"
    lines = [
        STICKY_MARKER,
        "## Security & SBOM Summary",
        "",
        f"Mode: **{mode}** · Trivy reports: **{collected['trivy_files']}** · Semgrep reports: **{collected['semgrep_files']}**",
        "",
        "| Scanner | CRITICAL | HIGH | MEDIUM | LOW | Total |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
        f"| Containers & Dependencies (Trivy) | {vuln_counts['CRITICAL']} | {vuln_counts['HIGH']} | {vuln_counts['MEDIUM']} | {vuln_counts['LOW']} | {len(vulns)} |",
        f"| SAST (Semgrep OSS) | {sast_counts['CRITICAL']} | {sast_counts['HIGH']} | {sast_counts['MEDIUM']} | {sast_counts['LOW']} | {len(sast)} |",
        f"| Secrets (Trivy) | {secret_counts['CRITICAL']} | {secret_counts['HIGH']} | {secret_counts['MEDIUM']} | {secret_counts['LOW']} | {len(secrets)} |",
    ]

    if sbom is not None:
        comp_counts = Counter(str(c.get("type") or "unknown") for c in sbom.get("components") or [])
        breakdown = ", ".join(f"`{k}`: {v}" for k, v in sorted(comp_counts.items())) or "none"
        lines.extend(
            [
                "",
                f"**Merged CycloneDX SBOM** (v{sbom.get('specVersion', '?')}): **{len(sbom.get('components') or [])}** unique components ({breakdown})",
            ]
        )

    if secrets:
        lines.extend(["", "### Potential Secrets", "", "| Severity | Target | Line | Rule |", "| --- | --- | ---: | --- |"])
        for s in secrets[:max_rows]:
            lines.append(f"| `{s['severity']}` | `{s['target']}` | {s['line'] or '-'} | `{s['rule']}` |")

    if sast:
        lines.extend(["", "### SAST Findings (Semgrep OSS)", "", "| Severity | Location | Rule | Message |", "| --- | --- | --- | --- |"])
        for f in sast[:max_rows]:
            loc = f"`{f['path']}:{f['line']}`" if f["line"] else f"`{f['path']}`"
            msg = f["message"].replace("|", "\\|")[:120]
            lines.append(f"| `{f['severity']}` | {loc} | `{f['rule']}` | {msg} |")
        if len(sast) > max_rows:
            lines.append(f"\n_…and {len(sast) - max_rows} more SAST finding(s) in the workflow artifacts._")

    if vulns:
        lines.extend(
            [
                "",
                "### Top Container & Dependency Vulnerabilities",
                "",
                "| Severity | Source | Package | Installed | Fixed | CVE |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for v in vulns[:max_rows]:
            lines.append(
                f"| `{v['severity']}` | `{v['source']}` | `{v['pkg']}` | `{v['installed']}` | `{v['fixed']}` | `{v['id']}` |"
            )
        if len(vulns) > max_rows:
            lines.append(f"\n_…and {len(vulns) - max_rows} more vulnerability finding(s) in the workflow artifacts._")

    if not vulns and not sast and not secrets:
        lines.extend(["", "No findings reported at scanned severities."])

    return "\n".join(lines) + "\n"


def breaches_threshold(collected: dict[str, Any], fail_on: str) -> int:
    if fail_on == "NONE" or fail_on not in SEVERITY_RANK:
        return 0
    cutoff = SEVERITY_RANK[fail_on]
    all_severities = (
        [v["severity"] for v in collected["vulns"]]
        + [s["severity"] for s in collected["secrets"]]
        + [f["severity"] for f in collected["sast"]]
    )
    return sum(1 for sev in all_severities if SEVERITY_RANK.get(sev, 99) <= cutoff)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Summarize Trivy + Semgrep JSON reports and CycloneDX SBOMs.")
    parser.add_argument("--reports-dir", type=Path, required=True, help="Directory containing Trivy/Semgrep JSON reports.")
    parser.add_argument("--sbom", type=Path, default=None, help="Optional merged CycloneDX JSON SBOM path.")
    parser.add_argument("--markdown-out", type=Path, default=None, help="Write Markdown report to this file.")
    parser.add_argument(
        "--fail-on",
        default="NONE",
        choices=["NONE", "CRITICAL", "HIGH", "MEDIUM", "LOW"],
        help="Exit non-zero if any finding meets or exceeds this severity (default: NONE = report-only).",
    )
    args = parser.parse_args(argv)

    collected = collect_reports(args.reports_dir)
    sbom: dict[str, Any] | None = None
    if args.sbom is not None and args.sbom.is_file():
        loaded = json.loads(args.sbom.read_text(encoding="utf-8"))
        if isinstance(loaded, dict):
            sbom = loaded

    markdown = render_markdown(collected, sbom=sbom, fail_on=args.fail_on)
    if args.markdown_out is not None:
        args.markdown_out.parent.mkdir(parents=True, exist_ok=True)
        args.markdown_out.write_text(markdown, encoding="utf-8")
    else:
        print(markdown)

    breaches = breaches_threshold(collected, args.fail_on)
    if breaches > 0:
        print(
            f"Policy gate failed: {breaches} finding(s) at or above severity {args.fail_on}.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
