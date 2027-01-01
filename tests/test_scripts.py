"""Unit tests for merge_cyclonedx_sboms.py and security_report.py."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))

import merge_cyclonedx_sboms
import security_report


def test_merge_cyclonedx_sboms_deduplicates_and_merges_dependencies(tmp_path: Path) -> None:
    (tmp_path / "a").mkdir()
    (tmp_path / "b").mkdir()
    (tmp_path / "a" / "backend.cdx.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "metadata": {"component": {"name": "backend"}},
                "components": [
                    {"type": "library", "name": "fastapi", "version": "0.115.0", "purl": "pkg:pypi/fastapi@0.115.0"},
                    {"type": "library", "name": "pydantic", "version": "2.9.0", "purl": "pkg:pypi/pydantic@2.9.0"},
                ],
                "dependencies": [{"ref": "pkg:pypi/fastapi@0.115.0", "dependsOn": ["pkg:pypi/pydantic@2.9.0"]}],
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "b" / "worker.cdx.json").write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": {"name": "worker"}},
                "components": [
                    {"type": "library", "name": "fastapi", "version": "0.115.0", "purl": "pkg:pypi/fastapi@0.115.0"},
                    {"type": "library", "name": "numpy", "version": "2.1.0", "purl": "pkg:pypi/numpy@2.1.0"},
                ],
                "dependencies": [{"ref": "pkg:pypi/fastapi@0.115.0", "dependsOn": ["pkg:pypi/numpy@2.1.0"]}],
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "merged.cdx.json"
    rc = merge_cyclonedx_sboms.main(["-o", str(out), "--name", "demo", "--version", "abc123", str(tmp_path)])
    assert rc == 0
    merged = json.loads(out.read_text(encoding="utf-8"))
    assert merged["specVersion"] == "1.6"
    assert len(merged["components"]) == 3
    assert merged["dependencies"] == [
        {"ref": "pkg:pypi/fastapi@0.115.0", "dependsOn": ["pkg:pypi/numpy@2.1.0", "pkg:pypi/pydantic@2.9.0"]}
    ]


def test_security_report_summarizes_and_enforces_thresholds(tmp_path: Path) -> None:
    (tmp_path / "trivy-app.json").write_text(
        json.dumps(
            {
                "SchemaVersion": 2,
                "ArtifactName": "app",
                "Results": [
                    {
                        "Target": "app",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2026-0001",
                                "PkgName": "openssl",
                                "InstalledVersion": "3.0.1",
                                "FixedVersion": "3.0.2",
                                "Severity": "HIGH",
                                "Title": "Example CVE",
                            }
                        ],
                        "Secrets": [{"RuleID": "generic-api-key", "StartLine": 9, "Severity": "HIGH", "Title": "Secret"}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "semgrep-sast.json").write_text(
        json.dumps(
            {
                "version": "1.100.0",
                "errors": [],
                "results": [
                    {
                        "check_id": "python.lang.security.audit.exec",
                        "path": "app/main.py",
                        "start": {"line": 14},
                        "extra": {"severity": "WARNING", "message": "Avoid exec"},
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    sbom = tmp_path / "sbom.cdx.json"
    sbom.write_text(
        json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5", "components": [{"type": "library", "name": "x"}]}),
        encoding="utf-8",
    )
    md_out = tmp_path / "summary.md"

    assert security_report.main(["--reports-dir", str(tmp_path), "--sbom", str(sbom), "--markdown-out", str(md_out), "--fail-on", "NONE"]) == 0
    md = md_out.read_text(encoding="utf-8")
    assert security_report.STICKY_MARKER in md
    assert "CVE-2026-0001" in md
    assert "app/main.py:14" in md
    assert "generic-api-key" in md
    assert "**1** unique components" in md

    assert security_report.main(["--reports-dir", str(tmp_path), "--fail-on", "CRITICAL"]) == 0
    assert security_report.main(["--reports-dir", str(tmp_path), "--fail-on", "HIGH"]) == 1
