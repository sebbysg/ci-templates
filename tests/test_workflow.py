"""Guardrails for the reusable security workflow and GitLab equivalent."""

from __future__ import annotations

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SECURITY_WORKFLOW = ROOT / ".github" / "workflows" / "security.yml"
E2E_WORKFLOW = ROOT / ".github" / "workflows" / "e2e-security.yml"
GITLAB_TEMPLATE = ROOT / "gitlab" / "security.gitlab-ci.yml"


def _load(path: Path) -> dict:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_reusable_workflow_keeps_inputs_and_pinned_trivy_action() -> None:
    workflow = _load(SECURITY_WORKFLOW)
    # PyYAML 1.1 treats the GitHub Actions `on:` key as boolean True.
    trigger = workflow.get("on", workflow.get(True))
    inputs = trigger["workflow_call"]["inputs"]
    for name in (
        "image_artifact_pattern",
        "semgrep_configs",
        "severity",
        "ignore_unfixed",
        "fail_on",
        "project_name",
        "post_pr_comment",
        "template_ref",
    ):
        assert name in inputs, name

    text = SECURITY_WORKFLOW.read_text(encoding="utf-8")
    assert "aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25 # v0.36.0" in text
    assert "ignore-unfixed: ${{ inputs.ignore_unfixed }}" in text
    assert "fail_on" in text
    assert "setup-trivy@v0.2.1" not in text
    assert ":latest" not in text
    assert "job.workflow_sha" in text
    assert "aquasec/trivy:0.77.0@sha256:" in text
    assert "semgrep/semgrep:1.190.0@sha256:" in text


def test_e2e_workflow_calls_local_reusable_workflow() -> None:
    workflow = _load(E2E_WORKFLOW)
    security = workflow["jobs"]["security"]
    assert security["uses"] == "./.github/workflows/security.yml"
    assert security["with"]["ignore_unfixed"] is True
    assert security["with"]["fail_on"] == "NONE"
    assert security["with"]["image_artifact_pattern"] == "images-*"


def test_gitlab_template_pins_scanner_images() -> None:
    text = GITLAB_TEMPLATE.read_text(encoding="utf-8")
    assert ":latest" not in text
    assert "aquasec/trivy:0.77.0@sha256:" in text
    assert "semgrep/semgrep:1.190.0@sha256:" in text
    assert "SECURITY_IGNORE_UNFIXED" in text
