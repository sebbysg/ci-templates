# ci-templates

Reusable, **100% free** open-source security & SBOM CI templates for **GitHub Actions** and **GitLab CI/CD** — no GitHub Advanced Security or GitLab Ultimate license required, works on both public and private repositories.

### What's Included

- **Container scanning** (`Trivy` image scan + CycloneDX SBOM per built image)
- **Dependency & secret scanning** (`Trivy` filesystem scan + repository CycloneDX SBOM)
- **SAST** (`Semgrep OSS`, telemetry off, zero account or token required)
- **Unified CycloneDX SBOM** (`scripts/merge_cyclonedx_sboms.py`)
- **Programmatic Security Dashboard & Gate** (`scripts/security_report.py`):
  - Renders a severity summary table + top findings into GitHub Job Summary / GitLab job logs
  - Posts or updates a single sticky PR / MR comment (`<!-- spc-security-report -->`)
  - Report-only by default (`fail_on: NONE`); flip to `CRITICAL` or `HIGH` anytime

---

## Using in Any GitHub Repository

### 1. Minimal (No Docker images — e.g. Python, Node, Go repos)

Add `.github/workflows/security.yml` to any repo (public or private):

```yaml
name: Security

on:
  pull_request:
  push:
    branches: [main]

jobs:
  security:
    permissions:
      contents: read
      pull-requests: write
    uses: sebbysg/ci-templates/.github/workflows/security.yml@v1
    with:
      semgrep_configs: "p/python p/typescript p/owasp-top-ten"
      fail_on: ${{ vars.SPC_SECURITY_FAIL_ON || 'NONE' }}
```

### 2. With Docker Images (Multi-Stage `test` → `build` → `security`)

Upload built image tarballs (`outputs: type=docker,dest=/tmp/<name>.tar`) as artifacts matching `images-*`, then call the reusable workflow:

```yaml
  security:
    needs: [build_backend, build_frontend]
    permissions:
      contents: read
      pull-requests: write
    uses: sebbysg/ci-templates/.github/workflows/security.yml@v1
    with:
      image_artifact_pattern: "images-*"
      semgrep_configs: "p/python p/typescript p/owasp-top-ten"
      fail_on: ${{ vars.SPC_SECURITY_FAIL_ON || 'NONE' }}
```

### Inputs Reference (`security.yml`)

| Input | Default | Description |
| --- | --- | --- |
| `image_artifact_pattern` | `""` | Artifact glob holding `*.tar` Docker images (empty skips container scan) |
| `semgrep_configs` | `"p/owasp-top-ten"` | Space-separated Semgrep OSS rulesets (e.g. `"p/python p/typescript p/owasp-top-ten"`) |
| `severity` | `"CRITICAL,HIGH,MEDIUM"` | Trivy severities to report |
| `fail_on` | `"NONE"` | Policy gate threshold: `NONE`, `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` |
| `project_name` | repo name | Application name recorded in the merged CycloneDX SBOM |
| `post_pr_comment` | `true` | Post/update a single sticky PR comment |
| `template_ref` | `"v1"` | Branch or tag of `sebbysg/ci-templates` for helper scripts |

---

## Using in Any GitLab Repository (GitLab Free)

Mirror or copy this repo into your GitLab group (e.g. `your-group/ci-templates`), then include `gitlab/security.gitlab-ci.yml` from any project's `.gitlab-ci.yml`:

```yaml
stages:
  - test
  - build
  - security

include:
  - project: 'your-group/ci-templates'
    ref: v1
    file: '/gitlab/security.gitlab-ci.yml'

variables:
  SECURITY_SEMGREP_CONFIGS: "p/python p/typescript p/owasp-top-ten"
  SECURITY_FAIL_ON: "NONE" # Set to CRITICAL or HIGH to enforce
  # Optional: space-separated registry images built in your `build` stage
  SECURITY_IMAGES: "$CI_REGISTRY_IMAGE/backend:$CI_COMMIT_SHORT_SHA $CI_REGISTRY_IMAGE/frontend:$CI_COMMIT_SHORT_SHA"
```

To enable sticky Merge Request comments on GitLab Free, add a masked CI variable `GITLAB_COMMENT_TOKEN` (Project or Personal Access Token with `api` scope).

---

## Triaging False Positives (Per Repo)

- **Trivy CVEs**: add CVE IDs (one per line) to `.trivyignore` in the calling repo.
- **Semgrep paths**: add paths to `.semgrepignore` in the calling repo, or `# nosemgrep: <rule-id>` inline.
