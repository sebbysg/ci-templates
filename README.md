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

## Pinning a release

Pin both the workflow and the helper scripts to the same release. Prefer a full commit SHA, with the version in a comment.

After the owner publishes `v1.1.0`, callers should use that tag's commit. Until then, pin the commit that contains the fix.

```yaml
jobs:
  security:
    permissions:
      contents: read
      pull-requests: write
    uses: sebbysg/ci-templates/.github/workflows/security.yml@<v1.1.0-commit-sha> # v1.1.0
    with:
      semgrep_configs: "p/python p/typescript p/owasp-top-ten"
      fail_on: ${{ vars.SPC_SECURITY_FAIL_ON || 'NONE' }}
      template_ref: <v1.1.0-commit-sha>
```

`template_ref` may be omitted on `v1.1.0` and later: the default is empty, which checks out helper scripts from the same commit as the reusable workflow. Passing the same SHA keeps the pin explicit.

Do **not** pin the workflow to a commit SHA and leave `template_ref` at the old default `v1`. That combination can run one revision of `security.yml` and another revision of `scripts/`.

### Upgrading from `v1`

1. Wait for the owner to tag `v1.1.0` (this repository does not move tags from CI).
2. Replace `@v1` or the current `v1` commit with the `v1.1.0` commit SHA.
3. Set `template_ref` to that same SHA, or omit `template_ref` to use the new default.
4. Keep any inputs you already pass (`image_artifact_pattern`, `semgrep_configs`, `fail_on`, `severity`, `ignore_unfixed`, and the rest). `v1.1.0` does not remove them.

Example for a caller that currently pins `v1` by commit:

```yaml
    uses: sebbysg/ci-templates/.github/workflows/security.yml@<v1.1.0-commit-sha> # v1.1.0
    with:
      image_artifact_pattern: "images-*"
      semgrep_configs: "p/python p/typescript p/owasp-top-ten"
      fail_on: ${{ vars.SPC_SECURITY_FAIL_ON || 'CRITICAL' }}
      template_ref: <v1.1.0-commit-sha>
```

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
    uses: sebbysg/ci-templates/.github/workflows/security.yml@<v1.1.0-commit-sha> # v1.1.0
    with:
      semgrep_configs: "p/python p/typescript p/owasp-top-ten"
      fail_on: ${{ vars.SPC_SECURITY_FAIL_ON || 'NONE' }}
      template_ref: <v1.1.0-commit-sha>
```

### 2. With Docker Images (Multi-Stage `test` → `build` → `security`)

Upload built image tarballs (`outputs: type=docker,dest=/tmp/<name>.tar`) as artifacts matching `images-*`, then call the reusable workflow:

```yaml
  security:
    needs: [build_backend, build_frontend]
    permissions:
      contents: read
      pull-requests: write
    uses: sebbysg/ci-templates/.github/workflows/security.yml@<v1.1.0-commit-sha> # v1.1.0
    with:
      image_artifact_pattern: "images-*"
      semgrep_configs: "p/python p/typescript p/owasp-top-ten"
      fail_on: ${{ vars.SPC_SECURITY_FAIL_ON || 'NONE' }}
      template_ref: <v1.1.0-commit-sha>
```

### Inputs Reference (`security.yml`)

| Input | Default | Description |
| --- | --- | --- |
| `image_artifact_pattern` | `""` | Artifact glob holding `*.tar` Docker images (empty skips container scan) |
| `semgrep_configs` | `"p/owasp-top-ten"` | Space-separated Semgrep OSS rulesets (e.g. `"p/python p/typescript p/owasp-top-ten"`) |
| `severity` | `"CRITICAL,HIGH,MEDIUM"` | Trivy severities to report |
| `ignore_unfixed` | `true` | Ignore OS/package CVEs that have no upstream fix yet |
| `fail_on` | `"NONE"` | Policy gate threshold: `NONE`, `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` |
| `project_name` | repo name | Application name recorded in the merged CycloneDX SBOM |
| `post_pr_comment` | `true` | Post/update a single sticky PR comment |
| `template_ref` | `""` | Helper-script ref. Empty means the same commit as this workflow. Override with a branch, tag, or SHA. The previous default was `"v1"`. |

---

## Using in Any GitLab Repository (GitLab Free)

Mirror or copy this repo into your GitLab group (e.g. `your-group/ci-templates`), then include `gitlab/security.gitlab-ci.yml` from any project's `.gitlab-ci.yml`. Use the same ref for `include: ref:` and `CI_TEMPLATES_REF`:

```yaml
stages:
  - test
  - build
  - security

include:
  - project: 'your-group/ci-templates'
    ref: v1.1.0
    file: '/gitlab/security.gitlab-ci.yml'

variables:
  CI_TEMPLATES_REF: "v1.1.0"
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
