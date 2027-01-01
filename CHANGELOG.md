# Changelog

All notable changes to this repository are documented here.

## [1.1.0] - unreleased

### Fixed

- Dependency scanning no longer fails with `Unable to resolve action aquasecurity/setup-trivy@v0.2.1`. The workflow now pins `aquasecurity/trivy-action` to `v0.36.0` (`ed142fd0673e97e23eac54620cfb913e5ce36c25`), which installs Trivy through a still-published setup action.
- Helper scripts are fetched from the same commit as the reusable workflow unless a caller sets `template_ref` explicitly.

### Changed

- Scanner container images are pinned to `aquasec/trivy:0.77.0` and `semgrep/semgrep:1.190.0` by digest in both GitHub Actions and GitLab CI.
- Default `template_ref` is empty, which means "use this workflow's commit". Passing `v1` still works.
- GitLab helper-script checkout accepts a branch, tag, or commit SHA.

### Added

- End-to-end GitHub Actions test that calls the reusable workflow against a small fixture.
- Dependabot updates for GitHub Actions.
- README instructions for pinning `v1.1.0` and upgrading from `v1`.

### Unchanged

- Existing inputs remain: `image_artifact_pattern`, `semgrep_configs`, `severity`, `ignore_unfixed`, `fail_on`, `project_name`, `post_pr_comment`, and `template_ref`.
- GitHub Actions stay pinned to commit SHAs.

## [1.0.0] - 2027-01-01

- Initial reusable GitHub Actions and GitLab CI security and SBOM templates.
