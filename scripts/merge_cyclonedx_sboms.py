"""Merge multiple CycloneDX JSON SBOMs into one unified CycloneDX BOM.

Used by both GitHub Actions and GitLab CI (`merge_cyclonedx_sboms`) so per-service
container SBOMs and repository dependency SBOMs can be published as a single artifact
with zero external binary dependencies.
"""

from __future__ import annotations

import argparse
import json
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any


def _component_key(component: dict[str, Any]) -> tuple[str, ...]:
    purl = component.get("purl")
    if isinstance(purl, str) and purl:
        return ("purl", purl)
    bom_ref = component.get("bom-ref")
    name = str(component.get("name") or "")
    version = str(component.get("version") or "")
    ctype = str(component.get("type") or "")
    if name:
        return ("nv", ctype, name, version)
    return ("ref", str(bom_ref or ""))


def merge_boms(boms: list[dict[str, Any]], *, project_name: str, project_version: str) -> dict[str, Any]:
    spec_version = "1.5"
    components_by_key: dict[tuple[str, ...], dict[str, Any]] = {}
    deps_by_ref: dict[str, set[str]] = {}
    vulns_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    source_names: list[str] = []

    for bom in boms:
        sv = bom.get("specVersion")
        if isinstance(sv, str) and sv > spec_version:
            spec_version = sv
        meta_comp = (bom.get("metadata") or {}).get("component")
        if isinstance(meta_comp, dict) and meta_comp.get("name"):
            source_names.append(str(meta_comp["name"]))
        for comp in bom.get("components") or []:
            if not isinstance(comp, dict):
                continue
            key = _component_key(comp)
            if key not in components_by_key:
                components_by_key[key] = comp
        for dep in bom.get("dependencies") or []:
            if not isinstance(dep, dict) or not dep.get("ref"):
                continue
            ref = str(dep["ref"])
            bucket = deps_by_ref.setdefault(ref, set())
            for target in dep.get("dependsOn") or []:
                if isinstance(target, str) and target:
                    bucket.add(target)
        for vuln in bom.get("vulnerabilities") or []:
            if not isinstance(vuln, dict):
                continue
            vid = str(vuln.get("id") or "")
            source = str((vuln.get("source") or {}).get("name") or "")
            if vid:
                vulns_by_key.setdefault((vid, source), vuln)

    components = sorted(
        components_by_key.values(),
        key=lambda c: (str(c.get("type") or ""), str(c.get("name") or ""), str(c.get("version") or "")),
    )
    dependencies = [
        {"ref": ref, "dependsOn": sorted(targets)}
        for ref, targets in sorted(deps_by_ref.items())
    ]

    merged: dict[str, Any] = {
        "bomFormat": "CycloneDX",
        "specVersion": spec_version,
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "spc-merge-cyclonedx-sboms",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": project_name,
                "version": project_version,
                "bom-ref": f"{project_name}@{project_version}",
            },
            "properties": [
                {"name": "spc:merged_sbom_count", "value": str(len(boms))},
                {"name": "spc:merged_sources", "value": ", ".join(sorted(set(source_names)))},
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }
    if vulns_by_key:
        merged["vulnerabilities"] = [vulns_by_key[k] for k in sorted(vulns_by_key)]
    return merged


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Merge CycloneDX JSON SBOM files into a single SBOM.")
    parser.add_argument("--output", "-o", type=Path, required=True, help="Output CycloneDX JSON path.")
    parser.add_argument("--name", default="simulated-project-creator", help="Top-level application name.")
    parser.add_argument("--version", default="0.0.0", help="Top-level application version or commit SHA.")
    parser.add_argument("inputs", nargs="+", type=Path, help="Input CycloneDX JSON files or directories containing *.cdx.json.")
    args = parser.parse_args(argv)

    files: list[Path] = []
    for item in args.inputs:
        if item.is_dir():
            files.extend(sorted(item.rglob("*.cdx.json")))
        elif item.is_file():
            files.append(item)
        else:
            raise FileNotFoundError(f"SBOM path not found: {item}")
    if not files:
        raise FileNotFoundError("No CycloneDX *.cdx.json files found in the given inputs")

    boms: list[dict[str, Any]] = []
    for path in files:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
            raise ValueError(f"{path} is not a CycloneDX JSON BOM")
        boms.append(data)

    merged = merge_boms(boms, project_name=args.name, project_version=args.version)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(merged, indent=2) + "\n", encoding="utf-8")
    print(f"Merged {len(boms)} SBOM(s) -> {args.output} ({len(merged['components'])} unique components)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
