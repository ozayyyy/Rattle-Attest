"""Attestation building, rendering, baseline diff and policy gate."""

from __future__ import annotations

import collections
import json
from pathlib import Path

from . import SCHEMA, UPSTREAM_PIN, __version__
from .parsers import (
    is_report_json,
    load_json,
    parse_build_file,
    parse_project_file,
    parse_report_json,
    parse_verdict_axioms,
)

SKIP_DIRS = {".git", "bazel-out", "bazel-bin", "bazel-testlogs", "__pycache__", "node_modules"}


def discover(paths: list[str]) -> list[Path]:
    found: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_file():
            found.append(path)
        elif path.is_dir():
            for child in sorted(path.rglob("*")):
                if any(part in SKIP_DIRS for part in child.parts):
                    continue
                if child.is_file() and _is_artifact(child):
                    found.append(child)
        else:
            raise FileNotFoundError(f"no such path: {raw}")
    # Dedupe, keep order.
    seen: set[Path] = set()
    unique = []
    for path in found:
        key = path.resolve()
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return unique


def _is_artifact(path: Path) -> bool:
    name = path.name
    return (
        name.endswith(".verdict.axioms")
        or name.endswith(".report.json")
        or name == "antt-project.json"
        or name in ("BUILD.bazel", "BUILD")
    )


def stale_verdict_findings(path: Path) -> list[dict]:
    """Stale NAME.verdict.axioms check (audit track 2, A1).

    The Bazel rule declares the axioms file only for a proved target with
    axioms, and publishing copies only the executable; a successful rebuild
    that flips proved=False (or drops the axioms) can leave the old
    conditional axioms file beside the new unproved binary in bazel-bin,
    where it reads as a current trust statement. The CLI removes old
    outputs in its sandbox, not in bazel-bin. So: an axioms file older
    than its sibling binary is stale; one with no sibling is an orphan.
    """
    sibling = path.with_name(path.name[: -len(".verdict.axioms")])
    if not sibling.exists():
        return [{
            "kind": "orphan_verdict_axioms",
            "severity": "low",
            "file": str(path),
            "detail": f"no sibling binary {sibling.name!r} beside this axioms "
                      "file; it may be left over from an earlier build",
        }]
    axioms_mtime = path.stat().st_mtime
    sibling_mtime = sibling.stat().st_mtime
    if axioms_mtime < sibling_mtime:
        return [{
            "kind": "stale_verdict_axioms",
            "severity": "high",
            "file": str(path),
            "detail": f"axioms file is older than sibling binary "
                      f"{sibling.name!r} ({sibling_mtime - axioms_mtime:.0f}s newer): "
                      "a rebuild (e.g. flipping proved=False) may have left a "
                      "stale conditional trust statement beside an unproved build",
        }]
    return []


def build_attestation(paths: list[str]) -> dict:
    files = discover(paths)
    att: dict = {
        "schema": SCHEMA,
        "tool": {"name": "rattle-verdict-auditor", "version": __version__},
        "upstream_pin": UPSTREAM_PIN,
        "generated_from": list(paths),
        "logic_axioms": [],
        "foreign_axioms": [],
        "axioms_reached": [],
        "native_extensions": [],
        "unproved": [],
        "not_kernel_checked": [],
        "cache_trusted": [],
        "project_allowances": [],
        "build_allowances": [],
        "reports": [],
        "findings": [],
        "warnings": [],
    }
    counts = collections.Counter()

    for path in files:
        name = path.name
        try:
            if name.endswith(".verdict.axioms"):
                counts["verdict_files"] += 1
                parsed = parse_verdict_axioms(path, path.read_text(encoding="utf-8", errors="replace"))
                att["logic_axioms"].extend(parsed["logic_axioms"])
                att["foreign_axioms"].extend(parsed["foreign_axioms"])
                att["warnings"].extend(parsed["warnings"])
                att["findings"].extend(parsed["findings"])
                att["findings"].extend(stale_verdict_findings(path))
            elif name == "antt-project.json":
                counts["project_files"] += 1
                parsed = parse_project_file(path, load_json(path))
                att["project_allowances"].append(parsed["project"])
                att["warnings"].extend(parsed["warnings"])
                att["findings"].extend(parsed["findings"])
                for ext in parsed["project"]["native_extensions"]:
                    att["native_extensions"].append(
                        {"name": ext, "source_file": str(path), "via": "antt-project.json"})
            elif name in ("BUILD.bazel", "BUILD"):
                counts["build_files"] += 1
                parsed = parse_build_file(path, path.read_text(encoding="utf-8", errors="replace"))
                if parsed["build"]["axioms"]:
                    att["build_allowances"].append(parsed["build"])
                att["unproved"].extend(parsed["unproved"])
            else:  # *.report.json or an explicitly named file: sniff JSON
                data = load_json(path)
                if is_report_json(data):
                    counts["report_files"] += 1
                    parsed = parse_report_json(path, data)
                    att["reports"].append(parsed["report"])
                    att["axioms_reached"].extend(parsed["axioms_reached"])
                    att["native_extensions"].extend(parsed["native_extensions"])
                    att["not_kernel_checked"].extend(parsed["not_kernel_checked"])
                    att["unproved"].extend(parsed["unproved"])
                    att["findings"].extend(parsed["findings"])
                    seen_axioms = set()
                    for axiom in parsed["axioms"] + parsed["assumed"]:
                        # `axioms` and `trust.assumed` overlap; list each once.
                        if axiom["name"] in seen_axioms:
                            continue
                        seen_axioms.add(axiom["name"])
                        att["logic_axioms"].append(
                            {"kind": "logic", "name": axiom["name"],
                             "source_file": axiom["source_file"], "via": axiom["via"]})
                    report = parsed["report"]
                    if report["trust_clean"] is False or report["on_trust"]:
                        att["cache_trusted"].append({
                            "module": report["module"],
                            "on_trust": report["on_trust"],
                            "on_trust_elsewhere": report["on_trust_elsewhere"],
                            "origin": report["origin"],
                            "source_file": str(path),
                        })
                elif isinstance(data, dict) and ("axioms" in data or "native-extensions" in data):
                    counts["project_files"] += 1
                    parsed = parse_project_file(path, data)
                    att["project_allowances"].append(parsed["project"])
                    att["warnings"].extend(parsed["warnings"])
                    att["findings"].extend(parsed["findings"])
                else:
                    att["warnings"].append(f"{path}: not a recognised Rattle/AnTT artifact, skipped")
        except (OSError, json.JSONDecodeError, ValueError) as exc:
            att["warnings"].append(f"{path}: could not parse ({exc})")

    att["axioms_reached"] = sorted(set(att["axioms_reached"]))
    att["summary"] = _summarise(att, counts, len(files))
    return att


def _summarise(att: dict, counts: collections.Counter, files_scanned: int) -> dict:
    verdicts = collections.Counter(r["verdict"] for r in att["reports"])
    holes = sum((r["holes"] or {}).get("declarations", 0) for r in att["reports"])
    reasons: list[str] = []
    level = "none"
    if att["foreign_axioms"]:
        level = "high"
        reasons.append(
            f"{len(att['foreign_axioms'])} foreign (FFI) contract axiom(s): one false "
            "contract voids every guarantee, including memory safety (upstream threat model)")
    if verdicts.get("rejected:user") or holes:
        level = "high"
        reasons.append(
            f"{verdicts.get('rejected:user', 0)} rejected report(s), {holes} declaration(s) "
            "with holes: not a verified result")
    if att["unproved"]:
        level = "high" if level == "high" else "medium"
        reasons.append(f"{len(att['unproved'])} unproved/hole/rejected item(s)")
    if att["logic_axioms"]:
        level = "medium" if level == "none" else level
        reasons.append(f"{len(att['logic_axioms'])} logic axiom(s) the proofs may use")
    if att["native_extensions"]:
        level = "medium" if level == "none" else level
        reasons.append(f"{len(att['native_extensions'])} native extension(s) enabled/reached")
    if att["cache_trusted"] or att["not_kernel_checked"]:
        level = "medium" if level == "none" else level
        reasons.append(
            f"{len(att['not_kernel_checked'])} declaration(s) not kernel-checked this run; "
            f"{len(att['cache_trusted'])} report(s) with cache-trusted (on_trust) modules")
    finding_kinds = collections.Counter(f["kind"] for f in att["findings"])
    if finding_kinds.get("unicode_forgery"):
        level = "high"
        reasons.append(
            f"{finding_kinds['unicode_forgery']} unicode-forgery character(s) "
            "(bidi/separator/zero-width) in axiom/report text")
    if finding_kinds.get("stale_verdict_axioms"):
        level = "high"
        reasons.append(
            f"{finding_kinds['stale_verdict_axioms']} stale verdict.axioms file(s) "
            "older than their sibling binary")
    if not reasons:
        reasons.append("no axioms, foreign contracts, native extensions, holes or "
                       "cache-trusted modules found in the scanned artifacts")
    return {
        "files_scanned": files_scanned,
        "verdict_files": counts["verdict_files"],
        "report_files": counts["report_files"],
        "project_files": counts["project_files"],
        "build_files": counts["build_files"],
        "logic_axioms": len(att["logic_axioms"]),
        "foreign_axioms": len(att["foreign_axioms"]),
        "axioms_reached": len(att["axioms_reached"]),
        "native_extensions": len(att["native_extensions"]),
        "unproved": len(att["unproved"]),
        "not_kernel_checked": len(att["not_kernel_checked"]),
        "cache_trusted_reports": len(att["cache_trusted"]),
        "holes": holes,
        "findings": dict(sorted(finding_kinds.items())),
        "verdicts": dict(sorted(verdicts.items(), key=lambda kv: str(kv[0]))),
        "risk_level": level,
        "risk_reasons": reasons,
    }


# ---------------------------------------------------------------- rendering

def render_markdown(att: dict) -> str:
    s = att["summary"]
    out = [
        "# Rattle trust-base attestation",
        "",
        f"Generated by rattle-verdict-auditor {att['tool']['version']} "
        f"(schema `{att['schema']}`, formats pinned to {att['upstream_pin']}).",
        "",
        "## Summary",
        "",
        f"- **Risk level: {s['risk_level']}**",
        *[f"  - {reason}" for reason in s["risk_reasons"]],
        f"- Files scanned: {s['files_scanned']} "
        f"({s['verdict_files']} verdict.axioms, {s['report_files']} antt report, "
        f"{s['project_files']} project, {s['build_files']} BUILD)",
        f"- Logic axioms: {s['logic_axioms']} · Foreign (FFI) axioms: {s['foreign_axioms']} · "
        f"Axioms reached: {s['axioms_reached']}",
        f"- Native extensions: {s['native_extensions']} · Unproved/hole items: {s['unproved']} · "
        f"Not kernel-checked declarations: {s['not_kernel_checked']}",
        f"- Report verdicts: {s['verdicts'] or 'none'}",
        "",
    ]

    def section(title: str, rows: list[str]) -> None:
        out.extend([f"## {title} ({len(rows)})", ""])
        out.extend(rows if rows else ["_None found._"])
        out.append("")

    def fenced(body: str) -> str:
        indented = "\n".join("  " + line for line in body.splitlines())
        return f"\n\n  ```\n{indented}\n  ```"

    section("Foreign (FFI) contract axioms", [
        f"- `{e['name']}` (symbol `{e.get('symbol', '?')}`) — {e['source_file']}"
        + (fenced(e["contract"]) if e.get("contract") else "")
        for e in att["foreign_axioms"]])
    section("Logic axioms", [
        f"- `{e['name']}` — {e['source_file']}"
        + (f" (via {e['via']})" if e.get("via") else "")
        + (fenced(e["statement"]) if e.get("statement") else "")
        for e in att["logic_axioms"]])
    section("Axioms reached (transitively)", [f"- `{n}`" for n in att["axioms_reached"]])
    section("Native extensions", [
        f"- `{e['name']}` — {e['source_file']} (via {e.get('via', '?')})"
        for e in att["native_extensions"]])
    section("Unproved / hole / rejected items", [
        f"- `{e.get('name')}` in `{e.get('module', e.get('source_file'))}` — {e.get('reason', e.get('status'))}"
        for e in att["unproved"]])
    section("Not kernel-checked this run (cache-trusted or assumed)", [
        f"- `{e['name']}` ({e['status']}) in `{e['module']}`"
        + (" [reused from cache]" if e.get("reused") else "")
        for e in att["not_kernel_checked"]])
    section("Cache-trusted reports (trust.clean = false / on_trust)", [
        f"- `{e['module']}` — on_trust={e['on_trust']}, elsewhere={e['on_trust_elsewhere']}, "
        f"origin={e['origin']!r} ({e['source_file']})"
        for e in att["cache_trusted"]])
    section("Project allowances (antt-project.json)", [
        f"- `{p['name']}` — axioms={p['axioms']}, native-extensions={p['native_extensions']}, "
        f"mounts={p['mounts']} ({p['source_file']})"
        for p in att["project_allowances"]])
    section("Build allowances (BUILD.bazel, heuristic scan)", [
        f"- axioms={b['axioms']} ({b['source_file']})" for b in att["build_allowances"]])
    section("AnTT reports", [
        f"- `{r['module']}` — verdict `{r['verdict']}`, {r['kernel_checked']}/{r['declarations']} "
        f"declarations kernel-checked, trust.clean={r['trust_clean']}, origin={r['origin']!r}"
        for r in att["reports"]])
    section("Findings (stale axioms / unicode forgery)", [
        f"- **{f['kind']}** ({f['severity']}) {f['file']}: {f['detail']}"
        for f in att["findings"]])
    section("Warnings", [f"- {w}" for w in att["warnings"]])
    out.append(
        "_Absence of a `.verdict.axioms` file means a proved verdict used no logic "
        "axioms — or that no verdict was built. This attestation covers only the "
        "artifacts scanned; it does not prove a binary was built from them._")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------- diff/policy

CATEGORIES = ("logic_axioms", "foreign_axioms", "native_extensions", "unproved",
              "cache_trusted", "project_allowances", "build_allowances")


def _identity(category: str, entry: dict) -> str:
    if category in ("logic_axioms", "foreign_axioms"):
        return f"{entry.get('name')}#{entry.get('sha256_16', '')}"
    if category == "native_extensions":
        return str(entry.get("name"))
    if category == "unproved":
        return f"{entry.get('module', '')}:{entry.get('name')}:{entry.get('reason', entry.get('status'))}"
    if category == "cache_trusted":
        return str(entry.get("module"))
    if category == "project_allowances":
        return (f"{entry.get('name')}:axioms={','.join(entry.get('axioms') or [])}"
                f":native={','.join(entry.get('native_extensions') or [])}")
    if category == "build_allowances":
        return f"{entry.get('source_file')}:axioms={','.join(entry.get('axioms') or [])}"
    return json.dumps(entry, sort_keys=True)


def diff_attestations(baseline: dict, current: dict) -> dict:
    diff: dict[str, dict[str, list[str]]] = {}
    for category in CATEGORIES:
        base = {_identity(category, e) for e in baseline.get(category) or []}
        cur = {_identity(category, e) for e in current.get(category) or []}
        diff[category] = {"added": sorted(cur - base), "removed": sorted(base - cur)}
    return diff


DEFAULT_POLICY = {
    "fail_on_new": list(CATEGORIES),
    "max_logic_axioms": None,
    "max_foreign_axioms": None,
    "max_native_extensions": None,
    "max_unproved": None,
    "banned_axioms": [],
    "banned_native_extensions": [],
    "allow_foreign": True,
    "require_clean_trust": False,
    "fail_on_findings": ["stale_verdict_axioms", "unicode_forgery"],
}


def check_policy(current: dict, baseline: dict | None, policy: dict) -> list[str]:
    """Return a list of violations (empty = pass)."""
    merged = {**DEFAULT_POLICY, **policy}
    violations: list[str] = []
    summary = current["summary"]

    if baseline is not None:
        diff = diff_attestations(baseline, current)
        for category in merged["fail_on_new"]:
            for added in diff.get(category, {}).get("added", []):
                violations.append(f"new {category[:-1].replace('_', ' ')} vs baseline: {added}")

    for key, field in (("max_logic_axioms", "logic_axioms"),
                       ("max_foreign_axioms", "foreign_axioms"),
                       ("max_native_extensions", "native_extensions"),
                       ("max_unproved", "unproved")):
        limit = merged.get(key)
        if limit is not None and summary[field] > limit:
            violations.append(f"{field} = {summary[field]} exceeds policy {key} = {limit}")

    axiom_names = {e["name"] for e in current["logic_axioms"] + current["foreign_axioms"]}
    for banned in merged["banned_axioms"]:
        if banned in axiom_names:
            violations.append(f"banned axiom present: {banned}")
    ext_names = {e["name"] for e in current["native_extensions"]}
    for banned in merged["banned_native_extensions"]:
        if banned in ext_names:
            violations.append(f"banned native extension present: {banned}")
    if not merged["allow_foreign"] and current["foreign_axioms"]:
        violations.append(
            f"foreign (FFI) axioms present ({len(current['foreign_axioms'])}) "
            "but policy allow_foreign = false")
    for finding in current.get("findings") or []:
        if finding["kind"] in merged["fail_on_findings"]:
            violations.append(
                f"finding {finding['kind']}: {finding['file']}: {finding['detail']}")
    if merged["require_clean_trust"] and current["cache_trusted"]:
        violations.append(
            f"{len(current['cache_trusted'])} report(s) are not trust-clean "
            "(cache-trusted modules) but policy require_clean_trust = true")
    return violations
