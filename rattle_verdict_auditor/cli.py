"""CLI: report / baseline / check subcommands."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import build_attestation, check_policy, diff_attestations, render_markdown


def _write(path: str | None, text: str) -> None:
    if path:
        Path(path).write_text(text, encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="rattle-verdict-auditor",
        description="Audit verdict axioms & trust base of verified Rattle/AnTT "
                    "programs (SBOM for proofs). Parses *.verdict.axioms, "
                    "antt report JSON and antt-project.json; gates CI on new "
                    "axioms, foreign contracts, unproved modules and native "
                    "extensions versus a baseline.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_report = sub.add_parser("report", help="emit a trust-base attestation")
    p_report.add_argument("paths", nargs="+", help="artifact files or directories to scan")
    p_report.add_argument("--format", choices=("markdown", "json"), default="markdown")
    p_report.add_argument("--json-out", help="also write the attestation JSON here")
    p_report.add_argument("--md-out", help="also write the attestation Markdown here")

    p_base = sub.add_parser("baseline", help="write a baseline attestation JSON")
    p_base.add_argument("paths", nargs="+", help="artifact files or directories to scan")
    p_base.add_argument("-o", "--output", required=True, help="baseline JSON path")

    p_check = sub.add_parser("check", help="CI gate: diff vs baseline + policy")
    p_check.add_argument("paths", nargs="+", help="artifact files or directories to scan")
    p_check.add_argument("--baseline", help="baseline attestation JSON from `baseline`")
    p_check.add_argument("--policy", help="policy JSON (see README)")
    p_check.add_argument("--json-out", help="write the current attestation JSON here")

    args = parser.parse_args(argv)
    try:
        attestation = build_attestation(args.paths)
    except FileNotFoundError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.command == "report":
        _write(args.json_out, json.dumps(attestation, indent=2, sort_keys=True) + "\n")
        _write(args.md_out, render_markdown(attestation))
        if args.format == "json":
            print(json.dumps(attestation, indent=2, sort_keys=True))
        else:
            print(render_markdown(attestation), end="")
        return 0

    if args.command == "baseline":
        _write(args.output, json.dumps(attestation, indent=2, sort_keys=True) + "\n")
        s = attestation["summary"]
        print(f"baseline written to {args.output}: risk={s['risk_level']}, "
              f"logic_axioms={s['logic_axioms']}, foreign_axioms={s['foreign_axioms']}, "
              f"native_extensions={s['native_extensions']}, unproved={s['unproved']}")
        return 0

    # check
    baseline = None
    if args.baseline:
        try:
            baseline = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: cannot read baseline: {exc}", file=sys.stderr)
            return 2
    policy: dict = {}
    if args.policy:
        try:
            policy = json.loads(Path(args.policy).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"error: cannot read policy: {exc}", file=sys.stderr)
            return 2
    _write(args.json_out, json.dumps(attestation, indent=2, sort_keys=True) + "\n")

    if baseline is not None:
        diff = diff_attestations(baseline, attestation)
        for category, change in diff.items():
            for added in change["added"]:
                print(f"ADDED   {category}: {added}")
            for removed in change["removed"]:
                print(f"REMOVED {category}: {removed}")
    violations = check_policy(attestation, baseline, policy)
    if violations:
        print("\nFAIL: trust-base gate violations:", file=sys.stderr)
        for violation in violations:
            print(f"  - {violation}", file=sys.stderr)
        return 1
    s = attestation["summary"]
    print(f"PASS: trust base within baseline/policy "
          f"(risk={s['risk_level']}, logic_axioms={s['logic_axioms']}, "
          f"foreign_axioms={s['foreign_axioms']}, unproved={s['unproved']})")
    return 0


def entry() -> int:
    """Console-script entry point; tolerate `| head` broken pipes."""
    try:
        return main()
    except BrokenPipeError:
        try:
            sys.stdout.close()
        except BrokenPipeError:
            pass
        return 0


if __name__ == "__main__":
    raise SystemExit(entry())
