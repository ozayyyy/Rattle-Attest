"""Parsers for Rattle / AnTT trust-base artifacts.

Formats grounded in anthropics/rattle @ 3237c149:

1. ``NAME.verdict.axioms`` — written beside a verified executable.
   Writer: ``rattle/compiler/cli/rattle/src/axioms.rt`` (``list`` /
   ``list_of_logic`` / ``describe``) and ``proofs.rt:list_axioms``.
   Two shapes:

   a. Logic axioms only (proved verdict)::

          this verdict is conditional: its proofs may use these axioms

          axiom Prim.Axiom.lem, in <where>
              axiom "Prim.Axiom.lem" {ℓ} : "Prim.Axiom.Lem" {ℓ}

      (entry shape from ``rattle/tests/prover/axioms/refusals.sh``;
      the file is *absent* when no logic axioms are used.)

   b. Foreign code (hosted/conditional verdict)::

          this verdict is conditional: the program's MIR keeps `main`'s contract if these axioms hold

          axiom numbers::last, of the symbol `last`
              // Its type is `fn(&'0 mut u32, &'1 mut u32) -> ()`.
              ...

          Each also says that what it gives is valid at its type, ...
          No theorem covers the executable. ...

      optionally followed by shape (a). Contract text lines are the
      import's declaration text, indented four spaces
      (``rattle/tests/programs/assuming/variants.sh``).

   No sample ``.verdict.axioms`` file ships in the repo, so this parser is
   defensive: unknown lines become warnings, never silent drops, and
   control characters are flagged (upstream warns they can forge or hide
   lines in axiom lists).

2. ``antt report`` JSON (``*.report.json`` goldens under
   ``antt/fixtures/``; 62 in-repo). Keys used: ``verdict``, ``axioms``,
   ``axioms_reached``, ``trust{assumed,clean,native_extensions,on_trust,
   on_trust_elsewhere}``, ``declarations[]{name,status,kernel_checked,
   assumed,reused,depends_on_axioms,depends_on_holes,
   depends_on_unadmitted,errors,goals}``, ``holes``, ``module``,
   ``file``, ``origin``, ``reused_declarations``, ``elaborated_this_run``.
   Verdict vocabulary: ``antt/crates/antt-cli/src/lib.rs`` help text.

3. ``antt-project.json`` — keys ``name``, ``src``, ``mounts``,
   ``native-extensions``, ``axioms`` (``antt/docs/packaging.md`` §2.2;
   examples under ``antt/lib/*/antt-project.json``). Unknown keys are
   ignored by AnTT, so we warn: a typo like ``"mount"`` silently does
   nothing upstream.

4. ``BUILD.bazel`` (heuristic): ``axioms = [...]`` lists on
   ``rattle_logic``/crate rules and ``proved = False`` /
   ``unproved`` attributes (``rattle/bazel/rules.bzl``,
   ``rattle/tests/prover/axioms/BUILD.bazel``). Text scan only; labelled
   heuristic in output.
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

LOGIC_HEADING = "this verdict is conditional: its proofs may use these axioms"
FOREIGN_HEADING = (
    "this verdict is conditional: the program's MIR keeps "
    "`main`'s contract if these axioms hold"
)
TRUSTED_LINES = (
    "Each also says that what it gives is valid at its type",
    "No theorem covers the executable.",
)

_AXIOM_RE = re.compile(
    r"^axiom\s+(?P<name>\S+?)(?:,\s+of the symbol\s+`(?P<symbol>[^`]*)`"
    r"|,\s+in\s+(?P<where>.+?))?\s*$"
)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

# Unicode forgery scan (audit track 2, T2-1): upstream `printable`
# (compiler/cli/src/render.rt) strips only C0/C1/DEL, so bidi controls,
# line/paragraph separators and zero-width characters survive into
# NAME.verdict.axioms and can visually reorder or hide axiom text.
UNICODE_FORGERY = {
    **{cp: "bidi control" for cp in range(0x202A, 0x202F)},
    **{cp: "bidi isolate" for cp in range(0x2066, 0x206A)},
    0x2028: "line separator",
    0x2029: "paragraph separator",
    0x200B: "zero-width space",
    0x200C: "zero-width non-joiner",
    0x200D: "zero-width joiner",
    0x2060: "word joiner",
    0xFEFF: "zero-width no-break space / BOM",
    0x00AD: "soft hyphen",
}


def scan_unicode_forgery(text: str, source: str) -> list[dict]:
    """Flag bidi/separator/zero-width chars that can forge axiom text."""
    findings = []
    # Split on \n only: str.splitlines() also splits on U+2028/U+2029,
    # which would swallow exactly the separators we are scanning for.
    for lineno, line in enumerate(text.split("\n"), 1):
        hits = sorted({ord(ch) for ch in line if ord(ch) in UNICODE_FORGERY})
        for cp in hits:
            findings.append({
                "kind": "unicode_forgery",
                "severity": "high",
                "file": source,
                "line": lineno,
                "codepoint": f"U+{cp:04X}",
                "detail": f"{UNICODE_FORGERY[cp]} U+{cp:04X} at line {lineno}: "
                          "can visually reorder/hide axiom text; upstream "
                          "printable() does not strip it",
            })
    return findings


def scan_json_unicode_forgery(data: object, source: str, trail: str = "") -> list[dict]:
    """Recursively scan string values of a report/project JSON object."""
    findings: list[dict] = []
    if isinstance(data, str):
        for finding in scan_unicode_forgery(data, source):
            finding["field"] = trail or "(root)"
            finding["detail"] += f" (in field {finding['field']})"
            findings.append(finding)
    elif isinstance(data, dict):
        for key, value in data.items():
            findings.extend(scan_json_unicode_forgery(
                value, source, f"{trail}.{key}" if trail else str(key)))
    elif isinstance(data, list):
        for index, value in enumerate(data):
            findings.extend(scan_json_unicode_forgery(value, source, f"{trail}[{index}]"))
    return findings


def _hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def parse_verdict_axioms(path: Path, text: str) -> dict:
    """Parse one ``*.verdict.axioms`` file into axiom entries + warnings."""
    logic: list[dict] = []
    foreign: list[dict] = []
    warnings: list[str] = []
    section = None  # "logic" | "foreign"
    current: dict | None = None
    block: list[str] = []

    def flush() -> None:
        nonlocal current, block
        if current is not None:
            body = "\n".join(block).strip("\n")
            current["statement" if current["kind"] == "logic" else "contract"] = body
            current["sha256_16"] = _hash(body)
            (logic if current["kind"] == "logic" else foreign).append(current)
        current, block = None, []

    for lineno, raw in enumerate(text.splitlines(), 1):
        if _CONTROL_RE.search(raw):
            warnings.append(
                f"{path}:{lineno}: control character in axiom list "
                "(can forge/hide lines; treat this file as hostile)"
            )
        line = raw.rstrip()
        if line == LOGIC_HEADING:
            flush()
            section = "logic"
            continue
        if line == FOREIGN_HEADING:
            flush()
            section = "foreign"
            continue
        if any(line.startswith(prefix) for prefix in TRUSTED_LINES):
            flush()
            section = "trusted-note"
            continue
        if not line.strip():
            continue
        if line.startswith("    ") and current is not None:
            block.append(line[4:])
            continue
        match = _AXIOM_RE.match(line)
        if match:
            flush()
            kind = "foreign" if match.group("symbol") is not None else "logic"
            if section in ("logic", "foreign") and section != kind:
                warnings.append(
                    f"{path}:{lineno}: {kind} axiom entry inside {section} section"
                )
            current = {
                "kind": kind,
                "name": match.group("name"),
                "source_file": str(path),
            }
            if match.group("symbol") is not None:
                current["symbol"] = match.group("symbol")
            if match.group("where"):
                current["where"] = match.group("where")
            continue
        warnings.append(f"{path}:{lineno}: unrecognised line: {line[:120]!r}")
    flush()

    for entries, label in ((logic, "logic"), (foreign, "foreign")):
        names = [e["name"] for e in entries]
        for name in sorted({n for n in names if names.count(n) > 1}):
            warnings.append(f"{path}: duplicate {label} axiom entry {name!r}")
    if section is None and (logic or foreign):
        warnings.append(f"{path}: axiom entries without a recognised heading")
    if not logic and not foreign:
        warnings.append(
            f"{path}: no axiom entries parsed "
            "(upstream writes no file at all when a proved verdict uses none)"
        )
    return {"logic_axioms": logic, "foreign_axioms": foreign, "warnings": warnings,
            "findings": scan_unicode_forgery(text, str(path))}


def is_report_json(data: object) -> bool:
    return (
        isinstance(data, dict)
        and "verdict" in data
        and ("declarations" in data or "trust" in data)
    )


def parse_report_json(path: Path, data: dict) -> dict:
    """Extract the trust-base facts from one ``antt report`` JSON object."""
    trust = data.get("trust") or {}
    declarations = data.get("declarations") or []
    module = data.get("module") or data.get("file") or str(path)

    not_kernel_checked, unproved, assumed = [], [], []
    for decl in declarations:
        if not isinstance(decl, dict):
            continue
        entry = {
            "name": decl.get("name"),
            "module": module,
            "status": decl.get("status"),
            "kind": decl.get("kind"),
            "reused": bool(decl.get("reused")),
            "source_file": str(path),
        }
        if decl.get("kernel_checked") is False:
            not_kernel_checked.append(entry)
        if decl.get("status") in ("has-holes", "rejected", "unsolved", "skipped"):
            unproved.append({**entry, "reason": f"declaration status {decl.get('status')}"})
        if decl.get("assumed"):
            assumed.append(entry)

    holes = data.get("holes") or {}
    report = {
        "source_file": str(path),
        "module": module,
        "file": data.get("file"),
        "verdict": data.get("verdict"),
        "origin": data.get("origin"),
        "elaborated_this_run": data.get("elaborated_this_run"),
        "reused_declarations": data.get("reused_declarations"),
        "declarations": len(declarations),
        "kernel_checked": sum(1 for d in declarations if isinstance(d, dict) and d.get("kernel_checked")),
        "not_kernel_checked": len(not_kernel_checked),
        "holes": holes,
        "trust_clean": trust.get("clean"),
        "on_trust": trust.get("on_trust") or [],
        "on_trust_elsewhere": trust.get("on_trust_elsewhere") or 0,
    }
    return {
        "report": report,
        "axioms": [
            {"name": name, "source_file": str(path), "via": "antt report"}
            for name in (data.get("axioms") or [])
        ],
        "axioms_reached": list(data.get("axioms_reached") or []),
        "assumed": [
            {"name": name, "source_file": str(path), "via": "trust.assumed"}
            for name in (trust.get("assumed") or [])
        ],
        "native_extensions": [
            {"name": name, "source_file": str(path), "via": "trust.native_extensions"}
            for name in (trust.get("native_extensions") or [])
        ],
        "not_kernel_checked": not_kernel_checked,
        "unproved": unproved,
        "assumed_declarations": assumed,
        "findings": scan_json_unicode_forgery(data, str(path)),
    }


PROJECT_KEYS = {"name", "src", "mounts", "native-extensions", "axioms"}


def parse_project_file(path: Path, data: dict) -> dict:
    warnings = [
        f"{path}: unknown key {key!r} (AnTT ignores it; possible typo)"
        for key in sorted(set(data) - PROJECT_KEYS)
    ]
    return {
        "project": {
            "name": data.get("name"),
            "source_file": str(path),
            "axioms": list(data.get("axioms") or []),
            "native_extensions": list(data.get("native-extensions") or []),
            "mounts": sorted((data.get("mounts") or {}).keys()),
            "src": data.get("src"),
        },
        "warnings": warnings,
        "findings": scan_json_unicode_forgery(data, str(path)),
    }


_AXIOMS_LIST_RE = re.compile(r"axioms\s*=\s*\[(?P<body>[^\]]*)\]", re.S)
_STRING_RE = re.compile(r'"([^"]+)"')


def parse_build_file(path: Path, text: str) -> dict:
    """Heuristic text scan of a Bazel BUILD file for trust-base attrs."""
    axioms: list[str] = []
    for match in _AXIOMS_LIST_RE.finditer(text):
        axioms.extend(_STRING_RE.findall(match.group("body")))
    unproved = []
    if re.search(r"proved\s*=\s*False", text):
        unproved.append({"name": str(path), "reason": "proved = False (heuristic scan)",
                         "source_file": str(path)})
    if re.search(r"\bunproved\b\s*=\s*True|\"unproved\"", text):
        unproved.append({"name": str(path), "reason": "unproved attribute (heuristic scan)",
                         "source_file": str(path)})
    return {
        "build": {"source_file": str(path), "axioms": sorted(set(axioms))},
        "unproved": unproved,
    }


def load_json(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8", errors="replace"))
