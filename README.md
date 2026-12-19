# Rattle-Attest: Rattle Verdict Auditor for Axioms & Trust Base of Verified Rattle/AnTT Programs in CI

[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.10%2B-3776AB.svg?logo=python&logoColor=white)](https://www.python.org/)
[![Tests](https://img.shields.io/badge/tests-18_passing-brightgreen.svg)](#development)
[![Anthropic Rattle](https://img.shields.io/badge/Anthropic-Rattle%20%2F%20AnTT-orange.svg)](https://github.com/anthropics/rattle)
[![SBOM for proofs](https://img.shields.io/badge/SBOM-for_proofs-purple.svg)](#why-audit-the-trust-base-of-a-verified-program)
[![CI gate](https://img.shields.io/badge/CI-baseline%20%2B%20policy_gate-teal.svg)](#policy-file)

**Rattle-Attest** is a trust-base attestation and CI gate for
[Anthropic's Rattle](https://github.com/anthropics/rattle), the Rust-like,
dependently-typed language that verifies programs down to x86 executable
bytes, and **AnTT**, its proof assistant. Think **SBOM for proofs**: it
parses the artifacts a verified build leaves behind, lists every assumption
the "verified" claim rests on, and fails CI when a new one appears.

A Rattle verdict is only as strong as its axioms. Foreign (FFI) function
contracts become axioms, upstream's threat model is explicit that *one
false axiom voids every guarantee, including memory safety*, logic axioms
like excluded middle (`Prim.Axiom.lem`) and choice (`Prim.Axiom.ac`) are
opt-in per crate, native extensions extend the checker, and AnTT's cache
means some modules are admitted on trust instead of kernel-checked. Upstream
prints these lists and warns you to read them carefully. This tool reads
them mechanically, every build.

## What it audits

| Artifact | What is extracted |
|---|---|
| `NAME.verdict.axioms` | Logic axioms (name + statement) and foreign/FFI contract axioms (name, symbol, full contract text), with content hashes |
| `antt report` JSON (`*.report.json`) | Verdict, axioms + axioms reached, `trust{assumed,clean,native_extensions,on_trust}`, declarations not kernel-checked, holes, unproved/rejected declarations |
| `antt-project.json` | Axioms and native extensions a project allows, mounts; unknown keys warned (AnTT ignores them, a `"mount"` typo silently does nothing) |
| `BUILD.bazel` (heuristic scan) | `axioms = [...]` lists, `proved = False` / `unproved` attributes |

Plus two security checks on the verdict artifacts themselves:

- **Stale verdict-axioms detection**: a `NAME.verdict.axioms` file older
  than its sibling binary is flagged: a successful rebuild that flips
  `proved = False` can leave the old conditional axioms file beside the new
  unproved binary in `bazel-bin`, where it reads as a current trust
  statement. An axioms file with no sibling binary is flagged as an orphan.
- **Unicode forgery scan**: bidi controls (U+202A to U+202E, U+2066 to U+2069),
  line/paragraph separators (U+2028/U+2029) and zero-width characters in
  axiom files and report fields are flagged. Upstream's `printable()`
  strips only C0/C1/DEL, so these survive into the printed axiom list and
  can visually reorder or hide axiom text. Control characters are flagged
  too, as are duplicate axiom entries and unrecognised lines. Nothing is
  silently dropped.

## Quickstart

Requires Python 3.10+. No dependencies (standard library only).

```bash
pip install git+https://github.com/ozayyyy/Rattle-Attest

# 1. Trust-base attestation (Markdown to stdout, JSON/Markdown to files)
rattle-verdict-auditor report build/ --json-out attestation.json --md-out attestation.md

# 2. Commit a baseline of the trust base you have reviewed
rattle-verdict-auditor baseline build/ -o trust-baseline.json

# 3. CI gate: fail on any new axiom / FFI contract / unproved module /
#    native extension versus baseline, or on policy violations
rattle-verdict-auditor check build/ --baseline trust-baseline.json --policy trust-policy.json
```

Exit codes: `0` pass, `1` gate violations, `2` usage/parse error.
A ready-to-copy GitHub Actions workflow is in
[`examples/github-action.yml`](examples/github-action.yml).

### Example output

Against the synthetic samples in [`examples/`](examples/) (documented
format; no sample `.verdict.axioms` ships upstream, so the orphan-axioms
finding is expected there, there is no sibling binary):

```text
$ rattle-verdict-auditor report examples/
# Rattle trust-base attestation

## Summary

- **Risk level: high**
  - 2 foreign (FFI) contract axiom(s): one false contract voids every guarantee, including memory safety (upstream threat model)
  - 3 logic axiom(s) the proofs may use
- Files scanned: 2 (2 verdict.axioms, 0 antt report, 0 project, 0 BUILD)
- Logic axioms: 3 · Foreign (FFI) axioms: 2 · Axioms reached: 0
...
## Foreign (FFI) contract axioms (2)

- `numbers::last` (symbol `last`), examples/hosted.verdict.axioms
- `assuming::text::drop` (symbol `drop`), examples/hosted.verdict.axioms
```

Against the real `antt report` goldens shipped in the upstream repo
(62 report files under `antt/fixtures/`, mostly negative fixtures):

```text
- **Risk level: high**
  - 57 rejected report(s), 173 declaration(s) with holes: not a verified result
  - 185 unproved/hole/rejected item(s)
  - 3 logic axiom(s) the proofs may use
  - 186 declaration(s) not kernel-checked this run; 3 report(s) with cache-trusted (on_trust) modules
- Report verdicts: {'accepted': 3, 'accepted:with-axioms': 1, 'accepted:with-holes': 1, 'rejected:user': 57}
```

## Policy file

All keys optional; defaults fail on any new trust-base entry versus the
baseline and on stale-axioms / unicode-forgery findings.

```json
{
  "fail_on_new": ["logic_axioms", "foreign_axioms", "native_extensions", "unproved"],
  "max_logic_axioms": 4,
  "max_foreign_axioms": 0,
  "max_native_extensions": 2,
  "max_unproved": 0,
  "banned_axioms": ["Added.postulate"],
  "banned_native_extensions": [],
  "allow_foreign": false,
  "require_clean_trust": true,
  "fail_on_findings": ["stale_verdict_axioms", "unicode_forgery"]
}
```

Axiom identity in the baseline diff includes a hash of the statement /
contract text, so quietly *changing* an axiom's statement under the same
name is detected as a new axiom. (Upstream accepts axioms by name; an
accepted axiom whose type changes stays accepted. The diff is the check.)

## Why audit the trust base of a verified program?

Formal verification moves the attack surface; it does not remove it. In
Rattle/AnTT the proof checker defends against a wrong proof, but the
specification, the axiom list, the foreign contracts, the native
extensions and the proof cache are all trusted inputs, and exactly the
places a lazy or adversarial proof author (including an AI coding agent
optimising for a green check) can smuggle a shortcut: add an axiom, weaken
a foreign contract, flip a crate to unproved, enable a native extension,
or leave a stale axioms file beside an unproved binary. A diffable
attestation plus a CI gate makes every such change a reviewed event
instead of a silent one. That is supply-chain security for verified code.

## FAQ

### What is a Rattle verdict.axioms file?

When a verified Rattle program's proofs use logic axioms, or it calls
foreign code whose contracts are taken as axioms, the compiler writes
`NAME.verdict.axioms` beside the executable listing each axiom and its
statement/contract. If a proved verdict uses no logic axioms, no file is
written at all, so absence means "no axioms" *or* "no verdict was built",
which is why this tool also reads `antt report` JSON and project files.

### How do I check which axioms a verified Rattle program depends on?

Run `rattle-verdict-auditor report <build-dir>`. It lists logic axioms,
foreign contract axioms with their full contract text, axioms reached
transitively, native extensions, unproved modules and cache-trusted
(not kernel-checked) declarations, with a risk summary.

### How do I stop new axioms or FFI contracts sneaking into a Rattle build in CI?

Commit a baseline (`baseline` subcommand) and run `check` in CI. Any new
or changed axiom, foreign contract, unproved item or native extension
versus the baseline fails the build; the policy file adds caps, bans and
finding gates. See `examples/github-action.yml`.

### Does this verify Rattle proofs itself?

No. It audits the *artifacts*, verdict axiom lists, checker reports and
project allowances. It does not re-check proofs (that is `antt check`,
`antt check --no-cache`, and `antt-core` with the proved kernel), and an
attestation does not prove a given binary was built from the scanned
artifacts. Pair it with a fresh-cache or `--no-cache` check for a verdict
of record.

### Which Rattle/AnTT version are the artifact formats pinned to?

`anthropics/rattle @ 3237c149` (2026-12-17, the initial release). Parsers
are grounded in the writer code (`rattle/compiler/cli/rattle/src/axioms.rt`),
the test scripts that grep the format, the 62 in-repo `*.report.json`
goldens, and `antt/docs/packaging.md`. Unknown lines/keys become warnings,
never silent drops, so format drift shows up instead of passing quietly.

## Limitations: read before trusting the attestation

- **End-to-end verdict files are not yet tested against a live build**: no sample `.verdict.axioms`
  ships upstream and building the Rattle compiler needs ~32 GiB RAM, so
  the verdict parser is tested against synthetic files in the documented
  format (writer code + test-script greps), not a real compiler output.
  The `antt report` parser is tested against real upstream goldens.
- **Research preview upstream**: Rattle is not maintained, not security
  audited, and not accepting contributions. Artifact formats may change or
  the project may be abandoned; this tool is pinned and defensive, not
  future-proof.
- **BUILD.bazel scanning is a heuristic** text scan, labelled as such.
- **Stale detection is mtime-based**: it catches the leftover-file case,
  not a deliberately backdated file. Orphan axioms files warn but do not
  fail by default.
- **Not affiliated with Anthropic.** Independent open-source tooling.
  "Rattle" and "AnTT" are Anthropic's project names, used descriptively.

## Related Rattle and AnTT tools

- [SpecGuard](https://github.com/ozayyyy/SpecGuard): lint misleading and vacuous Rattle contracts before they reach a verdict.
- [AnTT Lemma Search](https://github.com/ozayyyy/AnTT-lemma-search): search AnTT and Mathlib theorems by name and type.

## Development

```bash
python3 -m unittest discover -s tests -v   # 18 tests
python3 -m rattle_verdict_auditor report examples/
```

Test fixtures include real `antt report` goldens from upstream
(Apache-2.0; see [NOTICE](NOTICE)).

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
