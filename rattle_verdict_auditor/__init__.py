"""Rattle Verdict Auditor (Rattle Attest).

Audit the verdict axioms and trust base of verified Rattle / AnTT programs:
parse ``NAME.verdict.axioms`` files, ``antt report`` JSON and
``antt-project.json`` project files into a diffable trust-base attestation,
and gate CI on new axioms, foreign (FFI) contracts, unproved modules or
native extensions appearing versus a committed baseline.

Artifact formats are pinned to anthropics/rattle @ 3237c149 (2026-12-17).
Not affiliated with Anthropic. Upstream is a research preview.
"""

__version__ = "0.1.0"
SCHEMA = "rattle-verdict-auditor/attestation@0"
UPSTREAM_PIN = "anthropics/rattle@3237c149"
