"""cryptoinv - crypto inventory with harvest-now risk grading.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("CI001", 'broken classical algorithm', "critical", 'RSA-1024, P-192 or MD5 is still present in source'),
    Rule("CI002", 'classical crypto on long-lived data', "high", 'RSA-2048 or P-256 protects data declared as long-lived'),
    Rule("CI003", 'weak signature digest', "medium", 'SHA-1 or MD5 is used in a signature context'),
    Rule("CI004", 'no post-quantum algorithm anywhere', "high", 'the codebase contains no PQC primitive at all'),
)
RULE_BY_ID = {r.id: r for r in RULES}


BROKEN = re.compile(r"\b(?:RSA[-_ ]?1024|RSA[-_ ]?512|P-?192|secp160k1|MD5)\b", re.I)
WEAK_DIGEST = re.compile(r"\b(?:SHA-?1|MD5)\b", re.I)
LONG_LIVED = re.compile(r"\b(?:long[- ]?lived|archive|backup|retention|at rest|10y)\b", re.I)
CLASSICAL_STRONG = re.compile(r"\b(?:RSA[-_ ]?2048|P-?256|secp256r1)\b", re.I)
PQC = re.compile(r"\b(?:ML-KEM|ML-DSA|Kyber|Dilithium|Falcon|SPHINCS)[- ]?\d*\b", re.I)


def audit_text(text: str, source: str = "inventory.src") -> Report:
    findings = []
    lines = text.splitlines()
    pqc_seen = False
    for idx, line in enumerate(lines, 1):
        if PQC.search(line):
            pqc_seen = True
        if BROKEN.search(line):
            rid = "CI003" if WEAK_DIGEST.search(line) else "CI001"
            findings.append(make(RULE_BY_ID, source, idx, rid, line.strip()[:120]))
        elif WEAK_DIGEST.search(line):
            findings.append(make(RULE_BY_ID, source, idx, "CI003", line.strip()[:120]))
        elif CLASSICAL_STRONG.search(line) and LONG_LIVED.search(line):
            findings.append(make(RULE_BY_ID, source, idx, "CI002", line.strip()[:120]))
    if lines and not pqc_seen:
        findings.append(make(RULE_BY_ID, source, 1, "CI004",
                             "no ML-KEM/ML-DSA/Kyber/Dilithium/Falcon/SPHINCS token found"))
    return build_report(findings, scanned=len(lines))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
