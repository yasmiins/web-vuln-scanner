from __future__ import annotations

import json
from collections import Counter

from .findings import Finding, SEVERITY_ORDER, Severity


def render_text(findings: list[Finding]) -> str:
    if not findings:
        return "No findings.\n"

    counts = Counter(f.severity for f in findings)
    lines = ["=== Scan Report ===", ""]
    summary = ", ".join(f"{counts[sev]} {sev.value}" for sev in SEVERITY_ORDER if counts[sev])
    lines.append(f"Total findings: {len(findings)} ({summary})")
    lines.append("")

    for sev in SEVERITY_ORDER:
        bucket = [f for f in findings if f.severity == sev]
        if not bucket:
            continue
        lines.append(f"--- {sev.value.upper()} ({len(bucket)}) ---")
        for f in bucket:
            lines.append(f"[{f.module}] {f.title}")
            lines.append(f"  url:       {f.url}")
            if f.parameter:
                lines.append(f"  parameter: {f.parameter}")
            if f.payload:
                lines.append(f"  payload:   {f.payload}")
            if f.evidence:
                ev = f.evidence.replace("\n", " ")
                if len(ev) > 200:
                    ev = ev[:200] + "..."
                lines.append(f"  evidence:  {ev}")
            if f.remediation:
                lines.append(f"  fix:       {f.remediation}")
            lines.append("")
        lines.append("")

    return "\n".join(lines)


def render_json(findings: list[Finding]) -> str:
    return json.dumps([f.to_dict() for f in findings], indent=2)


def has_blocking(findings: list[Finding]) -> bool:
    return any(f.severity in {Severity.HIGH, Severity.CRITICAL} for f in findings)
