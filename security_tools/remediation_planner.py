"""Build an explainable remediation queue from supplied security findings."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import date
import html
import json
import os
from pathlib import Path
import re
import sys
import tempfile


SEVERITIES = ("critical", "high", "medium", "low", "informational")
CRITICALITIES = ("critical", "high", "standard")
STATUSES = ("open", "in_progress", "resolved")
FIELDS = {
    "id", "title", "asset", "severity", "business_criticality",
    "internet_exposed", "owner", "status", "due_date",
}
LIMITATIONS = [
    "Ordering is a transparent triage policy, not a validated risk score or SLA.",
    "Severity, asset criticality, exposure, owner, dates, and status are supplied by the user and are not verified.",
    "Higher severity, criticality, and exposure take precedence over due dates; review urgent exceptions with an accountable decision maker.",
    "A resolved status is a supplied assertion, not evidence that remediation was verified.",
]


class ValidationError(ValueError):
    """Input is not in the supported schema."""


def parse_date(value: object, label: str) -> date:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", value):
        raise ValidationError(f"{label} must be a date in YYYY-MM-DD format")
    try:
        return date.fromisoformat(value)
    except ValueError as exc:
        raise ValidationError(f"{label} is not a valid calendar date") from exc


def _unique_keys(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def read_findings(path: Path) -> list[dict]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_keys)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"invalid JSON at line {exc.lineno}, column {exc.colno}") from exc
    except ValidationError:
        raise
    except (ValueError, RecursionError) as exc:
        raise ValidationError("JSON input exceeds supported parser limits") from exc
    return validate_findings(data)


def validate_findings(data: object) -> list[dict]:
    if not isinstance(data, list):
        raise ValidationError("input must be a JSON array of findings")
    seen = set()
    findings = []
    for index, item in enumerate(data):
        label = f"finding[{index}]"
        if not isinstance(item, dict):
            raise ValidationError(f"{label} must be an object")
        if set(item) != FIELDS:
            missing = sorted(FIELDS - set(item))
            extra = sorted(set(item) - FIELDS)
            raise ValidationError(f"{label} has incorrect fields (missing={missing}, unknown={extra})")
        for key in ("id", "title", "asset"):
            if not isinstance(item[key], str) or not item[key].strip():
                raise ValidationError(f"{label}.{key} must be a nonempty string")
        if item["id"] != item["id"].strip():
            raise ValidationError(f"{label}.id must not contain leading or trailing whitespace")
        if item["id"] in seen:
            raise ValidationError(f"duplicate finding id: {item['id']}")
        seen.add(item["id"])
        for key, allowed in (("severity", SEVERITIES), ("business_criticality", CRITICALITIES), ("status", STATUSES)):
            if not isinstance(item[key], str) or item[key] not in allowed:
                raise ValidationError(f"{label}.{key} must be one of {', '.join(allowed)}")
        if type(item["internet_exposed"]) is not bool:
            raise ValidationError(f"{label}.internet_exposed must be a JSON boolean")
        owner = item["owner"]
        if owner is not None and (not isinstance(owner, str) or not owner.strip()):
            raise ValidationError(f"{label}.owner must be a nonempty string or null")
        parse_date(item["due_date"], f"{label}.due_date")
        findings.append(dict(item))
    return findings


def _sort_key(item: dict) -> tuple:
    if item["status"] == "resolved":
        return (1, 0, 0, 0, "", item["id"])
    return (
        0, SEVERITIES.index(item["severity"]),
        CRITICALITIES.index(item["business_criticality"]),
        not item["internet_exposed"], item["due_date"], item["id"],
    )


def build_plan(data: object, as_of: str) -> dict:
    """Validate input and return a deterministic plan without modifying input."""
    snapshot = parse_date(as_of, "as_of")
    findings = validate_findings(data)
    rows = []
    active_rank = 0
    for finding in sorted(findings, key=_sort_key):
        resolved = finding["status"] == "resolved"
        days = (snapshot - parse_date(finding["due_date"], "due_date")).days
        due_state = "resolved" if resolved else "overdue" if days > 0 else "due_today" if days == 0 else "upcoming"
        if not resolved:
            active_rank += 1
        rows.append({
            "finding": finding,
            "planning": {
                "queue_position": None if resolved else active_rank,
                "due_state": due_state,
                "days_overdue": max(days, 0) if not resolved else 0,
                "owner_state": "unassigned" if finding["owner"] is None else "assigned",
                "ordering_factors": [] if resolved else [
                    f"severity={finding['severity']}",
                    f"business_criticality={finding['business_criticality']}",
                    f"internet_exposed={str(finding['internet_exposed']).lower()}",
                    f"due_date={finding['due_date']}",
                    f"id={finding['id']} (final tie-break)",
                ],
                "review_note": "Resolved items are excluded from the active queue; closure is not independently verified." if resolved else "Confirm owner, evidence, dependencies, and capacity before committing to this order.",
            },
        })
    counts = Counter(f["status"] for f in findings)
    return {
        "schema_version": "1.0",
        "as_of": snapshot.isoformat(),
        "ordering_policy": "Active before resolved; active findings by severity, business criticality, internet exposure, earliest due date, then case-sensitive ID. Resolved findings by ID.",
        "summary": {
            "total": len(rows), "active": active_rank,
            "resolved": counts["resolved"],
            "overdue": sum(r["planning"]["due_state"] == "overdue" for r in rows),
            "due_today": sum(r["planning"]["due_state"] == "due_today" for r in rows),
            "unassigned_active": sum(r["finding"]["status"] != "resolved" and r["finding"]["owner"] is None for r in rows),
            "by_status": {status: counts[status] for status in STATUSES},
        },
        "limitations": list(LIMITATIONS),
        "findings": rows,
    }


def render_html(plan: dict) -> str:
    esc = lambda value: html.escape(str(value), quote=True)
    rows = []
    for row in plan["findings"]:
        f, p = row["finding"], row["planning"]
        factors = " · ".join(p["ordering_factors"]) if p["ordering_factors"] else p["review_note"]
        rows.append(
            "<tr>"
            f"<td>{esc(p['queue_position'] if p['queue_position'] is not None else '—')}</td>"
            f"<td><strong>{esc(f['id'])}</strong><br>{esc(f['title'])}<br><small>{esc(f['asset'])}</small></td>"
            f"<td>{esc(f['severity'])}<br><small>Business: {esc(f['business_criticality'])}; internet exposed: {esc(f['internet_exposed'])}</small></td>"
            f"<td>{esc(f['owner'] if f['owner'] is not None else 'Unassigned')}</td>"
            f"<td>{esc(f['status'])}<br><small>{esc(p['due_state'])}; {esc(p['days_overdue'])} days overdue</small></td>"
            f"<td>{esc(f['due_date'])}</td><td><small>{esc(factors)}</small></td></tr>"
        )
    summary = plan["summary"]
    cards = "".join(f"<div class='card'><strong>{summary[key]}</strong><span>{label}</span></div>" for key, label in (("active", "Active"), ("overdue", "Overdue"), ("due_today", "Due today"), ("unassigned_active", "Unassigned active"), ("resolved", "Resolved")))
    empty = "<p class='notice'>No findings supplied. This does not establish that the environment is secure.</p>" if not rows else ""
    limits = "".join(f"<li>{esc(item)}</li>" for item in plan["limitations"])
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Remediation plan — {esc(plan['as_of'])}</title>
<style>body{{font:16px/1.5 system-ui,sans-serif;color:#17213a;background:#f4f6fa;margin:0}}main{{max-width:1400px;margin:auto;padding:32px}}h1{{margin:0}}.eyebrow{{color:#506181;text-transform:uppercase;letter-spacing:.12em;font-size:12px}}.cards{{display:flex;flex-wrap:wrap;gap:12px;margin:24px 0}}.card{{background:white;border:1px solid #dae0eb;border-radius:8px;padding:16px;min-width:120px}}.card strong{{display:block;font-size:28px}}.card span,small{{color:#52607a}}.table-wrap{{overflow:auto;background:white;border:1px solid #dae0eb;border-radius:8px}}table{{border-collapse:collapse;width:100%;min-width:900px}}th,td{{padding:14px;text-align:left;vertical-align:top;border-bottom:1px solid #e4e8f0}}th{{background:#eaf0fa}}.notice{{padding:16px;border-left:4px solid #5875bb;background:white}}footer{{margin-top:24px;font-size:14px}}@media print{{body{{background:white}}main{{padding:0}}.table-wrap{{overflow:visible}}table{{min-width:0;font-size:11px}}th,td{{padding:7px}}}}</style></head>
<body><main><p class="eyebrow">Security program operations</p><h1>Remediation plan</h1><p>Snapshot date: <strong>{esc(plan['as_of'])}</strong>. Based only on supplied findings.</p>
<div class="cards">{cards}</div><p class="notice">{esc(plan['ordering_policy'])}</p>{empty}
<div class="table-wrap"><table><thead><tr><th>Queue</th><th>Finding / asset</th><th>Priority inputs</th><th>Owner</th><th>Status</th><th>Due date</th><th>Ordering explanation</th></tr></thead><tbody>{''.join(rows)}</tbody></table></div>
<footer><h2>Review before acting</h2><ul>{limits}</ul><p>Owner and status labels are supplied assertions. No systems or evidence sources were contacted.</p></footer></main></body></html>
"""


def _atomic_write(path: Path, content: str) -> None:
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(content)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="JSON array of supplied findings")
    parser.add_argument("--as-of", required=True, help="Snapshot date in YYYY-MM-DD format")
    parser.add_argument("--output-dir", type=Path, default=Path("reports"))
    args = parser.parse_args(argv)
    try:
        plan = build_plan(read_findings(args.input), args.as_of)
        serialized = json.dumps(plan, indent=2, ensure_ascii=False) + "\n"
        rendered = render_html(plan)
        outputs = [args.output_dir / "plan.json", args.output_dir / "plan.html"]
        if args.input.resolve() in {path.resolve() for path in outputs}:
            raise ValidationError("input must not be one of the output files")
        args.output_dir.mkdir(parents=True, exist_ok=True)
        _atomic_write(outputs[0], serialized)
        _atomic_write(outputs[1], rendered)
    except (ValidationError, OSError, UnicodeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    print(f"Created {outputs[0]} and {outputs[1]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
