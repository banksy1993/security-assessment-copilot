#!/usr/bin/env python3
"""Offline, rule-based triage of a deliberately limited IAM policy shape."""

import argparse
import copy
import html
import json
import math
import os
from pathlib import Path
import re
import sys
import tempfile


LIMITATIONS = (
    "This is structural triage, not full AWS policy validation or an effective-permissions calculation.",
    "Only identity-based policy documents are supported. Resource policies, trust policies, SCPs, and RCPs are out of scope.",
    "Conditions and Deny statements are preserved but not evaluated; they do not suppress Allow rule matches.",
    "Actions, ARNs, service resource support, policy variables, and condition operators are not checked against AWS catalogs.",
    "No rule matches does not mean a policy is safe, deployable, or least privilege.",
)
PRIORITIES = ("high", "medium", "informational")
ACTION = re.compile(r"(?:\*|[A-Za-z0-9-]+:[A-Za-z0-9*?]+)\Z")


class ValidationError(ValueError):
    """The input is not in the supported policy subset."""


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValidationError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _reject_constant(value):
    raise ValidationError(f"Nonstandard JSON number: {value}")


def load_policy(text):
    try:
        policy = json.loads(text, object_pairs_hook=_pairs, parse_constant=_reject_constant)
    except json.JSONDecodeError as exc:
        raise ValidationError(f"Invalid JSON at line {exc.lineno}, column {exc.colno}: {exc.msg}") from exc
    validate_policy(policy)
    return policy


def _text(value, where):
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{where} must be a nonempty string")
    if value != value.strip() or any(ord(c) < 32 for c in value):
        raise ValidationError(f"{where} must not contain surrounding whitespace or control characters")
    return value


def _strings(value, where):
    items = value if isinstance(value, list) else [value]
    if not items:
        raise ValidationError(f"{where} must not be an empty list")
    for item in items:
        _text(item, where)
    return items


def _condition(value, where):
    if not isinstance(value, dict) or not value:
        raise ValidationError(f"{where} must be a nonempty object")
    for operator, entries in value.items():
        _text(operator, f"{where} operator")
        if not isinstance(entries, dict) or not entries:
            raise ValidationError(f"{where}.{operator} must be a nonempty object")
        for key, values in entries.items():
            _text(key, f"{where}.{operator} key")
            items = values if isinstance(values, list) else [values]
            if not items:
                raise ValidationError(f"{where}.{operator}.{key} must not be empty")
            for item in items:
                if not isinstance(item, (str, int, float, bool)):
                    raise ValidationError(f"{where}.{operator}.{key} must contain scalar values")
                if isinstance(item, float) and not math.isfinite(item):
                    raise ValidationError(f"{where}.{operator}.{key} must contain finite numbers")


def validate_policy(policy):
    if not isinstance(policy, dict):
        raise ValidationError("Policy must be a JSON object")
    unknown = set(policy) - {"Version", "Statement"}
    if unknown:
        raise ValidationError(f"Unsupported policy fields: {', '.join(sorted(unknown))}")
    if policy.get("Version") != "2012-10-17":
        raise ValidationError("This tool requires Version '2012-10-17'; legacy or missing versions are unsupported")
    statements = policy.get("Statement")
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list) or not statements:
        raise ValidationError("Statement must be an object or a nonempty list of objects")
    for index, statement in enumerate(statements):
        where = f"Statement[{index}]"
        if not isinstance(statement, dict):
            raise ValidationError(f"{where} must be an object")
        if {"Principal", "NotPrincipal"} & set(statement):
            raise ValidationError(f"{where}: Principal and NotPrincipal are unsupported; use an identity-based policy")
        unknown = set(statement) - {"Sid", "Effect", "Action", "NotAction", "Resource", "NotResource", "Condition"}
        if unknown:
            raise ValidationError(f"{where} has unsupported fields: {', '.join(sorted(unknown))}")
        if statement.get("Effect") not in ("Allow", "Deny"):
            raise ValidationError(f"{where}.Effect must be Allow or Deny")
        for left, right in (("Action", "NotAction"), ("Resource", "NotResource")):
            if (left in statement) == (right in statement):
                raise ValidationError(f"{where} must contain exactly one of {left} and {right}")
            field = left if left in statement else right
            values = _strings(statement[field], f"{where}.{field}")
            if field in ("Action", "NotAction"):
                for value in values:
                    if not ACTION.fullmatch(value):
                        raise ValidationError(f"{where}.{field}: unsupported action syntax {value!r}")
        if "Sid" in statement:
            _text(statement["Sid"], f"{where}.Sid")
        if "Condition" in statement:
            _condition(statement["Condition"], f"{where}.Condition")
    return statements


def review_policy(policy):
    statements = validate_policy(policy)
    findings = []

    def add(index, statement, rule, priority, field, values, title, explanation, recommendation):
        findings.append({
            "rule_id": rule,
            "review_priority": priority,
            "statement_index": index,
            "statement_sid": statement.get("Sid"),
            "effect": statement["Effect"],
            "field": field,
            "matched_values": values,
            "title": title,
            "explanation": explanation,
            "recommendation": recommendation,
            "statement_context": copy.deepcopy(statement),
        })

    for index, statement in enumerate(statements):
        if statement["Effect"] == "Allow":
            actions = _strings(statement.get("Action", []), "Action") if "Action" in statement else []
            global_actions = [a for a in actions if a == "*"]
            service_actions = [a for a in actions if a != "*" and a.split(":", 1)[1] == "*"]
            patterns = [a for a in actions if a != "*" and a not in service_actions and ("*" in a or "?" in a)]
            if global_actions:
                add(index, statement, "IAM001", "high", "Action", global_actions,
                    "Allow uses the all-actions token",
                    "Action '*' matches broadly. This match alone does not establish usable administrator access.",
                    "Identify required operations and review resource scope, conditions, and other policies before narrowing the statement.")
            if service_actions:
                add(index, statement, "IAM002", "medium", "Action", service_actions,
                    "Allow uses a service-wide action wildcard",
                    "The action pattern covers the service's actions; resource and condition applicability still matter.",
                    "Review the required operations against the service authorization reference and prefer explicit actions where appropriate.")
            if patterns:
                add(index, statement, "IAM003", "medium", "Action", patterns,
                    "Allow uses a partial action wildcard",
                    "An asterisk or question mark can match multiple action names, including future matching actions.",
                    "Inspect which actions the pattern matches and whether its ongoing breadth is intentional.")
            resources = _strings(statement["Resource"], "Resource") if "Resource" in statement else []
            if "*" in resources:
                add(index, statement, "IAM004", "informational", "Resource", [r for r in resources if r == "*"],
                    "Allow uses the all-resources token",
                    "Resource '*' may be required for actions that do not support resource-level permissions. This is a review prompt, not a vulnerability verdict.",
                    "Check action-specific resource support before considering a narrower ARN or splitting the statement.")
        for field, rule in (("NotAction", "IAM005"), ("NotResource", "IAM006")):
            if field in statement:
                effect = statement["Effect"]
                priority = ("high" if field == "NotResource" else "medium") if effect == "Allow" else "informational"
                add(index, statement, rule, priority, field, list(_strings(statement[field], field)),
                    f"{effect} uses {field}; manual review required",
                    f"{field} defines exclusions. Its meaning depends on the statement effect and applicable scope. A Deny does not grant access to excluded items.",
                    "Review the complement of the listed values, conditions, and all applicable policies; this tool does not expand exclusions.")
    findings.sort(key=lambda f: (PRIORITIES.index(f["review_priority"]), f["statement_index"], f["rule_id"]))
    return {
        "schema_version": 1,
        "tool": "iam-policy-reviewer",
        "policy_version": policy["Version"],
        "statement_count": len(statements),
        "allow_statement_count": sum(s["Effect"] == "Allow" for s in statements),
        "deny_statement_count": sum(s["Effect"] == "Deny" for s in statements),
        "rule_match_count": len(findings),
        "counts_by_review_priority": {p: sum(f["review_priority"] == p for f in findings) for p in PRIORITIES},
        "limitations": list(LIMITATIONS),
        "findings": findings,
        "policy_context": copy.deepcopy(policy),
    }


def json_report(report):
    return json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True, allow_nan=False) + "\n"


def html_report(report):
    esc = html.escape
    sections = []
    for finding in report["findings"]:
        sid = finding["statement_sid"] or "(no Sid)"
        sections.append(
            f'<section><h2>{esc(finding["rule_id"])}: {esc(finding["title"])}</h2>'
            f'<p><strong>{esc(finding["review_priority"])} review priority</strong> · Statement[{finding["statement_index"]}] · {esc(sid)}</p>'
            f'<p>{esc(finding["explanation"])}</p><p><strong>Review:</strong> {esc(finding["recommendation"])}</p>'
            f'<p><strong>Matched {esc(finding["field"])}:</strong> <code>{esc(json.dumps(finding["matched_values"]))}</code></p>'
            f'<details><summary>Exact statement context (not evaluated)</summary><pre>{esc(json.dumps(finding["statement_context"], indent=2, sort_keys=True))}</pre></details></section>'
        )
    if not sections:
        sections.append('<section><h2>No configured rules matched</h2><p>This is not a security verdict or a least-privilege assessment.</p></section>')
    limits = "".join(f"<li>{esc(item)}</li>" for item in report["limitations"])
    context = esc(json.dumps(report["policy_context"], indent=2, sort_keys=True))
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>IAM policy review</title><style>
body{{font:16px/1.6 system-ui,sans-serif;background:#f4f6fa;color:#182334;margin:0}}main{{max-width:980px;margin:auto;padding:32px 20px}}h1{{margin-bottom:0}}section,.notice{{background:white;padding:20px;margin:20px 0;border:1px solid #d6deea;border-radius:10px}}pre{{white-space:pre-wrap;overflow-wrap:anywhere;background:#f0f3f8;padding:16px}}code{{overflow-wrap:anywhere}}summary{{cursor:pointer}}.eyebrow{{color:#3c597b;font-weight:600}}h2{{font-size:1.2rem}}@media print{{body{{background:white}}details{{display:block}}}}
</style></head><body><main><p class="eyebrow">OFFLINE POLICY TRIAGE</p><h1>IAM policy review</h1>
<p>{report["statement_count"]} statements · {report["rule_match_count"]} rule matches · Priorities describe review order, not proven severity.</p>
<div class="notice"><strong>Human review required</strong><ul>{limits}</ul></div>
{"".join(sections)}<section><h2>Complete supplied policy</h2><pre>{context}</pre></section>
<p>Generated locally. No AWS calls, policy changes, or external assets.</p></main></body></html>\n'''


def _atomic_write(path, content):
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, prefix=".iam-review-", delete=False) as handle:
            temporary = Path(handle.name)
            handle.write(content)
        os.replace(temporary, path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Offline identity-based IAM policy triage; not an effective-permissions evaluator.")
    parser.add_argument("policy", type=Path, help="UTF-8 JSON policy document")
    parser.add_argument("--output-dir", type=Path, default=Path("reports"))
    args = parser.parse_args(argv)
    try:
        source_path = args.policy.resolve()
        if source_path in {(args.output_dir / name).resolve() for name in ("review.json", "review.html")}:
            raise ValidationError("Input policy must not be one of the output report paths")
        policy = load_policy(args.policy.read_text(encoding="utf-8"))
        report = review_policy(policy)
        output = {"review.json": json_report(report), "review.html": html_report(report)}
        args.output_dir.mkdir(parents=True, exist_ok=True)
        for name, content in output.items():
            _atomic_write(args.output_dir / name, content)
    except (OSError, UnicodeError, ValidationError, RecursionError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    print(f"Reviewed {report['statement_count']} statements; {report['rule_match_count']} rule matches. Wrote {args.output_dir}/review.json and review.html.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
