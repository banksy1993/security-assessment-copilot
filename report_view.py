"""Standalone, escaped human review report for completed copilot run records."""

import html
import json


def _e(value):
    return html.escape("—" if value is None else str(value), quote=True)


def _badge(value):
    tones = {
        "critical": "urgent", "high": "urgent", "overdue": "urgent",
        "medium": "attention", "due_today": "attention", "unassigned": "attention",
        "stale": "attention", "future": "attention", "low": "neutral",
        "informational": "neutral", "resolved": "neutral", "within_window": "neutral",
    }
    return f'<span class="badge {tones.get(value, "neutral")}">{_e(str(value).replace("_", " "))}</span>'


def _metrics(items):
    return '<div class="metrics">' + ''.join(
        f'<div class="metric"><strong>{_e(value)}</strong><span>{_e(label)}</span></div>'
        for label, value in items) + '</div>'


def _table(headers, rows, empty):
    if not rows:
        return f'<p class="empty">{_e(empty)}</p>'
    heading = ''.join(f'<th scope="col">{_e(item)}</th>' for item in headers)
    body = ''.join('<tr>' + ''.join(f'<td>{cell}</td>' for cell in row) + '</tr>' for row in rows)
    return f'<div class="table-wrap"><table><thead><tr>{heading}</tr></thead><tbody>{body}</tbody></table></div>'


def _limits(items):
    if not items:
        return ''
    return '<aside class="limits"><strong>Interpretation limits</strong><ul>' + ''.join(
        f'<li>{_e(item)}</li>' for item in items) + '</ul></aside>'


def _iam(result):
    content = _metrics([
        ('Statements', result['statement_count']), ('Review matches', result['rule_match_count']),
        ('Allow statements', result['allow_statement_count']), ('Deny statements', result['deny_statement_count']),
    ])
    content += '<p class="caption">Priorities describe review order, not proven vulnerability severity. Conditions and Deny statements are preserved but not evaluated.</p>'
    rows = []
    for finding in result['findings']:
        statement = f'<strong>Statement[{_e(finding["statement_index"])}]</strong><small>{_e(finding["statement_sid"] or "No Sid")} · {_e(finding["effect"])}</small>'
        matched = '<br>'.join(f'<code>{_e(value)}</code>' for value in finding['matched_values'])
        rule = f'<strong>{_e(finding["rule_id"])} · {_e(finding["title"])}</strong><small>{_e(finding["explanation"])}</small>'
        rows.append([_badge(finding['review_priority']), statement, rule,
                     f'<strong>{_e(finding["field"])}</strong><small>{matched}</small>', _e(finding['recommendation'])])
    return content + _table(['Review priority', 'Statement', 'Why it matched', 'Matched values', 'Analyst next step'], rows,
                            'No configured rules matched. This does not establish safety, deployability, or least privilege.')


def _remediation(result):
    summary = result['summary']
    content = _metrics([('Active', summary['active']), ('Overdue', summary['overdue']),
                        ('Due today', summary['due_today']), ('Unassigned active', summary['unassigned_active'])])
    content += f'<p class="caption">Snapshot: <strong>{_e(result["as_of"])}</strong> · {_e(summary["resolved"])} supplied resolved records. {_e(result["ordering_policy"])}</p>'
    rows = []
    for record in result['findings']:
        finding, planning = record['finding'], record['planning']
        position = planning['queue_position'] if planning['queue_position'] is not None else 'Resolved'
        title = f'<strong>{_e(finding["id"])}</strong><span>{_e(finding["title"])}</span><small>Asset: {_e(finding["asset"])}</small>'
        due = f'{_e(finding["due_date"])}<small>{_badge(planning["due_state"])}</small>'
        if planning['days_overdue']:
            due += f'<small>{_e(planning["days_overdue"])} days overdue</small>'
        owner = _e(finding['owner']) if finding['owner'] is not None else _badge('unassigned')
        factors = f'Business: {_e(finding["business_criticality"])}<small>Internet exposed: {"Yes" if finding["internet_exposed"] else "No"}</small>'
        rows.append([_e(position), title, _badge(finding['severity']), owner, due,
                     f'{_badge(finding["status"])}<small>{factors}</small>'])
    return content + _table(['Queue', 'Finding', 'Severity', 'Owner', 'Due', 'Status and context'], rows,
                            'No findings supplied. This is not a security assessment result.')


def _ledger(result):
    summary = result['summary']
    content = _metrics([('Sources', summary['source_count']), ('Claims', summary['claim_count']),
                        ('Review flags', summary['warning_count']), ('Stale observations', summary['freshness_counts']['stale'])])
    content += f'<p class="caption">Snapshot: <strong>{_e(result["as_of"])}</strong> · Observation window: {_e(result["stale_days"])} days. Confidence and verification status are analyst-supplied labels.</p>'
    flags = [[_badge(warning['code']), _e(', '.join(warning['ids'])), _e(warning['message'])]
             for warning in result['warnings']]
    content += '<h3>Provenance review flags</h3>' + _table(['Flag', 'Record IDs', 'Review reason'], flags,
                                                         'No configured provenance flags. Source authenticity and claim truth remain unverified.')
    claims = [[f'<strong>{_e(claim["id"])}</strong>', _e(claim['text']),
               _e(', '.join(claim['source_ids']) or 'No linked sources'), _e(claim['confidence']),
               _e(claim['verification_status'].replace('_', ' '))] for claim in result['claims']]
    content += '<h3>Claim-to-source register</h3>' + _table(['Claim ID', 'Supplied claim', 'Sources', 'Confidence label', 'Verification label'], claims,
                                                         'No claims supplied.')
    sources = [[f'<strong>{_e(source["id"])}</strong><small>{_e(source["publisher"])}</small>',
                f'{_e(source["title"])}<small>{_e(source["note"])}</small>',
                f'<code>{_e(source["url"])}</code>', _e(source['observed_at']), _badge(source['freshness'])]
               for source in result['sources']]
    content += '<h3>Source observations</h3>' + _table(['Source', 'Supplied description', 'URL (not fetched)', 'Observed at', 'Freshness'], sources,
                                                    'No sources supplied.')
    return content


CSS = '''
:root{color-scheme:light;--ink:#172b39;--muted:#526574;--line:#dbe4e8;--paper:#fff;--accent:#0b695f}
*{box-sizing:border-box}body{margin:0;background:#eef3f5;color:var(--ink);font:15px/1.55 system-ui,-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
main{max-width:1240px;margin:auto;padding:36px 24px 60px}header{background:#123e43;color:#fff;padding:32px;border-radius:16px;margin-bottom:22px}
.eyebrow{text-transform:uppercase;letter-spacing:.12em;font-size:12px;font-weight:750;opacity:.82;margin:0 0 10px}h1{font-size:clamp(27px,4vw,40px);line-height:1.15;letter-spacing:-.025em;margin:0 0 16px;overflow-wrap:anywhere}
h2{font-size:22px;line-height:1.25;margin:0 0 8px}h3{font-size:16px;margin:26px 0 10px}.header-meta{display:flex;flex-wrap:wrap;gap:10px 24px;margin:0;font-size:13px}.header-meta strong{color:#c4f5e8}
.panel{background:var(--paper);border:1px solid var(--line);border-radius:14px;padding:26px;margin:20px 0}.notice{border-left:5px solid #bf7813;background:#fffaf0}.notice p{margin:8px 0 0}.notice strong{color:#6c4207}.caption{font-size:13px;color:var(--muted);margin:14px 0 18px;overflow-wrap:anywhere}
.metrics{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin:20px 0}.metric{padding:14px 16px;background:#f1f6f6;border:1px solid #dce8e7;border-radius:9px}.metric strong{font-size:26px;line-height:1.2;display:block;color:var(--accent)}.metric span{display:block;font-size:12px;margin-top:5px;color:var(--muted)}
.draft{white-space:pre-wrap;overflow-wrap:anywhere;font-size:16px}.draft-panel{border-top:4px solid #bf7813}.label{display:inline-block;font-size:11px;font-weight:750;text-transform:uppercase;letter-spacing:.06em;color:#80510e;margin-bottom:12px}.section-kicker{font-size:11px;font-weight:750;letter-spacing:.08em;text-transform:uppercase;color:var(--accent);margin:0 0 8px}
.table-wrap{overflow-x:auto;border:1px solid var(--line);border-radius:9px}table{border-collapse:collapse;width:100%;font-size:12px;table-layout:auto}th{text-align:left;background:#edf3f4;color:#435866;font-size:11px;padding:12px;white-space:nowrap;vertical-align:bottom}td{padding:12px;vertical-align:top;border-top:1px solid var(--line);overflow-wrap:anywhere;min-width:90px}td strong,td span,td small{display:block}td strong{font-weight:650}td small{font-size:11px;color:var(--muted);margin-top:6px}tr:nth-child(even){background:#fafcfc}code{font:11px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;overflow-wrap:anywhere}
.badge{display:inline-block;width:fit-content;padding:3px 7px;border-radius:5px;font-size:10px;line-height:1.4;text-transform:uppercase;font-weight:750;letter-spacing:.03em;white-space:normal}.urgent{color:#8d2f28;background:#fce9e6}.attention{color:#78500b;background:#fff0ce}.neutral{color:#385c66;background:#eaf2f4}
.limits{font-size:12px;color:var(--muted);margin-top:18px;padding:14px 16px;background:#f6f8f9;border-radius:8px}.limits ul{margin:8px 0 0;padding-left:19px}.limits li+li{margin-top:4px}.empty{padding:18px;background:#f6f8f9;border-radius:8px;color:var(--muted)}details{margin-top:18px;border-top:1px solid var(--line);padding-top:14px}summary{cursor:pointer;font-size:12px;font-weight:650;color:var(--accent)}pre{font:11px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;background:#f2f5f6;padding:18px;border-radius:8px;max-height:600px;overflow:auto}.footer{font-size:12px;color:var(--muted);padding:5px 2px}a{color:var(--accent)}
@media(max-width:760px){main{padding:16px 12px 36px}header,.panel{padding:20px}.metrics{grid-template-columns:repeat(2,minmax(0,1fr))}td{min-width:120px}.header-meta{gap:7px 15px}}
@media print{body{background:#fff}main{max-width:none;padding:0}header{background:#fff;color:#172b39;border:1px solid #dbe4e8}.header-meta strong{color:#172b39}.panel{break-inside:auto;border-radius:0}.table-wrap{overflow:visible}table{font-size:10px}th,td{padding:7px;min-width:0}tr{break-inside:avoid}pre{max-height:none}details:not([open]){display:none}}
'''


def render_html(run):
    """Render all selected results; data is escaped and no external assets are used."""
    reviewed, unreviewed = run['reviewed_dataset_ids'], run['unreviewed_dataset_ids']
    notice = run.get('demo_notice') or 'Local-model draft: no analyst approval is implied.'
    mode = 'Scripted demo — no model inference' if run['mode'] == 'demo' else 'Local model — analyst review required'
    header = f'''<header><p class="eyebrow">Security Assessment Copilot / Review workspace</p><h1>{_e(run['case_name'])}</h1><p class="header-meta"><span><strong>Mode</strong> {_e(mode)}</span><span><strong>Status</strong> {_e(run['status'])}</span><span><strong>Model</strong> {_e(run.get('model') or 'None — scripted transport')}</span></p></header>'''
    preflight = run.get('preflight_notice', 'Preflight checks all inputs; results reach the model only when requested.')
    basis = run.get('coverage_basis', 'Coverage counts agent-requested tool results, not local preflight computations.')
    coverage = f'''<section class="panel notice"><strong>{_e(notice)}</strong><p>{_e(run['coverage_warning'])}</p><p>{_e(preflight)}</p><p>{_e(basis)}</p></section>'''
    coverage += _metrics([('Selected datasets', f'{len(reviewed)} / {len(reviewed) + len(unreviewed)}'),
                          ('Tool calls recorded', len(run['actions'])), ('Rounds used', run['rounds_used']),
                          ('Unselected datasets', len(unreviewed))])
    coverage += f'<p class="caption"><strong>Selected:</strong> {_e(", ".join(reviewed) or "None")}<br><strong>Not selected:</strong> {_e(", ".join(unreviewed) or "None")}</p>'
    draft = f'''<section class="panel draft-panel"><span class="label">Unverified draft / Human review required</span><h2>Draft summary</h2><div class="draft">{_e(run['draft_summary'])}</div>{_limits(run.get('limitations', []))}</section>'''
    sections = []
    renderers = {'review_iam_policy': ('IAM policy review', _iam),
                 'plan_remediation': ('Remediation work queue', _remediation),
                 'inspect_source_ledger': ('Research source ledger', _ledger)}
    for position, action in enumerate(run['actions'], 1):
        title, renderer = renderers.get(action['tool'], ('Recorded tool result', None))
        result = action['result']
        body = renderer(result) if renderer else '<p>See the complete recorded result below.</p>'
        raw = _e(json.dumps(result, indent=2, sort_keys=True, ensure_ascii=True))
        sections.append(f'''<section class="panel" id="action-{position}"><p class="section-kicker">Action {position} / {_e(action['tool'])}</p><h2>{_e(title)}</h2><p class="caption">Dataset: <strong>{_e(action['dataset_id'])}</strong> · Call: {_e(action['tool_call_id'])}</p>{body}{_limits(result.get('limitations', []))}<details><summary>Inspect the complete machine-readable result</summary><pre>{raw}</pre></details></section>''')
    if not sections:
        sections.append('<section class="panel"><h2>No tool results recorded</h2><p>The final text is unverified prose. No dataset was selected for the agent workflow; do not treat this report as a completed assessment.</p></section>')
    footer = '<p class="footer">Generated locally from supplied material. No assurance of security, compliance, source authenticity, or effective permissions. All rows are shown; complete result context is available in each expandable section and in run.json.</p>'
    return f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Security Assessment Copilot — {_e(run["case_name"])}</title><style>{CSS}</style></head><body><main>{header}{coverage}{draft}{"".join(sections)}{footer}</main></body></html>\n'
