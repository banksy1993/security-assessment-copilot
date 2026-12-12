"""Offline provenance checks for analyst-supplied research. No source is fetched."""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from html import escape
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
from urllib.parse import urlsplit, urlunsplit


class ValidationError(ValueError):
    """Input does not conform to the documented ledger schema."""


def text(value: object, field: str, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str) or (not allow_empty and not value.strip()):
        raise ValidationError(f"{field}: expected {'a string' if allow_empty else 'a nonempty string'}")
    if any(0xD800 <= ord(c) <= 0xDFFF for c in value):
        raise ValidationError(f"{field}: isolated Unicode surrogate is not allowed")
    return value.strip()


def fields(value: object, expected: set[str], field: str) -> dict:
    if not isinstance(value, dict) or set(value) != expected:
        raise ValidationError(f"{field}: expected exactly these fields: {', '.join(sorted(expected))}")
    return value


def timestamp(value: object, field: str) -> datetime:
    raw = text(value, field)
    pattern = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
    if not re.fullmatch(pattern, raw):
        raise ValidationError(f"{field}: expected YYYY-MM-DDTHH:MM:SS[.ffffff] with Z or +/-HH:MM timezone")
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("timezone required")
        return parsed.astimezone(timezone.utc)
    except (ValueError, OverflowError) as exc:
        raise ValidationError(f"{field}: expected an ISO 8601 timestamp with a timezone") from exc


def iso(value: datetime) -> str:
    return value.isoformat().replace("+00:00", "Z")


def normalize_url(value: object) -> str:
    """Lowercase scheme/host and remove fragments; retain paths, queries and ports."""
    if not isinstance(value, str) or not value:
        raise ValidationError("url: expected a nonempty string")
    text(value, "url")
    if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in value) or "\\" in value:
        raise ValidationError("url: whitespace, control characters and backslashes are not allowed")
    try:
        parts = urlsplit(value)
        if parts.scheme.lower() not in {"http", "https"} or not parts.netloc or not parts.hostname:
            raise ValueError("HTTP(S) scheme and host required")
        if parts.username is not None or parts.password is not None:
            raise ValueError("credentials are not allowed")
        host = parts.hostname.lower()
        if not host.isascii() or "%" in host:
            raise ValueError("use an ASCII or punycode host")
        if ":" in host:
            if not re.fullmatch(r"\[[^\]]+\](?::[0-9]+)?", parts.netloc):
                raise ValueError("invalid IPv6 authority")
            ipaddress.IPv6Address(host)
            host = f"[{host}]"
        else:
            labels = host.removesuffix(".").split(".")
            if len(host) > 254 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in labels):
                raise ValueError("invalid host")
        port = parts.port  # Also rejects nonnumeric and out-of-range ports.
        if parts.netloc.endswith(":"):
            raise ValueError("empty port")
        # Keep the explicit port's spelling, including leading zeros, unchanged.
        port_suffix = ":" + parts.netloc.rsplit(":", 1)[1] if port is not None else ""
        return urlunsplit((parts.scheme.lower(), host + port_suffix, parts.path, parts.query, ""))
    except ValueError as exc:
        raise ValidationError(f"url: invalid HTTP(S) reference ({exc})") from exc


def load_json(path: Path) -> object:
    def unique_object(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValidationError(f"JSON object contains duplicate key: {key}")
            result[key] = value
        return result

    try:
        return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object,
                          parse_constant=lambda value: (_ for _ in ()).throw(ValidationError(f"Invalid JSON constant: {value}")))
    except ValidationError:
        raise
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ValidationError(f"Invalid UTF-8 JSON: {exc}") from exc


def build_ledger(data: object, *, as_of: str, stale_days: int = 30) -> dict:
    when = timestamp(as_of, "as_of")
    if isinstance(stale_days, bool) or not isinstance(stale_days, int) or not 0 <= stale_days <= 36500:
        raise ValidationError("stale_days: expected an integer from 0 to 36500")
    data = fields(data, {"project", "sources", "claims"}, "ledger")
    project = text(data["project"], "project")
    if not isinstance(data["sources"], list) or not isinstance(data["claims"], list):
        raise ValidationError("sources and claims must be JSON arrays")
    sources, claims, warnings = [], [], []
    source_ids, claim_ids = set(), set()
    urls = defaultdict(list)
    for i, raw in enumerate(data["sources"]):
        raw = fields(raw, {"id", "title", "publisher", "url", "observed_at", "note"}, f"sources[{i}]")
        sid = text(raw["id"], "source.id")
        if sid in source_ids:
            raise ValidationError(f"Duplicate source id: {sid}")
        source_ids.add(sid)
        observed = timestamp(raw["observed_at"], f"source {sid}.observed_at")
        age = when - observed
        freshness = "future" if age < timedelta(0) else "stale" if age > timedelta(days=stale_days) else "within_window"
        normalized_url = normalize_url(raw["url"])
        sources.append({"id": sid, "title": text(raw["title"], "source.title"),
                        "publisher": text(raw["publisher"], "source.publisher"), "url": raw["url"],
                        "normalized_url": normalized_url, "observed_at": iso(observed),
                        "note": text(raw["note"], "source.note", allow_empty=True), "freshness": freshness})
        urls[normalized_url].append(sid)
        if freshness != "within_window":
            warnings.append({"code": f"source_{freshness}", "ids": [sid],
                             "message": "Observation is after as_of." if freshness == "future" else f"Observation is older than {stale_days} days."})
    for url, ids in urls.items():
        if len(ids) > 1:
            warnings.append({"code": "duplicate_url", "ids": sorted(ids),
                             "message": f"These source records share a normalized URL: {url}"})
    used = set()
    for i, raw in enumerate(data["claims"]):
        raw = fields(raw, {"id", "text", "source_ids", "confidence", "verification_status"}, f"claims[{i}]")
        cid = text(raw["id"], "claim.id")
        if cid in claim_ids:
            raise ValidationError(f"Duplicate claim id: {cid}")
        claim_ids.add(cid)
        if not isinstance(raw["source_ids"], list):
            raise ValidationError(f"claim {cid}.source_ids: expected an array")
        refs = [text(s, f"claim {cid}.source_ids") for s in raw["source_ids"]]
        if len(refs) != len(set(refs)):
            raise ValidationError(f"claim {cid}: duplicate source reference")
        if set(refs) - source_ids:
            raise ValidationError(f"claim {cid}: unknown source IDs: {', '.join(sorted(set(refs) - source_ids))}")
        confidence = text(raw["confidence"], "claim.confidence")
        verification = text(raw["verification_status"], "claim.verification_status")
        if confidence not in {"low", "medium", "high"}:
            raise ValidationError("claim.confidence: expected low, medium or high")
        if verification not in {"unreviewed", "partially_verified", "verified", "disputed"}:
            raise ValidationError("claim.verification_status: expected unreviewed, partially_verified, verified or disputed")
        claims.append({"id": cid, "text": text(raw["text"], "claim.text"), "source_ids": sorted(refs),
                       "confidence": confidence, "verification_status": verification})
        used.update(refs)
        if not refs:
            warnings.append({"code": "unsupported_claim", "ids": [cid], "message": "Claim has no linked source records."})
    for sid in sorted(source_ids - used):
        warnings.append({"code": "unreferenced_source", "ids": [sid], "message": "Source is not linked to any claim."})
    sources.sort(key=lambda s: s["id"])
    claims.sort(key=lambda c: c["id"])
    warnings.sort(key=lambda w: (w["code"], w["ids"]))
    counts = Counter(s["freshness"] for s in sources)
    return {"schema_version": 1, "project": project, "as_of": iso(when), "stale_days": stale_days,
            "summary": {"source_count": len(sources), "claim_count": len(claims), "warning_count": len(warnings),
                        "freshness_counts": {k: counts[k] for k in ("within_window", "stale", "future")}},
            "limitations": ["This report checks supplied records, not source authenticity or claim truth.",
                            "Confidence and verification status are analyst-supplied labels.",
                            "Freshness measures observation time, not publication date or source validity.",
                            "Different URLs or publishers do not establish independent corroboration."],
            "sources": sources, "claims": claims, "warnings": warnings}


def render_html(ledger: dict) -> str:
    e = lambda value: escape(str(value), quote=True)
    warnings = "".join(f"<li><strong>{e(w['code'])}</strong> ({e(', '.join(w['ids']))}): {e(w['message'])}</li>" for w in ledger["warnings"])
    claims = "".join(f"<tr><td>{e(c['id'])}</td><td>{e(c['text'])}</td><td>{e(', '.join(c['source_ids']) or 'None')}</td><td>{e(c['confidence'])}</td><td>{e(c['verification_status'])}</td></tr>" for c in ledger["claims"])
    sources = "".join(f"<tr><td>{e(s['id'])}</td><td>{e(s['title'])}<br><small>{e(s['publisher'])}</small></td><td>{e(s['url'])}<br><small>Normalized: {e(s['normalized_url'])}</small></td><td>{e(s['observed_at'])}<br>{e(s['freshness'])}</td><td>{e(s['note'])}</td></tr>" for s in ledger["sources"])
    limits = "".join(f"<li>{e(item)}</li>" for item in ledger["limitations"])
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(ledger['project'])} — source ledger</title>
<style>body{{font:16px/1.55 system-ui,sans-serif;background:#f3f6fa;color:#15273b;margin:0}}main{{max-width:1200px;margin:auto;padding:32px}}h1,h2{{line-height:1.2}}header{{border-bottom:4px solid #177766;padding-bottom:16px}}section{{background:white;padding:22px;margin:20px 0;border:1px solid #dce3ea;border-radius:8px}}.scroll{{overflow-x:auto}}table{{border-collapse:collapse;width:100%;font-size:14px}}th,td{{text-align:left;border-bottom:1px solid #dce3ea;padding:12px;vertical-align:top;overflow-wrap:anywhere}}th{{background:#eaf2f1}}small{{color:#526275}}.note{{color:#526275}}li{{margin:8px 0}}</style></head>
<body><main><header><p class="note">OSINT SOURCE LEDGER · OFFLINE RECORD REVIEW</p><h1>{e(ledger['project'])}</h1>
<p>As of {e(ledger['as_of'])} · Observation window: {ledger['stale_days']} days</p>
<p>{len(ledger['sources'])} source records · {len(ledger['claims'])} claims · {len(ledger['warnings'])} review flags</p></header>
<section><h2>Review flags</h2>{'<ul>'+warnings+'</ul>' if warnings else '<p>No structural review flags. This does not verify the research.</p>'}</section>
<section><h2>Claims</h2><p class="note">Confidence and verification status are supplied by the analyst; the tool does not confirm them.</p>
<div class="scroll"><table><thead><tr><th>ID</th><th>Claim</th><th>Source IDs</th><th>Confidence</th><th>Verification status</th></tr></thead><tbody>{claims}</tbody></table></div>{'<p>No claims supplied.</p>' if not claims else ''}</section>
<section><h2>Source register</h2><p class="note">References are displayed as text. No URL was visited or checked for availability.</p>
<div class="scroll"><table><thead><tr><th>ID</th><th>Source</th><th>Reference</th><th>Observed / freshness</th><th>Analyst note</th></tr></thead><tbody>{sources}</tbody></table></div>{'<p>No sources supplied.</p>' if not sources else ''}</section>
<section><h2>Interpretation limits</h2><ul>{limits}</ul></section></main></body></html>
'''


def write_outputs(ledger: dict, output_dir: Path) -> None:
    payloads = {"ledger.json": json.dumps(ledger, indent=2, ensure_ascii=False) + "\n", "report.html": render_html(ledger)}
    output_dir.mkdir(parents=True, exist_ok=True)
    for name, content in payloads.items():
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=output_dir, delete=False) as handle:
                temporary = Path(handle.name)
                handle.write(content)
            os.replace(temporary, output_dir / name)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="UTF-8 JSON research ledger")
    parser.add_argument("--as-of", required=True, help="ISO 8601 timestamp with timezone")
    parser.add_argument("--stale-days", default=30, type=int, help="Observation-age threshold (default: 30)")
    parser.add_argument("--output-dir", default=Path("reports"), type=Path)
    args = parser.parse_args(argv)
    try:
        ledger = build_ledger(load_json(args.input), as_of=args.as_of, stale_days=args.stale_days)
        if args.input.resolve() in {(args.output_dir / name).resolve() for name in ("ledger.json", "report.html")}:
            raise ValidationError("input file must not be an output destination")
        write_outputs(ledger, args.output_dir)
    except (ValidationError, OSError) as exc:
        parser.exit(2, f"Error: {exc}\n")
    print(f"Created {args.output_dir / 'ledger.json'} and {args.output_dir / 'report.html'}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
