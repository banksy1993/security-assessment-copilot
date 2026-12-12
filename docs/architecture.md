# Architecture and boundaries

The application separates the model's workflow choices from the checks it can perform. It is a local CLI, not a web service or a general-purpose computer agent.

## Run flow

1. Parse the case manifest, resolve dataset paths inside the case directory, and preflight every supplied input with its checker. This computes each report to verify the schema and result-size bound, but does not yet give those reports to the model.
2. Send the case goal, dataset descriptions, and fixed tool definitions to the selected model transport.
3. Validate any returned tool calls and dispatch a permitted function for a known dataset ID.
4. Return tool results to the model and continue within the configured limits.
5. Render the public action log, tool results, and draft summary into `run.json` and `report.html` for review.

The LM Studio transport makes genuine model requests. The demo transport supplies deterministic scripted replies and makes no model request. Both use the same dispatch path. Neither transport can add a tool to the registry.

The selected tool is computed again when called. Only those selected results enter the model conversation and the action log. The `reviewed_dataset_ids` and `unreviewed_dataset_ids` fields refer to the model or demo's selected tool calls; every dataset already passed local preflight.

## Tool contract

| Tool | Accepted argument | Behavior |
| --- | --- | --- |
| `review_iam_policy` | `dataset_id` for an `iam_policy` dataset | Apply configured pattern-review rules; retain policy context |
| `plan_remediation` | `dataset_id` for a `remediation` dataset | Order supplied work using documented factors and the case's reference date |
| `inspect_source_ledger` | `dataset_id` for a `source_ledger` dataset | Map claims and sources; flag provenance-review conditions using the case's reference time |

Unknown tools, extra arguments, malformed JSON, incorrect dataset kinds, and invalid references are rejected. The model cannot provide file paths, shell code, AWS credentials, or request URLs as tool arguments. There is no outbound messaging tool and no resource-changing tool.

The implementation vendors the three source modules so the program works from one checkout. Their source commits are recorded in [vendor_sources.md](vendor_sources.md). No plugin or executable code is downloaded at runtime.

## Resource limits

| Resource | Limit |
| --- | --- |
| Manifest | 32 KiB |
| Datasets | At most 5 |
| Each dataset file | 128 KiB |
| Each tool result | 512 KiB |
| Model HTTP request | 2 MiB |
| Model HTTP response | 1 MiB |
| HTTP timeout | 30 seconds |
| Model rounds | Default 6; configurable 1–12 |
| Tool calls | Default 12; configurable 1–24 |

These limits make the prototype's scope explicit. They are not a formal resource-isolation or denial-of-service guarantee.

## Data boundaries

Only literal loopback HTTP endpoints are accepted: `127.0.0.1` and `[::1]`. HTTP proxies and redirects are disabled. This narrows the intended transport to a local LM Studio server; it is not an assurance about the behavior of every local service or the selected model's wider configuration.

Input paths must resolve inside the manifest directory. Model calls use dataset IDs already declared by the user, so text in a finding cannot add a file to the case. The tool outputs can contain source text, which is still untrusted when it returns to the model.

The report preserves a separation between tool output and the model's draft. `report_view.py` renders every selected result as human-readable summaries and tables; full JSON is available in collapsed sections. All rows are shown. All displayed input and model text is HTML-escaped. No model-produced HTML or JavaScript is executed. A fluent statement can still be wrong; the human reviewer should compare it with the underlying results.

The action log records public operations and results. The application does not ask for hidden chain-of-thought. It is intended to explain what ran, not expose or depend on a model's private internal reasoning.

## Failure behavior

Invalid case data fails before a model request. Protocol errors, call limits, and transport failures must be read as incomplete work, not successful assessment. Inspect the status and coverage fields instead of assuming the presence of a file means all requested checks ran.

| Result | CLI exit code | Meaning |
| --- | --- | --- |
| `model_finished` or `demo_finished` | `0` | The model or scripted transport returned a final response; this does not establish complete dataset coverage |
| `round_limit` or `tool_call_limit` | `3` | A configured bound stopped the workflow |
| Validation, protocol, or transport error | `2` | The run failed; no new report is written |

`reviewed_dataset_ids`, `unreviewed_dataset_ids`, and `coverage_warning` make incomplete coverage visible. A model can return a final answer without using every relevant tool. The application records that behavior rather than labeling the case fully assessed.

Outputs are rendered before writing and each file is replaced atomically. The JSON/HTML pair is not one transaction; a filesystem failure can leave one updated output and one older output. Output paths that collide with the manifest or case data are rejected. Use a new output directory to preserve earlier snapshots.
