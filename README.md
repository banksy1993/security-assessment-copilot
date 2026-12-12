# Security Assessment Copilot

[![Tests](https://github.com/banksy1993/security-assessment-copilot/actions/workflows/tests.yml/badge.svg)](https://github.com/banksy1993/security-assessment-copilot/actions/workflows/tests.yml)

A local command-line agent that selects security review tools, records their results, and drafts a brief for an analyst to review.

The first version uses a tool-calling model served by LM Studio. Its tools review supplied IAM policies, organize remediation work, and check a research ledger's provenance fields. A separate scripted demo lets you inspect the workflow without downloading a model.

## Company use case

A small security team often receives several kinds of assessment material in one engagement. This copilot can select the relevant checks for a case, keep the results together, and draft a handoff brief. The analyst reviews the source material, the actual tool outputs, and the draft before sharing any conclusions.

In live-model mode, the model chooses which tools to call and uses returned results to decide its next step. That makes it an agent workflow rather than a fixed sequence of reports. Before that loop, the application preflights every supplied dataset with its checker to reject invalid inputs and oversized results. The model's selections determine which results enter the conversation and action log; the coverage fields describe those selections, not whether preflight ran. The tools perform bounded checks; the model does not acquire authority to change AWS policies, execute shell commands, contact people, or access other files.

## Try the scripted demo

Use Python 3.11 or newer. The Python code uses only the standard library.

```sh
git clone https://github.com/banksy1993/security-assessment-copilot.git
cd security-assessment-copilot
python copilot.py examples/case/manifest.json --mode demo --output-dir reports
```

Open `reports/report.html` and inspect `reports/run.json`. The HTML separates the unverified draft from readable IAM, work-queue, and research tables, with the full result JSON in expandable sections. The JSON records the mode, actions, and results for review. Use a new output directory when you want to retain an earlier run.

Check `reviewed_dataset_ids`, `unreviewed_dataset_ids`, and `coverage_warning`. A `model_finished` status means the model stopped, not that it checked every relevant dataset. Limit stops return exit code `3`; invalid input or protocol/transport errors return `2` without writing a new report.

**Demo mode is scripted and performs no model inference.** It uses the same dispatch loop with predetermined responses and the real local tools. Its repeatability checks the application workflow, not model intelligence. The bundled case contains independent synthetic examples and represents no customer or real assessment.

You can also inspect the [committed JSON demonstration](docs/example-output/run.json), or download and open its [HTML report](docs/example-output/report.html).

The included inputs produce these tool results:

| Input | Expected result |
| --- | --- |
| IAM policy | 8 review-rule matches; these are review prompts, not proven vulnerabilities |
| Remediation findings | 4 active items, 2 overdue, 1 due today, 1 unassigned active, 1 resolved |
| Research ledger | 4 sources, 3 claims, 5 review flags |

## Run with a local model

1. In LM Studio, load a model that supports tool use and start the local API server from the Developer section. Keep the server bound to your machine. Copy the loaded model's exact identifier.
2. Run the command below, replacing `YOUR_LOADED_MODEL_ID` with that identifier.
3. Inspect the tool actions and compare every draft conclusion with the tool outputs. If the model chooses no tools, do not assume the case was assessed.

```sh
python copilot.py examples/case/manifest.json --mode lmstudio --model YOUR_LOADED_MODEL_ID --base-url http://127.0.0.1:1234/v1 --output-dir reports/live
```

If your LM Studio server requires authentication, provide its token through the `LM_STUDIO_API_KEY` environment variable using your local environment or secret manager. Do not put a token in the manifest, a command-line argument, or this repository. The app sends the token as a bearer header and does not intentionally include it in reports.

This app sends requests only to a literal loopback address: `127.0.0.1` or `[::1]`. It disables proxies and redirects. The default endpoint is `http://127.0.0.1:1234/v1`. It does not call a hosted AI provider. The selected LM Studio model receives case metadata and the tool results returned during the run; confirm your own model/server configuration before using private material.

A real LM Studio model has **not** been exercised in this build environment. Model compatibility, latency, tool choices, and draft accuracy need local evaluation. See [evaluation.md](docs/evaluation.md). LM Studio documents its [tool-use API](https://lmstudio.ai/docs/developer/openai-compat/tools) and [optional authentication](https://lmstudio.ai/docs/developer/core/authentication); tool-use quality varies by model.

## Case format

Start from [the synthetic manifest](examples/case/manifest.json). A case specifies a name, goal, and up to five datasets. Paths are relative to the manifest directory and must resolve inside that directory; symlink escapes are rejected.

| Field | Purpose |
| --- | --- |
| `schema_version` | Must be `1` |
| `case_name` | Human-readable case label |
| `goal` | The user's requested review task |
| `datasets` | Objects with `id`, `label`, `kind`, and `path` |

Dataset IDs use letters, digits, `_`, or `-` and are at most 64 characters. A dataset's kind controls the available check:

| Kind | Model-visible tool | Extra manifest fields |
| --- | --- | --- |
| `iam_policy` | `review_iam_policy` | None |
| `remediation` | `plan_remediation` | `as_of` as `YYYY-MM-DD` |
| `source_ledger` | `inspect_source_ledger` | Timezone-bearing `as_of`; optional positive `stale_days`, default 30 |

Each model tool call accepts only `dataset_id`. The model cannot set paths, choose arbitrary programs, change the reference date, or add network destinations. Input datasets retain the respective [upstream tool schemas](docs/vendor_sources.md); the agent does not silently convert evidence into remediation commitments.

## Bounds and review responsibilities

The default run limit is 6 model rounds and 12 tool calls. You may set `--max-rounds` from 1 to 12 and `--max-tool-calls` from 1 to 24. The application also limits input and response sizes and uses a 30-second HTTP timeout. See [architecture.md](docs/architecture.md) for the precise contract.

Source text, model replies, and tool results are treated as untrusted content. The application validates calls against its fixed tool list and escapes displayed text. These controls limit executable behavior; they do not guarantee a correct summary or defeat every prompt injection.

The tools do not verify source authenticity, calculate effective AWS permissions, demonstrate remediation, or certify compliance. Analyst-supplied confidence, severity, owners, and dates remain assertions. No configured matches is not a clean bill of health.

Reports can contain the supplied source material. Keep real cases and outputs outside public repositories. Ignore rules are conveniences, not access controls.

## Development and evidence

```sh
python -m unittest discover -s tests -v
```

Local validation: **26 tests passed on Python 3.12.16**. The scripted example completed with three tool calls and all three dataset results selected. The automated tests and CI use mocks and the scripted demo; they do not make live model calls. [GitHub Actions](https://github.com/banksy1993/security-assessment-copilot/actions/runs/49013928479) passed all 26 tests and the scripted demo on Python 3.11, 3.12, and 3.13.

- [Architecture and boundaries](docs/architecture.md)
- [Evaluation cases and validation status](docs/evaluation.md)
- [Vendored tool sources](docs/vendor_sources.md)
- [Focused next steps](docs/next_steps.md)

Developed with AI assistance as a reviewable portfolio prototype. No customer deployment, model-quality benchmark, verified assessment, or measured business savings is claimed.
