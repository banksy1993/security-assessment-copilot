# Tool provenance

The copilot reuses three small tools from Andrew Bankston's portfolio. These are source snapshots, not packages downloaded at runtime. The original projects document their own schemas, design decisions, tests, and limits.

| Local module | Source snapshot | Purpose |
| --- | --- | --- |
| `security_tools/iam_policy_reviewer.py` | [IAM Policy Reviewer at `9ef5058`](https://github.com/banksy1993/iam-policy-reviewer/blob/9ef5058cc64543ff55e6811944e0ba755b051372/iam_policy_reviewer.py) | Review prompts for selected IAM policy patterns |
| `security_tools/remediation_planner.py` | [Security Remediation Planner at `5e98edb`](https://github.com/banksy1993/security-remediation-planner/blob/5e98edb789c1dba94e497f39bfb220748a9fe8db/remediation_planner.py) | Explainable queue ordering, owner status, and due dates |
| `security_tools/source_ledger.py` | [OSINT Source Ledger at `e1c50d1`](https://github.com/banksy1993/osint-source-ledger/blob/e1c50d1680fbd2be0497bb19327e42aa51243c1b/source_ledger.py) | Claim/source mapping and provenance review flags |

The synthetic inputs in `examples/case/` are copied from those same source snapshots. They are separate demonstrations, not evidence that a single customer or assessment exists.

The copilot calls the Python functions directly; it does not run their command-line entry points or fetch code from GitHub. Changes to an upstream repository do not automatically change this repository. A future update should identify its source commit, review the diff, rerun the integration checks, and regenerate the example report.

The original limits still apply. IAM rules do not calculate effective permissions. Remediation priority inputs are analyst assertions rather than calibrated risk estimates. Source confidence and verification labels are supplied judgments rather than verified facts. The agent adds workflow selection and a draft summary; it does not remove any of those limits.
