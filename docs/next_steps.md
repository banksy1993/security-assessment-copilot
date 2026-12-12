# Useful next improvements

1. **Evaluate one local model.** Run the synthetic cases in `evaluation.md`, record exact settings and observed errors, and publish a sanitized evaluation summary. Model quality is the largest unmeasured part of this prototype.
2. **Make the analyst's review explicit.** Add a separate reviewed/approved export that records who checked the draft and which statements were corrected. Keep model output and analyst-approved conclusions distinct.
3. **Link narrative claims to tool results.** Require structured references to dataset IDs and result fields, then reject unsupported citations before rendering the draft.
4. **Add a small local interface.** Show case selection, permitted tools, progress, and the final review page. Preserve the same file and execution boundaries instead of adding a general shell tool.
5. **Add a deliberate schema conversion step.** Offer an analyst-reviewed mapping from assessment findings to remediation fields. Never silently invent asset criticality, owners, or due dates.

The first milestone is a repeatable, documented local demonstration. Customer deployment, measured time savings, and security assurance require separate evidence.
