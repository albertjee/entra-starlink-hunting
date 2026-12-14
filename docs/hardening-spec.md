# Entra Starlink Hunting Pack hardening spec

**Status** · Proposed for review

**Scope** · Detection regression tests, Azure setup recovery, and Defender XDR alert classification. Native Defender XDR tenant validation is outside this implementation phase.

## 2. Gate releases on detection behavior

GitHub Actions checks repository integrity and mocked setup safety. The Sentinel and XDR sample suites execute the pack's KQL against synthetic inputs in Log Analytics. Before this hardening work, the suites passed 34 Sentinel checks and 44 XDR checks.

- Extend the existing suites with any missing cases for a benign IP change, missing device data, duplicate records, and sign-ins just inside, on, and outside the correlation window. Check the expected row count and verdict. Check `Escalate` where the query emits it and assert zero findings for cases that should be excluded.
- For boundary cases, use exact offsets from one reference time calculated when each query runs. This keeps the fixtures within the hunts' rolling lookback while testing both sides of the boundary. Run the actual query files with fixture inputs so a regression in the pack can fail the suite.
- Keep pull request checks credential-free. For release candidates, run both sample suites in an approved Log Analytics test workspace and record the candidate commit SHA and pass/fail totals in the release checklist. Require passing results for that SHA before publishing the pack release. Start with an operator-run gate using the existing validation modes.

**Acceptance criteria**

- A wrong verdict, extra or missing finding, query error, or incomplete result fails the relevant suite. Demonstrate failure with a temporary local change and restore the query before the passing run.
- The release record ties both passing suites to the same commit SHA and identifies the XDR result as synthetic Log Analytics validation.

## 3. Make Azure setup recoverable after partial failure

Setup already checks its tenant and subscription, confirms both writes, and reuses a workspace on retry. A previous run created the workspace before log-export configuration failed because `Microsoft.Insights` needed registration.

- Check `Microsoft.Insights` registration in the requested subscription before the first write when changes are needed. If unregistered, show the registration and retry instructions. If the check fails because of permissions or a transient error, report that condition and stop before writing.
- After writing the diagnostic setting, read it back and verify the destination workspace resource ID and all requested log categories. Allow a bounded retry for a temporarily missing or incomplete readback. Report configuration success only after verification.
- On failure, report whether workspace creation was confirmed or the workspace was reused, whether the setting write was attempted, and whether readback verified it. A retry should discover existing resources and accept a matching setting without rewriting it. Preserve the existing conflict errors and confirmation behavior. Leave any created workspace available for recovery.

**Acceptance criteria**

- Mocked tests prove zero writes for Preview, WhatIf, declined confirmation, wrong target, and a missing prerequisite.
- Tests cover a workspace created before a failed setting write, a successful write with delayed readback, and an unverified or conflicting readback. Rerunning after recovery avoids duplicate creation and accepts a verified matching setting.

## 4. Make Defender XDR alert classification less brittle

The hunt already correlates alerts to sign-ins through account and device evidence. It uses title keywords to classify the associated alerts as travel or possible token replay, which affects the triage verdict.

- Define an explicit mapping based on structured alert fields and values that have supporting evidence. Prefer a recognized mapping, use the existing title keywords for absent or unmapped metadata, and leave unmatched alerts unclassified. Keep broad category or service labels as context unless they distinguish the alert type reliably.
- Make the classification source visible in the hunt output and analyst evidence. Preserve existing output columns, device matching, correlation windows, and escalation rules. Conflicting travel and replay signals must retain the replay signal for triage.
- Exercise the mapping and fallback with synthetic data. Activate only mappings backed by observed metadata. If that evidence is unavailable in this phase, retain title-based behavior and ship the classification source and fallback coverage. Document which mappings still need evidence.

**Acceptance criteria**

- Fixtures use test-only mappings to show that a renamed alert keeps its classification, missing or unknown metadata uses the title fallback, unrelated alerts remain unclassified, and a conflicting travel signal cannot suppress a replay signal.
- High and Critical alerts require a recognized travel title to qualify for travel classification. A travel mapping alone leaves a trusted-device alert at `INVESTIGATE`.
- A separate synthetic check executes the shipped correlation query without rewriting it and verifies title fallback and an unclassified result with the shipped empty mapping.
- Existing tests for stale alerts, wrong-device evidence, and escalation continue to pass. The triage playbook explains how analysts can read the classification source.

## Implementation order

1. Establish the release gate and missing regression cases under item 2.
2. Implement and verify setup recovery under item 3. It can proceed independently of alert metadata availability.
3. Implement the alert classification changes under item 4, then rerun both sample suites against the final candidate SHA.
