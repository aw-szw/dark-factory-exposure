# Autonomous Dark Factory Architecture

## Overview
This repository defines a generic, three-seat heterogeneous multi-agent software factory designed to run hands-off inside **BAND Desktop**. Given any multi-stage software specification pasted into a BAND room, the factory autonomously builds a numbered requirements ledger, dispatches parallel blind-test preparation alongside implementation, runs paired objective comparisons against reference baselines, executes independent adversarial/UI/planted-fault/isolated-container verification, and delivers standalone stage builds with zero human steering.

## Architecture & Workflow

```text
[Human Job Prompt]
        │
        ▼
┌──────────────────────┐   1. Prepare (Blind Test Design)   ┌──────────────────────┐
│    Factory2 Lead     │ ─────────────────────────────────▶ │  Factory2 Verifier   │
│ (Antigravity Gemini) │ ◀────── 4. Verdict (Approved /     │ (Antigravity Gemini) │
└──────────────────────┘          Rejected / Blocked)       └──────────────────────┘
        │                                                              ▲
        │ 2. Build / Repair                                            │ 3. Ready (Frozen Commit
        │ (Attempt 1..3, verbatim spec)                                │    + Stage Tree Digest)
        ▼                                                              │
┌──────────────────────┐                                               │
│   Factory2 Builder   │ ──────────────────────────────────────────────┘
│ (OpenCode qwen4-max) │ ── Blocked (if unrecoverable) ──▶ [Factory2 Lead]
└──────────────────────┘
```

## Seat Responsibilities & Heterogeneous Model Design
1. **Factory2 Lead (`mandates/factory2-lead.md`) — Antigravity (`gemini-4-neon` via ACP)**: Owns `PLAN.md`, the numbered requirements ledger, stage ordering, the sole attempt counter (`1..3`), and closure (`Delivered` or `Incomplete`). Dispatches a `Prepare` assignment to Verifier for blind test design and a `Build` assignment to Builder in parallel, establishing reciprocal `Lead <-> Verifier` room routing while keeping every handoff self-contained with the verbatim stage specification.
2. **Factory2 Builder (`mandates/factory2-builder.md`) — OpenCode (`qwen4-max` via Alibaba Cloud Token Plan)**: Implements each standalone stage folder (`Dockerfile`, `RUN.md`, source, tests) under its own Git author identity without rewriting history. When a measurable objective and reference policy are supplied, implements the reference and runs paired comparisons on identical cases with deterministic fallbacks and latency bounds; for visual interfaces, ensures clean layout, responsive narrow/wide behavior, keyboard focus, and clear error recovery. Freezes each candidate by full Git commit SHA and stage-folder Git tree ID.
3. **Factory2 Verifier (`mandates/factory2-verifier.md`) — Antigravity (`gemini-4-neon` via ACP)**: Cross-family independent gatekeeper operating strictly read-only outside the result repository in clean disposable copies. Designs black-box tests from `PLAN.md` and verbatim specs before reading implementation code, verifies paired objective gains on unseen cases, inspects visual interfaces in a real browser at wide and narrow viewports with zero console/page errors, runs a 3-fault planted-mutation check (`caught/3`) to validate test strength, executes supplied cumulative checks in `--mode isolated`, verifies hygiene and snapshot identity before and after testing, and posts one formal verdict room message solely to Lead.

## Key Guardrails
- **Cross-Family Heterogeneous Audit**: Separating implementation (`qwen4-max`) from architecture & blind verification (`gemini-4-neon`) removes single-model blind spots.
- **Parallel Blind Prep & Reciprocal Routing**: `Lead -> Verifier (Prepare)` and `Verifier -> Lead (Verdict)` guarantee bidirectional `@handle` exchange while keeping handoffs single-recipient and non-overlapping.
- **Paired Objective Optimization**: Explicitly requires benchmarking against any reference baseline on fresh paired cases rather than stopping at a zero-score baseline.
- **Frozen Candidate & Per-Seat Git Provenance**: Distinct Git author identities per seat (`Factory2 Lead`, `Factory2 Builder`, `Factory2 Verifier`), no history rewriting, and dual verification of both full commit SHA and stage Git tree ID.
- **Offline Isolated Container Gate**: Every stage is verified as a standalone image via `--no-cache` build and `--mode isolated` / `--network none` execution with full resource cleanup.
- **Zero-Steering Compliance**: All seats are prohibited from requesting human input, opening future stage material early, modifying frozen earlier stages, or publishing internal deliberations.

## Compliance & Reusability
- All three mandates follow the exact four-section structure (`## Owns`, `## Picks up work`, `## Passes work on`, `## Says no when`) with `Harness:` and `Model:` headers, are 100% domain-agnostic, and pass `python -m harness check --track exposure` with zero mandate or vocabulary findings.
- Credentials and API keys are strictly excluded via `.gitignore`.
- Licensed under the MIT License.
