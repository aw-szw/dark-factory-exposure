# Autonomous Dark Factory Architecture

## Overview
This repository defines a generic, three-seat multi-agent software factory designed to run hands-off inside **BAND Desktop**. Given any software specification pasted into a BAND room, the factory autonomously plans, implements, freezes a verifiable candidate snapshot, runs independent multi-pass and offline-container verification, and delivers a finished service with zero human steering.

## Architecture & Workflow

```text
[Human Job Prompt]
        │
        ▼
┌────────────────────┐   Full Plan & Attempt (1..3)   ┌──────────────────────┐
│        Lead        │ ─────────────────────────────▶ │       Builder        │
│ (mandates/lead.md) │ ◀──── Blocked (if stuck) ──────│(mandates/builder.md) │
└────────────────────┘                                └──────────────────────┘
        ▲                                                        │
        │ Verdict: Approved / Rejected / Blocked                 │ Ready (Frozen Candidate
        │ (Single routed mention -> Lead only)                   │  Snapshot + Evidence)
        │                                                        ▼
        │                                             ┌──────────────────────┐
        └──────────────────────────────────────────── │       Verifier       │
                                                      │(mandates/verifier.md)│
                                                      └──────────────────────┘
```

## Seat Responsibilities
1. **Lead (`mandates/lead.md`)**: Owns `PLAN.md`, dispatch, the sole attempt counter (`attempt 1 of 3`), and final closure. Preserves all original job stages and evaluation criteria, revises the plan before attempt 3 on repeated failures, and closes as `Delivered` (on `Approved`) or `Incomplete` (if attempt 3 fails or an unrecoverable blocker occurs) without waking another agent.
2. **Builder (`mandates/builder.md`)**: Implements the full assignment, tests, clean packaging (`Dockerfile`, `.dockerignore`, LF scripts), and run instructions. Freezes a clean candidate snapshot identified by revision or deterministic digest and hands off `Ready` solely to Verifier (or `Blocked` solely to Lead).
3. **Verifier (`mandates/verifier.md`)**: Operates strictly read-only on delivery files, tests, mandates, and `PLAN.md` inside a clean disposable copy. Checks candidate snapshot identity before and after testing, compares original requirements against the plan, replays prior failures first on repairs, executes supplied and local test suites, runs three or more fresh adversarial probes, validates `--no-cache` build and `--network none` offline execution (for both long-running services and finite CLI jobs), checks hygiene, cleans up temporary resources, and reports one verdict (`Approved`, `Rejected`, or `Blocked`) solely to Lead.

## Reliability Guardrails
- **Single-Owner Attempt Counter**: Only Lead advances attempts (`1 -> 2 -> 3`, never reset); Verifier and Builder always keep the attempt unchanged, eliminating multi-owner race conditions.
- **Frozen Candidate Snapshot**: Builder freezes delivery files with a revision/digest and Verifier verifies the digest before testing and before approval, preventing stale-file cross-talk.
- **Single-Baton Routing**: Each handoff uses one routed mention to the single next-owner seat resolved dynamically from room participants.
- **Original-Job Primacy**: Every seat checks against the original job and supplied evaluation instructions so omitted requirements cannot silently pass.
- **Offline Clean-Container Gate**: Blocks approval unless the service builds cleanly (`--no-cache`, and `--network none` when build inputs are local/vendored) and executes cleanly under `--network none`.
- **Zero-Steering Compliance**: All seats are prohibited from requesting human input or publishing internal deliberations.

## Runtime & Model Configuration
- **Orchestrator**: BAND Desktop (3 independent coding-agent seats live-linked to `mandates/*.md`)
- **Model-Agnostic Runtimes**: Works with any BAND-supported runtime (e.g., Antigravity CLI via ACP or OpenCode CLI with open-weight models such as `Qwen4-35B-A3B`). Provider endpoints and API credentials are configured strictly outside this repository.

## Compliance & Reusability
- All three mandates use the exact four-section structure (`## Owns`, `## Picks up work`, `## Passes work on`, `## Says no when`), are 100% domain-agnostic, and pass automated checks for zero task-specific endpoints, status codes, code field names, superlatives, secrets, or local paths.
- Credentials and API keys are strictly excluded via `.gitignore`.
- Room execution exports are stored under `room-export/`.
- Licensed under the MIT License.
