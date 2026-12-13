# Autonomous Dark Factory Architecture

## Overview
This repository defines a generic, three-seat heterogeneous multi-agent software factory designed to run hands-off inside **BAND Desktop**. Given any software specification pasted into a BAND room, the factory decomposes it into a numbered requirements ledger, implements and freezes a verifiable candidate snapshot, runs blind-first black-box verification with planted-fault mutation checks and offline-container gating, and delivers a finished service with zero human steering.

## Architecture & Workflow

```text
[Human Job Prompt]
        │
        ▼
┌────────────────────┐   PLAN.md + Numbered Ledger    ┌──────────────────────┐
│        Lead        │ ─────────────────────────────▶ │       Builder        │
│ (mandates/lead.md) │ ◀──── Blocked (if stuck) ──────│(mandates/builder.md) │
└────────────────────┘        (Attempt 1..3)          └──────────────────────┘
        ▲                                                        │
        │ Verdict: Approved / Rejected / Blocked                 │ Ready (Frozen Candidate
        │ (Room message -> Lead only)                            │  Snapshot + Digest)
        │                                                        ▼
        │                                             ┌──────────────────────┐
        └──────────────────────────────────────────── │       Verifier       │
                                                      │(mandates/verifier.md)│
                                                      │ Blind Tests + 3-Fault│
                                                      │ + Offline Container  │
                                                      └──────────────────────┘
```

## Seat Responsibilities & Heterogeneous Model Design
1. **Lead (`mandates/lead.md`) — Antigravity (Gemini Neon via ACP)**: Owns `PLAN.md`, the numbered requirements ledger (`R1.1`, `R1.2`, ...), dispatch, the sole attempt counter (`attempt 1 of 3`), and final closure (`Delivered` or `Incomplete`).
2. **Builder (`mandates/builder.md`) — OpenCode (`qwen4-max` via ACP)**: Implements the full assignment, tests, clean packaging (`Dockerfile`, `.dockerignore`, LF scripts), and run instructions (`README.md` / per-stage `RUN.md`). Freezes a clean candidate snapshot by git revision or deterministic digest and hands off `Ready` solely to Verifier.
3. **Verifier (`mandates/verifier.md`) — Antigravity (Gemini Neon via ACP)**: Cross-family independent gatekeeper operating strictly read-only in a clean disposable copy. Builds and executes blind black-box tests from the spec and ledger before reading production source code, runs a 3-fault planted-mutation check (`caught/3`) to validate test effectiveness, validates `--no-cache` build and `--network none` offline execution, audits hygiene, cleans up all disposable resources, and posts one formal verdict room message solely to Lead.

## Reliability Guardrails
- **Cross-Family Heterogeneous Audit**: Separating implementation (`qwen4-max`) from architecture & blind verification (Antigravity / Gemini Neon) eliminates single-model blind spots.
- **Blind-First Ledger Verification & 3-Fault Mutation Check**: Verifier writes black-box tests from the spec before reading code, tracks every numbered requirement, and verifies test strength via 3 planted logic faults in a disposable copy.
- **Single-Owner Attempt Counter & Frozen Candidate Snapshot**: Only Lead advances attempts (`1 -> 2 -> 3`, never reset); Verifier checks candidate digest before and after testing.
- **Explicit Room-Message Handoffs**: Every assignment, handoff, verdict, and closure must be posted as a room message with a single routed mention; internal progress updates alone never deliver a handoff.
- **Offline Clean-Container Gate**: Blocks approval unless the service builds cleanly (`--no-cache`, and `--network none` when build inputs are local/vendored) and executes cleanly under `--network none`.
- **Zero-Steering Compliance**: All seats are prohibited from requesting human input or publishing internal deliberations.

## Compliance & Reusability
- All three mandates follow the exact four-section structure (`## Owns`, `## Picks up work`, `## Passes work on`, `## Says no when`), are 100% domain-agnostic, and pass automated checks for zero task-specific endpoints, status codes, code field names, superlatives, secrets, or local paths.
- Credentials and API keys are strictly excluded via `.gitignore`.
- Room execution exports are stored under `room-export/`.
- Licensed under the MIT License.
