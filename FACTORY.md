# Autonomous Dark Factory Architecture

## Overview
This repository defines a generic, three-seat multi-agent software factory designed to run hands-off inside **BAND Desktop**. Given any software specification pasted into a BAND room, the factory autonomously decomposes the task, implements and tests the solution, runs multi-pass adversarial and offline-container verification, and delivers a finished service with zero human steering.

## Architecture & Workflow

```text
[Human Job Prompt]
        │
        ▼
┌────────────────────┐   PLAN.md & Stage Handoff   ┌──────────────────────┐
│    Factory Lead    │ ──────────────────────────▶ │   Factory Builder    │
│ (mandates/lead.md) │ ◀── Escalation (3-strike) ──│(mandates/builder.md) │
└────────────────────┘                             └──────────────────────┘
        ▲                                                     │
        │ Verdict: APPROVED                                   │ Code + Tests
        │ (Single-Baton)                                      │ + Dockerfile
        │                                                     ▼
        │                                          ┌──────────────────────┐
        └───────────────────────────────────────── │   Factory Verifier   │
                      ◀── Verdict: REJECTED ────── │(mandates/verifier.md)│
                         (with exact repro logs)   └──────────────────────┘
```

## Seat Responsibilities
1. **Factory Lead (`mandates/lead.md`)**: Translates any task prompt into a compact 2–3 stage blueprint (`PLAN.md`), resolves minor ambiguities autonomously under `Assumptions`, dispatches single-baton handoffs, enforces the 3-strike circuit breaker, and delivers the verified output to the human.
2. **Factory Builder (`mandates/builder.md`)**: Implements each stage cleanly, writes unit and integration tests, packages the application into a deterministic LF-safe offline `Dockerfile` with an in-container smoke check, and resolves verified defects using structured Root-Cause Analysis (RCA).
3. **Factory Verifier (`mandates/verifier.md`)**: Operates with strict separation of duties (read-only on production code, tests, `PLAN.md`, and `Dockerfile`). Executes a 4-pass verification protocol: baseline spec checks, independent adversarial probing, post-fix full regression, and clean offline container verification (`docker build --no-cache` + `docker run -d --network none` + `docker exec` smoke test + hygiene cleanup).

## Reliability Guardrails
- **Single-Baton Routing**: Each message mentions at most one next-owner agent, preventing concurrent cross-talk and stale-state loops.
- **4-Pass Verification & Structured RCA**: Prevents rubber-stamp testing and blind patching; defects require exact reproduction evidence and full regression after fixes.
- **3-Strike Anti-Loop Circuit Breaker**: Explicit `Attempt: <n>/3` tracking triggers mandatory RCA on strike 2 and architectural revision by Lead on strike 3.
- **Hard Execution Boundaries**: Prohibits interactive prompts, unbounded foreground daemons, unexecuted pass claims, and internal monologue leaks.
- **Offline Clean-Container Gate**: Blocks final approval unless the image builds with `--no-cache`, starts cleanly under `--network none`, passes in-container `docker exec` checks, and leaves zero stray containers or secrets.
- **Zero-Steering Compliance**: All seats are explicitly prohibited from pausing to request human input during a run.

## Runtime & Model Configuration
- **Orchestrator**: BAND Desktop (3 independent coding-agent seats live-linked to `mandates/*.md`)
- **Model-Agnostic Runtimes**: Compatible with any BAND-supported coding-agent runtime (e.g., OpenCode CLI with open-weight models such as `Qwen4-35B-A3B`, or Antigravity CLI via ACP). Provider endpoints and API credentials are configured strictly via local environment/user settings outside this repository.

## Compliance & Reusability
- All three seat mandates follow the four-section structure (`Owns`, `Picks up work`, `Passes work on`, `Says no when`), are 100% domain-agnostic, and contain zero task-specific endpoints, field names, HTTP status codes, or business terms.
- Credentials and API keys are strictly excluded from version control via `.gitignore`.
- Room execution exports are stored under `room-export/`.
- Licensed under the MIT License.
