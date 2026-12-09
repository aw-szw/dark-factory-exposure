# Autonomous Dark Factory Architecture

## Overview
This repository defines a generic, three-seat multi-agent software factory designed to run hands-off inside **BAND Desktop**. Given any software specification pasted into a BAND room, the factory autonomously decomposes the task, implements and tests the solution, validates clean offline container execution, and delivers a finished service with zero human steering.

## Architecture & Workflow

[Human Job Prompt]
│
▼
┌───────────────────┐   PLAN.md & Stage Tasks    ┌─────────────────────┐
│   Factory Lead    │ ─────────────────────────▶ │   Factory Builder   │
│ (mandates/lead.md)│ ◀── Escalation (3-strike) ─│(mandates/builder.md)│
└───────────────────┘                            └─────────────────────┘
▲                                                   │
│ VERDICT: APPROVED                                 │ Code + Tests
│                                                   │ + Dockerfile
│                                                   ▼
│                                        ┌─────────────────────┐
└─────────────────────────────────────── │  Factory Verifier   │
◀── VERDICT: REJECTED ──── │(mandates/verifier.md│
(with failure logs)     └─────────────────────┘


## Seat Responsibilities
1. **Factory Lead (`mandates/lead.md`)**: Translates any task prompt into a staged engineering blueprint (`PLAN.md`), resolves minor ambiguities autonomously, orchestrates handoffs, enforces the anti-loop circuit breaker, and delivers the verified output.
2. **Factory Builder (`mandates/builder.md`)**: Implements each stage cleanly, writes unit and integration tests, packages the application into a deterministic offline-capable `Dockerfile`, and addresses verified defects.
3. **Factory Verifier (`mandates/verifier.md`)**: Operates with strict separation of duties (never modifies production code). Independently executes all tests, probes edge cases, and enforces the clean offline container gate (`docker build --no-cache` + `--network none`).

## Reliability Guardrails (Small-Model Optimized)
- **Structured Minimal Handoffs**: All seats communicate using fixed key-value templates to prevent context drift and verbose reasoning loops.
- **3-Strike Anti-Loop Circuit Breaker**: Repeated defect failures trigger mandatory root-cause analysis on strike 2 and architectural revision by the Lead on strike 3.
- **Offline Container Enforcement**: Verifier blocks approval unless the service builds cleanly and starts without outbound network access.
- **Zero-Steering Compliance**: All seats are explicitly prohibited from pausing to request human input during a run.

## Runtime & Model Configuration
- **Orchestrator**: BAND Desktop (3 independent ACP agent seats)
- **Coding Agent Runtime**: OpenCode CLI (`opencode acp`)
- **Model**: Open-weight small MoE model `Qwen4-35B-A3B` (35B total / 3B active parameters) configured via environment/local provider settings (no credentials stored in this repository).

## Compliance & Reusability
- All three seat mandates are 100% domain-agnostic and contain zero task-specific endpoints, schemas, error codes, or business terms.
- Credentials and API keys are strictly excluded from version control.
- Room execution exports are stored under `room-export/`.
- Licensed under the MIT License.
