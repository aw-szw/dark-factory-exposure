# Autonomous Dark Factory Architecture & Audit Report

## 1. Overview
This repository defines a generic, three-seat heterogeneous multi-agent software factory designed to run completely hands-off inside **BAND Desktop**. Given any multi-stage software specification pasted into a fresh BAND room, the factory autonomously builds a numbered requirements ledger (`PLAN.md`), dispatches parallel blind-test preparation alongside implementation, runs paired objective comparisons against reference baselines, executes independent adversarial/UI/planted-fault/isolated-container verification, and delivers standalone stage builds with **zero human steering**.

On the official **Exposure** track (`stage-1/` through `stage-4/`), this factory ran from a single human dispatch message (`1` human message in `room.json`) to full 4-stage closure in **5h 28m 27s**, passing all cumulative `--mode isolated` checks (`claimed stage: 1, 2, 3, 4`, zero overshoot) while catching and fixing real defects in Stages 1, 3, and 4 even after shipped checks were already green.

---

## 2. Architecture & Workflow

```text
[Human Job Prompt (1 message)]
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
│ (OpenCode DeepSeek)  │ ── Blocked (if unrecoverable) ──▶ [Factory2 Lead]
└──────────────────────┘
```

### Seat Responsibilities & Design Choices

| Seat | Mandate | Harness & Runtime | Model & Effort | Git Author Identity | Authority |
|---|---|---|---|---|---|
| **Factory2 Lead** | `mandates/factory2-lead.md` | Antigravity CLI (`agy.exe acp`) | `gemini-4-neon` (medium) | `Factory2 Lead` | Owns `PLAN.md`, numbered ledger, stage sequencing, sole attempt counter (`1..3`), and closure (`Delivered` / `Incomplete`). Never writes app code or tests. |
| **Factory2 Builder** | `mandates/factory2-builder.md` | OpenCode (`opencode.exe acp`) | `deepseek-v4.1-flash-1214` (effort `high`, `limit.output=131072`) | `Factory2 Builder` | Owns `stage-N/` implementation, tests, `Dockerfile`, `RUN.md`, and paired baseline benchmarks. Never alters frozen earlier stages or `PLAN.md`. |
| **Factory2 Verifier** | `mandates/factory2-verifier.md` | Antigravity CLI (`agy.exe acp`) | `gemini-4-neon` (medium) | `Factory2 Verifier` | Strictly read-only on repo; operates in disposable copies outside the repo. Designs blind black-box tests before reading code, runs 3-fault planted mutation checks, real-browser wide/narrow UI audits, unseen paired benchmarks, and isolated container gates. Sole authority to emit `Approved` or `Rejected`. |

### Why This Design?
1. **Cross-Family Heterogeneous Audit (`DeepSeek` builds, `Gemini` plans & blind-verifies)**: Separates builder and verifier across different model families to eliminate shared reasoning blind spots.
2. **Blind-First Parallel Preparation + Reciprocal Room Routing**: Lead dispatches `Prepare` to Verifier and `Build` to Builder in parallel at stage start. Verifier writes black-box tests from `PLAN.md` and the verbatim spec *before* reading Builder's code, while `Lead -> Verifier (Prepare)` and `Verifier -> Lead (Verdict)` guarantee bidirectional `@handle` exchange with single-recipient, non-overlapping handoffs.
3. **Output-Headroom Hardening for Reasoning Models**: During pre-run debugging, OpenCode's default `32,000` output token cap caused `deepseek-v4.1-flash-1214` to exhaust its budget on chain-of-thought (`reasoning=32000, output=0, finish=length`). Explicitly setting `limit.output = 131072` with `reasoningEffort = "high"` in `opencode.json` resolved this completely and enabled uninterrupted 5.5-hour multi-stage execution.
4. **3-Strike Anti-Loop Circuit Breaker**: Lead owns the single attempt counter (`1..3`) per stage. Rejections preserve reproduction evidence and advance the counter once; before Attempt 3, Lead revises the approach rather than repeating blind patches.
5. **Dual Snapshot Integrity**: Every handoff and verdict binds both the full Git commit SHA and the stage directory's Git tree hash, guaranteeing that what Verifier tested in a clean disposable copy is byte-for-byte identical to what Lead freezes.

---

## 3. Standing Up This Factory

1. **Prerequisites**:
   - **BAND Desktop** (`v0.6.3+`) with 3 local agent seats configured.
   - **Antigravity CLI** (`agy.exe`) authenticated for Lead & Verifier (`acp` transport).
   - **OpenCode CLI** (`opencode.exe`) configured in `~/.config/opencode/opencode.json` with an OpenAI-compatible provider serving `deepseek-v4.1-flash-1214` (`reasoning: true`, `limit.context: 131072`, `limit.output: 131072`, `options.reasoningEffort: "high"`).
   - **Docker Engine** (WSL2 Ubuntu 22.04 on Windows) and Python 3.12 + Playwright Chromium for isolated harness runs.
2. **Create 3 BAND Seats**:
   - Bind `factory2-lead` (`agy.exe acp`) → `mandates/factory2-lead.md`, Git author `Factory2 Lead`.
   - Bind `factory2-builder` (`opencode.exe acp`) → `mandates/factory2-builder.md`, Git author `Factory2 Builder`.
   - Bind `factory2-verifier` (`agy.exe acp`) → `mandates/factory2-verifier.md`, Git author `Factory2 Verifier`.
3. **Run Hands-Off**:
   - Create a clean Git repository containing only the generic `mandates/`, `FACTORY.md`, `LICENSE`, and `.gitignore`.
   - Open a fresh BAND room with the 3 seats, post a single dispatch prompt pointing to the read-only stage specs, result repository path, and isolated harness commands, and do not intervene until Lead posts `JOB CLOSED`.

---

## 4. Measured Delivery Time & Model Spend (Exposure Run)

### Per-Stage Timeline (from `room.json` & Git History)

| Stage | Window (CST / UTC+8) | Elapsed | Attempts | Frozen Commit | Isolated Harness |
|---|---|---:|---:|---|---|
| **Stage 1** | `23:48:06` → `00:30:16` | **42m** | 2 / 3 | `4ca5c2a` (freeze `c9dc013`) | `claims stage 1` (PASS) |
| **Stage 2** | `00:30:16` → `01:20:14` | **50m** | 1 / 3 | `85a9955` (freeze `111868e`) | `claims stage 2` (PASS) |
| **Stage 3** | `01:20:14` → `03:23:22` | **2h 03m** | 3 / 3 | `177946e` (freeze `1df0a02`) | `claims stage 3` (PASS) |
| **Stage 4** | `03:23:22` → `05:16:33` | **1h 53m** | 3 / 3 | `c6b4d83` (freeze `9ece494`) | `claims stage 4` (PASS) |
| **Total** | `23:48:06` → `05:16:33` | **5h 28m 27s** | **9 total** | `HEAD: 9ece494` | **All 4 stages PASS** |

### Measured Token & Quota Consumption

- **Factory2 Builder (`deepseek-v4.1-flash-1214` via Alibaba Cloud Model Studio Token Plan, measured directly from `opencode.db` session `ses_d7b4b7b54ffeGpUmKJL65bNlw9`)**:
  - API turns: **1,427**
  - Uncached input tokens: **6,227,909**
  - Prompt cache-read tokens: **82,984,128** (**93.0% cache hit rate**)
  - Output tokens: **731,930**
  - Reasoning tokens: **750,741**
  - Total tokens processed: **90,694,708** (covered under flat-rate Token Plan subscription)
- **Factory2 Lead + Factory2 Verifier (`gemini-4-neon` via Antigravity CLI ACP)**:
  - Measured weekly quota consumed across all 4 stages: **32%** of Antigravity Gemini weekly allowance (`75%` remaining before start → `43%` remaining after closure).
- **Room Activity (`room.json`)**:
  - `7,340` total events (`5,178` Builder · `1,603` Verifier · `558` Lead · `1` Human)
  - `54` room text messages (`24` Builder · `19` Lead · `10` Verifier · `1` Human)

---

## 5. How the Factory Caught Bad Code and Recovered (Real Audit Trail)

In **three out of four stages**, the shipped official checks were **already green on Attempt 1**, yet `Factory2 Verifier`'s independent blind tests caught genuine defects that would have failed held-out grading and forced concrete repairs before freezing:

1. **Stage 1 (`Attempt 1 -> Attempt 2`)**:
   - *Shipped check status on Attempt 1*: `s1-attempt1` already reported `claimed=1`.
   - *What Verifier caught*: Input validation accepted trailing newlines and ASCII control characters in names, versions, tokens, idempotency keys, and deployment filters.
   - *Recovery*: Lead logged the rejection (`1425ef7`), Builder fixed both classes of validation defects (`337ebc0`, `4ca5c2a`), Verifier re-verified clean copy + isolated container, and Lead froze Stage 1 (`c9dc013`).
2. **Stage 3 (`Attempt 1 -> Attempt 2 -> Attempt 3`)**:
   - *Shipped check status*: Both `s3` and `s3-a2` already reported `claimed=3`.
   - *What Verifier caught*: On Attempt 1, max-scale planning exceeded latency targets; on Attempt 2, blind adversarial probes caught Rule 4 deduplication edge cases and cache-exhaustion regressions (`8720a11`).
   - *Recovery*: Builder added banded max-scale planning optimization and benchmarks (`6d8b562`, `3f0c4c4`), then fixed Rule 4 deduplication, closure masks, and cache-exhaustion guards (`92f6e64`, `177946e`) before passing `s3-a3-final` and freezing (`1df0a02`).
3. **Stage 4 (`Attempt 1 -> Attempt 2 -> Attempt 3`)**:
   - *Shipped check status*: Both `s4-a1` and `s4-a2` already reported `claimed=4`.
   - *What Verifier caught*: Attempt 1 had edge defects across reliability, import/known bounds, yanked releases, and closure masks (`235d483`); Attempt 2 had a shared-slot multi-package closure bundling defect (`8dca68a`).
   - *Recovery*: Builder resolved the Stage 4 state/import/yank/mask defects (`e2e9cbb`), then implemented multi-package closure bundling and mixed closure benchmarks (`d9d74b4`, `c6b4d83`). Verifier confirmed `114/114` unit tests, `10/10` edge audits, live Stage-3→Stage-4 container upgrade, `3/3` planted mutation detection, Playwright wide (`1280×800`) + narrow (`390×844`) UI audit (`0` console/page errors, `0px` overflow), `SIGKILL` crash recovery (`0.401s`), and **`-39.30%` total loss reduction** (`6,868,421` vs `11,315,090`) across 4 unseen quarters (`9/9` paired wins in `stage-4/bench/report.json`, max-scale `post_plan_max_ms = 431.05ms`), leading to final closure (`9ece494`).

---

## 6. Known Limitations & Honest Notes

- **Line Endings (minor)**: Generated `stage-4/bench/report.json` uses CRLF line endings; all source files, tests, benchmark scripts, `Dockerfile`, and `RUN.md` use LF.
- **Stochastic Single-Seed Variance**: On single unseen seed `4404` of `Q4_large_stage4_mixed_fleet`, an exogenous day-6 surprise amendment/retroactive exploit combined with 25% coin-flip execution failures produced `+22.823%` vs the starting policy despite outperforming it through day 5 (`14,650` vs `22,471`); across 10 unseen seeds (`4404..4413`), the candidate wins `6/10` with `-5.962%` net loss reduction.
- **Builder CLI Relay Note**: On Stage 4 Attempt 3 handoff, Builder lacked Band CLI `send` permission; Lead verified the clean frozen Git snapshot (`c6b4d83`) and relayed `Ready` to Verifier with no repository modification.
- **Host Screen-Recording Splice (Outside the Room)**: At `02:25 CST` (during Stage 3), Windows Snipping Tool stopped recording because host `C:` reached `0 GB` from temporary video cache. The BAND room and agents were never paused or steered—continuous execution during the `~18-minute` recording gap (`02:25–02:43 CST`) is preserved verbatim in `room.json` and Git commits. Segment A (`23:47–02:25 CST`, `2h 37m 39s`) was recovered at `99.9994%` packet fidelity using `untrunc` against Segment B (`02:43–05:17 CST`, `2h 33m 57s`, recorded after redirecting Snipping Tool to `E:`), and both segments were spliced at `75×` into the submitted `4m 09s` timelapse video.

---

## 7. Compliance & Reusability

- All three mandates in `mandates/` follow the exact four-section format (`## Owns`, `## Picks up work`, `## Passes work on`, `## Says no when`) with `Harness:` and `Model:` headers, contain zero track-specific vocabulary, and pass `python -m harness check --track exposure` with **0 problems**.
- Credentials and API keys are strictly excluded via `.gitignore` and verified absent from `room.json` and all commits.
- Licensed under the MIT License.
