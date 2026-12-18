# FocusAnchor Dark Factory — Exposure Track Submission

A fully autonomous, three-seat heterogeneous software factory running inside **BAND Desktop** with **zero human steering**. From a single initial dispatch prompt (`1` human message total in `room.json`), the factory planned, implemented, blind-tested, benchmarked, hardened, and froze all **4 stages** of the **Exposure** track in **5 hours 28 minutes 27 seconds**.

## Submission Summary

| Item | Result |
|---|---|
| **Track** | `exposure` (Starfield Labs Dark Factory Hackathon 2026) |
| **Stages Delivered** | **All 4 / 4** (`stage-1/`, `stage-2/`, `stage-3/`, `stage-4/`) |
| **Official Isolated Harness (`--all --mode isolated`)** | `stage-1`: claims 1 · `stage-2`: claims 2 · `stage-3`: claims 3 · `stage-4`: claims 4 (0 overshoot) |
| **Human Messages in `room.json`** | **1** (initial dispatch only; zero steering, zero approvals, zero manual edits) |
| **Total Autonomous Run Time** | **5h 28m 27s** (`2026-12-17T15:48:06Z` → `2026-12-17T21:16:33Z`) |
| **Room Transcript** | `room.json` (`7,340` events, `54` room text messages, unchanged Band full-session download) |
| **Stage 4 Unseen Benchmark vs Starting Policy** | **`-39.30%` total loss reduction** (`6,868,421` vs `11,315,090` across 4 unseen quarters; `9/9` paired wins in `stage-4/bench/report.json`) |

## Factory Seats (Heterogeneous Cross-Family Architecture)

| Seat | Mandate | Harness & Model | Git Author Identity |
|---|---|---|---|
| **Factory2 Lead** | [`mandates/factory2-lead.md`](mandates/factory2-lead.md) | Antigravity CLI (ACP) · `gemini-4-neon` | `Factory2 Lead` |
| **Factory2 Builder** | [`mandates/factory2-builder.md`](mandates/factory2-builder.md) | OpenCode (`opencode acp`) · `deepseek-v4.1-flash-1214` (effort `high`) | `Factory2 Builder` |
| **Factory2 Verifier** | [`mandates/factory2-verifier.md`](mandates/factory2-verifier.md) | Antigravity CLI (ACP) · `gemini-4-neon` | `Factory2 Verifier` |

For full architecture, setup instructions, measured token/quota spend, defect-catch provenance, and known limitations, see [`FACTORY.md`](FACTORY.md).

## Quick Start (Offline Standalone Containers)

Every stage directory is self-contained (Python 3.12 standard library only, zero runtime dependencies, zero outbound network access) and includes its own `Dockerfile` and `RUN.md`.

```sh
# Run Stage 4 (latest full service + offline browser dashboard)
cd stage-4
docker build -t exposure-stage4 .
docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-stage4-data:/data exposure-stage4
```

Verify readiness and open the offline UI (Stages 2–4):

```sh
curl -sS http://localhost:8080/health
# Browser dashboard: http://localhost:8080/dashboard
```

Stages 1, 2, and 3 build and run with the identical commands inside `stage-1/`, `stage-2/`, and `stage-3/` (see each folder's `RUN.md`).

## Verification Commands

```sh
# Offline repository & gate check (Gate 1, Gate 2, mandate genericity, secret scan)
python -m harness check . --track exposure

# Cumulative isolated container verification across all 4 frozen stages
python -m harness run --track exposure --repo . --all --mode isolated
```

## Repository Layout

```text
.
├── README.md                 # This overview and quick-start guide
├── FACTORY.md                # Reproducible factory architecture, spend report & defect audit
├── LICENSE                   # MIT License
├── PLAN.md                   # Live numbered requirements ledger & stage freeze log (by Factory2 Lead)
├── room.json                 # Unchanged Band full-session room download (7,340 events)
├── mandates/
│   ├── factory2-lead.md      # 100% generic Lead mandate
│   ├── factory2-builder.md   # 100% generic Builder mandate
│   └── factory2-verifier.md  # 100% generic Verifier mandate
├── stage-1/                  # Frozen Stage 1 standalone build (commit 4ca5c2a)
├── stage-2/                  # Frozen Stage 2 standalone build + offline dashboard (commit 85a9955)
├── stage-3/                  # Frozen Stage 3 standalone build + dependencies/as_of (commit 177946e)
└── stage-4/                  # Frozen Stage 4 standalone build + bi-temporal/acceptance/failure (commit c6b4d83)
```
