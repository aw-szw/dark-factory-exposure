# Exposure Stage-4 Service

A persistent HTTP implementation of the Exposure Stage-4 API. It extends Stage 3 with advisory amendments and withdrawals, exploited-since flags, late scans, known-time reads, accepted risk, Stage-1/2/3/4 export/import, and an acceptance-aware planning policy. It uses only the Python 3.12 standard library (no runtime dependencies or outbound network access).

## Build and run

From this directory (`stage-4/`):

```sh
docker build -t exposure-stage4 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-stage4-data:/data exposure-stage4
```

The service listens on `0.0.0.0:$PORT` and answers `GET /health` with `200 {"status":"ok"}` as soon as it is ready. The `-v` volume is optional; state is always written to `$DATA_DIR/state.db`, so restarting the same container (even after `SIGKILL`) preserves all committed state, advisory history, acceptances, bounds, and idempotency records.

Verify readiness from another terminal:

```sh
curl -sS http://localhost:8080/health
```

## Dashboard

The service starts empty (or with previously persisted state). To initialize demo state with an ops token `demo-ops`:

```sh
curl -sS -X POST http://localhost:8080/_test/reset -H 'Content-Type: application/json' -d '{"teams":[{"team_id":"team-a","token":"team-a-token"}],"deployments":[{"deployment_id":"dep-a","team_id":"team-a","criticality":3,"windows":[0,1,2,3,4,5,6]}],"feed_token":"demo-feed","scanner_token":"demo-scanner","ops_token":"demo-ops"}'
```

Open `http://localhost:8080/dashboard` in a browser, enter `demo-ops` in the **Operations token** field, and select **Open**. The page is fully self-contained: its CSS, JavaScript, and SVG favicon are inline, with zero outbound/network requests.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | TCP port to listen on |
| `DATA_DIR` | `/data` | Directory holding the persistent SQLite database (`state.db`) |

## Run locally without Docker

```sh
PORT=8080 DATA_DIR=./data python -m app.main
```

On Windows PowerShell:

```powershell
$env:PORT="8080"; $env:DATA_DIR="./data"; python -m app.main
```

## Endpoints

- `GET /health`, `GET /dashboard`
- `POST /_test/reset`, `GET /_test/export`, `POST /_test/import`
- `POST /releases`, `POST /advisories`, `POST /advisories/{id}/exploited`, `POST /yanks`, `POST /freezes`
- `POST /advisories/{id}/amendments`, `POST /advisories/{id}/withdrawal`
- `POST /deployments/{id}/scans`, `POST /deployments/{id}/changes`
- `POST /acceptances`
- `POST /plans`
- `POST /tokens`
- `GET /deployments/{id}` (optional `as_of` parameter)
- `GET /exposures` (optional `ecosystem`, `deployment_id`, `limit`, `after`, `as_of`, `known` parameters)
- `GET /summary` (optional `as_of`, `known` parameters; `known` requires `as_of` on both reads)

Permissions, validation, idempotency, precedence, exposure/SLA rules, yank/freeze behavior, dependency requirements, `via`, Rule 3/4 planning, historical `as_of`, and Stage-1/2/3 export import compatibility follow the earlier specifications. Stage-4 amendment/withdrawal history, exploited `since`, late scans within 14 days, `known` reads, accepted risk (`accepted_until`, zero weight, non-overdue), Stage-1/2/3/4 import bounds, and acceptance-aware multi-day planning follow the Stage-4 specification. State is stored in SQLite (WAL, `synchronous=FULL`) and every successful/refusal response is committed before it is sent.

## Tests and benchmarks

```sh
python -m unittest discover -s tests -v
python bench/paired.py
python bench/run_bench.py
```

`tests/` covers Stage-1 through Stage-4 API validation and precedence, advisory amendments/withdrawals, exploited `since`, late scans and retroactive history, `known` reads, acceptances, Stage-1/2/3/4 export/import checksums and atomicity, dependency requirements, `via` topology, Rule 3/4 planning, historical `as_of`, ecosystems, yanks, freezes/shared slots, dashboard contracts, auth/token rotation, exposure and SLA lifecycle, idempotency/refusals/replay, 50-way concurrency, and `SIGKILL`-style process restart durability. `bench/paired.py` runs six paired 180-day multi-ecosystem synthetic Stage-4 quarters with amendments, withdrawals, late events, and acceptances comparing the Stage-4 policy against the Stage-4 starting policy (the Stage-3 policy omitting plan-day accepted exposures); `bench/run_bench.py` runs the paired comparison plus real HTTP `POST /plans` and Stage-4 operation latency at maximum data volume and writes `bench/report.json`.
