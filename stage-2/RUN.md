# Exposure Stage-2 Service

A persistent HTTP implementation of the Exposure Stage-2 API (including the deterministic planning policy, ecosystem-aware versions, and offline dashboard) using only the Python 3.12 standard library (no runtime dependencies or outbound network access).

## Build and run

From this directory (`stage-2/`):

```sh
docker build -t exposure-stage2 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-stage2-data:/data exposure-stage2
```

The service listens on `0.0.0.0:$PORT` and answers `GET /health` with `200 {"status":"ok"}` as soon as it is ready. The `-v` volume is optional; state is always written to `$DATA_DIR/state.db`, so restarting the same container (even after `SIGKILL`) preserves all committed state and idempotency records.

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
- `POST /deployments/{id}/scans`, `POST /deployments/{id}/changes`
- `POST /plans`
- `POST /tokens`
- `GET /deployments/{id}`
- `GET /exposures` (optional `ecosystem` filter)
- `GET /summary`

Permissions, validation, idempotency, precedence, exposure/SLA rules, yank/freeze behavior, shared-slot planning invariants, and Stage-1 export import compatibility follow the Stage-2 specification. State is stored in SQLite (WAL, `synchronous=FULL`) and every successful/refusal response is committed before it is sent.

## Tests and benchmarks

```sh
python -m unittest discover -s tests -v
python bench/run_bench.py
```

`tests/` covers Stage-1 and Stage-2 API validation and precedence, ecosystems, yanks, freezes/shared slots, dashboard contracts, auth/token rotation, exposure and SLA lifecycle, idempotency/refusals/replay, plan invariants, policy quality, export/import checksums and atomicity, 50-way concurrency, and `SIGKILL`-style process restart durability. `bench/run_bench.py` runs six paired 180-day multi-ecosystem synthetic quarters against the Stage-2 reference policy and measures real HTTP `POST /plans` latency at maximum data volume.
