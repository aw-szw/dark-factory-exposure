# Exposure Stage-3 Service

A persistent HTTP implementation of the Exposure Stage-3 API, extending Stage 2 with release dependency requirements, dependency-aware planning (Rules 3 and 4), dependency topology (`via`), and historical `as_of` reads. It uses only the Python 3.12 standard library (no runtime dependencies or outbound network access).

## Build and run

From this directory (`stage-3/`):

```sh
docker build -t exposure-stage3 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-stage3-data:/data exposure-stage3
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
- `GET /exposures` (optional `ecosystem`, `limit`, `after`, `as_of` parameters)
- `GET /summary` (optional `as_of` parameter)
- `GET /deployments/{id}` (optional `as_of` parameter)

Permissions, validation, idempotency, precedence, exposure/SLA rules, yank/freeze behavior, shared-slot planning invariants, and Stage-1 export import compatibility follow the Stage-2 specification; Stage-3 dependency requirements, `via`, Rule 3/4 planning, historical `as_of`, and Stage-1/2/3 export import follow the Stage-3 specification. State is stored in SQLite (WAL, `synchronous=FULL`) and every successful/refusal response is committed before it is sent.

## Tests and benchmarks

```sh
python -m unittest discover -s tests -v
python bench/run_bench.py
```

`tests/` covers Stage-1/2/3 API validation and precedence, release `requires`, `via` topology, Rule 3/4 dependency-safe planning, historical `as_of` reads, Stage-1/2/3 export/import checksums and atomicity, ecosystems, yanks, freezes/shared slots, dashboard contracts, auth/token rotation, exposure and SLA lifecycle, idempotency/refusals/replay, 50-way concurrency, and `SIGKILL`-style process restart durability. `bench/paired.py` runs six paired 180-day multi-ecosystem synthetic quarters with dependencies against the Stage-3 reference policy; `bench/run_bench.py` emits the paired comparison plus real HTTP `POST /plans` latency at maximum data volume.
