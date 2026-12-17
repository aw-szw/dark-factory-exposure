# Exposure Stage-1 Service

A persistent HTTP implementation of the Exposure Stage-1 API using only the Python 3.12 standard library (no runtime dependencies or outbound network access).

## Build and run

From this directory (`stage-1/`):

```sh
docker build -t exposure-stage1 . && docker run --rm -p 8080:8080 -e PORT=8080 -v exposure-stage1-data:/data exposure-stage1
```

The service listens on `0.0.0.0:$PORT` and answers `GET /health` with `200 {"status":"ok"}` as soon as it is ready. The `-v` volume is optional; state is always written to `$DATA_DIR/state.db`, so restarting the same container (even after `SIGKILL`) preserves all committed state and idempotency records.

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

- `GET /health`
- `POST /_test/reset`, `GET /_test/export`, `POST /_test/import`
- `POST /releases`, `POST /advisories`, `POST /advisories/{id}/exploited`
- `POST /deployments/{id}/scans`, `POST /deployments/{id}/changes`
- `POST /plans`
- `POST /tokens`
- `GET /deployments/{id}`
- `GET /exposures`
- `GET /summary`

Permissions, validation, idempotency, precedence, exposure/SLA rules, and planning invariants follow the Stage-1 specification. State is stored in SQLite (WAL, `synchronous=FULL`) and every successful/refusal response is committed before it is sent.

## Tests and benchmarks

```sh
python -m unittest discover -s tests -v
python bench/run_bench.py
```

`tests/` covers API validation and precedence, auth/token rotation, exposure and SLA lifecycle, idempotency/refusals/replay, plan invariants, policy quality, export/import checksums and atomicity, 50-way concurrency, and `SIGKILL`-style process restart durability. `bench/run_bench.py` runs six paired 180-day synthetic quarters against the section-14 reference policy and measures real HTTP `POST /plans` latency at maximum data volume.
