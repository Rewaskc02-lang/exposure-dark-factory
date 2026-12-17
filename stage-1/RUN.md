# Exposure Stage 1

The service uses only Python's standard library and stores durable state in
`EXPOSURE_DB` (the image default is `/data/exposure.sqlite3`). Runtime
network access is not required.

```sh
docker build -t exposure-stage-1 stage-1
mkdir -p .exposure-data
docker run --rm --name exposure-stage-1 \
  -e PORT=18080 -p 18080:18080 \
  -v "$PWD/.exposure-data:/data" exposure-stage-1
```

In another terminal, readiness is checked with:

```sh
curl -f http://127.0.0.1:18080/health
```

The independent checks run from the repository root with:

```sh
python -m unittest discover -s stage-1/tests -v
python -m compileall -q stage-1
```

The test-only reset and export/import endpoints are intentionally unauthenticated
and exist only for the synthetic black-box test harness.
