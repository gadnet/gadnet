# dev/ — developer-only artefacts

Everything under this directory is intentionally outside the paths the image
build copies (`image/build-lib/gadnet-install.sh` only walks
`api/`, `scripts/`, `config/`, `locale/`, `docs/runbooks/`). Nothing here ever
reaches `/opt/gadnet` on a Raspberry Pi.

## What lives here

- `.env.local.example` — template for the dev WSL/Windows launcher. Copy to
  `.env.local` (gitignored) or let `dev/scripts/run-dev-wsl.sh`
  generate it on first run.
- `.env.local` — auto-generated; DO NOT commit; contains public test fixtures
  from `tests/test_secrets.py`. Production entropy validator rejects these,
  and `_detect_dev_fixture()` flags them with `DEV FIXTURE LEAKED INTO PRODUCTION`.

## Admin dashboard preview

Run this from the repository root with a Python environment that has Jinja2 installed.

```sh
python dev/dashboard-preview/preview_server.py
```

Open [http://127.0.0.1:8767/admin](http://127.0.0.1:8767/admin). The preview
uses the app's dashboard template and frontend assets with sample data from
`api/static/mock/`. The default layout shows internet status, protection
checks and shortcuts for common tasks. Add `?view=original` for the layout
rendered from the production template. Use the layout switcher to compare
`?view=home`, `?view=security` and `?view=devices`. Each uses the same
dashboard controls and sample data. Open `?view=alternative` for the light
dashboard with its own top navigation and task tabs. The Wi-Fi shortcut shows sample
network settings. The preview serves only the dashboard and local demo. Router
changes, live data and voice processing require the actual router.
Pass `--lang en` for English, `--voice` to show the assistant controls, or
`--port` to select a different loopback port.

## Why this directory exists

A previous incident shipped `api/.env` (test fixtures + WSL user paths) into
`/opt/gadnet/api/.env` on the device, and the production entropy validator
killed the service at start with six `CRITICAL SECURITY FAILURE` errors. The
fix moved the dev-only file to `dev/.env.local` so the image build cannot
physically pick it up.

The pydantic `env_file=` resolution is now deterministic (`api/core/config.py:_resolve_env_file`):

1. `GADNET_DEV_ENV_FILE` env var if set (dev path)
2. `/opt/gadnet/.env` if it exists (device path — symlink to `/etc/gadnet/config.env`)
3. `.env` relative to cwd (legacy fallback for unit tests)

`dev/scripts/run-dev-wsl.sh` exports `GADNET_DEV_ENV_FILE=$REPO/dev/.env.local`
before launching uvicorn.
