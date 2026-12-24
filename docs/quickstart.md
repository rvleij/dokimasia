# Quickstart

Install Docker Engine and **Docker Compose >= 2.24.0**. Check with `docker compose version`.
The supplied stack uses optional service environment files. Use Python 3.12 or newer
for the host wizard. Have an IMAP app password and an OpenAI-compatible provider key ready.

```bash
git clone https://github.com/rvleij/dokimasia.git
cd dokimasia
python3 -m dokimasia.init_cli
# Save the generated portal login and fill in the IMAP and model credentials in .env.
docker compose up -d
docker compose ps -a
curl --retry 30 --retry-connrefused --retry-all-errors --retry-delay 2 --max-time 5 -fsS http://127.0.0.1:8793/healthz
```

Open the portal on the address above without `/healthz`. Check [scheduled work](getting-started.md#verify-scheduled-work)
before relying on monitoring. The [installation guide](getting-started.md) covers manual setup,
Gmail, external access and troubleshooting. For an existing installation use the [upgrade guide](updating.md).
