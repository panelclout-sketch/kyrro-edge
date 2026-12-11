# kyrro-edge

Lightweight edge delivery service. Validates an access key and device, then
returns the authorized client payload. All sensitive material (payload key,
key list, admin token) is injected at runtime as environment variables and is
never stored in this repository.

## Endpoints

- `GET /` — health check, returns `ok`.
- `GET /v1/script?key=KEY&hwid=HWID` — returns the authorized payload when the
  key is valid and the device matches; otherwise returns a short message.
- `GET /admin/list?token=...` — list keys and device bindings.
- `POST /admin/resethwid` — body `{ "token": "...", "key": "..." }`.
- `POST /admin/addkey` — body `{ "token": "...", "key": "...", "note": "...", "expires": 0 }`.
- `POST /admin/revoke` — body `{ "token": "...", "key": "..." }`.

## Environment variables

- `KYRRO_PAYLOAD_KEY` — hex key used to decrypt `payload.enc` at runtime.
- `KYRRO_KEYS` — JSON object of `{ "KEY": { "note": "", "expires": 0 } }`.
- `KYRRO_ADMIN_TOKEN` — token for the admin endpoints.
- `KYRRO_REQUIRE_HWID` — `1` to require a device id (default), `0` to allow none.

## Run locally

```
KYRRO_PAYLOAD_KEY=... KYRRO_KEYS='{}' KYRRO_ADMIN_TOKEN=... node server.js
```
