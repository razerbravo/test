# RazerBravo Auth

TypeScript reference implementation of a FiveM script licensing service with an administrator dashboard, signed licenses, short-lived sessions, encrypted server payloads, signed client packages, risk events, revocation, rebinding, and key rotation support.

## Stack

- Bun and TypeScript for local development and self-hosted deployment.
- Cloudflare Workers for edge deployment.
- Web Crypto for ECDSA P-256 signatures, HKDF key derivation, and AES-GCM payload encryption.
- SQLite through `bun:sqlite` locally and D1 through the Workers adapter.
- ZIP resource upload through `fflate`.
- A FiveM loader resource in `fivem-resource/` with a JavaScript server stub and Lua client loader.

## Security model

The auth service and KMS are trusted. FiveM servers, server owners, and players are untrusted. A valid license proves license validity, not server integrity. A valid server owner can potentially capture session material or dump loaded code. Client packages contain no server session keys and must be treated as public.

See [docs/SECURITY.md](docs/SECURITY.md) for the complete threat model and limitations.

## Local development

```bash
bun install
bun run keys:generate
export ADMIN_PASSWORD='replace-with-a-strong-password'
export LICENSE_PRIVATE_KEY_JWK="$(cat keys/private.json)"
export LICENSE_PUBLIC_KEYS_JSON="$(cat keys/public.json)"
bun run dev
```

The dashboard is available at `http://localhost:8787`. The key-generation command writes `keys/private.json` and `keys/public.json` with restrictive permissions. The `keys/` directory is gitignored. Do not print or commit private keys.

## FiveM resource usage

1. Start the auth service locally.
2. In the dashboard, upload a ZIP containing your FiveM resource. The archive must contain exactly one `fxmanifest.lua`, one `server_script`, and one `client_script`. A root manifest or a single containing folder is supported.
3. Issue a license for the uploaded product and copy the license token.
4. Copy `fivem-resource/` into your FiveM server resources.
5. Edit `fivem-resource/fxmanifest.lua` and replace `auth_url`, `license_token`, `public_keys_json`, `instance_id`, and `ip_hint` with your values. For a local server, `auth_url` can be `http://127.0.0.1:8787`.
6. Start the FiveM server with the loader resource enabled.

The reference stub expects the uploaded `server_script` to be JavaScript and the uploaded `client_script` to be Lua. The server stub uses Node-compatible crypto and HTTP APIs. Automated tests cover ZIP parsing, API delivery, stub signature verification, decryption, and payload execution, but a live FiveM server smoke test is still required.

## Rendering a manifest

```bash
bun run manifest:render \
  --auth-url https://auth.razerbravo.test \
  --license-token-file /path/to/license-token.json \
  --public-keys-file keys/public.json \
  --instance-id server-01 \
  --ip-hint 192.0.2.10 \
  --output fxmanifest.lua
```

The renderer verifies the license signature before writing the manifest. The token-containing manifest is written with owner-only permissions and should not be committed.

## Tests

```bash
bun run check
```

This runs TypeScript checking and the complete test suite. Tests generate ephemeral keys in memory and use test-only credentials.

## Cloudflare Workers

1. Create a D1 database and replace `database_id` in `wrangler.toml`.
2. Apply `migrations/0001_init.sql` locally and remotely.
3. Configure secrets:

```bash
wrangler secret put ADMIN_PASSWORD
wrangler secret put LICENSE_PRIVATE_KEY_JWK < keys/private.json
wrangler secret put LICENSE_PUBLIC_KEYS_JSON < keys/public.json
```

`LICENSE_PUBLIC_KEYS_JSON` is optional for a single key. For rotation, provide a JSON array of `{ "kid": "...", "jwk": { ... } }` entries containing current and previous public keys. Sign new tokens with the current private key and retain old public keys until old tokens expire.

4. Deploy:

```bash
bunx wrangler deploy --dry-run
bun run deploy
```

## API overview

- `GET /api/health`
- `POST /api/admin/login`
- `POST /api/admin/logout`
- `GET /api/admin/me`
- `POST /api/admin/products`
- `POST /api/admin/products/upload?name=...&chunkSize=...`
- `GET /api/admin/products`
- `POST /api/admin/licenses`
- `GET /api/admin/licenses`
- `POST /api/admin/licenses/:id/revoke`
- `POST /api/admin/licenses/:id/rebind`
- `GET /api/admin/risks`
- `POST /api/v1/sessions`
- `POST /api/v1/sessions/validate`
- `GET /api/v1/products/:id/client`

Administrator routes require the `admin_session` HttpOnly cookie created at login. Server session routes accept a signed license token and return a signed session ticket, session secret, and encrypted payload package. Client package routes return a signed client manifest without server session material.

## Production checklist

This is a reference implementation, not an audited production service. Before production use, complete a security review, add deployment-specific rate limiting and abuse controls, configure persistent backups and retention, review transactional behavior under concurrency, and run a live FiveM server smoke test. See [docs/SECURITY.md](docs/SECURITY.md).
