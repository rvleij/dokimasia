# Hosting the Dokimasia Portal on a LAN or VPN (`basic_session`)

`basic_session` provides built-in password authentication backed by `scrypt` password hashing and signed `HttpOnly` session cookies — no external identity provider (Authentik/Authelia) required.

## Choose a host interface

For a new deployment, supply the Docker host's actual LAN or VPN address. For example, on a private encrypted VPN you could run

```bash
python3 -m dokimasia.init_cli --portal-host-ip 192.168.1.50 --public-url http://192.168.1.50:8793
```

For an existing installation set `DOKIMASIA_PORTAL_HOST_IP=192.168.1.50` in `.env`, keep `DOKIMASIA_PORTAL_PORT` at the intended host port and set `[instance].public_url` accordingly. Set IPv6 host addresses in brackets in `.env`. The container listener uses `DOKIMASIA_PORTAL_BIND` and internal port 8793. Review any existing `ports` overrides to avoid duplicate publications. Restrict access to trusted clients and use HTTPS outside an encrypted tunnel. Keep `local_single_user` on loopback.

After editing principal names, [prepare and check the service configuration](updating.md#service-environment-migration), then run `docker compose up -d`. From another device check the configured URL, sign in, open a permitted mailbox, check a signed link and log out.

## 1. Generate `scrypt` Password Hashes

Never place plaintext passwords or hashes inside `instance.toml`. Generate password hashes using Dokimasia's password-hashing helper and place them in your `chmod 600` secrets file:

```bash
python3 -m dokimasia.decision_access --hash-password
```

Add the output to your secrets file (for example `/etc/dokimasia/secrets.env`):

```dotenv
DOKIMASIA_CARD_SECRET=<64-hex-random-secret>
DOKIMASIA_PW_ALICE=scrypt:16384:8:1:...
DOKIMASIA_PW_BOB=scrypt:16384:8:1:...
```

## 2. Configure `instance.toml`

```toml
[instance]
# Use https:// when behind a TLS proxy, or http://<lan-ip>:8793 for LAN/WireGuard.
public_url = "http://192.168.1.50:8793"
secrets_file = "/etc/dokimasia/secrets.env"

[portal]
enabled = true
bind = "0.0.0.0"
port = 8793
auth_mode = "basic_session"

[portal.basic_session]
session_ttl_seconds = 43200     # 12 hours (300..604800)
max_login_attempts = 10         # per IP per lockout window (1..100)
lockout_window_seconds = 300    # 5 minutes (30..3600)

[portal.principals.alice]
login = "alice"
password_hash_env = "DOKIMASIA_PW_ALICE"
mailboxes = ["alice", "kid"]

[portal.principals.bob]
login = "bob"
password_hash_env = "DOKIMASIA_PW_BOB"
mailboxes = ["bob"]
```

## 3. Single-User Localhost Option (`local_single_user`)

For strictly local access on `127.0.0.1` (no reverse proxy, no LAN exposure), you can select `auth_mode = "local_single_user"` with `bind = "127.0.0.1"` and exactly one `[portal.principals.<name>]` entry. The portal refuses non-loopback bindings, requires a loopback `Host` header (`localhost`, `127.0.0.1`, or `[::1]` to defend against DNS rebinding), and rejects requests carrying proxy forwarding headers (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`).

## Security Guarantees

- `GET /login` sets a signed login-CSRF cookie (`SameSite=Strict`); `POST /login` validates Origin, CSRF token, and the `scrypt` password hash in constant time (running equivalent dummy work for unknown logins) while rate-limiting repeated failures per client IP (`429 Too Many Requests`). When placing `basic_session` behind a TLS reverse proxy, clients share that proxy's source-IP rate-limit bucket (since `X-Forwarded-For` is intentionally ignored), and the proxy **must preserve** Dokimasia's `Referrer-Policy: same-origin` header (overwriting it with `no-referrer` causes browsers to send `Origin: null` and fail form POSTs with `403`).
- `POST /logout` requires same-origin verification and clears both session and CSRF cookies (`Max-Age=0`). Rotating a user's `scrypt` hash in `secrets.env` immediately invalidates their active session cookies.
- When `public_url` uses `https://`, cookies automatically use the `__Host-` prefix with `Secure`.
