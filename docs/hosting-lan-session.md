# Hosting the Dokimasia Portal on a LAN or VPN (`basic_session`)

`basic_session` provides built-in password authentication using Python's stdlib `hashlib.scrypt` and HMAC-SHA256 signed `HttpOnly` session cookies—no external identity provider (Authentik/Authelia) required.

## 1. Generate `scrypt` Password Hashes

Never place plaintext passwords or password hashes inside `instance.toml`. Generate hashes with Dokimasia's built-in helper and store them in your `chmod 600` secrets file:

```bash
python3 -m dokimasia.decision_access --hash-password
```

Add the output to your secrets file (for example `/etc/dokimasia/secrets.env`):

```dotenv
DOKIMASIA_CARD_SECRET=<64-hex-random-secret>
DOKIMASIA_PW_ALICE=scrypt$16384$8$1$...
DOKIMASIA_PW_BOB=scrypt$16384$8$1$...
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

For strictly local, single-user access on `127.0.0.1` (no reverse proxy, no LAN exposure), you can opt in to `auth_mode = "local_single_user"` with `bind = "127.0.0.1"` and exactly one `[portal.principals.<name>]` entry. Dokimasia refuses non-loopback binds, requires a loopback `Host` header (`localhost`, `127.0.0.1`, or `[::1]` to block DNS rebinding), and rejects any request carrying proxy forwarding headers (`X-Forwarded-For`, `Forwarded`, `X-Real-IP`).

## Security Guarantees

- `GET /login` issues a signed login-CSRF cookie (`SameSite=Strict`); `POST /login` verifies Origin + CSRF + `scrypt` hash in constant time (with dummy `scrypt` work for unknown usernames) and rate-limits repeated failures by socket peer IP (`429 Too Many Requests`). Note: if `basic_session` is placed behind a single TLS reverse proxy, all clients share that proxy's peer-IP rate-limit bucket because `X-Forwarded-For` is intentionally not trusted.
- `POST /logout` requires same-origin verification and clears the session and CSRF cookies (`Max-Age=0`). Rotating a user's `scrypt` hash in `secrets.env` immediately invalidates their existing session cookies.
- When `public_url` uses `https://`, cookies automatically upgrade to `__Host-*` with `Secure`.
