# Hosting the Dokimasia Portal Behind a Reverse Proxy (`forward_auth`)

`forward_auth` integrates Dokimasia with reverse proxies that enforce authentication at the edge — such as Traefik + Authentik, Authelia, Caddy, or Cloudflare Access.

For a new wizard installation, set `DOKIMASIA_PORTAL_SUBJECT_ADMIN` to your provider identity before preflight. Replace the example issuer and trusted proxy address. On upgrade keep the existing proxy route, trusted peer addresses, header mapping and public URL. Use loopback for a same-host proxy or an interface reachable only by the remote proxy. Preserve any Compose network overrides. [Prepare service names](updating.md#service-environment-migration) after changing principal variables. Verify login, mailbox permissions, Origin and logout through the proxy.

## 1. Configure `instance.toml`

Pin your proxy's exact IP/CIDR (`trusted_proxy_ips`) and/or a dedicated mTLS client certificate (`proxy_cert_sha256`), along with the identity header injected by your proxy (`uid_header`):

```toml
[instance]
public_url = "https://dokimasia.example.com"
secrets_file = "/etc/dokimasia/secrets.env"

[portal]
enabled = true
bind = "0.0.0.0"
port = 8793
auth_mode = "forward_auth"

[portal.forward_auth]
issuer = "https://id.example.com"
provider = "dokimasia-forward-auth"
uid_header = "X-Authentik-Uid"          # e.g. Remote-User for Authelia / Caddy
trusted_proxy_ips = ["192.0.2.10"]      # exact reverse proxy IP or CIDR
# proxy_cert_sha256 = "<64-hex-leaf-cert-sha256>"  # optional mTLS pin (requires TLS listener requiring client certs)

[portal.principals.alice]
subject_env = "DOKIMASIA_SUBJECT_ALICE"
mailboxes = ["alice", "kid"]

[portal.principals.bob]
subject_env = "DOKIMASIA_SUBJECT_BOB"
mailboxes = ["bob"]
```

Store opaque subject identifiers inside your secrets file (never inline inside `instance.toml`):

```dotenv
DOKIMASIA_SUBJECT_ALICE=<opaque-idp-uid-for-alice>
DOKIMASIA_SUBJECT_BOB=<opaque-idp-uid-for-bob>
```

## 2. Reverse Proxy Requirements

1. **Strip untrusted client headers:** Your proxy must strip any incoming `uid_header` sent by clients and set it strictly from the verified login session.
2. **Preserve `Origin`, `Referrer-Policy`, and cookies:** Forward `Origin` and `Cookie` headers unchanged; Dokimasia verifies exact `Origin` matching against `instance.public_url` alongside signed double-submit CSRF tokens (`__Host-dokimasia-csrf`) on login, logout, brand approval, and IBAN management routes. Do not overwrite Dokimasia's `Referrer-Policy: same-origin` header with `no-referrer` (keep `same-origin` or `strict-origin-when-cross-origin`): `Referrer-Policy: no-referrer` causes modern browsers to send `Origin: null` on HTML form `POST` submissions and breaks protected state-changing endpoints.
3. **Avoid logging bearer action tokens** in reverse-proxy access logs if legacy `/c/` links remain active.
4. **mTLS client-certificate pinning:** When `proxy_cert_sha256` is configured, the portal listener must terminate TLS with mandatory client-certificate verification; plain HTTP requests fail closed with `401`.
5. **Remote reverse proxy networking (`portal_ingress`):** In `compose.yaml`, `portal` connects to PostgreSQL over an internal-only `db_portal_net` (isolated from `dokimasia` and `ops`) and publishes its port over a dedicated `portal_ingress` bridge so a remote Traefik/Caddy/Nginx host can reach `${DOKIMASIA_PORTAL_HOST_IP}:${DOKIMASIA_PORTAL_PORT:-8793}` cleanly. If you instead run `portal` with `network_mode: host` in a Compose override, include `networks: !reset []` on `portal` in that override.

## Security Guarantees

- Requests arriving from any IP outside `trusted_proxy_ips` (or lacking the pinned mTLS client certificate when `proxy_cert_sha256` is set) receive HTTP `401`.
- When both `trusted_proxy_ips` and `proxy_cert_sha256` are configured, **both** checks must pass.
- Missing or unmapped subjects receive zero mailbox access (fail closed).
