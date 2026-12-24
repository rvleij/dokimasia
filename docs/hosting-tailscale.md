# Hosting the Dokimasia Portal with Tailscale Serve

`tailscale` mode is the recommended setup for homelabs and single-household deployments: zero open public ports, automatic HTTPS certificates inside your tailnet, and fail-closed identity mapping via `Tailscale-User-Login`.

Keep your existing host network or trusted proxy override during [upgrades](updating.md#service-environment-migration). Verify the peer address seen by the portal and sign in from a tailnet client. The new host address setting controls Docker port publication only. It does not configure Tailscale identity.

## 1. Configure `instance.toml`

Bind the portal to loopback (`127.0.0.1`) so only the local `tailscale serve` proxy can reach it:

```toml
[instance]
public_url = "https://dokimasia.your-tailnet.ts.net"

[portal]
enabled = true
bind = "127.0.0.1"
port = 8793
auth_mode = "tailscale"

[portal.tailscale]
# Default: strictly loopback. If Dokimasia runs inside Docker while tailscale serve
# runs on the Docker host, list only the Docker bridge gateway IP here.
trusted_proxy_ips = ["127.0.0.1", "::1"]
login_header = "Tailscale-User-Login"

[portal.principals.alice]
login = "alice@example.com"
mailboxes = ["alice", "kid"]

[portal.principals.bob]
login = "bob@example.com"
mailboxes = ["bob"]
```

## 2. Expose via `tailscale serve`

```bash
tailscale serve --bg http://127.0.0.1:8793
```

`tailscale serve` terminates TLS on `https://<node>.<tailnet>.ts.net`, strips any client-supplied `Tailscale-User-*` headers, injects the verified `Tailscale-User-Login` identity, and forwards traffic only over loopback.

If you run `portal` with `network_mode: host` in a Compose override (so `portal` sees `127.0.0.1` peer IPs directly), clear the base segmented `networks:` list with `networks: !reset []`:

```yaml
services:
  portal:
    network_mode: host
    networks: !reset []
    ports: !reset []
    environment:
      DOKIMASIA_CARDS_PGHOST: 127.0.0.1
```

## Security Guarantees

- Requests from any peer IP outside `trusted_proxy_ips` are rejected with HTTP `401`.
- Duplicate or malformed `Tailscale-User-Login` headers are rejected fail-closed.
- `Tailscale-User-Login` is matched case-insensitively against `[portal.principals.<name>].login`; unrecognized tailnet users receive empty mailbox access (HTTP `404` on portal pages and `403` on scoped API routes).
- Session and CSRF cookies automatically use `__Host-*` with `Secure; HttpOnly; SameSite=Strict`.
