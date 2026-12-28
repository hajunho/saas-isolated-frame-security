# Hardened Caddy 2 Reverse-Proxy & Sandbox Frame Template

Production-ready Caddy 2 (`v2.8+`) configuration implementing Layer 1 (Edge/TLS/Trusted Proxy) and Layer 4 (HTTP Security Headers & Cross-Origin Sandbox Isolation).

## What This Template Prevents

1. **Client IP Spoofing (`CWE-290` / `CWE-348`)**:
   - Configures `trusted_proxies static ...` with `trusted_proxies_strict` and a single `client_ip_headers` entry, so forged `X-Forwarded-For` or `CF-Connecting-IP` headers from untrusted origins are ignored.
   - **Before use**: list only the proxy directly in front of Caddy and the one header it overwrites (defaults: Cloudflare, `CF-Connecting-IP`). Any other header reaches Caddy exactly as the client wrote it.
   - Always overwrites `X-Real-IP`, `X-Forwarded-For` and `CF-Connecting-IP` with `{client_ip}` upstream.
2. **Web Cache Poisoning & Routing ACL Bypass (`CWE-444` / `CWE-644`)**:
   - Explicitly strips `X-Original-URL`, `X-Rewrite-URL`, `X-Override-URL`, `X-Forwarded-Prefix`, `X-HTTP-Method-Override`, `X-Method-Override`, `X-HTTP-Method`, and RFC 7239 `Forwarded` before forwarding to upstream containers.
   - Pair with application-level enforcement (`reference/backend-python-fastapi/security_gateway.py` or `reference/backend-node/securityGateway.js`) for defense-in-depth.
3. **Slowloris & Header Bomb DoS**:
   - Bounds `read_header` (10s), `read_body` (15s), `idle` (60s), and `max_header_size` (16KB).
4. **Clickjacking & Admin Surface Exposure**:
   - Elevates `/admin*` and `/api/admin*` to `X-Frame-Options: DENY`, `frame-ancestors 'none'`, `Cross-Origin-Resource-Policy: same-origin`, `Cache-Control: no-store`, and `X-Robots-Tag: noindex, nofollow, noarchive`.
   - Provides a separate eTLD+1 `sandbox.example-secure.net` block locked to `frame-ancestors https://app.example.com` with zero `'unsafe-inline'` scripts.

> **HSTS without `preload`**: the maintainers of the browsers' built-in HTTPS-only list [ask projects not to set it by default](https://hstspreload.org/#opt-in). It lets anyone submit your domain, every subdomain must then work over HTTPS, and [leaving the list takes months](https://hstspreload.org/#removal). Already on it and want to stay? Add `; preload` back.

## Quick Verification

```bash
# 1) Validate Caddyfile syntax before reload
caddy validate --config templates/caddy/Caddyfile.hardened --adapter caddyfile

# 2) Verify override-header stripping & security headers against your staging edge
curl -sI https://app.example.com/ | grep -iE 'strict-transport|content-security-policy|reporting-endpoints|x-frame-options|server:'
curl -sI https://app.example.com/admin | grep -iE 'x-frame-options|frame-ancestors|cache-control|x-robots-tag'
```
