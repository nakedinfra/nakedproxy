<p align="center">
  <img src="assets/logo.svg" alt="NakedProxy logo" width="128" height="128" />
</p>

# NakedProxy

Zero-OS, SPARK-safe bare-metal **TLS 1.3 + HTTP/1.1 Upgrade + per-connection supervisor** edge layer built on [`nakedcore`](https://github.com/naughtcrash/nakedcore) and `SPARKNaCl`.

## Architecture

```text
[ NakedKV ]  [ NakedWebSocket ]  [ Future NakedApps ]
          \          |          /
             [   NakedProxy   ]    <-- TLS 1.3 (SPARKNaCl: X25519 + Ed25519 +
                                       ChaCha20-Poly1305 + HKDF + SHA-256)
                                       + zero-copy HTTP/1.1 Upgrade
                                       + Erlang-style Chunk_Slab supervisor
             [    nakedcore   ]    <-- L2-L4 (Boot, SMP, W^X, Chunk_Slab, 1M TCP)
```

## Modules (`SPARK_Mode => On`)
- `src/nakedproxy_supervisor.{ads,adb}` — Per-connection Erlang-style supervisor backed by `NakedCore.Memory.Chunk_Slab` (`0 B` idle, up to `262,144` connections per arena, generation-tagged isolated restart, instant chunk auto-reclaim).
- `src/nakedproxy_tls13.{ads,adb}` — Minimal RFC 8446 TLS 1.3 key schedule (`HKDF-Expand-Label` via `SPARKNaCl.HKDF`), per-record nonce XOR, and `ClientHello` parser (TLS 1.3, `0x1303` ChaCha20-Poly1305, SNI, `X25519` key share). Idle state: `~112 B/conn`.
- `src/nakedproxy_http1.{ads,adb}` — Zero-copy HTTP/1.1 request & WebSocket `Upgrade` parser + `101 Switching Protocols` builder.

## Build & Verify

```bash
MACOSX_DEPLOYMENT_TARGET=14.0 gprbuild -p -P nakedproxy.gpr && ./build/bin/test_nakedproxy
```
