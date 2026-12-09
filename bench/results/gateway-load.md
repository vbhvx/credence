# Gateway load test

Run 2026-12-09T08:32:35.339Z. Apple M5, 10 cores, 16 GiB, Darwin 27.0.0, Node v26.12.1, Postgres 16.15 (Homebrew).

All processes on one machine: load client (this process), one Node process running Credence + echo + Portico, Postgres 16 on a unix socket. Portico pool 40 connections. Keep-alive HTTP/1.1, no TLS.

| Scenario | Conns | Requests | Req/s | p50 ms | p95 ms | p99 ms | Status codes |
|---|---|---|---|---|---|---|---|
| upstream-direct | 64 | 634351 | 63432 | 0.82 | 2 | 2.77 | 200: 634351 |
| gateway-key-c1 | 1 | 25551 | 2555 | 0.34 | 0.63 | 1.35 | 200: 25551 |
| gateway-key-c16 | 16 | 64631 | 6462 | 2.06 | 4.71 | 7.33 | 200: 64631 |
| gateway-key-c64 | 64 | 52456 | 5239 | 10.66 | 23.08 | 32.85 | 200: 52456 |
| gateway-16keys-c64 | 64 | 57069 | 5704 | 10.15 | 20.27 | 29.28 | 200: 57069 |
| gateway-jwt-c64 | 64 | 56766 | 5672 | 10.72 | 16.29 | 21.54 | 200: 56766 |
| rate-correctness | 64 | 143994 | 14396 | 4.02 | 7.54 | 15.56 | 200: 2096, 429: 141898 |
| quota-exact | 64 | 36694 | 9163 | 7.11 | 10.15 | 12.78 | 200: 3000, 429: 33694 |

Rate limit under load (burst 100, 200/s, 64 connections): admitted 2096, bound 2100 (burst + rate x 10s), holds: true.

Quota under load (daily quota 3000, 64 connections): admitted 3000, holds: true.
