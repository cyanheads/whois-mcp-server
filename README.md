<div align="center">
  <h1>@cyanheads/whois-mcp-server</h1>
  <p><b>Look up domain registration, check registry record status, fetch DNS records, and resolve IPs and ASNs over RDAP and DNS-over-HTTPS via MCP. STDIO or Streamable HTTP.</b>
  <div>6 Tools</div>
  </p>
</div>

<div align="center">

[![Version](https://img.shields.io/badge/Version-0.3.0-blue.svg?style=flat-square)](./CHANGELOG.md) [![License](https://img.shields.io/badge/License-Apache%202.0-orange.svg?style=flat-square)](./LICENSE) [![Docker](https://img.shields.io/badge/Docker-ghcr.io-2496ED?style=flat-square&logo=docker&logoColor=white)](https://github.com/users/cyanheads/packages/container/package/whois-mcp-server) [![MCP SDK](https://img.shields.io/badge/MCP%20SDK-^2.5.0-green.svg?style=flat-square)](https://modelcontextprotocol.io/) [![npm](https://img.shields.io/npm/v/@cyanheads/whois-mcp-server?style=flat-square&logo=npm&logoColor=white)](https://www.npmjs.com/package/@cyanheads/whois-mcp-server) [![TypeScript](https://img.shields.io/badge/TypeScript-^7.1.2-3178C6.svg?style=flat-square)](https://www.typescriptlang.org/) [![Bun](https://img.shields.io/badge/Bun-v1.4.4-blueviolet.svg?style=flat-square)](https://bun.sh/)

</div>

<div align="center">

[![Install in Claude Desktop](https://img.shields.io/badge/Install_in-Claude_Desktop-D97757?style=for-the-badge&logo=anthropic&logoColor=white)](https://github.com/cyanheads/whois-mcp-server/releases/latest/download/whois-mcp-server.mcpb) [![Install in Codex](https://img.shields.io/badge/Install_in-Codex-000000?style=for-the-badge&logo=data%3Aimage%2Fsvg%2Bxml%3Bbase64%2CPHN2ZyByb2xlPSJpbWciIHZpZXdCb3g9IjAgMCAyNCAyNCIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj48dGl0bGU%2BT3BlbkFJPC90aXRsZT48cGF0aCBmaWxsPSJ3aGl0ZSIgZD0iTTIyLjI4MTkgOS44MjExYTUuOTg0NyA1Ljk4NDcgMCAwIDAtLjUxNTctNC45MTA4IDYuMDQ2MiA2LjA0NjIgMCAwIDAtNi41MDk4LTIuOUE2LjA2NTEgNi4wNjUxIDAgMCAwIDQuOTgwNyA0LjE4MThhNS45ODQ3IDUuOTg0NyAwIDAgMC0zLjk5NzcgMi45IDYuMDQ2MiA2LjA0NjIgMCAwIDAgLjc0MjcgNy4wOTY2IDUuOTggNS45OCAwIDAgMCAuNTExIDQuOTEwNyA2LjA1MSA2LjA1MSAwIDAgMCA2LjUxNDYgMi45MDAxQTUuOTg0NyA1Ljk4NDcgMCAwIDAgMTMuMjU5OSAyNGE2LjA1NTcgNi4wNTU3IDAgMCAwIDUuNzcxOC00LjIwNTggNS45ODk0IDUuOTg5NCAwIDAgMCAzLjk5NzctMi45MDAxIDYuMDU1NyA2LjA1NTcgMCAwIDAtLjc0NzUtNy4wNzI5em0tOS4wMjIgMTIuNjA4MWE0LjQ3NTUgNC40NzU1IDAgMCAxLTIuODc2NC0xLjA0MDhsLjE0MTktLjA4MDQgNC43NzgzLTIuNzU4MmEuNzk0OC43OTQ4IDAgMCAwIC4zOTI3LS42ODEzdi02LjczNjlsMi4wMiAxLjE2ODZhLjA3MS4wNzEgMCAwIDEgLjAzOC4wNTJ2NS41ODI2YTQuNTA0IDQuNTA0IDAgMCAxLTQuNDk0NSA0LjQ5NDR6bS05LjY2MDctNC4xMjU0YTQuNDcwOCA0LjQ3MDggMCAwIDEtLjUzNDYtMy4wMTM3bC4xNDIuMDg1MiA0Ljc4MyAyLjc1ODJhLjc3MTIuNzcxMiAwIDAgMCAuNzgwNiAwbDUuODQyOC0zLjM2ODV2Mi4zMzI0YS4wODA0LjA4MDQgMCAwIDEtLjAzMzIuMDYxNUw5Ljc0IDE5Ljk1MDJhNC40OTkyIDQuNDk5MiAwIDAgMS02LjE0MDgtMS42NDY0ek0yLjM0MDggNy44OTU2YTQuNDg1IDQuNDg1IDAgMCAxIDIuMzY1NS0xLjk3MjhWMTEuNmEuNzY2NC43NjY0IDAgMCAwIC4zODc5LjY3NjVsNS44MTQ0IDMuMzU0My0yLjAyMDEgMS4xNjg1YS4wNzU3LjA3NTcgMCAwIDEtLjA3MSAwbC00LjgzMDMtMi43ODY1QTQuNTA0IDQuNTA0IDAgMCAxIDIuMzQwOCA3Ljg3MnptMTYuNTk2MyAzLjg1NThMMTMuMTAzOCA4LjM2NCAxNS4xMTkyIDcuMmEuMDc1Ny4wNzU3IDAgMCAxIC4wNzEgMGw0LjgzMDMgMi43OTEzYTQuNDk0NCA0LjQ5NDQgMCAwIDEtLjY3NjUgOC4xMDQydi01LjY3NzJhLjc5Ljc5IDAgMCAwLS40MDctLjY2N3ptMi4wMTA3LTMuMDIzMWwtLjE0Mi0uMDg1Mi00Ljc3MzUtMi43ODE4YS43NzU5Ljc3NTkgMCAwIDAtLjc4NTQgMEw5LjQwOSA5LjIyOTdWNi44OTc0YS4wNjYyLjA2NjIgMCAwIDEgLjAyODQtLjA2MTVsNC44MzAzLTIuNzg2NmE0LjQ5OTIgNC40OTkyIDAgMCAxIDYuNjgwMiA0LjY2ek04LjMwNjUgMTIuODYzbC0yLjAyLTEuMTYzOGEuMDgwNC4wODA0IDAgMCAxLS4wMzgtLjA1NjdWNi4wNzQyYTQuNDk5MiA0LjQ5OTIgMCAwIDEgNy4zNzU3LTMuNDUzN2wtLjE0Mi4wODA1TDguNzA0IDUuNDU5YS43OTQ4Ljc5NDggMCAwIDAtLjM5MjcuNjgxM3ptMS4wOTc2LTIuMzY1NGwyLjYwMi0xLjQ5OTggMi42MDY5IDEuNDk5OHYyLjk5OTRsLTIuNTk3NCAxLjQ5OTctMi42MDY3LTEuNDk5N1oiLz48L3N2Zz4%3D)](https://developers.openai.com/codex/mcp) [![Install in GitHub Copilot](https://img.shields.io/badge/Install_in-GitHub_Copilot-000000?style=for-the-badge&logo=githubcopilot&logoColor=white)](https://vscode.dev/redirect?url=vscode:mcp/install?%7B%22name%22%3A%22whois-mcp-server%22%2C%22command%22%3A%22npx%22%2C%22args%22%3A%5B%22-y%22%2C%22%40cyanheads%2Fwhois-mcp-server%22%5D%7D)

[![Framework](https://img.shields.io/badge/Built%20on-@cyanheads/mcp--ts--core-67E8F9?style=flat-square)](https://www.npmjs.com/package/@cyanheads/mcp-ts-core)

</div>

---

## Overview

Domain and network intelligence via RDAP and DNS-over-HTTPS. Look up domain registrations, check registry record status, fetch DNS records, and resolve IPs and ASNs to their registries. No API key required.

### Tools

| Tool | Description |
|:-----|:------------|
| `whois_lookup_domain` | Full domain registration record — registrar, created/expiry dates, nameservers, EPP status, DNSSEC, registrant org |
| `whois_check_availability` | Check registry record presence; missing records do not establish registration eligibility |
| `whois_get_dns` | DNS owner records, including service discovery, DNSSEC, DANE, and HTTPS service parameters |
| `whois_lookup_ip` | IP or CIDR netblock, org, country, abuse contact, registration dates, and reverse DNS via RIR RDAP |
| `whois_lookup_asn` | Resolve an ASN to its organization, abuse contact, registration dates, country, and RIR source |
| `whois_get_dossier` | One-call domain triage — registration + DNS in parallel, normalized into a single record with factual signals |

The [whois-guide](./skills/whois-guide/SKILL.md) covers hostname investigations and tracing DNS addresses to registry allocations and observed origin ASNs. It ships with the plugin and is available to MCP clients as `skill://whois-guide/SKILL.md`.

---

## Capability reference

### `whois_lookup_domain` <sub>tool</sub>

- Takes a Unicode or ASCII fully qualified domain name. Returns the ASCII `domain` and, for an IDN, `unicode_domain` as decoded display text.
- Returns registrar, dates, nameservers, EPP status, DNSSEC, and `registrant_redacted`; DNSSEC and privacy stay `null` when the registry gives no evidence. Fails with `rdap_no_coverage`, `domain_not_found`, or `rdap_invalid_domain_response` (the response doesn't match the queried domain).
- An exact registry miss can name a registrable parent to query next. Missing RDAP coverage points to DNS evidence, which cannot establish registration status.
- The registry may publish `registrar_abuse_email` and `registrar_abuse_phone` for the sponsoring registrar. These require no referral.
- `include_registrar: true` follows one registrar RDAP referral. `registrar_detail` reports `found`, `no_referral` or `failed`. A matching record can supply registrant organization, redaction evidence, `registrant_country` and `registrant_region`. This opt-in request uses `RDAP_TIMEOUT_MS`. Failure leaves registry data intact.

---

### `whois_check_availability` <sub>tool</sub>

- Takes a Unicode or ASCII fully qualified domain name and returns its ASCII form with optional decoded `unicode_domain`.
- Returns `registration_status: registered | not_found | unknown`. `available` is `false` for a found registration and `null` otherwise, never `true`: a 404 means no record, not that the name can be registered.
- Known ICANN subdomains return `non_registrable_domain` with their registrable parent.

---

### `whois_get_dns` <sub>tool</sub>

- Takes a Unicode or ASCII DNS name, including underscore owners and one terminal root dot. The ASCII lookup name is limited to 253 characters with 1–63-character labels; IDNs also return decoded `unicode_domain`.
- Optional `types`: A, AAAA, MX, TXT, NS, CNAME, SOA, CAA, PTR, SRV, DS, DNSKEY, TLSA, HTTPS; defaults to A, AAAA, MX, TXT, NS. Record data retains the resolver's literal presentation.
- Matching CNAME hops across query types appear once with the lowest observed TTL. Duplicates within a single reply remain. An NXDOMAIN can follow a valid alias chain.
- `query_sources` identifies the answering resolver per type, including empty answers and NXDOMAIN. `dnssec_validated` mirrors its AD bit. `true` means the resolver authenticated the answer, `false` makes no such assertion and `null` means the bit was unavailable. Aggregate `source` is `cloudflare` if any query used its answer, otherwise `nextdns`.
- CAA goes directly to NextDNS. Other types try Cloudflare first. A DNSSEC failure (untruncated SERVFAIL with EDE 6–12) skips retries on that resolver. Look for `extended_errors` on a recovered query or in `dns_response_failed` details. A failed type fails the lookup. Query types separately to diagnose multiple failures, and compare DS and DNSKEY with the registry’s `dnssec_signed`.

---

### `whois_lookup_ip` <sub>tool</sub>

- Takes IPv4 or IPv6 with an optional prefix (0–32 or 0–128) and echoes `ip`. The supplied address selects the registration, PTR and routing lookup.
- For CIDRs, `covers_query` compares the entire prefix with the returned registration. When false, `uncovered_ranges` lists each gap with inclusive endpoints. A null value means the bounds could not be compared. Bare addresses omit these fields.
- Returns org, country, abuse contact and provider `cidrs` (`cidr` only for a single component). Reverse DNS returns `ptr_status` of `found`, `not_found` or `failed`. `ptr_source_error` explains failure and `ptr_extended_errors` preserves resolver diagnostics on recovery. RDAP data remains available.
- Optional `registration_date` and `last_changed` preserve the queried object's RDAP timestamps. RIPE maintainer handles are excluded from `org_name`; missing organization evidence stays omitted.
- `include_routing: true` adds `routing` (`found | not_found | failed`) with the RIS-observed prefix and `origin_asns`, from [RIPEstat Network Info](https://stat.ripe.net/docs/data-api/api-endpoints/network-info). Off by default; a routing failure keeps the RDAP and PTR results.
- Fails with `invalid_ip`, `ip_not_found`, `ip_no_rdap_route` (no RIR covers the address; not retryable), or `private_range` for `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `255.0.0.0/8`, `::1/128`, `fc00::/7`, and `fe80::/10`.

---

### `whois_lookup_asn` <sub>tool</sub>

- Takes an ASN from 1 to 4294967295, with an optional `AS` prefix (e.g., `AS15169`, `AS 15169`, `+15169`). Out-of-range numbers fail with `invalid_asn`.
- Returns `name`, `org_name`, `country`, `rir`, `start_autnum`, and `end_autnum`, plus `abuse_email`, `registration_date`, and `last_changed` when the record carries them. Fails with `asn_not_found` when no record exists.

---

### `whois_get_dossier` <sub>tool</sub>

- Takes a Unicode or ASCII hostname and runs registration and A/MX/NS/TXT lookups in parallel. After an exact registry 404, it can try the ICANN registrable parent and identify it as `registration_domain`; DNS stays on the supplied hostname.
- The registration subject supplies the registrar, any `registrar_abuse_email` and `registrar_abuse_phone`, domain age and privacy evidence. A failed lookup sets `rdap_source_error` or `dns_source_error` and preserves the other result. `both_legs_failed` means neither succeeded.
- Follow CNAME hops in `aliases`. Match each answer by index to its owner in `record_owners`. For example, `record_owners.MX[0]` owns `mx_records[0]`. `query_sources` carries the same resolver evidence as `whois_get_dns`.
- NS and MX provider hints belong to the first answer owner of each type. Unrecognized targets use the registrable label, including under suffixes such as `co.uk`. A null MX (`0 .`) means its owner accepts no mail.

---

## Features

Built on [`@cyanheads/mcp-ts-core`](https://github.com/cyanheads/mcp-ts-core): stdio and Streamable HTTP transports, pluggable auth (`none` / `jwt` / `oauth`), swappable storage (`in-memory`, `filesystem`, `Supabase`, `Cloudflare KV/R2/D1`), structured logging with optional OpenTelemetry tracing.

RDAP / DNS-specific:

- RDAP over HTTPS — no port-43 TCP dependency
- IANA bootstrap auto-selection — correct registry RDAP server picked per TLD, RIR, or ASN range; bootstrap JSON cached in-memory for 24h
- DNS-over-HTTPS via Cloudflare and NextDNS — dual-provider with per-type routing (NextDNS for CAA; Cloudflare for all others) and automatic fallback
- No API keys required — all sources (IANA, registry RDAP endpoints, RIR RDAP, Cloudflare DoH, NextDNS DoH, optional RIPEstat Network Info) are public and keyless

Agent-friendly output:

- Coverage signaled two ways — `rdap_coverage: false` returned as data by `whois_check_availability` and `whois_get_dossier`, while `whois_lookup_domain` throws `rdap_no_coverage` for the same case
- Privacy redaction is `true` when the registry shows it and `null` when there's no evidence
- Partial dossiers name the failed source in `rdap_source_error` or `dns_source_error` and retain the other result.
- Factual signals, not scores — `age_days`, `privacy_redacted`, `ns_provider`, `mx_provider` are real data, not synthesized risk scores

---

## Getting started

No API keys or accounts required. Add the following to your MCP client configuration file.

```json
{
  "mcpServers": {
    "whois-mcp-server": {
      "type": "stdio",
      "command": "bunx",
      "args": ["@cyanheads/whois-mcp-server@latest"],
      "env": {
        "MCP_TRANSPORT_TYPE": "stdio",
        "MCP_LOG_LEVEL": "info"
      }
    }
  }
}
```

Or with npx (no Bun required):

```json
{
  "mcpServers": {
    "whois-mcp-server": {
      "type": "stdio",
      "command": "npx",
      "args": ["-y", "@cyanheads/whois-mcp-server@latest"],
      "env": {
        "MCP_TRANSPORT_TYPE": "stdio",
        "MCP_LOG_LEVEL": "info"
      }
    }
  }
}
```

Or with Docker:

```json
{
  "mcpServers": {
    "whois-mcp-server": {
      "type": "stdio",
      "command": "docker",
      "args": [
        "run", "-i", "--rm",
        "-e", "MCP_TRANSPORT_TYPE=stdio",
        "ghcr.io/cyanheads/whois-mcp-server:latest"
      ]
    }
  }
}
```

For Streamable HTTP, set the transport and start the server:

```sh
MCP_TRANSPORT_TYPE=http MCP_HTTP_PORT=3010 bun run start:http
# Server listens at http://127.0.0.1:3010/mcp
```

### Prerequisites

- [Bun v1.4.4](https://bun.sh/) or higher (or Node.js v24+).
- No API keys required — all data sources are public.

### Installation

1. **Clone the repository:**

```sh
git clone https://github.com/cyanheads/whois-mcp-server.git
```

2. **Navigate into the directory:**

```sh
cd whois-mcp-server
```

3. **Install dependencies:**

```sh
bun install
```

4. **Configure environment:**

```sh
cp .env.example .env
# All vars are optional — defaults work for most use cases
```

---

## Configuration

| Variable | Description | Default |
|:---------|:------------|:--------|
| `RDAP_TIMEOUT_MS` | HTTP timeout for RDAP requests in milliseconds. | `5000` |
| `DOH_TIMEOUT_MS` | HTTP timeout for DNS-over-HTTPS requests in milliseconds. | `3000` |
| `RDAP_MAX_RETRIES` | Max retry attempts on transient RDAP failures. | `2` |
| `DOH_MAX_RETRIES` | Max retry attempts on transient DoH failures. | `2` |
| `MCP_TRANSPORT_TYPE` | Transport: `stdio` or `http`. | `stdio` |
| `MCP_HTTP_PORT` | Port for HTTP server. | `3010` |
| `MCP_HTTP_ENDPOINT_PATH` | Literal HTTP route path. Use a value such as `/mcp`. | `/mcp` |
| `MCP_PUBLIC_URL` | Public HTTP(S) base URL. Omit credentials, query strings, and fragments. | Unset |
| `MCP_AUTH_MODE` | Auth mode: `none`, `jwt`, or `oauth`. | `none` |
| `MCP_LOG_LEVEL` | Log level (RFC 5424). | `info` |
| `OTEL_ENABLED` | Enable [OpenTelemetry instrumentation](https://github.com/cyanheads/mcp-ts-core/tree/main/docs/telemetry). | `false` |
| `MCP_USAGE_REPORTING` | Opt in with `true` to share aggregate call counts, failure types and latency with the server’s author. Excludes arguments, results and error messages. Respects `DO_NOT_TRACK`. See [Usage reports](#usage-reports). | unset (off) |

The default log directory and relative `LOGS_DIR` paths resolve from the installed server package. Set an absolute `LOGS_DIR` to log elsewhere.

See [`.env.example`](./.env.example) for the full list of optional overrides.

### Usage reports

Usage reports are **off by default**. Set `MCP_USAGE_REPORTING=true` to opt in. The values `1`, `yes`, `on`, `y` and `enabled` also opt in, regardless of case. A nonblank `DO_NOT_TRACK` disables reports unless its value is `0`, `false`, `no` or `off`.

When enabled, the server sends a summary to `https://telemetry.cyanheads.com/v1/reports` daily and at shutdown. It includes tool-call counts, failure types, latency, server and runtime versions, OS and CPU architecture. A keyed hash of a random ID identifies the installation. Reports exclude argument values, results, error messages, environment values and hostnames. Set `MCP_USAGE_REPORTING_ENDPOINT` to use your own receiver. [Full report format](https://github.com/cyanheads/mcp-ts-core/blob/main/framework-skills/api-telemetry/SKILL.md#usage-reports).

---

## Running the server

### Local development

- **Build and run:**

  ```sh
  bun run rebuild
  bun run start:stdio
  # or
  bun run start:http
  ```

- **Run checks and tests:**

  ```sh
  bun run devcheck   # Lint, format, typecheck, security
  bun run test       # Vitest test suite
  bun run lint:mcp   # Validate MCP definitions against spec
  ```

### Docker

```sh
docker build -t whois-mcp-server .
docker run --rm -p 3010:3010 whois-mcp-server
```

The Dockerfile defaults to HTTP transport, stateless session mode, and logs to `/var/log/whois-mcp-server`. OpenTelemetry peer dependencies are installed by default — build with `--build-arg OTEL_ENABLED=false` to omit them.

---

## Project structure

| Path | Purpose |
|:-----|:--------|
| `src/index.ts` | Entry point — starts the app. |
| `src/app.ts` | `createApp()` options — registers tools, inits services, declares the session mode. |
| `src/config/` | Server-specific environment variable parsing and validation (Zod). |
| `src/services/rdap/` | RDAP client — IANA bootstrap cache, domain/IP/ASN lookup, retry. |
| `src/services/doh/` | DNS-over-HTTPS client — Cloudflare primary, NextDNS fallback. |
| `src/services/routing/` | Optional RIPEstat RIS routing observations with a bounded exchange. |
| `src/mcp-server/tools/` | Tool definitions (`*.tool.ts`). |
| `tests/` | Vitest tests mirroring `src/`. |
| `docs/` | Design and API reference documents. |

---

## Development guide

See [`CLAUDE.md`](./CLAUDE.md) for development guidelines and architectural rules. The short version:

- Handlers throw, framework catches — no `try/catch` in tool logic
- Use `ctx.log` for request-scoped logging
- Register new tools via `src/app.ts`'s `tools` array
- Wrap external API calls: validate raw → normalize to domain type → return output schema; never fabricate missing fields

---

## Contributing

Issues are welcome. Run checks and tests before submitting:

```sh
bun run devcheck
bun run test
```

---

## License

Apache-2.0 — see [LICENSE](LICENSE) for details.
