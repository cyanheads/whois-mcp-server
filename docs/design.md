# whois-mcp-server — Design

## MCP Surface

### Tools

| Name | Description | Key Inputs | Annotations |
|:-----|:------------|:-----------|:------------|
| `whois_lookup_domain` | Exact registry record, including dates, status, sponsoring registrar abuse contacts, public registrant details and nullable DNSSEC and privacy evidence. Registrar referrals stay nested. | `domain` (hostname), `include_registrar: false` by default | `readOnlyHint: true, idempotentHint: true, openWorldHint: true` |
| `whois_check_availability` | Record presence and registry status codes. Known ICANN subdomains get a parent hint. Private suffixes do not define registry boundaries. | `domain` (hostname) | `readOnlyHint: true, idempotentHint: true, openWorldHint: true` |
| `whois_get_dns` | Records with TTLs, literal RDATA, ordered resolver attribution and individual failures. A complete IPv4 address works only for PTR alone. | `domain` (Unicode or ASCII owner, underscores and one root dot), nonempty `types` (default A/AAAA/MX/TXT/NS) | `readOnlyHint: true, idempotentHint: true, openWorldHint: true` |
| `whois_lookup_ip` | Allocation, holder, country, CIDRs, abuse evidence and best-effort PTR. IPv4-mapped IPv6 uses embedded IPv4. Optional contacts and RIS observations. | `ip` (IPv4 or IPv6 with optional /0–32 or /0–128 respectively), `include_routing`, `include_contacts` | `readOnlyHint: true, idempotentHint: true, openWorldHint: true` |
| `whois_lookup_asn` | AS registration, holder, country, abuse evidence and dates. Contacts and paged announcements are independent opt-ins. | `asn` (decimal, optional AS prefix and adjacent plus), `include_contacts`, `include_prefixes`, `prefix_limit`, `prefix_offset` | `readOnlyHint: true, idempotentHint: true, openWorldHint: true` |
| `whois_get_dossier` | Parallel registration, DNS and DMARC. Registration subject, age, last transfer, registrar abuse contacts, privacy, aliases, owners, resolver evidence and first-record NS/MX provider hints. | `domain` (hostname) | `readOnlyHint: true, idempotentHint: true, openWorldHint: true` |

### Resources

`skill://whois-guide/SKILL.md` provides caller guidance for registration, DNS and routing investigations. Lookup data remains query-driven through tools.

### Prompts

None. This is a data/lookup server with no recurring interaction patterns that warrant a reusable template.

---

## Overview

whois-mcp-server is a multi-source domain and IP intelligence server that normalizes RDAP and DNS-over-HTTPS into a single consistent shape. The agent gets one clean answer regardless of TLD, RIR, or data sparsity — no per-registry format wrangling, no IANA bootstrap logic. Port-43 WHOIS is deferred (see Design Decisions).

**Audience:** developers, SRE/ops, and security/threat-triage. The "who owns this domain, when does it expire, what does it resolve to, who runs this IP" workflow is daily work across all three.

**Runtime split:** RDAP and DoH are HTTPS/JSON and work on Node, Bun, and Cloudflare Workers. Port-43 WHOIS is raw TCP (`net.Socket`) — Node/Bun only. See Design Decisions for why WHOIS-43 is deferred.

---

## Requirements

- Registration lookup via IANA bootstrap and verified direct registry routes for gaps
- Registry record status without asserting registration eligibility
- DNS record fetching via DNS-over-HTTPS for A, AAAA, MX, TXT, NS, CNAME, SOA, CAA, PTR, SRV, DS, DNSKEY, TLSA, HTTPS record types
- Unicode domain input normalized to ASCII lookup names, with decoded display kept distinct from registry evidence
- IP/CIDR → netblock, org, abuse contact via RIR RDAP (IANA bootstrap for IP space)
- ASN resolution via RIR RDAP
- One-call domain dossier aggregating registration + DNS in parallel
- Privacy redaction surfaced explicitly, not silently omitted
- No synthesized risk scores — factual signals only
- All sources keyless; rate limits respected with retry + backoff
- No auth required

---

## Services

| Service | Wraps | Used By |
|:--------|:------|:--------|
| `rdap-service` | RDAP (IANA bootstrap JSON + per-TLD/RIR RDAP endpoints) | `whois_lookup_domain`, `whois_check_availability`, `whois_lookup_ip`, `whois_lookup_asn`, `whois_get_dossier` |
| `doh-service` | Cloudflare DoH (`https://cloudflare-dns.com/dns-query`) + NextDNS DoH (`https://dns.nextdns.io`) for CAA and as fallback | `whois_get_dns`, `whois_lookup_ip` (PTR), `whois_get_dossier` |
| `routing-service` | RIPEstat Network Info (RISwhois eight-hour dumps) and Announced Prefixes (visibility intervals) | `whois_lookup_ip` with `include_routing`, `whois_lookup_asn` with `include_prefixes` |

Port-43 WHOIS deferred — see Design Decisions.

---

## Config

| Env Var | Required | Default | Description |
|:--------|:---------|:--------|:------------|
| `RDAP_TIMEOUT_MS` | No | `5000` | HTTP timeout for RDAP requests |
| `DOH_TIMEOUT_MS` | No | `3000` | HTTP timeout for DoH requests |
| `RDAP_MAX_RETRIES` | No | `2` | Max retry attempts on transient RDAP failures |
| `DOH_MAX_RETRIES` | No | `2` | Max retry attempts on transient DoH failures |

All standard framework env vars apply (`MCP_LOG_LEVEL`, transport, auth, OTel). No external API keys required.

---

## Implementation Order

1. Config — `src/config/server-config.ts` (timeouts, retries)
2. RDAP service — IANA bootstrap cache + domain/IP/ASN lookup with retry
3. DoH service — record-type lookup with NextDNS fallback and literal RDATA preservation
4. `whois_lookup_domain` — RDAP domain; parse vcard + events + entities into normalized schema
5. `whois_check_availability` — thin wrapper on RDAP 404 behavior
6. `whois_get_dns` — DoH multi-type fetch; parallel per-type requests
7. `whois_lookup_ip` — RDAP IP/CIDR; extract netblock + entities + abuse contact
8. `whois_lookup_asn` — RDAP autnum
9. `whois_get_dossier` — `Promise.allSettled` fan-out across RDAP + DoH; assemble normalized dossier

Each step is independently testable.

---

## Error Contracts

Typed error contracts for each tool's known domain failure modes. Baseline codes (`InternalError`, `ServiceUnavailable`, `Timeout`, `ValidationError`) bubble freely and don't need declaring.

Across primary RDAP lookups an explicit HTTP 403 quota message maps to `RateLimited` with `registry_rate_limited`. A different 403 remains `Forbidden`. A dossier preserves its DNS data on registration failure. Malformed bootstrap data raises `invalid_iana_bootstrap` and cannot justify a route or absence claim.

### `whois_lookup_domain`

| reason | code | when |
|:-------|:-----|:-----|
| `rdap_no_coverage` | `NotFound` | No registry route and no confirmed root-zone miss |
| `tld_not_found` | `NotFound` | IANA’s root list excludes the normalized TLD |
| `domain_not_found` | `NotFound` | RDAP server returned 404 — registry object absent, without an eligibility conclusion |
| `rdap_invalid_domain_response` | `ServiceUnavailable` | Primary source is not a matching successful domain object; not retried |
| `invalid_arguments` | `InvalidParams` | Invalid registration name or complete IPv4 address |

### `whois_check_availability`

| reason | code | when |
|:-------|:-----|:-----|
| `invalid_arguments` | `InvalidParams` | Invalid registration name or complete IPv4 address |
| `non_registrable_domain` | `ValidationError` | ICANN-recognized subdomain, with exact registrable-parent hint |
| `rdap_invalid_domain_response` | `ServiceUnavailable` | Primary source is not a matching successful domain object; not retried |

RDAP 404 is record-status data (`registration_status: not_found`, `available: null`). Missing coverage yields `unknown/null` with `rdap_coverage: false`. Neither establishes registration eligibility. A found record carries published `status` codes even in redemption. Read `pending delete` alongside any restoration status before interpreting it. The record still counts as registered.

### `whois_get_dns`

| reason | code | when |
|:-------|:-----|:-----|
| `invalid_arguments` | `InvalidParams` | Invalid DNS owner, invalid IDNA or normalized length, empty types or IPv4 with anything except PTR alone |
| `dns_response_failed` | `ServiceUnavailable` or `Timeout` | No type answered and the selected failure was a DNS error, truncation, malformed reply or exhausted timeout. Preserve type, resolver, recovery and any extended errors. Only an actual DNS reply supplies an RCODE. |

Note: NXDOMAIN (`Status: 3`) is **not** an error — returned as `nxdomain: true` in the result.

### `whois_lookup_ip`

| reason | code | when |
|:-------|:-----|:-----|
| `invalid_ip` | `ValidationError` | Input is not a complete valid IPv4, IPv6, or CIDR token |
| `private_range` | `ValidationError` | The numeric address falls within the explicit exclusion policy below |
| `ip_not_found` | `NotFound` | RIR RDAP returned 404 — no netblock record for this address |
| `ip_no_rdap_route` | `NotFound` | Successful IANA bootstrap has no covering route; explicitly not retryable |
| `invalid_arguments` | `InvalidParams` | IP/CIDR input fails conservative serialized syntax |

### `whois_lookup_asn`

| reason | code | when |
|:-------|:-----|:-----|
| `invalid_asn` | `ValidationError` | The whole trimmed token is not a decimal ASN in 1–4294967295 with the supported optional prefix/sign |
| `reserved_asn` | `ValidationError` | Private-use, documentation, AS_TRANS or last AS numbers in the [IANA special-purpose registry](https://www.iana.org/assignments/iana-as-numbers-special-registry/). AS112 remains queryable. |
| `asn_not_found` | `NotFound` | No bootstrap route or the RIR returned 404 |
| `invalid_arguments` | `InvalidParams` | ASN input fails serialized spelling grammar |

### `whois_get_dossier`

| reason | code | when |
|:-------|:-----|:-----|
| `invalid_arguments` | `InvalidParams` | Invalid registration name or complete IPv4 address |
| `both_legs_failed` | `ServiceUnavailable` | Both RDAP and DoH legs failed — no data returned |

Failed DNS queries appear in `dns_failed_queries` by owner and type. A failure of the registration leg or every base DNS query sets `rdap_source_error` or `dns_source_error` respectively. If both fail, the error carries both diagnoses and preserves non-retryable DNS recovery guidance.

---

## Domain Mapping

### Nouns × Operations → API Endpoints

| Noun | Operations | RDAP Path | DoH Path |
|:-----|:-----------|:----------|:---------|
| Domain | lookup, record status | `GET https://<tld-rdap>/domain/<name>` | — |
| DNS Records | query by type | — | `GET https://cloudflare-dns.com/dns-query?name=<n>&type=<t>` |
| IP Network | lookup | `GET https://<rir-rdap>/ip/<addr>` | PTR: `GET …?name=<reversed>.in-addr.arpa&type=PTR` |
| ASN | lookup | `GET https://<rir-rdap>/autnum/<num>` | — |
| IANA Bootstrap | read-only cache | `GET https://data.iana.org/rdap/dns.json` (domain) | — |
|  |  | `GET https://data.iana.org/rdap/ipv4.json` + `ipv6.json` (IP) | — |
|  |  | `GET https://data.iana.org/rdap/asn.json` (ASN) | — |
| Root and registry | unmapped TLD | `https://data.iana.org/TLD/tlds-alpha-by-domain.txt`, its checksum and `https://rdap.iana.org/domain/<tld>` | — |

---

## Workflow Analysis

### `whois_get_dossier` — registration, base DNS and separate DMARC evidence

| # | Call | Purpose |
|:--|:-----|:--------|
| 1a | RDAP domain lookup (bootstrap → registry server) | Registration record: registrar, dates, nameservers, status, DNSSEC |
| 1b | DoH A + MX + NS + TXT in parallel | DNS resolution state |
| 1c | DoH TXT at `_dmarc.<domain>` | Discover published DMARC records independently of the base queries |
| 2 | Assemble the dossier | Preserve source attribution, age, privacy evidence and inferred providers |

After an exact registry 404, RDAP may try the ICANN registrable parent once. `registration_domain` identifies that subject. Base queries use the supplied hostname. A failed registration leaves coverage and registration unknown. If every base DNS query fails, `dns_nxdomain` is null. A registry 404 remains absence data for its subject.

DMARC checks the exact name first. A successful miss, including NXDOMAIN, permits one attempt at the ICANN registrable parent when distinct. Concatenate character strings within each TXT value for the version check and preserve the original RDATA in `dmarc_records`. The first tag must be `v` or `V` with the case-sensitive value `DMARC1`. `dmarc_domain` identifies the lookup subject. A failed query stops discovery and leaves the records unknown. An empty list records successful checks with no match. These queries never alter base DNS evidence or rescue two failed legs. This shortcut skips intermediate ancestors and public suffix policy processing in [RFC 9989](https://www.rfc-editor.org/rfc/rfc9989.html).

### `whois_lookup_ip` — primary registry lookup, then optional observations

| # | Call | Purpose |
|:--|:-----|:--------|
| 1 | RDAP IP lookup (IANA IP bootstrap → RIR RDAP server) | Netblock, org, CIDR, abuse contact |
| 2 | DoH PTR (`<reversed>.in-addr.arpa`) | Reverse DNS hostname |
| 2, opt-in | RIPEstat Network Info for the parsed base address, in parallel with PTR | Separately attributed observed prefix and all origin ASNs |

PTR is best-effort: `found` with hostname, `not_found` with null for successful absence, or `failed` with null and `ptr_source_error`. Cancellation propagates. The owner-matched CNAME chain allows at most five transitions under one total DNS deadline; unrelated owners are ignored.

`include_routing` defaults false. Enabled calls add nested `routing` status, prefix, all AS-prefixed `origin_asns`, source, snapshot basis and a `whois_lookup_asn` pointer. RIS observations use eight-hour dumps and never replace registry ownership/CIDRs. A valid empty prefix/ASN array is `not_found`; malformed/error envelopes, HTTP errors and deadline expiry are `failed` with error/recovery detail. One request has a fixed 3000 ms total deadline including body parsing, no retries and no ASN-detail fan-out. No new configuration is needed. Failed primary RDAP starts neither PTR nor routing; optional routing failure retains primary/PTR data and caller cancellation propagates.

### `whois_lookup_asn` — observed prefixes

Only a successful registration lookup with `include_prefixes` enabled starts [RIPEstat Announced Prefixes](https://stat.ripe.net/docs/data-api/api-endpoints/announced-prefixes). One 10 s request covers the response body. Use the default two-week window and visibility threshold. A prefix qualifies if any interval includes `query_endtime`. Preserve that instant as `observed_at`. Cache successful inventories by normalized ASN for up to eight hours so page walks can reuse the same observation.

Deduplicate, sort by address family (IPv4 first), numeric address and prefix length, then apply the zero-based offset and limit (100 by default, 10,000 maximum with notice). `found` and `total` describe the inventory even on a past-end page. A valid empty inventory returns `not_found`. A failed observation leaves the total null and keeps registry data. Cancellation propagates.

---

## Design Decisions

### Registration status and unknown evidence

RDAP object absence cannot establish registration eligibility: reserved names and registry policy are outside this source. Keep the availability tool name, but never emit `available: true`. That tool's ICANN-only suffix recognition rejects known subdomains without querying their parent; an unrecognized suffix retains IANA handling. Private suffixes are hosting boundaries, not registry boundaries.

Exact RDAP successes take precedence over suffix inference in domain lookup and dossier: registries can support registrations below a PSL-derived parent. Only an exact 404 permits the dossier's one parent fallback. Exact lookup instead returns the miss with an actionable parent hint and makes no additional request. Failed or uncovered exact lookups never trigger speculative parent queries.

Validate primary domain objects before making record-presence claims: reject non-objects, arrays, error envelopes, absent/mismatched identity and explicitly wrong object classes. Case and equivalent IDNA names match; omitted class and optional registration fields remain compatible with sparse name-only records. `rdap_invalid_domain_response` is a non-retryable source failure, never registered or missing-record data; dossiers preserve successful DNS alongside it.

Registrant organization comes from jCard `org`, not personal `fn`. Preserve public org alongside explicit contact redaction, and omit placeholders. Privacy is `true` only with registrant-scoped redaction entries, remarks or known exact placeholders; otherwise it is unknown. DNSSEC preserves only explicit `secureDNS.delegationSigned`; missing fields, no coverage and failed legs stay null rather than implying false.

### Registrar and registrant evidence

`registrar_abuse_email` and `registrar_abuse_phone` come from abuse contacts under the selected registrar in the registry record. Selecting the first usable value of each kind independently handles partial cards without borrowing an unrelated contact. The domain lookup and dossier expose these fields without a referral. In a dossier, the registration can belong to the parent.

The registry’s registrant address supplies optional top-level `registrant_country` and `registrant_region`. A matching registrar referral independently supplies those fields inside `registrar_detail`. Use the jCard `adr` country parameter `cc` and region component from one address. Never fill an absent or redacted value from another source. For lookup and dossier, `transfer_date` preserves the latest valid top-level transfer timestamp. Omission leaves transfer history unknown.

`include_registrar` defaults false to preserve the registry-only latency and dependency path. When enabled, follow one related RDAP link with no referral retries or recursion, at most 20 destination-checked redirects, and a total `RDAP_TIMEOUT_MS` deadline. The initial URL must be HTTPS without credentials; literal, mapped and DNS-resolved non-global targets are rejected. These checks are best-effort against DNS rebinding, not pinned-connection isolation. Matching-domain contact evidence stays in `registrar_detail`; registry dates, status, nameservers and DNSSEC are never merged with it. Failed optional detail retains the primary record, while caller cancellation propagates.

### Complete allocation and DNS data

Preserve every provider CIDR in order; `cidr` is populated only for one component so it never misrepresents part of an allocation as the whole. Missing extensions produce no invented prefix.

`query_sources` in DNS and dossier results identifies the resolver that answered each query. Its `dnssec_validated` mirrors AD (`true` for an authentication assertion, `false` for no assertion, `null` when unavailable). This is independent of registry `dnssec_signed`. Untruncated SERVFAIL with EDE 6–12 skips retries on that resolver. Fallback remains available. Preserve failed attempts’ resolver, code and text in `extended_errors` on recovery or DNS failure. PTR reports recovered diagnostics in `ptr_extended_errors`.

Retain answered types in request order. Report individual failures separately in `failed_queries` (dossier `dns_failed_queries`). If every type fails, prefer the first failure in request order with explicit DNSSEC validation evidence, otherwise the first failure. This keeps a fast generic failure from masking a validation problem. Query DS alone for the zone in the diagnostic because DNSKEY can hit the same failure. Caller cancellation takes precedence. A malformed reply may trigger fallback without retrying the same resolver.

Only untruncated NOERROR and NXDOMAIN replies supply data. CAA goes directly to NextDNS. Group consecutive TXT values by exact owner and, where shown, TTL. Print the count, preserve duplicates, whitespace and empty strings, isolate multiline values and use fences longer than any embedded backtick run. Keep all ordered CIDR components in structured output and print a single block only once.

Merge equal CNAME owner and target pairs across queries using DNS case and root-dot equivalence. Keep the first spelling in request order and the lowest TTL for each occurrence. This preserves repeated answers within one reply. A dossier carries the observed hops as `aliases` and pairs each A, MX, NS and TXT value with the corresponding `record_owners` entry. The first NS and MX owners determine who the provider hints describe. A single canonical target would lose attribution when replies diverge.

NXDOMAIN refers to the terminal name when aliases precede it; preserve supported answer records and resolver attribution. PTR still stops at NXDOMAIN without following those aliases. Dossier MX normalization preserves the null exchange `0 .` and labels its explicit no-mail meaning independently of unknown/absent MX evidence; it assigns no provider.

Render RDAP provider strings literally when Markdown could reinterpret punctuation or whitespace. Content-sized fences preserve newlines, repeated/edge spaces and backticks; ordinary text stays compact. Structured values are unchanged. This is presentation fidelity, not a script-execution or injection boundary.

RIPE IP/ASN ownership comes from a direct registrant entity with jCard `kind: org` and `fn`; maintainer handles and organizations nested under contacts do not establish ownership of the queried object. Other RIR organization extraction retains its existing behavior. Abuse contact selection finds a usable email on an abuse-role entity, including nested contacts. `registration_date` and `last_changed` come only from top-level object events, preserve their timestamp strings and offsets, and remain absent without evidence. Two-letter country codes are uppercased.

For IPs and ASNs, a Registro.br self-link identifies LACNIC. Keep the organization’s address separate from the record’s country. When there is no organization, APNIC description remarks or untitled RIPE remarks may supply free-text context. Never attribute another entity’s address to the holder.

Choose the first usable abuse mailbox without an invalid mark, retaining the first with evidence if all are invalid. ARIN validates points of contact. APNIC can validate individual addresses. An opt-in contact list combines roles, email addresses and phone numbers by handle in provider order. Descend through registrant-only entities without listing them. No extra contact request is necessary.

DNS SRV, DS, DNSKEY, TLSA, and HTTPS use the ordinary Cloudflare-first path with NextDNS fallback. Presentation differences such as TLSA parentheses, digest case, quotes and root dots are preserved; they do not justify another resolver exception. DNSSEC records are data, not a validation verdict. Dossier provider inference keeps the first-record policy and matches known providers at hostname boundaries; its fallback is the label immediately left of an ICANN suffix, not a verified organization identity.

### Serialized identifier grammar

Domain tools accept Unicode and ASCII input through shared lexical patterns and strict IDNA normalization. Apply 63-character label and 253-character name bounds to the resulting ASCII name. Registration names retain hostname grammar; DNS owners separately permit underscores, edge hyphens and one terminal root dot. Preserve existing ASCII spellings where the DNS contract does, without interpreting numeric labels as abbreviated IPv4. Reject URL delimiters, whitespace and invalid ACE before lookup. `unicode_domain` is decoded display text for the ASCII `domain`, never a claim of registry provenance or visual trust. Validate every supplied RDAP identity with the same strict registration grammar before comparing it, including sparse Unicode-only responses.

Check for a complete IPv4 address after IDNA normalization. For PTR alone convert it to the reverse owner. Reject other address uses with an IP lookup hint. Retain abbreviated and out-of-range numeric DNS names. Framework argument repair can trim padding and normalize an unambiguous record type before validation.

ASN and IP/CIDR patterns are conservative and impose no arbitrary length ceiling: zero-padding and accepted whitespace survive. Syntax rejections use `InvalidParams`/`invalid_arguments`; complete address parsing, prefix ranges, numeric ASN bounds and exclusion policy remain semantic typed errors. Reject special ASN reservations before fetching. Keep observations of those origins intact in IP routing.

### IP lookup exclusions

The server excludes exactly IPv4 `0.0.0.0/8`, `10.0.0.0/8`, `100.64.0.0/10`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `255.0.0.0/8`, and IPv6 `::1/128`, `fc00::/7`, `fe80::/10`, by numeric address. IPv4-mapped IPv6 follows the embedded IPv4 policy. These exclusions preserve the server's lookup policy; they do not imply that registries lack reservation records. TEST-NET, multicast, documentation IPv6, `::`, and `::10` remain eligible, with outcomes determined by bootstrap coverage and registry responses.

CIDR queries look up the supplied address without masking it. The output `ip` preserves the query. Parsing and policy precede every network call. Mask host bits only for comparing the entire prefix against inclusive RDAP bounds. Return `covers_query` with ordered `uncovered_ranges` when coverage is partial or disjoint. Incomparable bounds give null. Bare addresses omit coverage. For mapped IPv6, compare IPv4 bounds in mapped space so even a prefix shorter than /96 retains its full extent.

### WHOIS-43 (port 43) — deferred

**Decision.** Use HTTPS services for registration, DNS and routing. Port 43 remains out of scope.

**Reasoning:**
- Some registries publish RDAP outside IANA’s bootstrap. Check the direct registry directory only after a successful bootstrap miss.
- Port-43 WHOIS is raw TCP (`net.Socket` in Node) — it blocks Workers deployment. Since RDAP + DoH are both HTTPS/JSON, the server is Workers-hostable without WHOIS-43.
- Free-text WHOIS parsing (the only way to normalize port-43 output) is fragile, registry-specific, and maintenance-heavy. RDAP already provides structured data; building and maintaining a parser for dozens of TLD-specific text formats adds complexity for marginal coverage gain.
- DNS alone cannot settle registration status on an uncovered suffix.

**If added later:** WHOIS-43 lives in its own `whois43-service.ts`, added as a third fallback arm in `whois_lookup_domain` only (the tool where it adds coverage). DoH and IP/ASN tools are unaffected.

### `rdap.org` vs direct IANA bootstrap

**Decision:** Load the domain, IPv4, IPv6 and ASN bootstrap documents directly from IANA. The public documents share a 1 MiB cache for up to 24 hours. Concurrent misses for one document share its fetch. Invalid documents fail the lookup and stay out of the cache.

Use a matching two-label or single-label IANA route before consulting the [direct registry list](../README.md#registration-coverage). The list requires matching records for delegated names and HTTP 404 for an absent name. Never switch to another directory on a query failure or registry miss. `rdap_route` identifies the selected source.

Only an unrouted TLD needs a root-list check. Verify the list against IANA’s companion checksum before claiming absence, since a truncated list could otherwise appear valid. For a listed suffix, use the operator name and registration link from the matching IANA record when available. Cache these public results for up to 24 hours. If the supporting sources are unavailable, keep the existing no-coverage result.

### CAA record format and the fallback resolver

**Decision:** Cloudflare is the primary DoH resolver. NextDNS (`https://dns.nextdns.io`) answers CAA queries and is the fallback for every other type.

**Reasoning:** Cloudflare DoH returns CAA records as raw hex wire format (`\# 19 00 05 69 73 73 75 65...`). NextDNS speaks the same `application/dns-json` format and returns CAA data as human-readable text (`0 issue "letsencrypt.org"`), so no wire-format decoder is needed. Google DoH (`dns.google`) filled this role first, but Google's terms prohibit using it as a relay for third-party queries.

### Caller guidance as a skill resource

**Decision:** Publish `whois-guide` through plugin/package delivery and the MCP skills extension. No MCP prompts are defined.

**Reasoning:** Following a hostname through its registration subject, DNS addresses and observed origin ASNs crosses tool boundaries. The guide carries that attribution workflow and its decision gates; schemas retain individual lookup contracts. A separate user-invoked prompt adds no distinct workflow.

### `whois_get_dossier` includes factual signals, not scores

**Decision:** Dossier surfaces `age_days`, `privacy_redacted`, `registrar`, `ns_provider`, `mx_provider` as discrete fields. No composite score.

**Reasoning:** A fabricated threat score built from arbitrary weights is epistemically empty and misleads both agents and humans. The dossier gives the inputs; the agent or human analyst decides the verdict. Surfacing the components lets the agent chain into nist-nvd, attack-surface, or threat-intel servers for enrichment.

---

## Known Limitations

- **Privacy evidence varies.** Explicit registrant redaction is surfaced as true; absent evidence remains null. A public organization can coexist with redacted contact fields, and missing fields alone prove neither redaction nor its absence.
- **RDAP coverage gaps.** Without a route, availability and dossier return `rdap_coverage: false`. Exact lookup returns `rdap_no_coverage` or `tld_not_found` for confirmed root absence. WHOIS-43 remains deferred.
- **Rate limits vary by registry.** Retry transient failures with backoff. Treat explicit quota refusals on HTTP 403 separately from HTTP 429.
- **RDAP data freshness.** RDAP servers have their own update lag vs. the authoritative registry database. When a domain registry includes the database refresh event, `whois_lookup_domain` exposes it as `rdap_last_updated`.
- **IPv6 PTR reverse DNS** uses `.ip6.arpa` format. Handled by the service layer.

---

## API Reference

### RDAP response shape (domain)

Top-level fields confirmed from live probe (`github.com`):
- `objectClassName: "domain"` | `ldhName` | `handle` | `status[]` (EPP codes) | `nameservers[]` | `secureDNS.delegationSigned`
- `events[]`: `{ eventAction, eventDate }` — actions include `registration`, `expiration`, `last changed`, `last update of RDAP database`
- `entities[]`: each has `roles[]`, `vcardArray` (RFC 6350 format), nested `entities[]` (e.g., registrar → abuse contact), `publicIds[]`
- `links[]`: `self` (authoritative URL), `related` (registrar RDAP URL)

Registrant contact: nested inside the registrar entity's `entities[]` or top-level with role `registrant`. Post-GDPR: typically absent or contains only `roles` and no vcard contact data.

### RDAP response shape (ip network)

Confirmed from live probe (`8.8.8.8`):
- `objectClassName: "ip network"` | `handle` | `startAddress` | `endAddress` | `ipVersion` | `name` | `type` | `parentHandle`
- `cidr0_cidrs[]`: `{ v4prefix, length }` or `{ v6prefix, length }`
- `entities[]`: role `registrant` (org), nested `entities[]` with role `abuse` (includes email in vcard), role `administrative`/`technical`
- `country` field is often `null` even for geo-routed blocks — don't rely on it

### RDAP response shape (autnum)

Confirmed from live probe (`AS15169`):
- `objectClassName: "autnum"` | `handle` (e.g., `AS15169`) | `startAutnum` | `endAutnum` | `name` | `type`
- `entities[]`: role `registrant` with org name in vcard `fn`

### RDAP 404 semantics

A `404` response establishes that the queried RDAP object was not found. It does not establish registration eligibility. `whois_check_availability` returns `not_found` and `available: null`; a found object returns `registered` and `available: false`.

### DoH response shape (Cloudflare)

`GET https://cloudflare-dns.com/dns-query?name=<domain>&type=<TYPE>` with `Accept: application/dns-json`

- `Status: 0` = `NOERROR`, `Status: 3` = `NXDOMAIN` (terminal resolution name does not exist; preceding aliases remain data)
- `Answer[]`: `{ name, type (numeric), TTL, data (string) }`
- `Authority[]`: present on NXDOMAIN/NOERROR-with-no-records (SOA of the zone)
- DNS type numbers: A=1, NS=2, CNAME=5, SOA=6, PTR=12, MX=15, TXT=16, AAAA=28, SRV=33, DS=43, DNSKEY=48, TLSA=52, HTTPS=65, CAA=257

**CAA quirk:** Cloudflare returns CAA `data` as raw hex wire format (`\# 19 00 05 ...`). NextDNS returns human-readable (`0 issue "letsencrypt.org"`), so CAA queries go to NextDNS.

**PTR (reverse DNS):** construct query name as `<reversed-octets>.in-addr.arpa` (IPv4) or `<nibble-reversed>.ip6.arpa` (IPv6).

### DoH rate limits

Cloudflare DoH is a public resolver with no documented rate limit for reasonable use; NextDNS carries only CAA queries and fallback traffic. The framework's `withRetry` handles transient failures.

### RDAP rate limits

Retry primary reads on transient network failures, request timeouts, HTTP 408, 429 and transient server errors. Preserve Retry-After where supplied. A quota message in a 403 directs callers to wait without spending more requests. Other terminal 4xx responses also stop immediately.
