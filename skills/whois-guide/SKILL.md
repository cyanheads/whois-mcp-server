---
name: whois-guide
description: Investigate a hostname or trace a DNS address to its registry allocation and observed origin ASNs with whois_* tools. Use when registration, DNS, and routing evidence may refer to different names or organizations.
license: Apache-2.0
metadata:
  author: "cyanheads"
  version: "1.1"
---

## Scope

Keyless lookups across domain and regional Internet registries, DNS-over-HTTPS, and RIPE RIS routing observations. Use the evidence for the specific name, address, or ASN that each source queried.

## Identifiers

- A dossier's `registration_domain`, when present, is the subject of its registration section. Otherwise use `domain`. Use the dossier's ASCII `domain` for follow-up DNS calls. `unicode_domain` is for display.
- In a dossier, `aliases` gives the observed CNAME hops. Pair each answer with the owner at the same index, for example `mx_records[0]` with `record_owners.MX[0]`. Follow the chain for the record you are interpreting. Different queries can return different targets.
- In `whois_get_dns`, `records[].name` identifies the answer owner. A CNAME’s `data` names its target. A or AAAA `data` supplies an address for `whois_lookup_ip`. Matching CNAMEs across types share the lowest observed TTL.
- In `whois_lookup_ip`, each `routing.origin_asns` entry identifies an observed origin to resolve with `whois_lookup_asn`.

## Gates

- Before reporting a registration result, check which name the registry queried and whether it returned a valid record or a 404. Missing RDAP coverage and source failures leave registration unknown. A 404 establishes record absence for that subject. Registration eligibility requires separate evidence.
- Before treating an empty dossier section as evidence of absence, check `rdap_source_error` and `dns_source_error`. Keep evidence from the successful leg. Preserve unknown privacy and DNSSEC values.
- For DNSSEC, separate registry `dnssec_signed` from the answering resolver’s `query_sources[].dnssec_validated`. Only `true` asserts authentication. A false or absent AD bit alone cannot establish failure. Report `extended_errors` from earlier attempts even if the lookup succeeded. DS and DNSKEY records alone do not establish validation.
- Before assigning a DNS answer to a hostname, check its owner and follow the relevant alias chain. With NXDOMAIN after a CNAME, report the missing terminal name and preserve the preceding alias evidence. For a mixed-type lookup, use `query_sources` for resolver attribution. Query a type separately if the aggregate NXDOMAIN flag leaves its outcome ambiguous.
- For CIDR input, `whois_lookup_ip` looks up the supplied address. Attribute the full prefix to that registration only when `covers_query` is true. Keep `uncovered_ranges` outside the attribution. A null result leaves coverage unknown.
- Before resolving an origin ASN, check that routing returned `found`. An empty observation and a source failure have different meanings. Neither establishes that a prefix is unrouted. Keep RIS snapshot observations, ASN registration, IP allocation, and PTR evidence separately attributed.

## Workflows

**Investigate a hostname.** Start with `whois_get_dossier` for registration and DNS. To expand a found record, pass its registration subject to `whois_lookup_domain`. Use the original hostname for an exact check, even if a dossier leg failed. When an exact lookup or registry-status check supplies a registrable-parent hint, query that parent separately when relevant and label its result with the parent name.

**Find the right contact.** For a registration abuse report, use `registrar_abuse_email` or `registrar_abuse_phone` on the registry result. The network’s `abuse_email` serves a different purpose. Opt into the registrar referral for public registrant details such as country or region. Keep them attributed to `registrar_detail` even when other fields are redacted.

**Trace a DNS address.** Fetch A and AAAA with `whois_get_dns`. Starting at the queried owner, match CNAME answer owners to the current name and follow their targets, comparing DNS names case-insensitively and ignoring a terminal root dot. Use only A or AAAA answers owned by the resulting name. If an alias target has no address in the response and the terminal name's absence has not been established, query that target directly. Pass the relevant address to `whois_lookup_ip`. Opt into routing when the task asks who originates the route, then resolve each relevant returned origin ASN. Report every observed origin for the address, even if only some of their registry records resolve.

**Check mail or DNS service.** Attribute the dossier’s provider hints to the first NS and MX owners respectively. Inspect the records for the service in question. A null MX (`0 .`) explicitly signals that its owner accepts no mail. An empty MX result does not convey that signal.
