---
name: whois-guide
description: Investigate a hostname or trace a DNS address to its registry allocation and observed origin ASNs with whois_* tools. Use when registration, DNS, and routing evidence may refer to different names or organizations.
license: Apache-2.0
metadata:
  author: "cyanheads"
  version: "1.2"
---

## Scope

Keyless lookups across domain and regional Internet registries, DNS-over-HTTPS, and RIPE RIS routing observations. Use the evidence for the specific name, address, or ASN that each source queried.

## Identifiers

- A dossier's `registration_domain`, when present, is the subject of its registration section. Otherwise use `domain`. Use the dossier's ASCII `domain` for follow-up DNS calls. `unicode_domain` is for display.
- In a dossier, `aliases` gives the observed CNAME hops. Pair each answer with the owner at the same index, for example `mx_records[0]` with `record_owners.MX[0]`. Follow the chain for the record you are interpreting. Different queries can return different targets.
- In `whois_get_dns`, `records[].name` identifies the answer owner. A CNAME’s `data` names its target. A or AAAA `data` supplies an address for `whois_lookup_ip`. Matching CNAMEs across types share the lowest observed TTL.
- For reverse DNS alone, pass the IPv4 address to `whois_get_dns` with PTR as the sole type. The returned `domain` is the reverse owner. Use `whois_lookup_ip` for IPv6 reverse DNS or to combine PTR with registration.
- In `whois_lookup_ip`, each `routing.origin_asns` entry identifies an observed origin to resolve with `whois_lookup_asn`.

## Gates

- Before reporting a registration result, check which name the registry queried and whether it returned a valid record or a 404. Missing coverage and source failures leave registration unknown. Check `coverage_note` for spelling or operator information. A 404 establishes record absence for that subject. Registration eligibility requires separate evidence.
- When tracking a possible deletion, read all the status codes together. A name in redemption can still be restored. Never infer a release date from `pending delete` or an expiry timestamp. A missing transfer date leaves the transfer history unknown.
- Check `failed_queries` in DNS results and `dns_failed_queries` in a dossier before reporting an empty section. Match both the owner and the type. A failed DMARC query and a failed base TXT query concern different names. Check `rdap_source_error` and `dns_source_error` for failed legs and keep the other evidence.
- Separate registry `dnssec_signed` from the answering resolver’s `query_sources[].dnssec_validated`. Only `true` asserts authentication. A false or absent AD bit alone cannot establish failure. Report `extended_errors` even after successful fallback. When validation fails, request DS alone for the zone named in the diagnostic. DNSKEY may hit the same failure. Neither record alone establishes validation.
- Before assigning a DNS answer to a hostname, check its owner and follow the relevant alias chain. With NXDOMAIN after a CNAME, report the missing terminal name and preserve the preceding alias evidence. For a mixed-type lookup, use `query_sources` for resolver attribution. Query a type separately if the aggregate NXDOMAIN flag leaves its outcome ambiguous.
- For CIDR input, `whois_lookup_ip` looks up the supplied address. Attribute the full prefix to that registration only when `covers_query` is true. Keep `uncovered_ranges` outside the attribution. A null result leaves coverage unknown.
- Before resolving an origin ASN, check that routing returned `found`. An empty observation and a source failure have different meanings. Neither establishes that a prefix is unrouted. Keep RIS snapshot observations, ASN registration, IP allocation, and PTR evidence separately attributed.

## Workflows

**Investigate a hostname.** Start with `whois_get_dossier` for registration and DNS. To expand a found record, pass its registration subject to `whois_lookup_domain`. Use the original hostname for an exact check, even if a dossier leg failed. When an exact lookup or registry-status check supplies a registrable-parent hint, query that parent separately when relevant and label its result with the parent name.

**Find the right contact.** For a domain abuse report, use `registrar_abuse_email` or `registrar_abuse_phone` from the registration subject. Keep top-level registrant location attributed to the registry and `registrar_detail` attributed to the referral. Preserve any disagreement and leave missing fields unknown.

For a network report, check `abuse_email_status` and read `abuse_note`. An address can appear even when the registry marks it invalid. If the note directs you to another role or the abuse mailbox is absent, repeat the IP or ASN lookup with contacts enabled. Match each address to its own evidence. An unvalidated point of contact does not prove that every mailbox is dead. Keep the holder’s postal address separate from the allocation’s country and the location of devices.

**Trace a DNS address.** Fetch A and AAAA with `whois_get_dns`. Starting at the queried owner, match CNAME answer owners to the current name and follow their targets, comparing DNS names case-insensitively and ignoring a terminal root dot. Use only A or AAAA answers owned by the resulting name. If an alias target has no address in the response and the terminal name's absence has not been established, query that target directly. Pass the relevant address to `whois_lookup_ip`. Opt into routing when the task asks who originates the route, then resolve each relevant returned origin ASN. Report every observed origin for the address, even if only some of their registry records resolve.

**Review announcements.** To follow an origin back to its observed prefixes, enable prefix lookup on `whois_lookup_asn`. A reserved origin still belongs in the routing observation. Follow `announced.next_offset` as `prefix_offset` with the same ASN and option until the pointer disappears. Check `observed_at` across pages before combining them. If the snapshot changes, restart the walk. A failed observation leaves the inventory unknown.

**Check mail or DNS service.** Attribute the dossier’s provider hints to the first NS and MX owners respectively. A null MX (`0 .`) explicitly signals that its owner accepts no mail. An empty MX result does not convey that signal.

Read `dmarc_domain` independently of `registration_domain`. The dossier checks the supplied name and, on a successful miss, its ICANN registrable parent when distinct. Report which name yielded the raw records. This shortcut omits intermediate ancestors and public suffix policy processing. Leave effective policy undecided. To examine an individual ancestor directly, query TXT at its `_dmarc` owner.
