# whois-mcp-server - Directory Structure

Generated on: 2026-12-28 03:08:02

```text
whois-mcp-server/
├── .claude-plugin/
│   └── plugin.json
├── .codex-plugin/
│   ├── mcp.json
│   └── plugin.json
├── .github/
│   ├── ISSUE_TEMPLATE/
│   │   ├── bug_report.yml
│   │   ├── config.yml
│   │   └── feature_request.yml
│   ├── workflows/
│   │   └── codeql.yml
│   ├── CODE_OF_CONDUCT.md
│   ├── CONTRIBUTING.md
│   ├── FUNDING.yml
│   └── SECURITY.md
├── .vscode/
│   ├── extensions.json
│   └── settings.json
├── changelog/
│   ├── 0.1.x/
│   ├── 0.2.x/
│   ├── 0.3.x/
│   └── template.md
├── docs/
│   ├── design.md
│   └── idea.md
├── framework-skills/
│   ├── add-app-tool/
│   │   └── SKILL.md
│   ├── add-prompt/
│   │   └── SKILL.md
│   ├── add-resource/
│   │   └── SKILL.md
│   ├── add-service/
│   │   └── SKILL.md
│   ├── add-skill/
│   │   └── SKILL.md
│   ├── add-test/
│   │   └── SKILL.md
│   ├── add-tool/
│   │   └── SKILL.md
│   ├── api-auth/
│   │   └── SKILL.md
│   ├── api-canvas/
│   │   └── SKILL.md
│   ├── api-config/
│   │   └── SKILL.md
│   ├── api-context/
│   │   └── SKILL.md
│   ├── api-errors/
│   │   └── SKILL.md
│   ├── api-linter/
│   │   └── SKILL.md
│   ├── api-mirror/
│   │   └── SKILL.md
│   ├── api-services/
│   │   ├── references/
│   │   │   ├── graph.md
│   │   │   ├── llm.md
│   │   │   └── speech.md
│   │   └── SKILL.md
│   ├── api-telemetry/
│   │   └── SKILL.md
│   ├── api-testing/
│   │   └── SKILL.md
│   ├── api-utils/
│   │   ├── references/
│   │   │   ├── formatting.md
│   │   │   ├── parsing.md
│   │   │   └── security.md
│   │   └── SKILL.md
│   ├── api-workers/
│   │   └── SKILL.md
│   ├── code-simplifier/
│   │   └── SKILL.md
│   ├── design-mcp-server/
│   │   └── SKILL.md
│   ├── field-test/
│   │   └── SKILL.md
│   ├── git-wrapup/
│   │   └── SKILL.md
│   ├── maintenance/
│   │   └── SKILL.md
│   ├── orchestrations/
│   │   ├── workflows/
│   │   │   ├── field-test-fix.md
│   │   │   ├── fix-wrapup-release.md
│   │   │   ├── greenfield-build.md
│   │   │   └── maintenance-release.md
│   │   └── SKILL.md
│   ├── polish-docs-meta/
│   │   ├── references/
│   │   │   ├── agent-protocol.md
│   │   │   ├── package-meta.md
│   │   │   ├── readme.md
│   │   │   └── server-json.md
│   │   └── SKILL.md
│   ├── release-and-publish/
│   │   └── SKILL.md
│   ├── release-pr-review/
│   │   └── SKILL.md
│   ├── report-issue-framework/
│   │   └── SKILL.md
│   ├── report-issue-local/
│   │   └── SKILL.md
│   ├── security-pass/
│   │   └── SKILL.md
│   ├── setup/
│   │   └── SKILL.md
│   ├── techniques/
│   │   ├── references/
│   │   │   └── outline-on-overflow.md
│   │   └── SKILL.md
│   └── tool-defs-analysis/
│       └── SKILL.md
├── scripts/
│   ├── build-changelog.ts
│   ├── build.ts
│   ├── check-dependency-specifiers.ts
│   ├── check-docs-sync.ts
│   ├── check-framework-antipatterns.ts
│   ├── check-skill-versions.ts
│   ├── check-skills-sync.ts
│   ├── clean-mcpb.ts
│   ├── clean.ts
│   ├── devcheck.ts
│   ├── install-otel.ts
│   ├── lint-mcp.ts
│   ├── lint-packaging.ts
│   ├── list-skills.ts
│   ├── release-github.ts
│   └── tree.ts
├── skills/
│   └── whois-guide/
│       └── SKILL.md
├── src/
│   ├── config/
│   │   └── server-config.ts
│   ├── mcp-server/
│   │   ├── prompts/
│   │   │   └── definitions/
│   │   ├── resources/
│   │   │   └── definitions/
│   │   └── tools/
│   │       └── definitions/
│   │           ├── _fqdn.ts
│   │           ├── _literal.ts
│   │           ├── _query-sources.ts
│   │           ├── _rir.ts
│   │           ├── whois-check-availability.tool.ts
│   │           ├── whois-get-dns.tool.ts
│   │           ├── whois-get-dossier.tool.ts
│   │           ├── whois-lookup-asn.tool.ts
│   │           ├── whois-lookup-domain.tool.ts
│   │           └── whois-lookup-ip.tool.ts
│   ├── services/
│   │   ├── doh/
│   │   │   ├── dmarc.ts
│   │   │   ├── doh-service.ts
│   │   │   └── types.ts
│   │   ├── rdap/
│   │   │   ├── domain-coverage.ts
│   │   │   ├── fetch-rdap.ts
│   │   │   ├── query-coverage.ts
│   │   │   ├── rdap-entities.ts
│   │   │   ├── rdap-service.ts
│   │   │   ├── rir-evidence.ts
│   │   │   └── types.ts
│   │   ├── routing/
│   │   │   ├── announced-prefixes.ts
│   │   │   └── routing-service.ts
│   │   └── http-recovery.ts
│   ├── app.ts
│   ├── domain-name.ts
│   └── index.ts
├── tests/
│   ├── fixtures/
│   │   ├── apnic-not-found.json
│   │   ├── apnic-research-ip.json
│   │   ├── arin-test-net.json
│   │   ├── iana-ipv4.json
│   │   ├── iana-ipv6.json
│   │   ├── README.md
│   │   ├── ripe-hetzner-asn.json
│   │   └── ripe-hetzner-ip.json
│   ├── helpers/
│   │   └── upstream.ts
│   ├── prompts/
│   ├── resources/
│   ├── services/
│   │   ├── doh-service.test.ts
│   │   ├── rdap-service.test.ts
│   │   └── routing-service.test.ts
│   ├── tools/
│   │   ├── dns-contracts.test.ts
│   │   ├── domain-registration.test.ts
│   │   ├── dossier-contracts.test.ts
│   │   ├── framework-adoption.test.ts
│   │   ├── lookup-contracts.test.ts
│   │   ├── primary-domain-contracts.test.ts
│   │   ├── provider-rendering.test.ts
│   │   ├── rdap-captures.test.ts
│   │   ├── rdap-evidence.test.ts
│   │   ├── rir-contracts.test.ts
│   │   ├── routing-contracts.test.ts
│   │   ├── whois-check-availability.tool.test.ts
│   │   ├── whois-get-dns.tool.test.ts
│   │   ├── whois-get-dossier.tool.test.ts
│   │   ├── whois-lookup-asn.tool.test.ts
│   │   ├── whois-lookup-domain.tool.test.ts
│   │   └── whois-lookup-ip.tool.test.ts
│   ├── app.test.ts
│   └── domain-name.test.ts
├── .dockerignore
├── .env.example
├── .gitattributes
├── .gitignore
├── .mcpbignore
├── AGENTS.md
├── biome.json
├── bun.lock
├── bunfig.toml
├── CHANGELOG.md
├── CLAUDE.md
├── devcheck.config.json
├── Dockerfile
├── LICENSE
├── manifest.json
├── mcp.json
├── package.json
├── plugin.json
├── README.md
├── server.json
├── tsconfig.build.json
├── tsconfig.json
├── tsconfig.scripts.json
└── vitest.config.ts
```

_Note: This tree excludes files and directories matched by .gitignore and default patterns._
