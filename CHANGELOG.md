# Changelog

All notable changes are documented here, following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-20

### Added
- Scope-gated CLI with a banner and authorized-use disclaimer.
- OSINT (passive): `dns`, `whois`, `certs` (crt.sh), `fingerprint`, `emails`, `user` (16 platforms), and an `osint` meta-sweep.
- Recon (active): `ports` (TCP connect), `subs` (DNS brute), `dirs` (content discovery with soft-404 filtering).
- Defense: `headers` (security-header grade), `tls` (certificate &amp; protocol inspection).
- Credentials (active): `brute` for HTTP form and Basic auth, with baseline detection and rate limiting.
- `scope` command and `~/.specter/scope.json` with domain/subdomain/CIDR matching; lab/private hosts always allowed.
- JSON and self-contained HTML reports via `--json` / `-o`.
- Concurrency pool with optional requests-per-second rate limiting. Zero dependencies.

[0.1.0]: https://github.com/enigmavibes/specter/releases/tag/v0.1.0
