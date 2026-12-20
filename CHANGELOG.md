# Changelog

All notable changes are documented here, following [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and [Semantic Versioning](https://semver.org/).

## [1.0.0] - 2026-12-20

### Added
- **Localized command palette** — the interactive shell shows matching commands with one-line descriptions, in French or English (auto-detected; `lang fr|en` to switch).
- **Optional local AI (`ai`)** — summarize/explain a target's saved findings with a self-hosted model via **Ollama** (`SPECTER_AI_URL`/`--model`); nothing is sent to any third party. Also available in the shell as `ai [question]`. Scoped to authorized-recon summarization only.
- **`typo <domain>`** — typosquatting: generates look-alike domains and reports the registered ones (anti-phishing / brand protection).
- **CI gating** — `--fail-on <low|medium|high>` exits non-zero when a finding meets the threshold.

### Changed
- 40 native modules + the `recon`, `org` and `surface` sweeps. First stable **1.0** release.

## [0.9.0] - 2026-12-20

### Added
- **Network map** in HTML reports — `surface` (and any run producing graph data) now renders an inline SVG map linking the domain, its IPs and hosts.
- **`org <domain>`** — organization exposure sweep: dorks + robots + exposed secrets + cloud buckets, compiled into one report.

### Changed
- 38 modules plus the `recon`, `org` and `surface` sweeps.

## [0.8.0] - 2026-12-20

### Added
- **`surface <domain>`** — attack-surface mapping pipeline: subdomains (Certificate Transparency, optional DNS brute) → resolution → live web-host probing (status, title, server, tech), compiled into one host table/report. Scope-gated.
- **SARIF export** (`-o report.sarif`) — findings with a severity become SARIF results (high→error, medium→warning, low→note) for CI / code-scanning dashboards.

### Changed
- 38 native modules, plus the `recon` and `surface` sweeps.

## [0.7.0] - 2026-12-20

### Added
- **Persistent workspaces** — `--save` appends any command's findings to a per-target store; `workspace list|show|report|clear` manages them and exports the whole engagement at once. In the shell, setting a target with `use` auto-saves.
- **Executive summary** at the top of every HTML report (high/medium/low counts + notable findings).
- **Markdown reports** — write `-o report.md` for a Markdown document.
- New modules: **`github`** (public user/org recon + top repos), **`favicon`** (Shodan favicon-hash pivot), **`asn`** (ASN owner + announced IP prefixes via RIPEstat).

### Changed
- 37 native modules + the `recon` sweep.

## [0.6.0] - 2026-12-20

### Added
- **`recon <domain>`** — a full passive investigation that runs 15+ OSINT/web/intel modules (DNS, WHOIS, IP, reverse-IP, Shodan, certs, fingerprint, headers, CORS, cookies, WAF, email, takeover, robots, Wayback, secrets, links) and compiles **one report**.
- **Investigation report in the shell** — the interactive shell now accumulates every command's findings; `report [file]` (and automatically on exit) writes a single HTML document with everything collected.
- **Polished shell UI** — boxed welcome panel and logo, Claude-Code-style.
- Adopted the improved **`cors`** module (HTTP methods + CORS) contributed by @Phantom6Paradise7.
- `user` now checks ~40 platforms; bigger built-in password dictionary.

### Improved
- **`brute`** dictionary attack: automatic **CSRF token** extraction and **session-cookie** handling, **JSON login** support (`--json-body`), and more robust success/failure detection.

## [0.5.0] - 2026-12-20

### Added — deeper OSINT reach
- **`links`** — OSINT resource launcher: detects the target type (domain/IP/email/username/phone) and prints curated links to specialised OSINT sites (crt.sh, Shodan, Censys, VirusTotal, HIBP, Hunter, WhatsMyName, Wayback, and more).
- **`phone`** — offline phone-number analysis: country, calling code, national/E.164 format and a line-type hint, plus verification links.
- **`reverseip`** — find other domains hosted on the same IP.
- **`gravatar`** — resolve the public Gravatar profile and linked accounts for an email.

### Changed — richer interactive CLI
- The shell now accepts **slash commands** (`/osint example.com`), Claude-Code style, alongside the bare form.
- New **`report [file]`** built-in saves the last command's results as HTML or JSON.
- 34 native modules in total.

## [0.4.0] - 2026-12-20

### Added — new security domains
- **Email security**: `email` — SPF, DMARC, DKIM (common selectors), MTA-STS and BIMI posture, with spoofing-risk grading.
- **Network intel**: `ip` — GeoIP, ASN and network owner (ipwho.is, no key).
- **Vulnerability intel**: `cve` — look up a CVE by ID or search by keyword via the NVD 2.0 API (no key), with CVSS and references.
- **Cloud security**: `bucket` — enumerate S3 / GCS / Azure buckets for a name and flag publicly listable ones.
- **Crypto & data**: `decode` — offline base64/hex/url/rot13 decode & encode, JWT decoding and hash identification.
- **Credential hygiene**: `pwned` — check a password against HaveIBeenPwned using k-anonymity (only a SHA-1 prefix is sent; the password never leaves your machine).
- **Web/session security**: `cookies` — audit Secure / HttpOnly / SameSite flags.

### Changed
- 30 native modules across OSINT, recon, web, email, cloud, vuln-intel, crypto and credentials.
- `osint` sweep now includes the email-security audit.

## [0.3.0] - 2026-12-20

### Added
- **`git`** module — detect an exposed `.git/` directory and report what it leaks (HEAD, config remote, index, logs).
- **`robots`** module — read `robots.txt` and `sitemap.xml` to surface hidden paths and URLs (passive).
- **`user`** now checks ~30 platforms (added Steam, SoundCloud, Last.fm, Chess.com, LeetCode, Kaggle, Docker Hub, Behance, Linktree, Buy Me a Coffee, Telegram, TryHackMe, Bluesky).
- Improved **`cors`** module (community contribution by @Phantom6Paradise7): now also audits risky HTTP methods (PUT/DELETE/TRACE), the `null` origin and the OPTIONS preflight.

### Changed
- 24 native modules in total.

## [0.2.0] - 2026-12-20

### Added
- **Interactive shell** — running `specter` with no command opens a custom REPL with a live prompt, `use`/`set`/`authorize` built-ins, tab-completion and history.
- **External tool integration** — `doctor` lists which tools (nmap, nuclei, httpx, subfinder, ffuf, gobuster, nikto, sslscan, wafw00f, …) are installed, `install <tool>` installs one via your package manager, and each tool runs as a scope-gated passthrough (e.g. `specter nmap -sV host`).
- **New OSINT modules**: `wayback` (archived URLs), `shodan` (InternetDB — open ports/CVEs/hostnames, no key), `dorks` (offline Google/Bing dork generator).
- **New recon modules**: `spider` (same-origin crawler), `vhost` (virtual-host discovery).
- **New web-security modules**: `cors` (reflected/permissive CORS), `waf` (WAF/CDN detection), `takeover` (dangling-CNAME subdomain takeover), `secrets` (exposed keys/tokens in page + JS).
- Session-scoped authorization (`authorize` in the shell) so an approved target clears the gate for the whole session without editing the scope file.

### Changed
- `osint` sweep now also runs the security-headers audit.
- 21 native modules and 16 external-tool integrations in total.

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

[1.0.0]: https://github.com/enigmavibes/specter/releases/tag/v1.0.0
[0.9.0]: https://github.com/enigmavibes/specter/releases/tag/v0.9.0
[0.8.0]: https://github.com/enigmavibes/specter/releases/tag/v0.8.0
[0.7.0]: https://github.com/enigmavibes/specter/releases/tag/v0.7.0
[0.6.0]: https://github.com/enigmavibes/specter/releases/tag/v0.6.0
[0.5.0]: https://github.com/enigmavibes/specter/releases/tag/v0.5.0
[0.4.0]: https://github.com/enigmavibes/specter/releases/tag/v0.4.0
[0.3.0]: https://github.com/enigmavibes/specter/releases/tag/v0.3.0
[0.2.0]: https://github.com/enigmavibes/specter/releases/tag/v0.2.0
[0.1.0]: https://github.com/enigmavibes/specter/releases/tag/v0.1.0
