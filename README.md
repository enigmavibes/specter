<div align="center">

<img src="https://raw.githubusercontent.com/enigmavibes/specter/main/assets/logo-256.png" alt="specter" width="130">

# specter

### One CLI for authorized pentesting, OSINT and defensive security.

Recon, content &amp; subdomain discovery, credential testing and security audits —
in a single cross-platform tool with **zero dependencies**, **scope-gated by design**.

[![npm](https://img.shields.io/npm/v/@enigmavibes/specter?style=flat-square&color=8a4bff&label=npm)](https://www.npmjs.com/package/@enigmavibes/specter)
[![CI](https://img.shields.io/github/actions/workflow/status/enigmavibes/specter/ci.yml?style=flat-square&label=CI)](https://github.com/enigmavibes/specter/actions/workflows/ci.yml)
![node](https://img.shields.io/badge/node-%E2%89%A518-3c873a?style=flat-square)
![deps](https://img.shields.io/badge/dependencies-0-8a4bff?style=flat-square)
![platforms](https://img.shields.io/badge/Linux%20·%20macOS%20·%20Windows- ?style=flat-square&color=444)
[![license](https://img.shields.io/badge/license-MIT-blue?style=flat-square)](LICENSE)

**[🌐 Website](https://enigmavibes.github.io/specter/)** · **[📦 npm](https://www.npmjs.com/package/@enigmavibes/specter)**

<img src="https://raw.githubusercontent.com/enigmavibes/specter/main/assets/banner.png" alt="specter banner" width="100%">

</div>

## ⚠️ Authorized use only

specter is for security professionals and students testing systems **they own or are explicitly permitted to assess** — pentest engagements, bug-bounty scope, CTFs and home labs. Unauthorized scanning, access or credential testing is illegal in most countries.

Active modules (port scan, subdomain/content discovery, credential testing) are **blocked unless the target is authorized**: it must be a local/lab host, be in your scope file, or you must pass `--i-am-authorized`. Passive OSINT works anywhere because it only queries public data. There's no mass-targeting, no evasion, and no bundled exploits.

## Install

```bash
# run without installing
npx @enigmavibes/specter osint example.com

# or install globally for the `specter` command
npm install -g @enigmavibes/specter
specter            # launches the interactive shell
```

Needs **Node.js 18+**. Works the same on Linux, macOS and Windows.

## Interactive shell

Run `specter` with no command and you get a custom interactive shell (think `msfconsole`, but friendlier):

```
specter ▸ use example.com
specter (example.com) ▸ osint
specter (example.com) ▸ headers
specter (example.com) ▸ authorize example.com   # scope just this session
specter (example.com,auth:1) ▸ dirs
```

Commands work bare or with a leading slash (`/osint example.com`), Claude-Code style, with a **localized command palette** (French/English, auto-detected; switch with `lang fr|en`). Built-ins: `use`/`unuse` (default target), `set`/`unset` (default flags), `authorize`, `report [file]` (save the last result), `scope`, `doctor`, `status`, `commands`, `help`, `exit`. Tab-completion and history included.

## 40 modules + `recon` · `surface` · `org`

| | Command | What it does |
|---|---|---|
| 🛰️ | `osint <domain>` | Passive sweep: DNS + WHOIS + certs + fingerprint + headers |
| 🌐 | `dns <domain>` | A / AAAA / MX / NS / TXT / SOA / CAA + reverse DNS |
| 📜 | `whois <domain\|ip>` | Registration data via IANA referral |
| 🔏 | `certs <domain>` | Subdomains from Certificate Transparency (crt.sh) |
| 🖐️ | `fingerprint <url>` | Status, title, headers and detected tech stack |
| 📧 | `emails <url>` | Harvest e-mails from a page (incl. obfuscated) |
| 👤 | `user <name>` | Find a username across ~30 public platforms |
| 🕰️ | `wayback <domain>` | Historical URLs from the Wayback Machine |
| 🛰️ | `shodan <ip\|domain>` | Open ports, CVEs &amp; hostnames via Shodan InternetDB (no key) |
| 🔎 | `dorks <domain>` | Generate Google/Bing OSINT dork URLs (offline) |
| 🤖 | `robots <url>` | Read robots.txt &amp; sitemap.xml for hidden paths |
| 🔌 | `ports <host>` | TCP connect scan (top ports or a custom range) |
| 🧭 | `subs <domain>` | Brute-force subdomains via DNS |
| 📂 | `dirs <url>` | Content discovery with soft-404 filtering |
| 🕷️ | `spider <url>` | Crawl same-origin links to map a site |
| 🧱 | `vhost <url>` | Virtual host discovery via the Host header |
| 🛡️ | `headers <url>` | Grade a site's HTTP security headers |
| 🔐 | `tls <host>` | Inspect certificate, protocol and expiry |
| 🔀 | `cors <url>` | Detect permissive / reflected CORS |
| 🧯 | `waf <url>` | Detect a WAF / CDN in front of a site |
| 👻 | `takeover <host>` | Dangling-CNAME / subdomain-takeover check |
| 🔑 | `secrets <url>` | Scan a page &amp; its JS for exposed keys/tokens |
| 📁 | `git <url>` | Detect an exposed .git directory |
| 🗝️ | `brute <url>` | Dictionary attack — form/JSON/Basic, auto CSRF &amp; session handling |
| ✉️ | `email <domain>` | Email anti-spoofing audit (SPF, DMARC, DKIM, MTA-STS) |
| 🍪 | `cookies <url>` | Cookie security flags (Secure, HttpOnly, SameSite) |
| 🌍 | `ip <ip\|domain>` | GeoIP, ASN and network owner |
| 🧨 | `cve <id\|keyword>` | CVE lookup &amp; search via NVD (no key) |
| ☁️ | `bucket <keyword>` | Enumerate S3/GCS/Azure buckets, flag public ones |
| 🧪 | `decode <value>` | Offline: base64/hex/url/rot13, JWT, hash-id (crypto toolkit) |
| 🔓 | `pwned <password>` | Breach check via HIBP k-anonymity (password never sent) |
| 🧭 | `links <target>` | OSINT launcher: curated links to specialised OSINT sites |
| ☎️ | `phone <+number>` | Phone number country, format &amp; type (offline) + verify links |
| 🔁 | `reverseip <ip\|domain>` | Other domains sharing the same IP |
| 🪞 | `gravatar <email>` | Public Gravatar profile &amp; linked accounts for an email |
| 🪤 | `typo <domain>` | Typosquatting — registered look-alike domains (anti-phishing) |
| 🤖 | `ai <target>` | Summarize a target's saved findings with a **local** AI (Ollama) |
| 🐙 | `github <user\|org>` | Public GitHub profile, orgs &amp; top repositories |
| 🎯 | `favicon <url>` | Shodan favicon hash to pivot to other hosts |
| 🛰️ | `asn <AS\|ip\|domain>` | ASN owner &amp; announced IP prefixes (attack surface) |

## External tools

specter also drives the tools you already have installed — nmap, nuclei, httpx, subfinder, ffuf, gobuster, and more:

```bash
specter doctor              # see what's installed and what's missing
specter install nmap        # install via your package manager (apt/brew/winget/go…)
specter nmap -sV example.com   # passthrough — scope-gated like native modules
```

specter ships none of these binaries; it detects and integrates whatever is on your `PATH`.

## Quickstart

```bash
# Recon a domain you're assessing
specter osint target.com -o report.html        # full passive sweep → HTML report

# Add it to your authorized scope, then go active
specter scope add target.com
specter subs target.com --rate 20
specter ports target.com --ports 1-1024 --concurrency 200
specter dirs https://target.com --ext php,bak -o dirs.json

# Defensive: audit your own site
specter headers https://my-site.com
specter tls my-site.com

# OSINT on a handle
specter user someuser

# Credential testing on a lab login (form POST)
specter brute http://lab.local/login --users admin --fail "Invalid"
```

## Scope &amp; authorization

Active modules check the target against your scope before running:

```bash
specter scope add target.com      # a domain also covers its subdomains
specter scope add 10.0.0.0/8      # CIDR ranges work too
specter scope list
specter scope remove target.com
```

- **Always allowed**, no scope needed: `localhost`, private ranges (`10/8`, `192.168/16`, …) and lab suffixes (`.local`, `.test`, `.lan`).
- **One-off authorized target** not in your scope: add `--i-am-authorized` (recorded with a timestamp in `~/.specter/scope.json`).
- **Passive OSINT** (`dns`, `whois`, `certs`, `fingerprint`, `emails`, `user`) never needs a scope — it only reads public data.

## Reports

Any command can write a report with `-o`:

```bash
specter recon target.com -o report.html   # full investigation → one HTML report
specter surface target.com -o surface.html # attack-surface map
specter dirs https://target.com -o out.md  # Markdown report
specter headers https://site.com -o out.sarif # SARIF for CI / code-scanning
specter headers https://site.com --fail-on high  # exit non-zero for CI gating
specter headers https://site.com --json    # JSON to stdout, for piping
```

Reports open with an **executive summary** (high/medium/low counts + notable findings), and `surface`/`recon` add a **network map** (domain ↔ IP ↔ hosts). Add `--save` to any command to append its findings to a persistent **workspace** per target, then export the whole engagement at once:

```bash
specter recon target.com --save
specter dirs https://target.com --save
specter workspace report target.com engagement.html
```

## Common options

```
-o, --out <file>       Write a .json or .html report
    --json             Print results as JSON to stdout
-w, --wordlist <file>  Custom wordlist (subs, dirs, brute)
    --concurrency <n>  Parallel workers
    --rate <n>         Max requests per second (be polite)
    --timeout <ms>     Per-request timeout
    --i-am-authorized  Confirm you may actively test an out-of-scope target
    --resolver <ip>    DNS resolver(s) for dns/subs
    --ports <spec>     top | 22,80,443 | 1-1024
    --ext <list>       Extensions to append in dirs, e.g. php,txt,bak
    --no-banner        Hide the banner
```

Run `specter <command> --help` for a command's own options.

## Why another tool?

Most workflows mean juggling a dozen separate binaries. specter bundles the everyday recon/OSINT/defense tasks into one consistent CLI that installs in seconds, runs anywhere Node runs, ships zero dependencies (nothing to audit but the source), and refuses to touch a target you haven't authorized.

It is **not** a replacement for nmap/Burp/Metasploit on a serious engagement — it's the fast, scriptable, teachable Swiss-army knife for the 80% you reach for first.

## Contributing

New modules, OSINT sources, wordlists and translations are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md), and please read the responsible-use rules in [SECURITY.md](SECURITY.md).

A ⭐ helps other people find it.

## License

[MIT](LICENSE) — provided for lawful, authorized security work only. You are responsible for how you use it.
