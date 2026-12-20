# Security &amp; responsible use

## Acceptable use

specter is a tool for **authorized** security work only: systems you own, a signed pentest
engagement, an in-scope bug-bounty target, a CTF, or your own lab. Using it against systems
you are not permitted to test is illegal in most jurisdictions and is not a supported use case.

By design, specter:

- gates every active module (port scan, subdomain/content discovery, credential testing)
  behind an authorization check — lab/private host, scope file, or an explicit
  `--i-am-authorized` flag that is recorded locally;
- ships **no exploits, payloads, malware, evasion or anti-detection** features;
- has **no mass-targeting** capability and defaults to polite concurrency and rate limits;
- keeps everything local — it makes only the network requests needed for the task you run.

Please keep contributions within this scope (see CONTRIBUTING.md).

## Reporting a vulnerability in specter

If you find a security issue in specter itself (for example, a way its output could be used
to attack the user running it), please report it privately via
[GitHub Security Advisories](https://github.com/enigmavibes/specter/security/advisories/new)
rather than a public issue. You'll get a response within a few days.
