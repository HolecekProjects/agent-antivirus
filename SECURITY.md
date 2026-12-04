# Security policy

agent-antivirus is a static, heuristic scanner. A sample that gets past it is a bug we want to fix.

## Reporting a detection bypass

Please report bypasses **privately** through GitHub:
**Security → Report a vulnerability** on
[HolecekProjects/agent-antivirus](https://github.com/HolecekProjects/agent-antivirus/security/advisories/new).
Do not open a public issue for a working bypass until it is fixed.

Helpful to include:

- the smallest sample that shows the problem (a few lines of `SKILL.md`, a tool description or a script),
  with any real payload, URL or credential replaced by a placeholder (`https://example.invalid`, `FAKE_TOKEN`);
- what the sample would do if an agent followed it or the code ran;
- the command and scanner version (`scan.py --version`) and what the scanner reported;
- optionally, a suggested rule or test.

Please **do not** send live malware, real stolen data or working exploit chains against third parties. A
description plus a defanged sample is enough.

## Also in scope

- The scanner executing, importing or installing anything from a scanned target.
- Escapes from archive extraction (zip-slip, symlinks), or remote fetching running repository hooks or package
  install scripts.
- The startup hook blocking or crashing Claude Code, or writing outside `~/.agent-antivirus` and
  `~/.claude/settings.json` (standalone mode only).

## Out of scope

- False positives: please open a normal issue, ideally with the line that triggered them.
- Findings in the scanner's own source (it contains its detection signatures by design).

## Response

This is a small volunteer project. Expect an acknowledgement within about a week. Fixes ship as a new release
with a regression test, and reporters are credited in the changelog unless they prefer otherwise.

## Supported versions

Only the latest release receives fixes.
