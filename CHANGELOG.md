# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [1.0.1] - 2026-12-04

### Fixed
- `--install-hook` no longer rewrites or extends an existing `baseline.json`. Re-running it (or switching
  from the standalone skill to the plugin hook) used to silently accept every current finding, including ones
  nobody had reviewed. A baseline is now created only when none exists; new findings are accepted explicitly
  with `--installed --update-baseline`.
- `--help` crashed with `UnicodeEncodeError` on non-UTF-8 consoles (English Windows, cp1252/cp437).

## [1.0.0] - 2026-12-04

First public release.

### Added
- Claude Code plugin marketplace (`.claude-plugin/marketplace.json`) with the `agent-antivirus` plugin:
  the skill, the `/agent-antivirus:scan <target>` command and an optional SessionStart hook.
- The plugin hook is **off by default**. `scan.py --install-hook` enables it with a flag file in
  `~/.agent-antivirus/` and does not touch `settings.json`. It is started through `${CLAUDE_PLUGIN_ROOT}`
  and finds `python3`/`python` at runtime with a command that works in bash and Windows PowerShell 5.1.
- `SKILL.md` for both Claude Code and the Claude apps: an uploaded file in the sandbox, a request to upload
  when the network fails, and no hook or `--installed` there.
- GitHub targets pinned to a commit SHA (`/tree/<40-hex sha>`).
- Context-aware severity: mentions in permission deny-lists, comments, lists of file names, quoted examples
  in security write-ups, minified bundles and CI files are lowered and tagged instead of raised as HIGH/CRITICAL.
- Release zip (`agent-antivirus.zip`, skill folder only), a SARIF self-check of the release, and CI on
  Ubuntu, macOS and Windows with Python 3.9 and 3.13.
- False-positive benchmark on `anthropics/skills`, the official Claude Code plugins and 10 MCP servers
  ([docs/benchmark.md](docs/benchmark.md)); regression tests for bypasses and for benchmark false positives.

### Changed
- Tightened PI06, PE03, PE04, CR05, PI01, PI02, PI08, PI09, EX01, DE01, CR01–CR06, CR09, OB01, OB02 and EX04
  (details in the benchmark).

### Scanner features carried over from the pre-release versions
- Rules for prompt injection, MCP tool poisoning and rug pull, credential access, exfiltration and reverse
  shells, persistence, obfuscation, destructive commands, surveillance and hidden Unicode.
- Python AST taint analysis; safe extraction of `.zip/.skill/.plugin/.dxt/.mcpb/.tar.gz/.whl`.
- Remote targets: GitHub, `npm:`, `pypi:`.
- `--installed` inventory of Claude Code and Claude Desktop.
- Baseline with `--new-only`; hash-bound `ignore.txt` with `--pin-ignores`; per-file cache.
- JSON and SARIF 2.1.0 output.

[1.0.1]: https://github.com/HolecekProjects/agent-antivirus/releases/tag/v1.0.1
[1.0.0]: https://github.com/HolecekProjects/agent-antivirus/releases/tag/v1.0.0
