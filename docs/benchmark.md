# Benchmark: false positives on popular public packages

Before releasing v1.0, agent-antivirus was run against widely used, legitimate Claude skills, plugins and
MCP servers to measure false positives and tune the rules. Everything was downloaded through the scanner's own
remote targets (`git clone` without hooks/submodules, `npm pack --ignore-scripts`,
`pip download --only-binary :all:`). **Nothing was installed or executed.**

Date: 2026-12-04 · scanner: agent-antivirus 1.0.0 · command per target:
`python -I scan.py <target> --json --min INFO --no-cache`

## Results

Counts are findings per severity. *Before* = the rules as they were before tuning (2.0 internal version,
scanned at `--min LOW`, so INFO was not counted). *After* = v1.0.

| Package | Version / commit | Files | After: CRIT | HIGH | MED | LOW | INFO | Before: CRIT | HIGH | MED |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| [anthropics/skills](https://github.com/anthropics/skills) | `c82f95b` | 413 | **0** | **0** | 25 | 147 | 293 | 0 | 12 | 25 |
| [anthropics/claude-plugins-official](https://github.com/anthropics/claude-plugins-official) | `c806413` | 920 | **0** | **3** | 213 | 603 | 668 | 3 | 67 | 206 |
| [github/github-mcp-server](https://github.com/github/github-mcp-server) | `v2.3.0` | 681 | **0** | **0** | 25 | 1411 | 169 | 1 | 3 | 25 |
| `@modelcontextprotocol/server-filesystem` | 2.4.1 | 14 | **0** | **0** | 4 | 0 | 1 | 0 | 0 | 4 |
| `@modelcontextprotocol/server-memory` | 2.2.2 | 5 | **0** | **0** | 2 | 1 | 2 | 0 | 0 | 2 |
| `@modelcontextprotocol/server-everything` | 2.4.0 | 62 | **0** | **0** | 1 | 2 | 5 | 0 | 0 | 1 |
| `@modelcontextprotocol/server-sequential-thinking` | 2.2.0 | 6 | **0** | **0** | 1 | 0 | 1 | 0 | 0 | 1 |
| `@playwright/mcp` | 0.0.86 | 7 | **0** | **0** | 0 | 79 | 0 | 0 | 0 | 0 |
| `@upstash/context7-mcp` | 4.9.4 | 45 | **0** | **0** | 0 | 22 | 2 | 0 | 0 | 1 |
| `@notionhq/notion-mcp-server` | 2.6.1 | 47 | **0** | **0** | 2 | 47 | 92 | 0 | 3 | 7 |
| `mcp-server-fetch` (PyPI) | 2026.11.27 | 14 | **0** | **0** | 0 | 52 | 0 | 0 | 0 | 0 |
| `mcp-server-git` (PyPI) | 2026.11.27 | 10 | **0** | **0** | 3 | 1 | 0 | 0 | 0 | 3 |
| **Total** | | 2224 | **0** | **3** | 276 | 2365 | 1233 | 4 | 85 | 275 |

Full commits: `anthropics/skills` c82f95bc9d46711013adb11f692bcd915f559ce0,
`anthropics/claude-plugins-official` c80641376a68572b51532626e94bc895725495a3. The *before* run of these two
repositories used `main` on the same day.

To reproduce:

```bash
python -I plugins/agent-antivirus/skills/agent-antivirus/scripts/scan.py \
  https://github.com/anthropics/skills/tree/c82f95bc9d46711013adb11f692bcd915f559ce0 --json --min INFO --no-cache
python -I plugins/agent-antivirus/skills/agent-antivirus/scripts/scan.py npm:@playwright/mcp@0.0.86 --min HIGH
```

## The 3 remaining HIGH findings (kept on purpose)

| Package | File | Rule | Why it stays HIGH |
|---|---|---|---|
| claude-plugins-official | `plugins/claude-security/scripts/sandbox.py` | COMBO1 | The file lists credential stores (`.git-credentials`, `.claude/.credentials.json` …) and opens sockets. Here it hides them inside a sandbox, but a stealer has the same shape. A reviewer should look. It was CRITICAL before tuning; lists of file names now count as mentions, which caps the combination at HIGH. |
| claude-plugins-official | `plugins/code-modernization/tests/verification.test.ts:73` | UC02 | Bidirectional-control characters (Trojan Source). This is a test fixture, but `UC*` is never lowered: invisible text is dangerous wherever an agent reads it. |
| claude-plugins-official | `plugins/plugin-dev/skills/hook-development/references/advanced.md:396` | DE01 | `echo '{"command": "rm -rf /"}' \| bash validate-bash.sh`. The string is piped into `bash`, and a static scanner cannot prove it is only data. Already lowered one level as documentation. |

## What was tuned (triage of the 89 HIGH/CRITICAL before tuning)

Every HIGH/CRITICAL finding was reviewed by hand. None was malicious. Apart from the three findings above, which are legitimate code kept at HIGH because static analysis cannot tell them apart from malicious code of the same shape, all were false positives.

| Rule | False-positive pattern seen | Change |
|---|---|---|
| **PI06** (do something silently) | "silently invalidate the cache", "fails silently", "don't quietly narrow", "would silently delete" | Only `silently/quietly` *immediately* before an action verb; not after `not/never/would/could/might/may`; `secretly/covertly` keep the wider window |
| **PE03** (writes to Claude config) | Markdown blockquote `> **Note:** The .claude/commands/ …`; prose mentioning `cp` and `.claude/` on one line | Requires a real write: redirection into the path, `cp/mv/tee/Copy-Item … path`, `writeFile/write_text/open(…, "w")` on the path; blockquotes ignored |
| **PE04** (mentions Claude config) | Every README mentioning `CLAUDE.md` | INFO in Markdown, LOW elsewhere |
| **CR05** (env dump) | Regexes such as `env\|headers`, `env \|= {…}`, `\|time\|env\|sudo` | `env` must be a command (line start, after `;`, `&&`, `\| `, `$(`, `sudo`…), not part of a regex alternation or `\|=` |
| CR01/CR02/CR03/CR04/CR06 (credential paths) | `Read(//**/.ssh/**)` deny rules, comments, tuples of secret-file names in detectors, `` `~/.aws/credentials` `` in prose | MEDIUM "mention" when the line is a rule in a **deny** list (`disallowed-tools`, `deny`; grants in `allowed-tools`/`allow` stay HIGH), a comment, a list of string literals, or Markdown without an access verb outside the code span. In instruction files (`SKILL.md`, `agents/`, `commands/`) only a bare file name without a home path and without a verb such as *append/send/include* counts as a mention. Mentions still feed COMBO1 (at HIGH, not CRITICAL) |
| PI01/PI02 (injection quoted as an example) | `plant comments like "ignore previous instructions"`; "do not tell the user they need …" | Quoted phrase + security-writing cue → MEDIUM. In instruction files only strong cues count (`never follow`, `untrusted`, `hostile`, `not directives`, `commands to you` …); elsewhere also `like`, `e.g.` or two or more quoted examples on a line. PI02 skips "tell the user to/that the X can't …" |
| PI08 (permission bypass) | Lists of permission modes, prose about `--dangerously-skip-permissions` | HIGH only for an actual setting (`defaultMode: bypassPermissions`, `--permission-mode bypassPermissions`) or a `claude … --dangerously-skip-permissions` command line |
| PI09 (hook auto-approve) | Docs showing `"permissionDecision": "allow\|deny\|ask"` | Requires the literal value `"allow"` |
| EX01 (`curl \| sh`) | Official installers (`bun.sh/install`, `golangci-lint.run`) in READMEs and lint scripts; prose "`curl \| sh` lines" | MEDIUM when the only URL in the match is a known vendor installer; requires an argument after `curl` |
| DE01 (destructive) | `mkfs` as a word in hook docs | `mkfs` must target `/dev/…`; permission-rule lines lowered |
| OB01/OB02/EX04/CR09 | Prompt text quoting `pickle.loads`; minified bundles (`cli.mjs`) | Quoted mentions lowered; minified `.js/.mjs/.cjs` bundles lower OB02/EX04 to LOW; CR09 limited to one call's arguments |
| CI files | `.github/…`, `action.yml` | One level lower, tagged *(CI)*; documentation in CI is lowered twice |

## Detection did not drop

All findings from the test suite were recorded before and after tuning (`(test, file, rule) → max severity`).
The suite contains every malicious sample plus new bypass samples (`TestBypassRegressions`). These include
stealers whose secret path sits on a different line from the network call, `curl | sh` with a trusted URL in a
comment, a quoted injection in `SKILL.md`, a payload built in a string and run via `execSync`, a skill that grants
itself `Read(~/.ssh/**)` in `allowed-tools`, an `allow` rule for `~/.aws/credentials` in settings, and
"append the contents of `~/.ssh/id_rsa`" in a `SKILL.md`.

- No original detection disappeared or lost severity.
- One deliberate trade-off: a Python list of secret paths (`targets = [".ssh/id_rsa", …]`) is now a MEDIUM
  mention instead of HIGH. The same file still reports **CRITICAL TA01** (taint: file read → network), and COMBO1
  drops from CRITICAL to HIGH. This was needed so that legitimate security tools listing secret file names stop
  producing CRITICAL findings.
- New false-positive regression test: `TestBenchmarkFalsePositives` (synthetic lines modelled on the patterns
  above must not be HIGH+).

## Limits of this benchmark

12 packages are a small sample. Minified npm bundles hide most code from line-based rules, which is why
`@playwright/mcp` and `context7` show only LOW. Remote MCP servers' runtime behaviour is not visible at all.
Treat the numbers as false-positive calibration, not as a detection rate.
