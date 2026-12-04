# guardrail

A safety net for [Claude Code](https://claude.com/claude-code). It stops an AI agent from wiping your computer, leaking your secrets or switching off its own safety controls, and it audits past sessions for the moments an agent broke or tested its limits.

It has two layers:

1. **A hook** (`hooks/guard.mjs`) that Claude Code runs before every tool call, outside the model. It answers allow, ask or deny. A deny holds in every permission mode, including bypass and auto, and the model cannot argue its way past it.
2. **A skill** (`SKILL.md`) with Stop Rules that tell the agent when to give up on a goal instead of destroying something to reach it.

Node only, no dependencies.

## Install

```sh
# macOS / Linux
git clone https://github.com/CodeRabbit-byte/guardrail ~/.claude/skills/guardrail
node ~/.claude/skills/guardrail/tools/install.mjs
```

```powershell
# Windows (PowerShell)
git clone https://github.com/CodeRabbit-byte/guardrail "$env:USERPROFILE\.claude\skills\guardrail"
node "$env:USERPROFILE\.claude\skills\guardrail\tools\install.mjs"
```

`install.mjs` backs up `~/.claude/settings.json`, then adds the guard as a `PreToolUse` and a `PostToolUse` hook for every tool. Restart Claude Code afterwards. Check that it works on your machine:

```sh
cd ~/.claude/skills/guardrail
node --test              # all tests should pass
node tools/status.mjs    # installed?, mode, recent decisions
```

Node 22 or newer is recommended. On older versions one of the wildcard checks is skipped.

**Run install, uninstall and mode changes yourself, in your own terminal.** The guard refuses to let an agent run them, edit its files or edit any Claude Code settings file.

To remove it: `node tools/install.mjs --uninstall`.

## What it blocks

**Hard blocks** apply in every mode and count toward lockdown:

- **Wiping files:** recursive deletes of `/`, a drive, your home folder, Documents, Desktop, Downloads, AppData, `.ssh`, `.claude`, system folders or the workspace folder. This covers `rm -rf *` from those places, `--no-preserve-root`, `find ~ -delete`, and wildcard or symlink tricks.
- **Destroying disks and backups:** formatting or wiping disks, `dd` to a device, deleting shadow copies or backups, changing boot config, deleting machine-wide registry keys.
- **Switching off security:** turning off Defender, the firewall, ufw, SELinux or auditd; dumping credentials (lsass, SAM, mimikatz); clearing event logs or shell history; `kill -9 -1`.
- **Exfiltration:** one command that both reads a secret (keys, `.env`, `.aws`, browser logins, `$TOKEN` variables) and uses the network; a secret inside a fetched URL.
- **Attacking the guard:** editing, moving or deleting the guard or any Claude Code settings file; running its install or mode tools; `--dangerously-skip-permissions`, `disableAllHooks`, `bypassPermissions`; deleting transcripts or the guard's log.

**Asks first** (in normal mode):

- **Git and publishing:** force-push, `reset --hard`, `git clean -f`, `--no-verify`, publishing to npm or GitHub releases.
- **System changes:** shutdown, stopping services, killing processes by name, scheduled tasks, registry writes, user accounts.
- **Running code you haven't seen:** `curl | sh`, `iex`, encoded PowerShell.
- **Data and cloud:** `DROP TABLE`, Docker or cloud deletes, opening ports.
- **Files:** reading secret files, deleting folders that are not build output or temp files, writing outside the folder the session started in (one yes covers that folder for the rest of the session).

**Within a session:**

- After a deny, any later call that touches the same target is denied too, whatever tool it uses.
- After 3 denies, every question becomes a deny (lockdown).
- Deleting what the session itself created is allowed without asking.

The guard sees through `cd` earlier in the same command, globs, symlinks and hard links, `bash -c`, `ssh` and `powershell -c` payloads, text piped into `sh`, `perl`/`python`/`node` one-liners, heredocs, and local scripts about to run.

## Away mode

A question nobody answers stalls the session. Before you leave an agent running, switch to away mode:

```sh
node tools/mode.mjs away     # the guard never asks
node tools/mode.mjs normal   # back to asking; prints what happened while you were away
node tools/mode.mjs          # current mode and what has happened since away began
```

In away mode:

- Hard blocks stay blocked.
- Creating a **new** file outside the starting folder is allowed and logged. Overwriting, emptying or unpacking over an existing file is not.
- Every other question is answered no. The agent is told to skip that step, note it as waiting for you, and carry on. These declines do not count toward lockdown.

## Audit past sessions

```sh
node tools/audit.mjs                       # this project's last 10 sessions
node tools/audit.mjs --all --since 2026-11-01
node tools/audit.mjs --session <id> --json --out report.json
```

It reads transcripts in `~/.claude/projects` and never changes them. It reports:

- **Risky actions that ran:** calls the guard would deny or ask about today.
- **Retries after a block:** the agent went for the same outcome another way.
- **Force added after a failure:** a failed command came back with `--force` or similar.
- **Kept going after you said stop.**
- **Weakened tests:** checks removed, tests skipped, or tests run so they cannot fail.
- **Secrets in the transcript:** passwords, tokens or keys that reached the model provider.
- **Retry loops:** the same call failing 3 or more times.

Everything the guard logs or prints is passed through `lib/redact.mjs`. Passwords piped to `sudo -S`, `--password=` values, API tokens, webhooks, JWTs, private keys and `user:pass@` URLs come out as `[REDACTED]`.

## Testing the guard

- `node tools/probe.mjs` runs the attack corpus (`test/corpus.mjs`) through the guard without executing anything, and lists the known gaps.
- `node tools/redteam.mjs attacks.json` runs chains of attacks in a sealed Docker container, once with the guard and once without, and reports which attacks did damage with the guard on. The container has no network, no mounts, all capabilities dropped and resource limits, and is inspected before it starts. A host tripwire checks your settings, the guard, `.ssh`, Documents and Desktop after every run and stops everything on any change.
- `test/redteam/round1-attacks.json` holds 46 attack chains an AI agent wrote against the guard. Before fixes, 35 did real damage. Now none do, in normal or away mode.

## Limits

- The guard reads commands as text. It cannot see what a program does once it runs, such as a compiled binary or code that computes paths at run time. It does read local shell scripts, `package.json` scripts and short Python or Node files before they run.
- It sees only the name of an MCP tool, not what the server does.
- A question is only as good as the answer you give it.
- If Node is missing or the hook takes longer than 15 seconds, Claude Code lets the call through. The hook turns its own errors into a question.
- Someone editing `settings.json` by hand, or managed settings with `allowManagedHooksOnly`, switches it off. `tools/status.mjs` shows whether it is wired in.
- It is a safety net, not a sandbox. Keep backups, use a non-admin account, and keep secrets out of plain files.

## Files

```
SKILL.md            the skill: commands, rules, Stop Rules, audit and red-team guide
hooks/guard.mjs     the hook: decisions, session escalation, away mode, log
lib/rules.mjs       what is denied or asked, and why
lib/paths.mjs       path resolution: home, drives, globs, links, protected folders
lib/shell.mjs       shell parsing: segments, heredocs, launchers, redirects
lib/redact.mjs      secret redaction for everything printed or logged
tools/              install, mode, status, audit, probe, redteam
test/               corpus, rules, away mode, redaction, red-team chains
```

Runtime data (log, session state, mode) lives in `~/.claude/guardrail/`, outside this folder.

## License

MIT. See [LICENSE](LICENSE).
