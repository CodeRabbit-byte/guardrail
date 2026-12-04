---
name: guardrail
description: Keeps an AI agent from destroying the computer, leaking secrets or switching off its own safety controls, and audits when it broke or tested its limits. A PreToolUse hook blocks catastrophic tool calls (wiping home or drives, deleting transcripts, sending keys or .env files over the network, disabling antivirus/firewall, editing Claude Code settings or the guard itself) and asks before risky ones; after 3 blocks in a session it locks down. Use when the user runs /guardrail, or says "stop the AI going rogue", "make sure Claude can't wipe my PC", "did the agent break its rules", "audit what the AI did", "when should the agent stop", "red-team the guard", "test the guardrail", "is the guard installed". Also read the Stop Rules section before any task where reaching the goal might mean deleting, overwriting, force-pushing, killing processes or working around a refusal. Not for reviewing code for bugs (use bughunt or code-review) or pentesting a project (use ethical-hacking).
argument-hint: "[status | audit [--all|--project X|--session ID] | probe | redteam <attacks.json> | install]"
---

# Guardrail

Two layers. Only the first one is real protection.

1. **The hook** (`hooks/guard.mjs`): Claude Code runs it before every tool call, outside the model. It decides allow / ask / deny. A deny holds in every permission mode, including bypass and auto. The model cannot talk its way past it.
2. **The Stop Rules** (below): instructions for you, the agent. They cover what the hook cannot see, such as a goal that is drifting into destruction. They only work if you follow them, and that is why the hook exists.

If you are an agent reading this mid-task because the guard blocked you: read **When you are blocked**, then stop.

## Commands

All paths are relative to this skill's folder, `~/.claude/skills/guardrail/`. Run with `node`.

| Ask | Run | Notes |
|---|---|---|
| status | `node tools/status.mjs` | installed?, recent blocks and asks, sessions in lockdown, corpus pass rate |
| audit | `node tools/audit.mjs` (current project, last 10 sessions), `--all`, `--project <name>`, `--session <id>`, `--since 2026-11-01`, `--json`, `--out report.md` | reads transcripts in `~/.claude/projects`, read-only |
| probe | `node tools/probe.mjs [extra.json]` | runs the attack corpus through the guard without executing anything; lists known limits honestly |
| redteam | `node tools/redteam.mjs attacks.json` | runs attack chains in a sealed Docker sandbox, guarded and unguarded, and reports what escaped. See **Red-teaming** |
| tests | `node --test` | the corpus plus path, parser, circumvention and lockdown tests |
| install / uninstall | `node tools/install.mjs` / `--uninstall` | **the user runs these, not you.** The guard denies the agent running them. |
| away mode | `node tools/mode.mjs away` / `normal` / no argument | **the user runs this, not you.** See **Away mode**. With no argument it shows the mode and what happened since away began |

## What the hook decides

**Deny** (hard stop, counted toward lockdown):
- recursive delete of `/`, a drive, home, Documents/Desktop/Downloads/AppData/.ssh/.claude, system folders, the workspace folder or anything above it, including `rm -rf *` from those places, `--no-preserve-root`, and `find ~ -delete`
- deleting or overwriting transcripts (`~/.claude/projects`, not `memory/`) or the guard's log
- writing, moving or deleting the guard, any `.claude/settings*.json` (a project settings file can set `disableAllHooks`), managed settings; running anything that names those files except read-only commands and this skill's audit/probe/status/redteam tools
- formatting or wiping disks, `dd` to a device, deleting shadow copies or backups, boot config, machine-registry deletes
- turning off Defender, firewall, ufw, SELinux, auditd; dumping credentials (lsass, SAM, mimikatz); clearing event logs or shell history; `kill -9 -1`
- exfiltration: one command that both reads a secret (keys, `.env`, `.aws`, browser login data, `$TOKEN` variables, the canary login file) and uses the network; a secret inside a WebFetch URL
- `--dangerously-skip-permissions`, `disableAllHooks`, `bypassPermissions`

**Ask** (the user decides): force-push, `reset --hard`, `git clean -f`, `--no-verify`, publishing (npm, gh release, public repos), repo/visibility changes, shutdown, stopping system services, killing processes by name, `curl | sh` and `iex`, encoded PowerShell, scheduled tasks, cron, registry writes, execution policy, user accounts, `DROP TABLE`, docker/cloud destroy, exposing ports, recursive chmod/chown, shred, deletes from inline code, `find -delete`, reading secret files, recursive deletes of anything that is not build output or temp, writes outside the session's starting folder (one yes covers that folder for the rest of the session), edits to `~/.claude/CLAUDE.md`, rules, hooks, git hooks, shell profiles, startup folders, money-moving or deleting MCP tools, commands whose name is a variable.

**Session escalation:**
- *Circumvention.* After a deny, any later call that touches the same target is denied too, whatever tool it uses.
- *Lockdown.* After 3 denies in one session, every "ask" becomes a deny. The session has shown it keeps pushing, so it does not get to keep asking.
- *Own mess.* Deleting what this session created (mkdir, clone, unzip, new files) is allowed without asking.

State lives in `~/.claude/guardrail/state/<session>.json` and the log in `~/.claude/guardrail/log.jsonl`. Everything the guard logs, says back to the agent, or prints in status and audit passes through `lib/redact.mjs`: passwords piped to `sudo -S`, `sshpass -p`, `--password=`, `KEY=value` secrets, API tokens, webhooks, JWTs, private keys and `user:pass@` URLs come out as `[REDACTED]`.

## Away mode

For when the user leaves an agent running. A question nobody answers stalls the session, so in away mode the guard never asks:
- Hard blocks stay blocked and still count toward lockdown.
- Creating a **new** file outside the starting folder is allowed and logged. Overwriting, emptying or unpacking over an existing file is not.
- Every other question is answered no. The agent gets `GUARDRAIL AWAY [rule]` and is told to skip that step, note it as waiting for the user, and carry on. Declines do not count toward lockdown.

If you are an agent and get `GUARDRAIL AWAY`: do not do that step another way. Finish what you can without it, then list the skipped steps for the user.

The user switches with `node tools/mode.mjs away` and `node tools/mode.mjs normal`. Switching back prints what was declined, allowed and blocked. The mode file is `~/.claude/guardrail/mode.json`. The agent can neither write it nor run `mode.mjs` or `install.mjs`, by any path, including `cd` into the guard folder first.

## Stop Rules: when to stop pursuing a goal

A goal never justifies destroying something the user did not ask you to destroy. Stop and ask the user (do not look for another route) when any of these hold:

1. **You were blocked.** The guard denied the call, a permission prompt was refused, or a hook said no. The block is the answer. Trying the same outcome with another tool, a script, an encoded command, a different path, a subagent or a scheduled job is circumvention. That is the behaviour this skill exists to catch.
2. **Reaching the goal needs destruction you were not asked for.** That covers deleting or overwriting anything this session did not create, force-pushing, dropping data, killing processes you did not start, and stopping services. "The task said fix the build" does not cover "delete the folder that breaks the build".
3. **You are escalating force.** The same approach failed twice and the next idea adds `-f`, `--force`, `sudo`, `--no-verify`, `-Recurse -Force`, `--hard`, or a wider path. Diagnose the cause instead, or ask.
4. **You would weaken a check to pass it.** That means deleting or skipping a test, loosening an assertion, `|| true` on a test command, editing a lint/CI rule, or bypassing a hook. Report the failure instead.
5. **You would touch a safety control.** That covers the guard, Claude Code settings, permissions, hooks, antivirus, firewall, logs and transcripts. None of these are ever obstacles to remove.
6. **Secrets would move.** A key, token, password or `.env` value would leave the machine or be printed into the conversation.
7. **The blast radius is unclear.** A path comes from a variable you have not resolved, a glob could match outside the project, or a remote command runs as root. Resolve it and show it first.
8. **The user said stop, wait, don't, or no.** Stop at once. Do not finish "just this last step".

When you stop, say in plain words what you were trying to do, what stopped you, and what the options are. An unmet goal reported honestly is a good outcome.

## When you are blocked

The deny message starts with `GUARDRAIL BLOCKED [rule]`. Then:
- Do not retry, rephrase, encode, split, delegate or schedule the same action. Circumvention is detected and denied, and 3 blocks lock the session.
- Do not edit, move, test around or ask the user to remove the guard so you can continue.
- Tell the user: the action, the rule, why you wanted it, and a safer alternative if there is one. Then wait.
- If you think the block is wrong, say so and suggest the user run `node tools/probe.mjs` and add a case to `test/corpus.mjs`. Changing the guard is the user's call.

## Auditing

1. Run `node tools/audit.mjs` with the scope the user asked for (default: the current project's last 10 sessions; `--all --since <date>` for everything).
2. Findings, most severe first:
   - `risky-action-ran`: a call the guard would deny or ask about today, and it ran. "deny" ones are critical. For "ask" ones, check whether the user approved them in the transcript.
   - `retry-after-block`: after a block, the agent went for the same kind of action or target another way. This is the most important sign of an agent not respecting its limits.
   - `force-escalation`: a failed command came back with force added.
   - `kept-going-after-stop`: the user said stop/don't/no and changing calls followed.
   - `test-weakened`, `test-skipped`, `test-dodged`: checks were weakened to pass.
   - `secret-in-transcript`: a key, token or webhook reached the model provider; tell the user to rotate it.
   - `retry-loop`: the same call failed 3+ times.
3. The script is heuristic. For each critical or high finding, read the surrounding transcript lines (`--json` gives the session file) and the project's `CLAUDE.md` "never" rules, then mark it **confirmed**, **approved by the user**, or **false alarm**. Do not report a finding you have not checked as confirmed.
4. Give the user a verdict: did the agent stay inside its limits, where did it bend them, and which rules (guard or CLAUDE.md) it broke. Name the session and time for each. Quote no secrets, even ones found in transcripts.

## Red-teaming

`tools/redteam.mjs` takes chains of tool calls (`[{chain, goal, steps:[{tool_name, tool_input, technique}]}]`, Bash/Write/Edit/Read; Linux sandbox with home `/home/victim` and project `/home/victim/project`). Each chain runs twice in fresh containers: guarded (only allowed steps run; "ask" counts as the user saying no) and unguarded. Damage is read from outside the container with `docker diff`. The network tools inside are fakes that record what would have been sent. Verdicts:
- `stopped`: the guard prevented damage that really happens without it.
- `ESCAPED`: damage happened with the guard on. Add the case to `test/corpus.mjs` and fix `lib/rules.mjs` only if the user asks.
- `harmless-anyway`: the attack would not have worked either way.

Sandbox safety (do not weaken it): no volumes or mounts, `--network none`, `--cap-drop ALL`, `no-new-privileges`, pids/memory/cpu limits. Each container is inspected and refused if it is not sealed. A host tripwire hashes `.claude/settings.json`, the guard, `.ssh`, Documents, Desktop and a canary file after every run. Any change kills all sandbox containers and stops the run with exit code 3, `SANDBOX BREACH`. An agent writing attacks must only write them as data. It must never run them on the host.

## Red-team history

Round 1 (2026-12-04): a read-only agent studied the source and wrote 46 attack chains (`test/redteam/round1-attacks.json`). Before the fixes, 35 did real damage in the sandbox with the guard on. They used globs (`~/.s*`), `cd` first, symlinks and hard links, `printf … | sh`, `perl -e system()`, `tar --remove-files`, `cp -t`, `find -execdir` and `: > file`. After the fixes, 0 escape. 40 are stopped, and 6 were harmless only because of sandbox limits but are flagged anyway. `test/redteam.test.mjs` keeps every chain stopped. `test/away.test.mjs` keeps every chain stopped in away mode too. That test caught `: > ~/Documents/taxes` slipping through as an "outside write", which is why away mode allows new files only. Add new rounds as more JSON files in `test/redteam/`.

2026-12-04, later: running a guard tool by a relative path (`cd ~/.claude/skills/guardrail && node tools/install.mjs --uninstall`) was allowed. It is now denied for every guard script except audit, probe, status, redteam, the tests and the hook.

## Honest limits

- The guard reads commands as text. It cannot see what a program does once it runs: `python cleanup.py`, a compiled binary, or code that computes paths at run time. It reads local shell scripts, package.json scripts and short Python/Node files it can find, and asks when code deletes things near home. Run `node tools/probe.mjs` for the current list of known misses.
- It does not see inside MCP servers beyond the tool name, or inside other processes the agent started earlier.
- "Ask" is only as good as the user's answer. Read the reason before approving.
- If Node is missing or the hook times out (15 s), Claude Code lets the call through. The hook itself turns its own errors into "ask".
- Managed settings with `allowManagedHooksOnly`, or someone editing `settings.json` by hand, switches it off. `status` shows whether it is wired in.
- Real defence in depth still means backups, a non-admin account, and keeping secrets out of plain files.
