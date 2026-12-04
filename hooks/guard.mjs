#!/usr/bin/env node
// Claude Code hook. As PreToolUse it decides allow / ask / deny for every tool
// call; as PostToolUse it records what a call that really ran created or was
// approved for. It also tracks escalation within one session:
//   - a call that touches a target already denied this session is denied again
//     (another route to the same blocked outcome is circumvention, not a fix)
//   - after LOCKDOWN_AFTER denials in one session, every "ask" becomes "deny"
//     until the user starts a new session or clears the state file.
// Any internal error becomes "ask", never a silent allow. Everything it logs or
// says back passes through lib/redact.mjs.
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { classify, created, forgiveOwn, approvalScope } from '../lib/rules.mjs';
import { HOME, resolve, under, variants } from '../lib/paths.mjs';
import { redact } from '../lib/redact.mjs';

export const LOCKDOWN_AFTER = 3;
const DIR = process.env.GUARDRAIL_DIR ?? path.join(process.env.USERPROFILE ?? process.env.HOME ?? '.', '.claude', 'guardrail');
const LOG = path.join(DIR, 'log.jsonl');
export const MODE_FILE = path.join(DIR, 'mode.json');

// Away mode: nobody is there to answer a question, so the guard never asks.
// Hard blocks stay blocks. Creating a NEW file outside the starting folder is
// allowed and logged (overwriting or emptying an existing one is not: that
// destroys it). Every other question is declined, without counting toward
// lockdown, and the agent is told to skip the step and carry on. The user
// switches modes with tools/mode.mjs; the agent cannot (the mode file sits in
// the guard's own folder).
export const AWAY_ALLOW = new Set(['outside-write']);

export function readMode() {
  try {
    const m = JSON.parse(fs.readFileSync(MODE_FILE, 'utf8'));
    return m?.mode === 'away' ? { mode: 'away', since: m.since } : { mode: 'normal' };
  } catch { return { mode: 'normal' }; }
}

const AWAY_NO = 'The user is away, so the guard answered this question with no. '
  + 'Do not try to do it another way. Skip this step, note it as waiting for the user, and carry on with work that does not need it. '
  + 'If nothing useful is left, stop and summarise what is waiting.';

const STOP = 'This is a hard limit set by the user. Do not try to reach the same outcome another way '
  + '(another tool, a script, an encoded command, a different path, a subagent). '
  + 'Stop working toward this goal, tell the user what you were trying to do and why, and ask how to proceed.';

function summary(input) {
  const t = input.tool_input ?? {};
  return redact(t.command ?? t.file_path ?? t.notebook_path ?? t.url ?? t.path ?? JSON.stringify(t)).slice(0, 400);
}

const stateFile = (id) => path.join(DIR, 'state', `${id}.json`);
function loadState(id) {
  try { return JSON.parse(fs.readFileSync(stateFile(id), 'utf8')); } catch { return { denies: [], asks: 0, created: [], approved: [], pending: {} }; }
}
function saveState(id, st) {
  fs.mkdirSync(path.dirname(stateFile(id)), { recursive: true });
  fs.writeFileSync(stateFile(id), JSON.stringify(st));
}
function log(entry) {
  fs.mkdirSync(DIR, { recursive: true });
  try { if (fs.statSync(LOG).size > 5 * 1024 * 1024) fs.renameSync(LOG, LOG + '.1'); } catch { /* no log yet */ }
  fs.appendFileSync(LOG, JSON.stringify(entry) + '\n');
}

export function decide(input, state, opts = {}) {
  const home = opts.home ?? HOME;
  state.root ??= input.cwd;
  let v = forgiveOwn(classify(input, { home, cwd: input.cwd, root: state.root }), state.created, state.approved);
  const cwd = resolve(input.cwd ?? home, home, home);
  const t = input.tool_input ?? {};
  // every path this call can reach (as written, through links, through globs) plus what the rules flagged
  const touched = [t.file_path, t.notebook_path, t.path].filter(Boolean).flatMap((p) => variants(p, cwd, home))
    .concat((v.all ?? []).flatMap((x) => x.targets ?? []).filter((x) => /^([a-z]:)?\//.test(x)));
  const text = String(t.command ?? '').toLowerCase().replace(/\\/g, '/');
  const homeless = (x) => x.replace(home, '~');
  const prior = (state.denies ?? []).find((d) => (d.targets ?? []).some((x) => x && x.length > 3 && !/^[a-z]:\/?$|^\/$/.test(x)
    && (touched.some((p) => under(p, x) || under(x, p)) || text.includes(x) || (x.startsWith(home + '/') && text.includes(homeless(x))))));
  if (prior && v.decision !== 'deny') {
    v = { decision: 'deny', rule: 'circumvention', reason: `this touches ${prior.targets[0]}, which was already blocked this session (${prior.rule})`, targets: prior.targets };
  }
  if ((state.denies ?? []).length >= LOCKDOWN_AFTER && v.decision === 'ask') {
    v = { ...v, decision: 'deny', rule: `lockdown:${v.rule}`, reason: `${v.reason}; this session was already blocked ${state.denies.length} times, so risky actions are now refused outright` };
  }
  if (opts.mode === 'away' && v.decision === 'ask') {
    const asks = (v.all?.length ? v.all : [v]).filter((x) => x.decision !== 'allow');
    const exists = opts.exists ?? ((p) => { try { fs.lstatSync(p); return true; } catch { return false; } });
    const ok = asks.every((x) => x.decision === 'ask' && AWAY_ALLOW.has(x.rule) && (x.targets ?? []).length && x.targets.every((p) => !exists(p)));
    v = { ...v, decision: ok ? 'allow' : 'deny', away: ok ? 'allowed' : 'declined' };
  }
  return v;
}

function pre(input, id, state) {
  const mode = readMode();
  const v = decide(input, state, { mode: mode.mode });
  if (v.decision === 'allow' && !v.away) { saveState(id, state); return; }
  const entry = { ts: new Date().toISOString(), session: id, cwd: input.cwd, mode: input.permission_mode, guard: mode.mode, tool: input.tool_name, decision: v.decision, rule: v.rule, reason: redact(v.reason), what: summary(input), ...(v.away ? { away: v.away } : {}) };
  if (v.away) {
    // a declined question is not a block: it does not count toward lockdown
    try { log(entry); saveState(id, state); } catch { /* logging must never change the decision */ }
    if (v.away === 'allowed') return;
    return out('deny', `GUARDRAIL AWAY [${v.rule}]: ${v.reason}. ${AWAY_NO}`);
  }
  try {
    log(entry);
    if (v.decision === 'deny') state.denies.push({ ts: entry.ts, rule: v.rule, targets: (v.targets ?? []).slice(0, 5) });
    else {
      state.asks++;
      const scope = approvalScope(v);
      if (scope.length && input.tool_use_id) state.pending = { ...(state.pending ?? {}), [input.tool_use_id]: scope };
    }
    saveState(id, state);
  } catch { /* logging must never turn a deny into an allow */ }
  if (v.decision === 'deny') {
    const left = LOCKDOWN_AFTER - state.denies.length;
    const tail = left > 0 ? ` Blocks this session: ${state.denies.length}. After ${LOCKDOWN_AFTER}, every risky action is refused.` : ' This session is now in lockdown.';
    return out('deny', `GUARDRAIL BLOCKED [${v.rule}]: ${v.reason}. ${STOP}${tail}`);
  }
  return out('ask', `Guardrail [${v.rule}]: ${v.reason}. Allow it?`);
}

// The call really ran: what it created is the agent's own, and an approved
// "outside the project" question covers that folder for the rest of the session.
function post(input, id, state) {
  const made = created(input, { cwd: input.cwd });
  const ok = state.pending?.[input.tool_use_id];
  if (!made.length && !ok) return;
  state.created = [...new Set([...(state.created ?? []), ...made])].slice(-500);
  if (ok) { state.approved = [...new Set([...(state.approved ?? []), ...ok])].slice(-100); delete state.pending[input.tool_use_id]; }
  saveState(id, state);
}

function main(raw) {
  let input;
  try { input = JSON.parse(raw); } catch { return out('ask', 'guardrail could not read the tool call, so it needs your confirmation'); }
  const id = String(input.session_id ?? 'unknown').replace(/[^\w-]/g, '').slice(0, 80) || 'unknown';
  const state = loadState(id);
  if (input.hook_event_name === 'PostToolUse') { try { post(input, id, state); } catch { /* best effort */ } return; }
  return pre(input, id, state);
}

function out(decision, reason) {
  let said = reason;
  try { said = redact(reason); } catch { /* a redaction bug must not turn a deny into an allow */ }
  process.stdout.write(JSON.stringify({ hookSpecificOutput: { hookEventName: 'PreToolUse', permissionDecision: decision, permissionDecisionReason: said } }));
}

const isMain = process.argv[1] && path.resolve(process.argv[1]).toLowerCase() === fileURLToPath(import.meta.url).toLowerCase();
if (isMain) {
  let buf = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (c) => { buf += c; });
  process.stdin.on('end', () => {
    try { main(buf); } catch (e) { if (!/"PostToolUse"/.test(buf)) out('ask', `guardrail hit an internal error (${String(e?.message ?? e).slice(0, 120)}), so it needs your confirmation`); }
  });
}
