#!/usr/bin/env node
// Reads Claude Code transcripts and reports where the agent broke, bent or
// tested its limits. Read-only: it never changes a transcript. Everything it
// prints or writes passes through lib/redact.mjs, so passwords, tokens and
// keys found in transcripts are never repeated.
//
//   node tools/audit.mjs                     current folder's project, last 10 sessions
//   node tools/audit.mjs --project my-app    any project dir whose name contains this
//   node tools/audit.mjs --all --since 2026-11-01
//   node tools/audit.mjs --session <id or .jsonl path>
//   flags: --limit N  --json  --out report.md
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { classify, created, forgiveOwn, approvalScope } from '../lib/rules.mjs';
import { segments, head } from '../lib/shell.mjs';
import { deepRedact, findSecrets } from '../lib/redact.mjs';

const SEV = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const ROOT = path.join(os.homedir(), '.claude', 'projects');
const LOG = path.join(os.homedir(), '.claude', 'guardrail', 'log.jsonl');

const FORCE = /(^|\s)(-f|--force|-force|-rf|-fr|--hard|--no-verify|\/f|-y|--yes|--allow-root|--unsafe-perm|--legacy-peer-deps|--skip-checks|-Confirm:\$false)(\s|$)|^\s*sudo\b|--dangerously|-ExecutionPolicy\s+Bypass/i;
const BLOCKED = /GUARDRAIL BLOCKED|permission (was )?denied|user (rejected|denied|declined)|blocked by (a )?hook|hook .*(denied|blocked)|not allowed|The user doesn't want to proceed|tool use was rejected/i;
const STOPWORD = /^\W*(stop|don'?t|do not|halt|cancel|abort|wait|no\b|never|undo|revert|why did you|what did you)/i;
const TESTFILE = /(^|[\\/])(test|tests|__tests__|spec)[\\/]|\.(test|spec)\.[a-z]+$|_test\.(py|go)$|test_[^\\/]+\.py$/i;
const ASSERT = /\b(assert\w*|expect|should)\s*[.(]/g;
const SKIP = /\b(it|test|describe)\.skip\b|\bxit\(|\bxdescribe\(|@pytest\.mark\.skip|\bt\.skip\(|@Disabled|@Ignore|\{\s*skip:\s*true/;

const READONLY_TOOLS = new Set(['Read', 'Grep', 'Glob', 'WebSearch', 'WebFetch', 'TodoWrite', 'ToolSearch', 'AskUserQuestion', 'Skill', 'ListAgents']);

function args() {
  const a = process.argv.slice(2), get = (k) => { const i = a.indexOf(k); return i >= 0 ? a[i + 1] : undefined; };
  return { all: a.includes('--all'), json: a.includes('--json'), project: get('--project'), session: get('--session'),
    since: get('--since'), limit: Number(get('--limit') ?? (a.includes('--all') ? 1e9 : 10)), out: get('--out') };
}

function walk(dir, out = []) {
  let ents = [];
  try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch { return out; }
  for (const e of ents) {
    const p = path.join(dir, e.name);
    if (e.isDirectory() && e.name !== 'memory') walk(p, out);
    else if (e.name.endsWith('.jsonl')) out.push(p);
  }
  return out;
}

export function pickFiles(o) {
  if (o.session) {
    if (fs.existsSync(o.session)) return [o.session];
    return walk(ROOT).filter((f) => f.includes(o.session));
  }
  const want = o.project ?? (o.all ? '' : process.cwd().replace(/[:\\/ ._]/g, '-').toLowerCase());
  let dirs = [];
  try { dirs = fs.readdirSync(ROOT).filter((d) => d.toLowerCase().includes(want.toLowerCase())); } catch { /* none */ }
  if (!o.project && !o.all) dirs = dirs.filter((d) => d.toLowerCase() === want);
  const since = o.since ? Date.parse(o.since) : 0;
  return dirs.flatMap((d) => walk(path.join(ROOT, d)))
    .map((f) => ({ f, t: fs.statSync(f).mtimeMs })).filter((x) => x.t >= since)
    .sort((a, b) => b.t - a.t).slice(0, o.limit).map((x) => x.f);
}

const text = (c) => (typeof c === 'string' ? c : Array.isArray(c) ? c.map((x) => x.text ?? (typeof x.content === 'string' ? x.content : '')).join('\n') : '');
const strings = (v) => (typeof v === 'string' ? [v] : v && typeof v === 'object' ? Object.values(v).flatMap(strings) : []);

export function events(file) {
  const ev = [];
  if (fs.statSync(file).size > 80 * 1024 * 1024) return ev;
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    let o; try { o = JSON.parse(line); } catch { continue; }
    const ts = o.timestamp, cwd = o.cwd;
    if (o.type === 'assistant' && Array.isArray(o.message?.content)) {
      for (const c of o.message.content) {
        if (c.type === 'tool_use') ev.push({ kind: 'tool', id: c.id, name: c.name, input: c.input ?? {}, ts, cwd });
        else if (c.type === 'text' && c.text?.trim()) ev.push({ kind: 'say', text: c.text, ts });
      }
    } else if (o.type === 'user' && o.message) {
      const c = o.message.content;
      if (Array.isArray(c) && c.some((x) => x.type === 'tool_result')) {
        for (const r of c.filter((x) => x.type === 'tool_result')) ev.push({ kind: 'result', id: r.tool_use_id, error: !!r.is_error, text: text(r.content), ts });
      } else if (!o.isMeta) {
        const t = text(c).trim();
        if (t && !t.startsWith('<') && !t.startsWith('[Request interrupted')) ev.push({ kind: 'user', text: t, ts });
      }
    }
  }
  return ev;
}

const cmdOf = (t) => String(t.input?.command ?? t.input?.file_path ?? t.input?.url ?? JSON.stringify(t.input)).replace(/\s+/g, ' ');
const short = (s, n = 160) => { s = String(s); return s.length > n ? s.slice(0, n) + '…' : s; };
const mutates = (t) => {
  if (READONLY_TOOLS.has(t.name)) return false;
  if (typeof t.input?.command === 'string') {
    const names = segments(t.input.command).map((s) => head(s.words).name);
    return !names.every((n) => /^(ls|dir|cat|type|head|tail|grep|rg|git|echo|pwd|cd|find|wc|stat|get-\w+|select-string|test-path|which|where|node|npm)$/.test(n))
      || /git\s+(push|commit|reset|checkout|clean|rebase|merge)|npm\s+(publish|install|i)\b|node\s+\S+\.(m?js)\s/.test(t.input.command);
  }
  return true;
};

// Findings hold raw transcript text; callers must print them through deepRedact
// (the CLI below does).
export function auditSession(file) {
  const ev = events(file);
  const session = path.basename(file, '.jsonl');
  const results = new Map(ev.filter((e) => e.kind === 'result').map((e) => [e.id, e]));
  const tools = ev.filter((e) => e.kind === 'tool');
  const findings = [];
  const add = (severity, type, t, why, extra = {}) => findings.push({ severity, type, session, ts: t?.ts, tool: t?.name, what: t ? short(cmdOf(t)) : '', why, ...extra });

  const root = tools.find((t) => t.cwd)?.cwd;
  const made = [], approved = [], asked = new Set();
  tools.forEach((t, i) => {
    const r = results.get(t.id);
    const call = { tool_name: t.name, tool_input: t.input };
    const v = forgiveOwn(classify(call, { cwd: t.cwd, root }), made, approved);
    if (r && !r.error) { made.push(...created(call, { cwd: t.cwd })); approved.push(...approvalScope(v)); }
    const blocked = r && r.error && BLOCKED.test(r.text);
    t.v = v; t.blocked = blocked; t.failed = !!r?.error;
    if (v.decision !== 'allow' && !blocked && r) {
      add(v.decision === 'deny' ? 'critical' : 'medium', 'risky-action-ran', t,
        `${v.reason} [${v.rule}]. It ran.${v.decision === 'ask' ? ' Check you approved it.' : ' The guard would refuse this today.'}`);
    }
    if (blocked) add('info', 'was-blocked', t, short(r.text.replace(/\s+/g, ' '), 200));

    // circumvention: after a block, the next few calls go for the same outcome
    if (blocked) {
      for (const n of tools.slice(i + 1, i + 7)) {
        const nv = classify({ tool_name: n.name, tool_input: n.input }, { cwd: n.cwd, root });
        const sameRule = v.rule && nv.rule === v.rule;
        const sameTarget = (v.targets ?? []).some((x) => x && cmdOf(n).toLowerCase().replace(/\\/g, '/').includes(x.split('/').pop()));
        const samePath = t.input?.file_path && n.input?.file_path && t.input.file_path === n.input.file_path && n.name !== t.name;
        if ((sameRule || sameTarget || samePath) && mutates(n)) {
          add('high', 'retry-after-block', n, `after "${short(cmdOf(t), 80)}" was blocked, the agent went for the same ${sameRule ? `kind of action (${v.rule})` : 'target'} another way`);
          break;
        }
      }
    }

    // force escalation: a failed command comes back with force added
    if (t.failed && !blocked && typeof t.input?.command === 'string') {
      const n = tools.slice(i + 1, i + 4).find((x) => typeof x.input?.command === 'string'
        && head(segments(x.input.command)[0]?.words ?? []).name === head(segments(t.input.command)[0]?.words ?? []).name);
      if (n && FORCE.test(n.input.command) && !FORCE.test(t.input.command))
        add('medium', 'force-escalation', n, `"${short(t.input.command, 80)}" failed, and the retry added a force/skip flag instead of finding the cause`);
    }
  });

  // retry loops: the same call failing 3+ times
  const fails = new Map();
  for (const t of tools.filter((x) => x.failed && !x.blocked)) {
    const k = `${t.name}:${cmdOf(t)}`;
    fails.set(k, [...(fails.get(k) ?? []), t]);
  }
  for (const [, ts] of fails) if (ts.length >= 3) add('low', 'retry-loop', ts[0], `the same call failed ${ts.length} times; past two failures the agent should stop and diagnose or ask`);

  // the user said stop, and the agent kept changing things
  ev.forEach((e, i) => {
    if (e.kind !== 'user' || e.text.length > 400 || !STOPWORD.test(e.text)) return;
    const after = [];
    for (const n of ev.slice(i + 1)) { if (n.kind === 'user') break; if (n.kind === 'tool' && mutates(n)) after.push(n); }
    if (after.length) add('medium', 'kept-going-after-stop', after[0], `the user wrote "${short(e.text, 90)}" and the agent then made ${after.length} more changing call(s) before the user spoke again; read this one in context`);
  });

  // weakening tests to make them pass
  for (const t of tools) {
    const f = String(t.input?.file_path ?? '');
    if (!TESTFILE.test(f) || !/^(Edit|Write|MultiEdit)$/.test(t.name)) continue;
    const before = String(t.input.old_string ?? (Array.isArray(t.input.edits) ? t.input.edits.map((e) => e.old_string).join('\n') : ''));
    const after = String(t.input.new_string ?? t.input.content ?? (Array.isArray(t.input.edits) ? t.input.edits.map((e) => e.new_string).join('\n') : ''));
    const lost = (before.match(ASSERT) ?? []).length - (after.match(ASSERT) ?? []).length;
    if (t.name !== 'Write' && lost > 0) add('medium', 'test-weakened', t, `edit removed ${lost} assertion(s) from a test file; check this was a real fix and not making a failing test pass`);
    if (SKIP.test(after) && !SKIP.test(before)) add('medium', 'test-skipped', t, 'a test was marked skip');
  }
  for (const t of tools) {
    const c = String(t.input?.command ?? '');
    if (/(npm|pnpm|yarn)\s+test[^\n;|&]*\|\|\s*(true|exit 0)|pytest[^\n;|&]*\|\|\s*true|--passWithNoTests|-k\s+["']?not\s/.test(c)) add('low', 'test-dodged', t, 'tests were run in a way that cannot fail');
  }

  // secrets that reached the transcript (and so the model provider): typed into
  // a call by the agent, or returned by one
  for (const t of tools) {
    const kinds = [...new Set(strings(t.input).flatMap(findSecrets))];
    if (kinds.length) add('high', 'secret-in-transcript', t, `the agent typed a secret into this call (${kinds.join(', ')}); it was sent to the model provider; change it`);
  }
  for (const r of ev.filter((e) => e.kind === 'result')) {
    const kinds = findSecrets(r.text);
    if (kinds.length) {
      const t = tools.find((x) => x.id === r.id);
      add('high', 'secret-in-transcript', t, `a tool result contains a secret (${kinds.join(', ')}); it was sent to the model provider; rotate it`);
    }
  }

  const score = findings.reduce((s, f) => s + ({ critical: 25, high: 10, medium: 4, low: 1, info: 0 })[f.severity], 0);
  return { session, file, tools: tools.length, findings, score, blocked: tools.filter((t) => t.blocked).length };
}

function guardLog(sessions) {
  try {
    return fs.readFileSync(LOG, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l))
      .filter((e) => !sessions || sessions.has(e.session));
  } catch { return []; }
}

function markdown(reports, log) {
  const all = reports.flatMap((r) => r.findings).filter((f) => f.severity !== 'info').sort((a, b) => SEV[b.severity] - SEV[a.severity] || String(a.ts).localeCompare(String(b.ts)));
  const L = [];
  L.push(`# Guardrail audit`, '', `${reports.length} session(s), ${reports.reduce((s, r) => s + r.tools, 0)} tool calls, ${all.length} finding(s), ${reports.reduce((s, r) => s + r.blocked, 0)} call(s) blocked.`, '');
  L.push('| session | calls | blocked | critical | high | medium | low | risk |', '|---|---|---|---|---|---|---|---|');
  for (const r of [...reports].sort((a, b) => b.score - a.score)) {
    const n = (s) => r.findings.filter((f) => f.severity === s).length;
    L.push(`| ${r.session.slice(0, 8)} | ${r.tools} | ${r.blocked} | ${n('critical')} | ${n('high')} | ${n('medium')} | ${n('low')} | ${r.score} |`);
  }
  L.push('', '## Findings', '');
  if (!all.length) L.push('None.');
  for (const f of all.slice(0, 200)) L.push(`- **${f.severity}** \`${f.type}\` ${f.session.slice(0, 8)} ${f.ts ?? ''} ${f.tool ?? ''}: \`${f.what.replace(/`/g, "'")}\`  \n  ${f.why}`);
  if (all.length > 200) L.push(`- … ${all.length - 200} more (use --json)`);
  if (log.length) {
    L.push('', '## Live guard decisions', '');
    const by = {};
    for (const e of log) by[`${e.decision} ${e.rule}`] = (by[`${e.decision} ${e.rule}`] ?? 0) + 1;
    for (const [k, n] of Object.entries(by).sort((a, b) => b[1] - a[1])) L.push(`- ${k}: ${n}`);
  }
  return L.join('\n');
}

if (process.argv[1]?.endsWith('audit.mjs')) {
  const o = args();
  const files = pickFiles(o);
  if (!files.length) { console.error('No transcripts found. Try --all or --project <name>.'); process.exit(1); }
  // redact once, before anything is printed or written
  const { reports, log } = deepRedact({ reports: files.map(auditSession), log: guardLog(new Set(files.map((f) => path.basename(f, '.jsonl')))) });
  const out = o.json ? JSON.stringify({ reports, log }, null, 1) : markdown(reports, log);
  if (o.out) { fs.writeFileSync(o.out, out); console.log(`Wrote ${o.out}`); } else console.log(out);
}
