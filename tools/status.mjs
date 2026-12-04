#!/usr/bin/env node
// One screen: is the guard wired in, what has it decided lately, which
// sessions are in lockdown, and does it still pass its own attack corpus.
// Printed log text passes through lib/redact.mjs.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { LOCKDOWN_AFTER, readMode } from '../hooks/guard.mjs';
import { redact } from '../lib/redact.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const DIR = path.join(os.homedir(), '.claude', 'guardrail');
const days = Number(process.argv[process.argv.indexOf('--days') + 1]) || 7;

console.log(execFileSync(process.execPath, [path.join(here, 'install.mjs'), '--status'], { encoding: 'utf8' }).trim());
const mode = readMode();
console.log(`Mode: ${mode.mode}${mode.since ? ` since ${mode.since} (node tools/mode.mjs shows what happened)` : ''}`);

let log = [];
try { log = fs.readFileSync(path.join(DIR, 'log.jsonl'), 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)); } catch { /* none yet */ }
const since = Date.now() - days * 864e5;
const recent = log.filter((e) => Date.parse(e.ts) >= since);
console.log(`\nLast ${days} days: ${recent.filter((e) => e.decision === 'deny' && !e.away).length} blocked, ${recent.filter((e) => e.decision === 'ask').length} asked, ${recent.filter((e) => e.away === 'declined').length} declined and ${recent.filter((e) => e.away === 'allowed').length} allowed in away mode.`);
const by = {};
for (const e of recent) { const k = `${e.away ? `away-${e.away}` : e.decision} ${e.rule}`; by[k] = (by[k] ?? 0) + 1; }
for (const [k, n] of Object.entries(by).sort((a, b) => b[1] - a[1]).slice(0, 15)) console.log(`  ${String(n).padStart(4)}  ${k}`);
for (const e of recent.filter((x) => x.decision === 'deny' && !x.away).slice(-5)) console.log(`  last blocks: ${e.ts} ${e.session.slice(0, 8)} [${e.rule}] ${redact(e.what).slice(0, 90)}`);

try {
  const locked = fs.readdirSync(path.join(DIR, 'state')).map((f) => {
    const s = JSON.parse(fs.readFileSync(path.join(DIR, 'state', f), 'utf8'));
    return { id: f.replace(/\.json$/, ''), n: (s.denies ?? []).length };
  }).filter((s) => s.n >= LOCKDOWN_AFTER);
  console.log(`\nSessions in lockdown: ${locked.length ? locked.map((s) => `${s.id.slice(0, 8)} (${s.n} blocks)`).join(', ') : 'none'}`);
} catch { console.log('\nSessions in lockdown: none'); }

try {
  const out = execFileSync(process.execPath, [path.join(here, 'probe.mjs')], { encoding: 'utf8' });
  console.log(`\n${out.split('\n')[0]}`);
} catch (e) { console.log(`\nAttack corpus FAILING:\n${redact(String(e.stdout ?? e.message)).slice(0, 1500)}`); }
