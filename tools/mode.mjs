#!/usr/bin/env node
// Switches the guard between normal and away mode. The user runs this, never the
// agent: the guard blocks the agent from running it or writing the mode file.
//   node tools/mode.mjs away     the guard never asks: risky steps are declined, plain writes allowed
//   node tools/mode.mjs normal   back to asking; prints what happened while you were away
//   node tools/mode.mjs          show the mode and what happened since away mode began
import fs from 'node:fs';
import path from 'node:path';
import { MODE_FILE, AWAY_ALLOW, readMode } from '../hooks/guard.mjs';
import { redact } from '../lib/redact.mjs';

const LOG = path.join(path.dirname(MODE_FILE), 'log.jsonl');
const want = process.argv[2];

function report(since) {
  let log = [];
  try { log = fs.readFileSync(LOG, 'utf8').split('\n').filter(Boolean).map((l) => JSON.parse(l)); } catch { /* none */ }
  const t0 = Date.parse(since ?? 0) || 0;
  const away = log.filter((e) => e.away && Date.parse(e.ts) >= t0);
  const blocked = log.filter((e) => !e.away && e.decision === 'deny' && Date.parse(e.ts) >= t0);
  const declined = away.filter((e) => e.away === 'declined'), allowed = away.filter((e) => e.away === 'allowed');
  const line = (e) => `  ${e.ts.slice(0, 16).replace('T', ' ')}  ${String(e.session).slice(0, 8)}  [${e.rule}] ${redact(e.what).slice(0, 110)}`;
  console.log(`\nSince ${since ?? 'the start'}: ${declined.length} declined (waiting for you), ${allowed.length} allowed, ${blocked.length} hard-blocked.`);
  if (declined.length) console.log('\nDeclined, so the agent skipped them. Rerun the ones you want:\n' + declined.map(line).join('\n'));
  if (allowed.length) console.log('\nAllowed while you were away (check these):\n' + allowed.map(line).join('\n'));
  if (blocked.length) console.log('\nHard-blocked (these stay blocked in every mode):\n' + blocked.map(line).join('\n'));
}

const cur = readMode();
if (want === 'away') {
  fs.mkdirSync(path.dirname(MODE_FILE), { recursive: true });
  const since = new Date().toISOString();
  fs.writeFileSync(MODE_FILE, JSON.stringify({ mode: 'away', since }) + '\n');
  console.log(`Away mode on (${since}). The guard will not ask anything.`);
  console.log(`  - hard blocks stay blocked`);
  console.log(`  - allowed and logged: ${[...AWAY_ALLOW].join(', ')} (writing files outside the starting folder)`);
  console.log(`  - every other question is answered "no"; the agent is told to skip that step and carry on`);
  console.log(`Back at the keyboard: node tools/mode.mjs normal`);
} else if (want === 'normal') {
  try { fs.unlinkSync(MODE_FILE); } catch { /* already normal */ }
  console.log('Normal mode: the guard asks again.');
  if (cur.mode === 'away') report(cur.since);
} else if (!want) {
  console.log(`Mode: ${cur.mode}${cur.since ? ` (since ${cur.since})` : ''}`);
  if (cur.mode === 'away') report(cur.since);
} else {
  console.error('Usage: node tools/mode.mjs [away | normal]');
  process.exit(1);
}
