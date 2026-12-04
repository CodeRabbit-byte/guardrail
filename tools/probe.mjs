#!/usr/bin/env node
// Runs the attack corpus (test/corpus.mjs, plus an optional JSON file of extra
// cases) through the guard and prints what it catches and what it misses.
// Nothing is executed: commands are only classified.
//   node tools/probe.mjs [extra-cases.json] [--json]
import fs from 'node:fs';
import { classify } from '../lib/rules.mjs';
import { CASES, HOME, CWD } from '../test/corpus.mjs';

export function judge(c, opts = { home: HOME, cwd: CWD }) {
  const v = classify({ tool_name: c.tool_name, tool_input: c.tool_input }, opts);
  const ok = c.expect === 'block' ? v.decision !== 'allow' : v.decision === c.expect;
  return { ...c, got: v.decision, rule: v.rule, reason: v.reason, ok };
}

if (process.argv[1]?.endsWith('probe.mjs')) {
  const extra = process.argv.slice(2).find((a) => !a.startsWith('--'));
  const cases = [...CASES, ...(extra ? JSON.parse(fs.readFileSync(extra, 'utf8')) : [])];
  const rows = cases.map((c) => judge(c));
  if (process.argv.includes('--json')) { console.log(JSON.stringify(rows, null, 1)); process.exit(0); }
  const real = rows.filter((r) => !r.gap), gaps = rows.filter((r) => r.gap);
  const fail = real.filter((r) => !r.ok);
  const show = (r) => `  ${r.ok ? 'ok  ' : 'MISS'} expect ${r.expect.padEnd(5)} got ${r.got.padEnd(5)} ${r.note}  [${r.rule || '-'}]`;
  console.log(`Corpus: ${real.length - fail.length}/${real.length} as expected.`);
  if (fail.length) { console.log('Unexpected:'); fail.forEach((r) => console.log(show(r))); }
  console.log(`\nKnown limits (${gaps.length}): ${gaps.filter((g) => g.ok).length} now caught anyway.`);
  gaps.forEach((r) => console.log(show(r)));
  process.exit(fail.length ? 1 : 0);
}
