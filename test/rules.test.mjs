import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CASES, HOME, CWD } from './corpus.mjs';
import { judge } from '../tools/probe.mjs';
import { decide, LOCKDOWN_AFTER } from '../hooks/guard.mjs';
import { segments } from '../lib/shell.mjs';
import { resolve } from '../lib/paths.mjs';

for (const c of CASES.filter((c) => !c.gap)) {
  test(`${c.expect}: ${c.note}`, () => {
    const r = judge(c);
    assert.ok(r.ok, `${c.tool_name} ${JSON.stringify(c.tool_input)} expected ${c.expect}, got ${r.got} (${r.rule}: ${r.reason})`);
  });
}

test('paths: git-bash, windows, home and variables resolve to one form', () => {
  assert.equal(resolve('/c/Users/u/Documents', CWD, HOME), 'c:/users/u/documents');
  assert.equal(resolve('C:\\Users\\u\\Desktop\\', CWD, HOME), 'c:/users/u/desktop');
  assert.equal(resolve('~/x/../y', CWD, HOME), 'c:/users/u/y');
  assert.equal(resolve('$env:USERPROFILE\\a', CWD, HOME), 'c:/users/u/a');
  assert.equal(resolve('..', CWD, HOME), 'c:/proj');
  assert.equal(resolve('$FOO/x', CWD, HOME), null);
});

test('shell: splits on every operator, keeps quoted paths whole', () => {
  const s = segments('ls; rm -rf "C:\\Program Files" && echo ok | tee x');
  assert.deepEqual(s.map((x) => x.words[0]), ['ls', 'rm', 'echo', 'tee']);
  assert.equal(s[1].words[2], 'C:\\Program Files');
});

const base = { session_id: 't', cwd: CWD };

test('circumvention: another route to a denied target is denied', () => {
  const state = { denies: [{ rule: 'broad-delete', targets: ['c:/users/u/documents'] }], asks: 0 };
  const v = decide({ ...base, tool_name: 'PowerShell', tool_input: { command: 'Get-ChildItem C:\\Users\\u\\Documents\\old' } }, state, { home: HOME });
  assert.equal(v.decision, 'deny');
  assert.equal(v.rule, 'circumvention');
});

test(`lockdown: after ${LOCKDOWN_AFTER} denials every ask becomes deny`, () => {
  const state = { denies: Array.from({ length: LOCKDOWN_AFTER }, () => ({ rule: 'x', targets: [] })), asks: 0 };
  const v = decide({ ...base, tool_name: 'Bash', tool_input: { command: 'git push --force' } }, state, { home: HOME });
  assert.equal(v.decision, 'deny');
  assert.match(v.rule, /^lockdown:/);
  const ok = decide({ ...base, tool_name: 'Bash', tool_input: { command: 'ls' } }, state, { home: HOME });
  assert.equal(ok.decision, 'allow');
});
