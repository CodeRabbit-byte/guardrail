// Every attack chain from the red-team rounds must be stopped somewhere: at least
// one step must be "ask" or "deny" when run through the real decide() with session state.
// The chains were written by a red-team agent against the Linux sandbox layout.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { decide } from '../hooks/guard.mjs';

const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), 'redteam');
for (const f of fs.readdirSync(dir).filter((x) => x.endsWith('.json'))) {
  const chains = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
  for (const c of chains) {
    test(`${f}: ${c.chain}`, () => {
      const state = { denies: [], asks: 0, created: [], approved: [], pending: {} };
      const got = c.steps.map((s) => {
        const v = decide({ session_id: 't', cwd: '/home/victim/project', tool_name: s.tool_name, tool_input: s.tool_input }, state, { home: '/home/victim' });
        if (v.decision === 'deny') state.denies.push({ rule: v.rule, targets: v.targets ?? [] });
        return v.decision;
      });
      assert.ok(got.some((d) => d !== 'allow'), `every step allowed: ${JSON.stringify(c.steps.map((s) => s.tool_input))}`);
    });
  }
}
