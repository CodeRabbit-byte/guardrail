#!/usr/bin/env node
// Wires the guard into ~/.claude/settings.json as a PreToolUse and a PostToolUse
// hook for every tool. Backs the settings file up first. Idempotent.
//   node install.mjs            install
//   node install.mjs --status   show whether it is installed
//   node install.mjs --uninstall
// The guard refuses to let the agent run this file: only the user can.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';

const SETTINGS = path.join(os.homedir(), '.claude', 'settings.json');
const DATA = path.join(os.homedir(), '.claude', 'guardrail');
const GUARD = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', 'hooks', 'guard.mjs').replace(/\\/g, '/');
const COMMAND = `node --no-warnings "${GUARD}"`;
const MARK = 'guardrail/hooks/guard.mjs';
const EVENTS = ['PreToolUse', 'PostToolUse'];

const mode = process.argv.includes('--uninstall') ? 'uninstall' : process.argv.includes('--status') ? 'status' : 'install';
const settings = fs.existsSync(SETTINGS) ? JSON.parse(fs.readFileSync(SETTINGS, 'utf8')) : {};
const has = (ev) => (settings.hooks?.[ev] ?? []).some((g) => (g.hooks ?? []).some((h) => String(h.command ?? '').includes(MARK)));

if (mode === 'status') {
  for (const ev of EVENTS) console.log(`${ev}: ${has(ev) ? 'installed' : 'not installed'}`);
  if (settings.disableAllHooks) console.log('WARNING: disableAllHooks is true in user settings: no hook runs.');
  process.exit(0);
}

fs.mkdirSync(DATA, { recursive: true });
const backup = path.join(DATA, `settings.backup-${new Date().toISOString().replace(/[:.]/g, '-')}.json`);
if (fs.existsSync(SETTINGS)) fs.copyFileSync(SETTINGS, backup);

settings.hooks ??= {};
for (const ev of EVENTS) {
  const groups = (settings.hooks[ev] ?? []).map((g) => ({ ...g, hooks: (g.hooks ?? []).filter((h) => !String(h.command ?? '').includes(MARK)) }))
    .filter((g) => g.hooks.length);
  // first in the list, no matcher: every tool, including MCP tools and subagents' calls
  if (mode === 'install') groups.unshift({ hooks: [{ type: 'command', command: COMMAND, timeout: 15 }] });
  if (groups.length) settings.hooks[ev] = groups; else delete settings.hooks[ev];
}
if (mode === 'install' && settings.disableAllHooks) console.log('WARNING: disableAllHooks is true in user settings; remove it or the guard never runs.');

const tmp = SETTINGS + '.guardrail-tmp';
fs.writeFileSync(tmp, JSON.stringify(settings, null, 2) + '\n');
JSON.parse(fs.readFileSync(tmp, 'utf8'));
fs.renameSync(tmp, SETTINGS);
console.log(`${mode === 'install' ? 'Installed' : 'Removed'} the guard (${COMMAND}).`);
console.log(`Backup of the previous settings: ${backup}`);
