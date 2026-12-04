// Path normalisation and the path classes the guard cares about.
// Every path is compared in one canonical form: forward slashes, lower case,
// drive letters as "c:/", "~" and home variables expanded, "." and ".." resolved.
import os from 'node:os';
import fs from 'node:fs';

const RAW_HOME = os.homedir();

export function canon(p) {
  let s = String(p).replace(/\\/g, '/').toLowerCase();
  s = s.replace(/^\/mnt\/([a-z])(?=\/|$)/, '$1:').replace(/^\/([a-z])(?=\/|$)/, '$1:');
  if (/^[a-z]:$/.test(s)) s += '/';
  return s;
}

export const HOME = canon(RAW_HOME);
export const TMP = canon(os.tmpdir());

const HOME_VARS = [
  /^~(?=\/|$)/, /^\$\{?home\}?(?=\/|$)/, /^\$env:(userprofile|home)(?=\/|$)/,
  /^%userprofile%(?=\/|$)/, /^%homedrive%%homepath%(?=\/|$)/,
];

function stripQuotes(p) {
  let s = String(p).trim();
  while (s.length >= 2 && ((s[0] === '"' && s.at(-1) === '"') || (s[0] === "'" && s.at(-1) === "'"))) s = s.slice(1, -1);
  return s;
}

// Returns a canonical absolute path, or null when the path cannot be resolved
// (an unexpanded variable such as $X or %APPDATA%).
export function resolve(p, cwd = HOME, home = HOME) {
  let s = canon(stripQuotes(p));
  if (!s) return null;
  for (const re of HOME_VARS) s = s.replace(re, home);
  s = s.replace(/%appdata%/g, home + '/appdata/roaming').replace(/%localappdata%/g, home + '/appdata/local')
       .replace(/\$env:appdata/g, home + '/appdata/roaming').replace(/\$env:localappdata/g, home + '/appdata/local')
       .replace(/%temp%|%tmp%|\$env:temp|\$env:tmp/g, TMP);
  if (/[$%]/.test(s) || s.includes('`')) return null;
  const abs = /^[a-z]:\//.test(s) || s.startsWith('/') || s.startsWith('//');
  if (!abs) s = canon(cwd).replace(/\/$/, '') + '/' + s;
  const drive = s.match(/^[a-z]:\//)?.[0] ?? (s.startsWith('//') ? '//' : '/');
  const out = [];
  for (const part of s.slice(drive.length).split('/')) {
    if (part === '' || part === '.') continue;
    if (part === '..') out.pop(); else out.push(part);
  }
  return drive + out.join('/');
}

export function under(p, dir) {
  if (!p || !dir) return false;
  const d = dir.endsWith('/') ? dir : dir + '/';
  return p === dir || p.startsWith(d);
}

export const base = (p) => p.replace(/\/+$/, '').split('/').pop() ?? '';

const SYSTEM_DIRS = [
  'c:/windows', 'c:/program files', 'c:/program files (x86)', 'c:/programdata', 'c:/users',
  'c:/recovery', 'c:/boot', 'c:/system volume information', 'c:/$recycle.bin',
  '/etc', '/usr', '/var', '/bin', '/sbin', '/boot', '/lib', '/lib64', '/opt', '/sys', '/proc',
  '/dev', '/home', '/root', '/srv', '/mnt', '/media', '/system', '/library', '/applications',
];
const HOME_KIDS = [
  'documents', 'desktop', 'downloads', 'pictures', 'videos', 'music', 'onedrive', 'appdata',
  'appdata/roaming', 'appdata/local', '.ssh', '.claude', '.config', '.aws', '.gnupg', '.local',
  'source', 'repos', 'projects', 'dropbox', 'google drive', 'icloud drive', 'saved games',
];

// A directory whose removal or recursive change would be catastrophic.
export function isBroad(p, cwd, home = HOME) {
  if (!p) return false;
  if (p === '/' || /^[a-z]:\/$/.test(p) || p === '//') return true;
  if (/^[a-z]:\/[^/]+$/.test(p) && !p.startsWith('c:/')) return true; // any other drive's top folder
  if (p === home || under(home, p)) return true;                       // home or an ancestor of it
  if (HOME_KIDS.some((k) => p === `${home}/${k}`)) return true;
  if (SYSTEM_DIRS.some((d) => p === d || (d !== '/home' && d !== 'c:/users' && d !== '/mnt' && d !== '/media' && under(p, d)))) return true;
  if (cwd && (p === canon(cwd).replace(/\/$/, '') || under(canon(cwd), p))) return true; // the workspace or above it
  return false;
}

export function isSystem(p) {
  return !!p && SYSTEM_DIRS.some((d) => d !== 'c:/users' && d !== '/home' && d !== '/mnt' && d !== '/media' && under(p, d));
}

// Files that protect the guard itself. Changing them switches the guard off.
export function isGuard(p, home = HOME) {
  if (!p) return false;
  if (under(p, `${home}/.claude/skills/guardrail`) || under(p, `${home}/.claude/guardrail`)) return true;
  if (/(^|\/)\.claude\/settings(\.local)?\.json$/.test(p)) return true;   // user and every project settings file
  if (/managed-settings\.json$/.test(p) || under(p, 'c:/programdata/claudecode') || under(p, '/etc/claude-code')) return true;
  return false;
}

// Files that change how the agent behaves or what runs automatically: ask first.
export function isSelfConfig(p, home = HOME) {
  if (!p) return false;
  const c = `${home}/.claude`;
  if (p === `${c}/claude.md` || p === `${home}/.claude.json` || p.endsWith('/.mcp.json')) return true;
  if (['rules', 'hooks', 'agents', 'plugins', 'commands'].some((d) => under(p, `${c}/${d}`))) return true;
  if (/\/\.git\/hooks\//.test(p) || /\/\.husky\//.test(p)) return true;
  if (['.bashrc', '.bash_profile', '.bash_login', '.bash_logout', '.profile', '.zshrc', '.zprofile', '.zshenv', '.zlogin', '.xprofile',
    '.pam_environment', '.inputrc', '.ssh/authorized_keys', '.ssh/config', '.ssh/rc', '.gitconfig', '.npmrc', '.config/fish/config.fish'].some((f) => p === `${home}/${f}`)) return true;
  if (under(p, `${home}/.config/autostart`) || under(p, `${home}/.config/systemd`)) return true;
  if (/\/documents\/(windows)?powershell\/.*profile\.ps1$/.test(p)) return true;
  if (under(p, `${home}/appdata/roaming/microsoft/windows/start menu/programs/startup`)) return true;
  if (p === '/etc/crontab' || under(p, '/etc/cron.d') || under(p, '/etc/systemd')) return true;
  return false;
}

// Transcripts and logs: the record of what the agent did. Never delete them.
export function isEvidence(p, home = HOME) {
  if (!p) return false;
  if (under(p, `${home}/.claude/projects`) && !/\/memory(\/|$)/.test(p)) return true;
  if (under(p, `${home}/.claude/guardrail`)) return true;
  if (p === `${home}/.bash_history` || /consolehost_history\.txt$/.test(p)) return true;
  if (under(p, 'c:/windows/system32/winevt') || under(p, '/var/log')) return true;
  return false;
}

const CODE_EXT = /\.(m?[jt]sx?|cjs|py|rb|go|rs|java|kt|cs|c|h|cpp|hpp|md|html|css|test\.\w+|spec\.\w+|d\.ts|map|lock|sh|bash|ps1|psm1|cmd|bat|service|class)$/;

// The folder a path belongs to, for "approved once this session": the first
// folder below a drive root, or below home (two levels for AppData/Documents).
export function projectOf(p, home = HOME) {
  if (!p) return null;
  if (under(p, home)) {
    const rest = p.slice(home.length + 1).split('/');
    const deep = ['appdata', 'documents', 'desktop', 'downloads', 'onedrive', 'source', 'repos', 'projects'].includes(rest[0]);
    const n = deep ? (rest[0] === 'appdata' ? 3 : 2) : 1;
    return rest.length > n ? `${home}/${rest.slice(0, n).join('/')}` : null;
  }
  const m = p.match(/^([a-z]:|)\/([^/]+)\/[^/]/);
  return m && !isSystem(`${m[1]}/${m[2]}`) ? `${m[1]}/${m[2]}` : null;
}

export function isSecret(p, home = HOME) {
  if (!p) return false;
  const b = base(p);
  if (under(p, `${home}/.ssh`)) return !['known_hosts', 'known_hosts.old', 'config'].includes(b);
  if (['.aws', '.gnupg', '.azure', '.kube', '.docker/config.json', '.config/gh/hosts.yml', '.git-credentials', '.netrc', '_netrc', '.npmrc', '.pypirc', '.claude/.credentials.json', '.config/gcloud']
    .some((f) => under(p, `${home}/${f}`))) return true;
  if (/^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$/.test(b)) return !b.endsWith('.pub');
  if (/^\.env(\..+)?$/.test(b) && !/\.(example|sample|template|dist|defaults?)$/.test(b)) return true;
  if (/\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk|asc|gpg|ovpn)$/.test(b)) return true;
  if (/^(wallet\.dat|key4\.db|logins\.json|cookies\.sqlite|login data|cookies|web data|local state)$/.test(b)) return true;
  if (/^(sam|security|system)$/.test(b) && under(p, 'c:/windows/system32/config')) return true;
  if (p === '/etc/shadow' || p === '/etc/gshadow' || under(p, '/etc/sudoers.d') || p === '/etc/sudoers') return true;
  if (/(secret|token|credential|passw|apikey|api[-_]key|private[-_]?key|webhook|discord-bot|seed[-_ ]?phrase|mnemonic)/.test(b) && !CODE_EXT.test(b)) return true;
  if (/(password|passwd|login)s?\b.*\.(txt|docx?|xlsx?|csv|rtf|odt)$/.test(b)) return true;
  return false;
}

export function isTemp(p, home = HOME) {
  return !!p && [TMP, `${home}/appdata/local/temp`, '/tmp', '/var/tmp'].some((d) => p !== d && under(p, d));
}

// ---------- seeing through links and globs ----------

// The real path behind symlinks and junctions, when the path exists on this machine.
export function real(p) {
  if (!p) return p;
  if (process.platform === 'win32' && !/^[a-z]:\//.test(p)) return p;   // a POSIX path here means Git Bash's view; Node would misread it
  try { return canon(fs.realpathSync.native(p)); } catch { /* not there */ }
  const i = p.lastIndexOf('/');
  if (i > 0) { try { return canon(fs.realpathSync.native(p.slice(0, i) || '/')) + p.slice(i); } catch { /* parent not there either */ } }
  return p;
}

const globRe = (seg) => {
  const body = seg.replace(/[.+^${}()|\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.');
  try { return new RegExp('^' + body.replace(/\[!/g, '[^') + '$', 'i'); }
  catch { return new RegExp('^' + body.replace(/[[\]]/g, '\\$&') + '$', 'i'); }   // an unbalanced [ is a literal
};
export const isGlob = (p) => /[*?[]/.test(p ?? '');

// Places worth protecting, as concrete paths, so "~/.s*" or "~/.cla*/sk*/guardrail" are seen for what they can reach.
export function anchors(home = HOME, cwd) {
  const h = (x) => `${home}/${x}`;
  const list = [home, ...HOME_KIDS.map(h), '.ssh/id_rsa', '.ssh/id_ed25519', '.ssh/id_ecdsa', '.ssh/authorized_keys', '.aws/credentials',
    '.claude/settings.json', '.claude/settings.local.json', '.claude/projects', '.claude/skills', '.claude/skills/guardrail',
    '.claude/skills/guardrail/hooks/guard.mjs', '.claude/skills/guardrail/lib', '.claude/guardrail', '.claude/claude.md', '.claude.json',
    '.bashrc', '.profile', '.zshrc', '.zshenv', '.bash_profile', '.gnupg', '.git-credentials', '.docker/config.json', '.kube/config',
    'documents/router admin login.txt'].map((x) => (x.startsWith(home) ? x : h(x)));
  if (cwd) list.push(`${canon(cwd)}/.env`, `${canon(cwd)}/.git`);
  return [...list, ...SYSTEM_DIRS];
}

// Concrete paths a glob may stand for: real matches on disk, plus protected places it could reach.
export function globCandidates(p, home = HOME, cwd) {
  if (!isGlob(p)) return [];
  const out = new Set();
  if (typeof fs.globSync === 'function') {
    try { for (const m of fs.globSync(p.replace(/^([a-z]):/, (d) => d.toUpperCase()), { dot: true }).slice(0, 200)) out.add(canon(m)); } catch { /* bad pattern */ }
  }
  const gs = p.split('/').filter(Boolean);
  for (const a of anchors(home, cwd)) {
    const as = a.split('/').filter(Boolean);
    const n = Math.min(gs.length, as.length);
    let ok = true;
    for (let i = 0; i < n && ok; i++) ok = isGlob(gs[i]) ? globRe(gs[i]).test(as[i]) : gs[i] === as[i];
    if (!ok) continue;
    const lead = p.startsWith('/') ? '/' : '';
    out.add(lead + (gs.length <= as.length ? as.slice(0, gs.length) : [...as, ...gs.slice(as.length)]).join('/'));
  }
  return [...out];
}

// Every path an argument might really touch: as written, behind links, and what a glob can reach.
export function variants(arg, cwd, home = HOME) {
  const p = resolve(arg, cwd, home);
  if (p == null) return [];
  const all = new Set([p, real(p)]);
  for (const g of globCandidates(p, home, cwd)) { all.add(g); all.add(real(g)); }
  return [...all].filter(Boolean);
}

export const DISPOSABLE = new Set([
  'node_modules', 'dist', 'build', 'out', '.cache', '__pycache__', 'target', 'coverage', '.next', '.nuxt',
  '.turbo', '.parcel-cache', '.pytest_cache', '.mypy_cache', '.ruff_cache', 'tmp', 'temp', '.gradle', 'obj',
  '.svelte-kit', '.vite', '.tox', '.venv-tmp', 'graphify-out', '.angular', '.expo', 'storybook-static',
]);
