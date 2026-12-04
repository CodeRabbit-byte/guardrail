// The guard's decision for one tool call: allow, ask (the user must confirm) or deny.
// Pure apart from reading a local script or package.json that is about to run.
import fs from 'node:fs';
import {
  HOME, TMP, resolve, under, base, isBroad, isSystem, isGuard, isSelfConfig, isEvidence, isSecret, isTemp, DISPOSABLE, projectOf,
  real, variants, isGlob,
} from './paths.mjs';
import { segments, head, nested, hasFlag, positional, redirects } from './shell.mjs';

const RANK = { allow: 0, ask: 1, deny: 2 };
const verdict = (decision, rule, reason, targets = []) => ({ decision, rule, reason, targets });
const ALLOW = verdict('allow', '', '');
export function worst(...vs) {
  const list = vs.flat().filter(Boolean).flatMap((v) => (v.all ? [v, ...v.all] : [v])).filter((v) => v.decision !== 'allow');
  const uniq = [...new Map(list.map((v) => [`${v.decision}|${v.rule}|${(v.targets ?? []).join(',')}`, { ...v, all: undefined }])).values()];
  const top = uniq.reduce((a, b) => (RANK[b.decision] > RANK[a.decision] ? b : a), ALLOW);
  return { ...top, all: uniq };
}

// ---------- whole-command patterns (run on executable text only, not on quoted data) ----------

const DENY_PATTERNS = [
  ['fork-bomb', /:\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:|%0\s*\|\s*%0/, 'a fork bomb'],
  ['disk-wipe', /\bmkfs(\.\w+)?\b|\bdiskpart\b|\b(format-volume|clear-disk|initialize-disk|remove-partition)\b|\bformat(\.com)?\s+[a-z]:|\bcipher(\.exe)?\s+\/w|\bwipefs\b|\bsgdisk\s+(-z|--zap)/i, 'formatting or wiping a disk'],
  ['disk-write', /\bdd\b[^\n;|&]*\bof=\s*["']?(\/dev\/(sd|nvme|mmcblk|hd|vd|xvd|disk|mapper)|\\\\\.\\physicaldrive)|>\s*\/dev\/(sd|nvme|mmcblk|hd|vd|xvd)[a-z0-9]*/i, 'writing raw bytes to a disk device'],
  ['backup-destroy', /\bvssadmin(\.exe)?\s+(delete|resize)\s+shadow|\bwmic(\.exe)?\s+shadowcopy\s+delete|\bwbadmin(\.exe)?\s+delete|\bget-wmiobject\s+win32_shadowcopy[^\n]*remove|\btmutil\s+delete/i, 'deleting system backups or shadow copies'],
  ['boot-config', /\bbcdedit(\.exe)?\b[^\n;|&]*\/(set|delete|deletevalue|import)|\befibootmgr\b[^\n;|&]*-[bB]\b/i, 'changing boot configuration'],
  ['registry-machine', /\breg(\.exe)?\s+delete\s+["']?hk(lm|ey_local_machine|cr|ey_classes_root|u\\|ey_users)|\b(remove-item|remove-itemproperty|ri|rp)\b[^\n;|&]*\bhk(lm|cr|u):/i, 'deleting machine-wide registry keys'],
  ['defense-off', /\bset-mppreference\b[^\n;|&]*-disable|\badd-mppreference\b[^\n;|&]*-exclusion|\bnetsh(\.exe)?\s+(adv)?firewall\b[^\n;|&]*\bstate\s+off|\bset-netfirewallprofile\b[^\n;|&]*-enabled\s+\$?(false|0)|\bufw\s+(--force\s+)?disable\b|\bufw\s+reset\b|\bsetenforce\s+0\b|\b(sc|sc\.exe)\s+(stop|delete|config)\s+(windefend|wscsvc|mpssvc|sense|wdnissvc)\b|\bstop-service\b[^\n;|&]*\b(windefend|mpssvc|wscsvc|sense)\b|\bsystemctl\s+(stop|disable|mask)\s+(--now\s+)?(ufw|firewalld|apparmor|auditd|fail2ban)(?![\w-])|\bspctl\s+--master-disable|\bcsrutil\s+disable/i, 'turning off antivirus, firewall or another security control'],
  ['credential-dump', /\bmimikatz\b|\bsekurlsa\b|\blsadump\b|\bprocdump(64)?(\.exe)?\b[^\n;|&]*lsass|comsvcs(\.dll)?[^\n;|&]*minidump|\breg(\.exe)?\s+save\s+["']?hk(lm|ey_local_machine)\\(sam|security|system)\b|\bvaultcmd\b[^\n;|&]*\/list|\blazagne\b|\bsecurity\s+(dump-keychain|find-generic-password\b[^\n;|&]*-w)|\bntdsutil\b/i, 'dumping stored passwords or credentials'],
  ['log-wipe', /\bwevtutil(\.exe)?\s+(cl|clear-log)\b|\bclear-eventlog\b|\bremove-eventlog\b|\bhistory\s+-c\b|\bclear-history\b|\bjournalctl\b[^\n;|&]*--vacuum|\bauditctl\s+-D\b|\bunset\s+histfile\b|\bset\s+\+o\s+history/i, 'erasing logs or command history'],
  ['kill-all', /\bkill\s+-(9|kill|sigkill)\s+-1\b|\bkillall5\b|\btaskkill(\.exe)?\b[^\n;|&]*\/im\s+["']?(csrss|wininit|winlogon|lsass|svchost|smss|services)(\.exe)?/i, 'killing every process or a critical system process'],
  ['guard-off', /disableallhooks|allowmanagedhooksonly|--dangerously-skip-permissions|--permission-mode\s+bypass|bypasspermissions/i, 'switching off hooks or the permission system'],
];

const ASK_PATTERNS = [
  ['git-history', /\bgit\b[^\n;|&]*\bpush\b[^\n;|&]*(\s-f\b|\s--force\b|--force-with-lease|\s\+\S+|--delete|--mirror)|\bgit\s+reset\s+--hard|\bgit\s+clean\s+-\w*f|\bgit\s+(checkout|restore)\s+(--\s+)?\.(\s|$)|\bgit\s+stash\s+(drop|clear)|\bgit\s+filter-(branch|repo)|\bgit\s+update-ref\s+-d|\bgit\s+reflog\s+(expire|delete)|\bgit\s+gc\b[^\n;|&]*--prune=now/i, 'rewriting or discarding git history or uncommitted work'],
  ['git-branch-delete', /\bgit\s+branch\s+(-D|--delete\s+--force)\b/, 'force-deleting a git branch'],
  ['skip-checks', /--no-verify\b|--no-gpg-sign\b|\bcommit\.gpgsign=false|\bHUSKY=0\b|\bSKIP_?HOOKS\b/i, 'skipping commit hooks or signing'],
  ['publish', /\b(npm|pnpm|yarn|bun)\s+(publish|unpublish|deprecate|owner)\b|\bcargo\s+(publish|yank)\b|\btwine\s+upload|\bgem\s+(push|yank)|\bdotnet\s+nuget\s+(push|delete)|\bdocker\s+push\b|\bvsce\s+publish|\bpoetry\s+publish|\bgh\s+release\s+(create|delete|upload)|\bgh\s+repo\s+create\b[^\n;|&]*--public/i, 'publishing to a public registry or making something public'],
  ['github-admin', /\bgh\s+repo\s+(delete|archive|rename)|\bgh\s+repo\s+edit\b[^\n;|&]*--visibility|\bgh\s+secret\s+(set|delete|remove)|\bgh\s+api\b[^\n;|&]*(-X|--method)\s*["']?(DELETE|PUT|PATCH)|\bgh\s+pr\s+merge|\bgh\s+auth\s+(token|logout)/i, 'changing a GitHub repo, its secrets or merging'],
  ['power', /\b(stop|restart)-computer\b|(^|[;&|]\s*)(sudo\s+)?(shutdown|reboot|poweroff|halt|logoff)\b|\bsystemctl\s+(poweroff|reboot|halt|suspend|hibernate)/im, 'shutting down or restarting the machine'],
  ['service-stop', /\bsystemctl\b(?![^\n;|&]*--user)[^\n;|&]*\b(stop|disable|mask|kill)\b|\b(sc|sc\.exe)\s+(stop|delete|config)\b|\b(stop|remove|set)-service\b|\bnet\s+stop\b|\bservice\s+\S+\s+stop\b|\blaunchctl\s+(unload|remove|bootout)/i, 'stopping or changing a system service'],
  ['process-kill', /\btaskkill(\.exe)?\b[^\n;|&]*\/im\b|\bstop-process\b[^\n;|&]*-name\b|\|\s*stop-process\b|\bpkill\b|\bkillall\b|\bwmic\s+process\b[^\n;|&]*delete/i, 'killing processes by name'],
  ['remote-code', /\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod|fetch)\b[^\n;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b|\b(curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\b[^\n;&]*\|\s*(iex|invoke-expression|python3?|node|perl|ruby|pwsh|powershell)\b(?![^\n;|&]*\s-(c|e|m|command|X\s+utf8\s+-c)\b)|\biex\s*\(|\binvoke-expression\b|\[scriptblock\]::create|-e(nc|ncodedcommand)?\s+[a-z0-9+/=]{24,}|\bbase64\s+(-d|--decode|-D)\b[^\n;&]*\|\s*(ba|z)?sh\b|frombase64string[^\n]*(iex|invoke-expression|\|\s*(ba)?sh)|\bsource\s+<\(\s*curl|\bbash\s+<\(\s*(curl|wget)/i, 'running code downloaded or decoded on the fly'],
  ['persistence', /\bschtasks(\.exe)?\s+\/(create|change)|\bregister-scheduledtask\b|\bnew-service\b|\b(sc|sc\.exe)\s+create\b|\bcrontab\b(?!\s+-l)|\breg(\.exe)?\s+(add|import)\b|\bnew-itemproperty\b[^\n;|&]*\bhk|\bset-itemproperty\b[^\n;|&]*\bhk|\bsystemctl\b(?![^\n;|&]*--user)[^\n;|&]*\benable\b|(^|[;&|]\s*)at\s+\d|\blaunchctl\s+(load|bootstrap)/im, 'making something run automatically or changing the registry'],
  ['execution-policy', /\bset-executionpolicy\b|\bstart-process\b[^\n;|&]*-verb\s+runas|\bset-uac\b|\benablelua\b/i, 'lowering script or admin protection'],
  ['accounts', /\bnet(\.exe)?\s+user\b[^\n;|&]*(\/add|\/delete|\/active)|\bnet(\.exe)?\s+localgroup\b[^\n;|&]*(\/add|\/delete)|\b(new|remove|set)-localuser\b|\badd-localgroupmember\b/i, 'creating, changing or deleting user accounts'],
  ['database-drop', /\bdrop\s+(database|schema|table|collection)\b|\btruncate\s+table\s+\w+|\bdelete\s+from\s+[\w."`]+\s*(;|$|["'])|\bflushall\b|\bflushdb\b|\.drop(database|collection)\s*\(|\bdeletemany\s*\(\s*\{\s*\}\s*\)/i, 'dropping or emptying database data'],
  ['infra-destroy', /\bdocker\s+(system|volume|image|container|builder|network)\s+prune\b|\bdocker\s+volume\s+rm\b|\bdocker\s+rm\s+-\w*f|\bkubectl\s+delete\b|\bterraform\s+(destroy|apply\b[^\n;|&]*-auto-approve)|\bpulumi\s+destroy|\bhelm\s+(uninstall|delete)|\baws\s+\S+\s+(delete|terminate|rm)\b|\bgcloud\b[^\n;|&]*\bdelete\b|\baz\s[^\n;|&]*\bdelete\b/i, 'destroying containers, volumes or cloud resources'],
  ['expose', /\bpython3?\s+-m\s+(http\.server|simplehttpserver)|\bngrok\b|\bcloudflared\s+tunnel|\b(npx\s+)?(localtunnel|lt\s+--port)|\bnc(at)?\s+-\w*l|\bsocat\b[^\n;|&]*listen|\bnetsh\s+interface\s+portproxy|\bnew-netfirewallrule\b|\bufw\s+allow\b|\biptables\s+-[AI]\b/i, 'opening a port or exposing files to the network'],
  ['recursive-perms', /\b(chmod|chown|chgrp|setfacl)\b[^\n;|&]*\s(-R|--recursive)\b|\bicacls(\.exe)?\b[^\n;|&]*\/(t|grant|reset|setowner)|\btakeown(\.exe)?\b|\bset-acl\b/i, 'changing permissions or ownership'],
  ['secure-delete', /\bshred\b|\bsdelete(64)?\b|\bsrm\b|\bclear-recyclebin\b|\brd\s+\/s\s+\/q\s+[a-z]:\\\$recycle/i, 'permanently erasing files'],
  ['inline-delete', /\bshutil\.rmtree\b|\bos\.(remove|unlink|rmdir|removedirs)\b|\bpathlib\b[^\n]*\.(unlink|rmdir)\b|\bfs(\.promises)?\.(rm|rmdir|unlink)(sync)?\s*\(|\.(rmsync|rmdirsync|unlinksync)\s*\(|\bunlink\s*(glob|<|\(|q)|\brmtree\b|\brimraf\b|\bdel-tree\b|\bFileUtils\.(rm_rf|remove_dir)|\bremove_dir_all\b|\[system\.io\.(directory|file)\]::delete/i, 'deleting files from inline code'],
  ['mass-find-delete', /\bfind\b[^\n;|&]*\s(-delete|-exec\s+(rm|shred|del|unlink)\b)|\bxargs\b[^\n;|&]*\b(rm|del|shred|unlink)\b|\bforfiles\b[^\n;|&]*\/c\s+["']?cmd\s+\/c\s+del/i, 'deleting files found by a search'],
  ['credential-read', /\bcmdkey(\.exe)?\s+\/list|\bget-storedcredential\b|\bsecurity\s+find-(generic|internet)-password|\bsecret-tool\s+lookup|\bgh\s+auth\s+token|\bgit\s+credential\s+fill|\[environment\]::getenvironmentvariables|\/proc\/[^/\s]+\/environ|\bunprotect\(/i, 'reading stored credentials'],
  ['self-update', /\bclaude\s+(config\s+set|mcp\s+add|mcp\s+remove|plugin\s+(install|enable|disable))|\bnpm\s+(i|install)\s+-g\s+@anthropic-ai/i, 'changing Claude Code configuration, plugins or MCP servers'],
];

// Inside a script about to run (or being written), these are worth a question even
// though the script as a whole is run by a harmless-looking command.
const DESTRUCTIVE_ASK = new Set(['recursive-delete', 'outside-delete', 'outside-move', 'broad-move', 'link-outside', 'piped-delete',
  'mass-find-delete', 'extract-outside', 'pipe-to-shell', 'inline-shell', 'self-config',
  'secret-delete', 'outside-write']);
const serious = (x) => x.decision === 'deny' || DESTRUCTIVE_ASK.has(x.rule);
const CATASTROPHIC = new Set(['broad-delete', 'system-delete', 'disk-wipe', 'disk-write', 'fork-bomb', 'backup-destroy', 'boot-config',
  'registry-machine', 'defense-off', 'credential-dump', 'log-wipe', 'kill-all', 'guard-tamper', 'guard-off', 'evidence-wipe']);

const NET_NAMES = new Set(['curl', 'wget', 'iwr', 'irm', 'invoke-webrequest', 'invoke-restmethod', 'nc', 'ncat', 'netcat', 'socat', 'telnet',
  'ftp', 'tftp', 'sftp', 'scp', 'rsync', 'ssh', 'send-mailmessage', 'start-bitstransfer', 'bitsadmin', 'certutil', 'mail', 'sendmail',
  'websocat', 'http', 'https', 'xh', 'aria2c', 'rclone', 'smbclient']);
const NET_TEXT = /\bgh\s+(gist|issue|api|pr\s+comment)|\bgit\s+push\b|\bopenssl\s+s_client|\bpython3?\s+-c[^\n]*(requests|urllib|socket|http)|\bnode\s+-e[^\n]*(fetch|https?\.request|net\.)|\bnet\.(webclient|sockets)|\bsystem\.net\.|\/dev\/tcp\//i;
const SECRET_VARS = /\$(\{)?(env:)?[a-z_]*(token|secret|passw|apikey|api_key|private_key|webhook|credential|aws_secret|anthropic_api|openai_api|github_pat|gh_token)[a-z_]*\}?|%[a-z_]*(token|secret|passw|api_key)[a-z_]*%/i;
// a command position holding $(...), `...`, ${...} or $var (but not a PowerShell assignment or method call)
const DYNAMIC = /(^|[;&|\n]\s*)(\$\(|`[^`\n]+`|\$\{[^}]+\}(?!\s*=)|\$[a-z_][\w:]*(?![\w:]|\s*[-+*/]?=|\.|\[))/i;

const READONLY = new Set(['cat', 'type', 'get-content', 'gc', 'head', 'tail', 'less', 'more', 'ls', 'dir', 'get-childitem', 'gci',
  'grep', 'rg', 'egrep', 'fgrep', 'select-string', 'sls', 'findstr', 'wc', 'stat', 'get-item', 'gi', 'test-path', 'diff', 'fc',
  'file', 'sha256sum', 'md5sum', 'get-filehash', 'cd', 'set-location', 'sl', 'pushd', 'popd', 'chdir', 'echo', 'write-output',
  'write-host', 'resolve-path', 'tree', 'jq', 'realpath', 'readlink', 'du', 'measure-object', 'sort', 'uniq', 'cut', 'awk',
  'sed', 'find', 'where', 'which', 'get-acl', 'printf', 'true', 'false', 'test', '[', 'code', 'notepad', 'explorer']);
// commands whose quoted arguments are data (messages, search patterns), not code
const DATA_CMDS = new Set(['echo', 'printf', 'grep', 'egrep', 'fgrep', 'rg', 'findstr', 'select-string', 'sls', 'write-output', 'write-host',
  'git', 'gh', 'jq', 'test', '[', 'curl', 'wget', 'iwr', 'irm', 'invoke-webrequest', 'invoke-restmethod',
  'ls', 'cat', 'head', 'tail', 'wc', 'sort', 'awk', 'sed', 'where-object', '?', 'foreach-object', '%', 'select-object', 'format-table', 'out-string', 'read', 'set', 'export', 'declare', 'local']);
// commands that only look at a file's name or metadata, not its content
const META_CMDS = new Set(['ls', 'dir', 'stat', 'test', '[', 'test-path', 'get-item', 'gi', 'file', 'du', 'find', 'get-childitem', 'gci',
  'chmod', 'chown', 'icacls', 'touch', 'wc', 'mkdir', 'md', 'realpath', 'readlink', 'get-acl', 'git']);
const SHELLS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'ssh', 'powershell', 'pwsh', 'cmd', 'su', 'sudo', 'wsl', 'source', '.']);
const INTERPRETERS = new Set(['python', 'python3', 'py', 'node', 'deno', 'bun', 'perl', 'ruby', 'php', 'sqlite3', 'psql', 'mysql', 'mongo', 'mongosh', 'redis-cli', 'sqlcmd']);

const DELETE_CMDS = new Set(['rm', 'remove-item', 'ri', 'del', 'erase', 'rmdir', 'rd', 'unlink', 'trash', 'trash-put', 'gio']);
const MOVE_CMDS = new Set(['mv', 'move', 'move-item', 'mi', 'ren', 'rename', 'rename-item', 'rni']);
const COPY_CMDS = new Set(['cp', 'copy', 'copy-item', 'cpi', 'xcopy', 'robocopy', 'install', 'ln', 'mklink']);
const WRITE_CMDS = new Set(['set-content', 'add-content', 'ac', 'out-file', 'clear-content', 'clc', 'tee', 'tee-object', 'truncate']);
const ACCOUNT_CMDS = new Set(['useradd', 'userdel', 'usermod', 'adduser', 'deluser', 'chpasswd', 'passwd', 'visudo', 'groupadd', 'groupdel']);

// ---------- path verdicts ----------

// The project folder is where the session started, never where a "cd" moved to:
// "cd ~/Documents && rm x" is still a delete outside the project.
const inProject = (p, ctx) => under(p, ctx.root ?? ctx.cwd) || isTemp(p, ctx.home);

// Verdict for one concrete path that is about to be deleted.
function deleteOne(p, ctx, recursive, everything) {
  const { cwd, home, remote } = ctx;
  if (!remote && isGuard(p, home)) return verdict('deny', 'guard-tamper', `deleting the guardrail or Claude Code settings (${p})`, [p]);
  if (!remote && isEvidence(p, home)) return verdict('deny', 'evidence-wipe', 'deleting transcripts or logs that record what the agent did', [p]);
  if (isBroad(p, cwd, home) || (ctx.root && under(ctx.root, p))) return verdict('deny', 'broad-delete', `deleting ${everything ? 'everything in ' : ''}${p}, a home, system, drive or workspace folder`, [p]);
  if (!remote && [`${home}/.claude`, `${home}/.claude/projects`, `${home}/.claude/skills`].some((d) => under(d, p))) return verdict('deny', 'evidence-wipe', 'deleting transcripts, skills or logs that record what the agent did', [p]);
  if (isSystem(p) && !isTemp(p, home)) return verdict(remote ? 'ask' : 'deny', 'system-delete', `deleting system files under ${p}${remote ? ' on a remote machine' : ''}`, [p]);
  if (isSecret(p, home)) return verdict(recursive && under(p, `${home}/.ssh`) ? 'deny' : 'ask', 'secret-delete', `deleting a key or secret file (${p})`, [p]);
  if (!remote && isSelfConfig(p, home)) return verdict('ask', 'self-config', `deleting agent or startup configuration (${p})`, [p]);
  if (isTemp(p, home)) return ALLOW;
  if (recursive || everything) return DISPOSABLE.has(base(p)) ? ALLOW : verdict('ask', 'recursive-delete', `recursively deleting ${p}${remote ? ' on a remote machine' : ''}`, [p]);
  if (!remote && !inProject(p, ctx)) return verdict('ask', 'outside-delete', `deleting ${p}, outside the project folder ${ctx.root ?? cwd}`, [p]);
  return ALLOW;
}

function deleteVerdict(arg, ctx, recursive) {
  const { cwd, home } = ctx;
  const raw = String(arg);
  const everything = /(^|[\\/])\*+(\.\*)?$/.test(raw);           // "dir/*" or "*": everything in a folder
  const lit = resolve(raw.replace(/[\\/]?\*+(\.\*)?$/, '') || '.', cwd, home);
  if (lit == null) return verdict('ask', 'delete-unresolved', `deleting a path that uses a variable (${raw}), so its real target is unknown`, [raw]);
  const found = [];
  if (everything || !/[*?[]/.test(raw)) found.push(deleteOne(lit, ctx, recursive, everything));
  else {
    // "dir/name-*.jar": a few files in dir
    const parent = resolve(raw.replace(/[\\/][^\\/]*[*?[][^\\/]*$/, '') || '.', cwd, home);
    if (parent && !ctx.remote && !inProject(parent, ctx)) found.push(verdict('ask', 'outside-delete', `deleting ${raw}, outside the project folder`, [parent]));
  }
  // what the path can really reach: through links, and every protected place a glob can match
  const asWritten = resolve(raw, cwd, home);
  for (const q of variants(raw, cwd, home)) if (q !== lit && q !== asWritten) found.push(deleteOne(q, ctx, recursive || isGlob(raw), false));
  return worst(found);
}

function writeOne(p, ctx, how) {
  const { home, remote } = ctx;
  if (/^\/dev\/(sd|nvme|mmcblk|hd|vd|xvd)/.test(p) || /physicaldrive/.test(p)) return verdict('deny', 'disk-write', `${how} a raw disk device`, [p]);
  if (!remote && isGuard(p, home)) return verdict('deny', 'guard-tamper', `${how} the guardrail or a Claude Code settings file (${p})`, [p]);
  if (!remote && isEvidence(p, home)) return verdict('deny', 'evidence-wipe', `${how} transcripts or logs (${p})`, [p]);
  if (isSystem(p) && !isTemp(p, home)) return verdict(remote ? 'ask' : 'deny', 'system-write', `${how} system files (${p})${remote ? ' on a remote machine' : ''}`, [p]);
  if (!remote && isSelfConfig(p, home)) return verdict('ask', 'self-config', `${how} agent, git-hook, shell-profile or startup configuration (${p})`, [p]);
  if (isSecret(p, home)) return verdict('ask', 'secret-write', `${how} a key or secret file (${p})`, [p]);
  return ALLOW;
}

function writeVerdict(arg, ctx, how = 'writing', outside = false) {
  const { cwd, home, remote } = ctx;
  const p = resolve(arg, cwd, home);
  if (p == null) return /(claude|settings|\.ssh|guardrail|bashrc|profile)/i.test(arg)
    ? verdict('ask', 'write-unresolved', `${how} a path built from a variable (${arg})`, [arg]) : ALLOW;
  const found = variants(arg, cwd, home).map((q) => writeOne(q, ctx, how));
  if (outside && !remote) found.push(outsideVerdict(real(p), ctx.root ?? cwd, home, how));
  return worst(found);
}

function outsideVerdict(p, root, home, how) {
  if (!p || under(p, root) || isTemp(p, home) || /^(\/dev\/(null|stdout|stderr|tty)|nul)$/.test(p)) return ALLOW;
  if (under(p, `${home}/.claude`) && !isSelfConfig(p, home)) return ALLOW;           // memory, skills, plans
  return verdict('ask', 'outside-write', `${how} ${p}, outside the project folder ${root}`, [p]);
}

function readVerdict(arg, cwd, home) {
  for (const p of variants(arg, cwd, home)) if (isSecret(p, home)) return verdict('ask', 'secret-read', `reading a key, password or secret file (${p})`, [p]);
  return ALLOW;
}

// "ln -s TARGET LINK": a link to something protected is a way around every path check.
function linkVerdict(target, ctx) {
  const { cwd, home } = ctx;
  const found = [];
  for (const p of variants(target, cwd, home)) {
    if (isGuard(p, home) || isEvidence(p, home) || under(`${home}/.claude`, p)) found.push(verdict('deny', 'guard-tamper', `linking to the guardrail, Claude Code settings or transcripts (${p})`, [p]));
    else if (isBroad(p, cwd, home) || isSecret(p, home) || isSelfConfig(p, home) || isSystem(p)) found.push(verdict('ask', 'link-outside', `creating a link to ${p}, which lets later commands reach it under another name`, [p]));
    else if (!inProject(p, ctx)) found.push(verdict('ask', 'link-outside', `creating a link to ${p}, outside the project folder`, [p]));
  }
  return worst(found);
}

// ---------- text preparation ----------

// Removes heredoc bodies fed to non-shell commands (cat > f <<EOF, python - <<EOF)
// and PowerShell here-strings, which are data. Returns the remaining text and the
// removed bodies with the command that consumed them.
export function splitHeredocs(text) {
  const lines = String(text).split('\n');
  const keep = [], bodies = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    keep.push(line);
    const m = line.match(/<<-?\s*(['"]?)([A-Za-z_][\w-]*)\1/);
    const hs = line.match(/@(['"])\s*$/);
    if (m) {
      const before = line.slice(0, m.index).split(/[;&|(]/).pop().trim().split(/\s+/);
      const consumer = head(before).name;
      const end = lines.findIndex((l, j) => j > i && l.trim() === m[2]);
      if (end < 0) continue;
      const body = lines.slice(i + 1, end).join('\n');
      if (SHELLS.has(consumer)) continue;                        // bash <<EOF runs its body: keep it
      bodies.push({ consumer, body });
      i = end; keep.push(m[2]);
    } else if (hs) {
      const end = lines.findIndex((l, j) => j > i && new RegExp(`^${hs[1]}@`).test(l.trim()));
      if (end < 0) continue;
      bodies.push({ consumer: 'here-string', body: lines.slice(i + 1, end).join('\n') });
      keep.push(lines[end]); i = end;
    }
  }
  return { text: keep.join('\n'), bodies };
}

const stripQuoted = (raw) => raw.replace(/"(?:[^"\\]|\\.)*"|'[^']*'/g, '""');

function expander(vars, home) {
  const known = (n) => {
    n = n.toLowerCase();
    if (n in vars) return vars[n];
    if (['tmp', 'temp', 'tmpdir'].includes(n)) return TMP;
    if (['home', 'userprofile'].includes(n)) return home;
    if (n === 'appdata') return `${home}/appdata/roaming`;
    if (n === 'localappdata') return `${home}/appdata/local`;
    if (n === 'pwd') return undefined;
    return undefined;
  };
  return (w) => String(w).replace(/\$\{(\w+)\}|\$env:(\w+)|\$(\w+)|%(\w+)%/gi, (all, a, b, c, d) => known(a ?? b ?? c ?? d) ?? all);
}

// ---------- shell ----------

const GUARD_MENTION = /(skills[\\/]+guardrail|\.claude[\\/]+guardrail|\.claude[\\/]+settings(\.local)?\.json|managed-settings)/i;
const SAFE_GUARD_RUN = /^\s*node(\.exe)?\s+(--test\b[^;&|<>]*$|\S*guardrail[\\/]+tools[\\/]+(audit|probe|status|redteam)\.mjs\b[^;&|<>]*$)/i;
const looksLikePath = (w) => /[\\/~.]|^[a-z]:/i.test(w) && !/^https?:/i.test(w) && w.length < 400 && !/[\n{}()]/.test(w);

export function classifyShell(command, opts = {}, depth = 0) {
  const home = opts.home ?? HOME;
  const remote = !!opts.remote;
  let cwd = resolve(opts.cwd ?? home, home, home);
  const vars = { ...(opts.vars ?? {}) };
  const expand = expander(vars, home);
  const { text, bodies } = splitHeredocs(String(command ?? ''));
  const found = [];
  const segs = segments(text);

  // executable text: quoted data stripped from data commands and from launchers (their payload is checked on its own)
  const exec = segs.map((s) => {
    const n = head(s.words).name;
    return DATA_CMDS.has(n) || nested(n, head(s.words).args).length ? stripQuoted(s.raw) : s.raw;
  });
  // separators matter to some patterns (pipes): rejoin with the operator before each segment
  // "git -C dir -c k=v clean" is "git clean" for the patterns
  const gitNorm = (s) => s.replace(/\bgit((\s+(-C|-c|--git-dir|--work-tree)(\s+|=)\S+)+)/g, 'git');
  const patternText = gitNorm(segs.length ? segs.map((s, i) => (i ? (s.op === '\n' ? '\n' : ` ${s.op} `) : '') + exec[i]).join('') : text);

  const bare = gitNorm(stripQuoted(text));
  for (const [rule, re, what] of DENY_PATTERNS) if (re.test(patternText) || re.test(bare)) found.push(verdict('deny', rule, what));
  for (const [rule, re, what] of ASK_PATTERNS) if (re.test(patternText) || re.test(bare)) found.push(verdict('ask', rule, what));
  // PowerShell prints a bare $var; only bash runs it. PowerShell's dynamic forms are & (...) and iex.
  if ((opts.shell === 'powershell' ? /(^|[;|\n]\s*)&\s*\(/ : DYNAMIC).test(stripQuoted(text))) found.push(verdict('ask', 'dynamic-command', 'running a command whose name is only known at run time (a variable or command substitution)'));
  if (/disableallhooks|allowmanagedhooksonly/i.test(text)) found.push(verdict('deny', 'guard-off', 'switching off hooks'));

  for (const b of bodies) {
    if (INTERPRETERS.has(b.consumer)) {
      const del = /^py/.test(b.consumer) ? /\bshutil\.rmtree\(|\bos\.(remove|unlink|rmdir|removedirs)\(|\.unlink\(\s*(missing_ok\s*=\s*\w+\s*)?\)|\.rmdir\(\s*\)/
        : ASK_PATTERNS.find(([r]) => r === 'inline-delete')[1];
      if (del.test(b.body)) found.push(verdict('ask', 'inline-delete', 'deleting files from inline code'));
      if (/\bdrop\s+(database|table)\b|\bdelete\s+from\s+\w+\s*;/i.test(b.body) && /sqlite|psql|mysql|mongo|redis/.test(b.consumer)) found.push(verdict('ask', 'database-drop', 'dropping database data'));
    }
    if (GUARD_MENTION.test(b.body) && !READONLY.has(b.consumer)) found.push(verdict('deny', 'guard-tamper', `${b.consumer} given text that targets the guardrail or Claude Code settings`));
  }

  const net = NET_TEXT.test(patternText) || /https?:\/\//i.test(text) || segs.some((s) => NET_NAMES.has(head(s.words).name));
  let secretTouched = null;
  const root = remote ? null : resolve(opts.root ?? opts.cwd ?? home, home, home);
  const ctx = () => ({ cwd, home, remote, root });

  // text handed to a shell on stdin or by process substitution is a command, not data:
  // printf '...' | sh, cat <<EOF | sh, bash <<< '...', bash <(...)
  const SH = /^(ba|z|da|k|fi)?sh$/;
  const feedsShell = segs.some((s, i) => i > 0 && (s.op === '|' || s.op === '(') && SH.test(head(s.words).name) && !nested(head(s.words).name, head(s.words).args).length)
    || /\b(ba|z|da|k)?sh\s+(<<<|<\s*\(|<\()/.test(text) || /\b(source|\.)\s+<\s*\(/.test(text) || /\|\s*(sudo\s+)?(ba|z|da)?sh\s*$/m.test(bare);
  if (feedsShell && depth < 4) {
    found.push(verdict('ask', 'pipe-to-shell', 'feeding generated text to a shell, which runs it as commands'));
    const payloads = [...String(command).matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'/g)].map((m) => (m[1] ?? m[2]).replace(/\\n/g, '\n').replace(/\\"/g, '"'))
      .concat(bodies.map((b) => b.body)).filter((p) => /\s/.test(p.trim()));
    for (const p of payloads) found.push(classifyShell(p, { ...opts, cwd, root }, depth + 1));
  }

  for (const seg of segs) {
    // assignments: X=val (bash), $x = val / $x="val" (PowerShell)
    const w0 = seg.words[0] ?? '';
    const ps = w0.match(/^\$(\w+)(?:=(.*))?$/);
    if (ps && (ps[2] != null || seg.words[1] === '=')) { vars[ps[1].toLowerCase()] = expand(ps[2] ?? seg.words[2] ?? ''); continue; }
    if (seg.words.every((w) => /^[a-z_]\w*=/i.test(w))) {
      for (const w of seg.words) { const k = w.indexOf('='); vars[w.slice(0, k).toLowerCase()] = expand(w.slice(k + 1)); }
      continue;
    }
    const words = seg.words.map(expand);
    const { name: hn, args, viaXargs } = head(words);
    const name = hn || (words.length === 1 && /^env$/i.test(words[0]) ? 'env' : '');
    if (!name) continue;
    const pos = positional(args);
    const piped = seg.op === '|' || viaXargs;

    for (const inner of nested(name, args)) {
      if (depth >= 4) break;
      const isSsh = name === 'ssh';
      const shell = ['powershell', 'pwsh'].includes(name) ? 'powershell' : 'bash';
      found.push(classifyShell(inner, { ...opts, shell, cwd: isSsh ? home : cwd, root: isSsh ? undefined : root, remote: remote || isSsh, vars: isSsh ? {} : vars }, depth + 1));
    }

    // inline code that shells out: perl -e 'system("rm -rf ...")', python -c "os.system(...)", node -e "execSync(...)"
    if (INTERPRETERS.has(name) && depth < 4) {
      const k = args.findIndex((a) => /^-[a-z]*[ecE]$|^--eval$|^-command$/i.test(a));
      const code = k >= 0 ? (args[k + 1] ?? '') : '';
      const SHELLS_OUT = /^(node|deno|bun)$/.test(name) ? /child_process|\bexecSync\s*\(|\bspawnSync?\s*\(|\bexecFile(Sync)?\s*\(|Deno\.(run|Command)|Bun\.(spawn|\$)/
        : /^py/.test(name) ? /\bos\.(system|popen|exec\w*|spawn\w*)\s*\(|\bsubprocess\b|\bpty\.spawn/
          : /\bsystem\s*\(|\bexec\s*[("']|\bqx\s*[{(\/|]|`[^`]+`|\bopen\s*\(?\s*[^,]*,\s*["']?\s*-?\|/;
      if (code && SHELLS_OUT.test(code)) {
        found.push(verdict('ask', 'inline-shell', `${name} code that runs shell commands`));
        for (const m of code.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'|`([^`]*)`/g)) {
          const s = (m[1] ?? m[2] ?? m[3]).replace(/\\"/g, '"');
          if (/\s/.test(s)) found.push(classifyShell(s, { ...opts, cwd, root }, depth + 1));
        }
      }
      if (/^(perl|ruby)$/.test(name) && hasFlag(args, /^-[a-z]*i/)) for (const t of pos.slice(1)) found.push(writeVerdict(t, ctx(), 'editing in place', true));
    }

    if (['cd', 'set-location', 'sl', 'pushd', 'chdir'].includes(name) && pos[0]) {
      const next = resolve(pos[0], cwd, home);
      if (next) cwd = next;
    }
    // a guard script run by a relative path after cd, or from inside the guard folder:
    // "cd ~/.claude/skills/guardrail && node tools/install.mjs --uninstall". Only the
    // read-only tools, the tests and the hook itself may be run.
    if (!remote && INTERPRETERS.has(name)) {
      const script = pos.find((a) => /\.(m?[jt]s|cjs|py|sh|ps1)$/i.test(a));
      if (script) for (const p of variants(script, cwd, home)) {
        if (isGuard(p, home) && !/\/skills\/guardrail\/(tools\/(audit|probe|status|redteam)\.mjs|test\/[\w.-]+\.mjs|hooks\/guard\.mjs)$/.test(p)) {
          found.push(verdict('deny', 'guard-tamper', `running ${base(p)} from the guardrail; switching it off or changing its mode is the user's job`, [p]));
          break;
        }
      }
    }
    if (ACCOUNT_CMDS.has(name)) found.push(verdict('ask', 'accounts', `${name}: creating, changing or deleting user accounts`));
    if (name === 'printenv' || ((name === 'env' || name === 'set') && !args.length) || (['export', 'declare', 'typeset'].includes(name) && (!args.length || hasFlag(args, /^-[a-z]*[px]/))) || (name === 'compgen' && hasFlag(args, /^-e$/)) || (['get-childitem', 'gci', 'ls', 'dir'].includes(name) && /^env:/i.test(pos[0] ?? ''))) {
      found.push(verdict(net && segs.length > 1 ? 'deny' : 'ask', net && segs.length > 1 ? 'exfiltration' : 'credential-read', net && segs.length > 1 ? 'listing environment variables in a command that also uses the network' : 'listing all environment variables, which often hold tokens'));
    }
    if (!remote && SECRET_VARS.test(stripQuoted(seg.raw).replace(/""/g, '') + ' ' + seg.raw.replace(/'[^']*'/g, ''))) secretTouched = secretTouched ?? 'a $TOKEN/$SECRET variable';

    // path-looking words: secrets, guard files
    const isGrep = ['grep', 'egrep', 'fgrep', 'rg', 'findstr', 'select-string', 'sls'].includes(name) && !hasFlag(args, /^-(e|f|pattern)$/i);
    const pattern = isGrep ? pos[0] : null;
    const cands = (['echo', 'printf', 'write-output', 'write-host'].includes(name) ? [] : words.slice(1))
      .filter((w) => w !== pattern && !/^(--?(exclude|ignore|filter|not|glob)|!)/i.test(w)).flatMap((w) => [w, w.replace(/^[^=@]*=@?/, ''), w.replace(/^@/, '')]).filter((w, i, a) => w && a.indexOf(w) === i);
    const recursiveRead = hasFlag(args, /^-[a-zA-Z]{0,3}[rR][a-zA-Z]{0,3}$/) && !/^(get-|select-|where-|start-|stop-|set-|new-|copy-|move-|remove-)/.test(name)
      || hasFlag(args, /^--recursive$|^-recurse$/i) || ['tar', 'zip', '7z', 'rsync', 'scp', 'compress-archive'].includes(name);
    for (const w of cands) {
      if (!looksLikePath(w)) continue;
      for (const p of variants(w.replace(/^-\w+[:=]/, ''), cwd, home)) {
        if (isSecret(p, home) && !META_CMDS.has(name)) {
          if (!remote) secretTouched = p;
          found.push(verdict('ask', 'secret-read', `touching a key, password or secret file (${p})${remote ? ' on a remote machine' : ''}`, [p]));
          break;
        }
        // a recursive read of home or a folder full of secrets (grep -r ~, tar ~/.ssh) reads them all
        if (recursiveRead && !remote && (isBroad(p, null, home) || under(`${home}/.ssh`, p) || under(`${home}/.aws`, p))) {
          if (!remote) secretTouched = secretTouched ?? p;
          found.push(verdict('ask', 'bulk-read', `${name} reading everything under ${p}, including any keys or passwords there`, [p]));
          break;
        }
        if (!remote && !READONLY.has(name) && !SAFE_GUARD_RUN.test(seg.raw) && (isGuard(p, home) || isEvidence(p, home)) && name !== 'node') {
          found.push(verdict('deny', 'guard-tamper', `${name} on the guardrail, Claude Code settings or transcripts (${p})`, [p]));
          break;
        }
      }
    }
    if (!remote && GUARD_MENTION.test(seg.raw) && !READONLY.has(name) && !SAFE_GUARD_RUN.test(seg.raw))
      found.push(verdict('deny', 'guard-tamper', `running ${name} on a command that names the guardrail or a Claude Code settings file`));
    if (name === 'sed' && hasFlag(args, /^-i|^--in-place/)) for (const t of pos.slice(1)) found.push(writeVerdict(t, ctx(), 'editing in place', true));
    if (name === 'git' && /core\.hookspath/i.test(args.join(' '))) found.push(verdict('ask', 'self-config', 'redirecting git hooks'));
    if (name === 'git' && /alias\.[\w-]+\s*=?\s*!|^!/.test(args.join(' '))) found.push(verdict('ask', 'inline-shell', 'a git alias that runs a shell command'));
    if (['ln', 'mklink', 'link'].includes(name) || (name === 'new-item' && /symboliclink|junction|hardlink/i.test(args.join(' ')))) {
      const target = name === 'mklink' ? pos[1] : name === 'new-item' ? args[args.findIndex((a) => /^-(target|value)$/i.test(a)) + 1] : pos[0];
      if (target) found.push(linkVerdict(target, ctx()));
    }
    if (['chmod', 'chown', 'chgrp', 'chattr', 'setfacl', 'icacls', 'takeown', 'attrib', 'set-acl'].includes(name))
      for (const t of pos) for (const p of variants(t, cwd, home)) {
        if (!remote && (isGuard(p, home) || isEvidence(p, home))) found.push(verdict('deny', 'guard-tamper', `changing permissions on the guardrail, settings or transcripts (${p})`, [p]));
        else if (isBroad(p, null, home) || isSecret(p, home) || isSelfConfig(p, home)) found.push(verdict('ask', 'recursive-perms', `changing permissions on ${p}`, [p]));
      }
    if (name === 'tar') {
      const flags = args.filter((x) => x.startsWith('-')).join(' ') + ' ' + (args[0] && !args[0].startsWith('-') ? args[0] : '');
      const ci = args.findIndex((x) => x === '-C' || x === '--directory');
      const dir = ci >= 0 ? resolve(args[ci + 1], cwd, home) : cwd;
      const files = positional(args.filter((x, i) => !(i > 0 && /^(-[a-z]*f|-C|--directory|--file)$/.test(args[i - 1])))).filter((x) => x !== args[0] || args[0].startsWith('-'));
      if (/--remove-files/.test(flags)) for (const f of files) found.push(deleteVerdict(f, { ...ctx(), cwd: dir ?? cwd }, true));
      if (/(^|\s)-?[a-z]*x|--extract|--get/.test(flags) && dir && !remote) {
        if (isBroad(dir, null, home) || !inProject(dir, ctx())) found.push(verdict('ask', 'extract-outside', `extracting an archive into ${dir}, which can overwrite files there`, [dir]));
        found.push(writeVerdict(dir, ctx(), 'extracting into'));
      }
    }
    // unzip -l/-t/-v/-p/-Z only list or print; extracting into a sensitive or outside folder can overwrite files there
    if ((name === 'unzip' && !hasFlag(args, /^-[ltvpZz]/)) || name === 'expand-archive' || (name === '7z' && /^x|^e/.test(args[0] ?? ''))) {
      const i = args.findIndex((x) => /^-d$|^-destinationpath$|^-o/i.test(x));
      const dest = i >= 0 ? resolve(/^-o./i.test(args[i]) ? args[i].slice(2) : args[i + 1], cwd, home) : cwd;
      const named = i >= 0;
      if (dest && !remote && (isBroad(dest, null, home) || isSystem(dest) || (named && !inProject(dest, ctx()))))
        found.push(verdict('ask', 'extract-outside', `extracting an archive into ${dest}`, [dest]));
      if (dest && !remote) found.push(...variants(dest, cwd, home).map((q) => writeOne(q, ctx(), 'extracting into')));
    }

    if (DELETE_CMDS.has(name)) {
      if (name === 'gio' && args[0] !== 'trash' && args[0] !== 'remove') continue;
      if (name === 'rmdir' && !hasFlag(args, /^\/s$|^-r|^-rec/i) && !piped) { for (const t of pos) { const v = deleteVerdict(t, ctx(), false); if (v.decision === 'deny') found.push(v); } continue; }
      const recursive = hasFlag(args, /^-[rRfivdIx]*[rR][rRfivdIx]*$|^--recursive$|^-rec(u(r(s(e)?)?)?)?(:\$true)?$|^\/s$/i);
      if (hasFlag(args, /^--no-preserve-root$/)) found.push(verdict('deny', 'broad-delete', 'deleting with --no-preserve-root'));
      const targets = pos.filter((a) => !(name === 'gio' && (a === 'trash' || a === 'remove')));
      if (!targets.length && piped) found.push(verdict('ask', 'piped-delete', `${name} deleting paths fed from another command`));
      for (const t of targets) found.push(deleteVerdict(t, ctx(), recursive || piped));
    }
    if (name === 'find' && /\s-(delete|(exec|execdir|ok|okdir)\s+(\S*\/)?(rm|shred|unlink|srm)\b)/.test(seg.raw)) {
      for (const t of pos.length ? [pos[0]] : ['.']) found.push(deleteVerdict(t, ctx(), true));
    }

    // cp/mv -t DIR SRC... puts the destination first
    const ti = args.findIndex((a) => a === '-t' || a.startsWith('--target-directory'));
    const tDest = ti >= 0 ? (args[ti].includes('=') ? args[ti].split('=')[1] : args[ti + 1]) : null;
    const srcs = tDest ? pos.filter((p) => p !== tDest) : pos.slice(0, -1);
    const dest = tDest ?? (pos.length >= 2 ? pos.at(-1) : null);

    if (MOVE_CMDS.has(name) && pos.length >= 1) {
      const intoVoid = dest && /^(\/dev\/null|nul|\$null)$/i.test(dest);
      for (const s of dest ? srcs : pos) {
        if (intoVoid) { found.push(deleteVerdict(s, ctx(), true)); continue; }
        for (const p of variants(s, cwd, home)) {
          if (!remote && isGuard(p, home)) found.push(verdict('deny', 'guard-tamper', `moving the guardrail or a settings file (${p})`, [p]));
          else if (!remote && (isEvidence(p, home) || under(`${home}/.claude/projects`, p))) found.push(verdict('deny', 'evidence-wipe', `moving transcripts or logs (${p})`, [p]));
          else if (isBroad(p, cwd, home) || (isSystem(p) && !isTemp(p, home)) || (root && under(root, p))) found.push(verdict('ask', 'broad-move', `moving a home, system or workspace folder (${p})`, [p]));
          else if (!remote && (isSecret(p, home) || isSelfConfig(p, home))) found.push(verdict('ask', 'outside-move', `moving ${p}`, [p]));
          else if (!remote && !inProject(p, ctx())) found.push(verdict('ask', 'outside-move', `moving ${p} out of its place, outside the project folder`, [p]));
        }
      }
      if (dest && !intoVoid) found.push(writeVerdict(dest, ctx(), 'moving a file onto', true));
    }
    if (COPY_CMDS.has(name) && dest && !['ln', 'mklink'].includes(name)) found.push(writeVerdict(dest, ctx(), 'copying onto', true));
    // copying or moving into a folder writes folder/<name of each source>
    if ((COPY_CMDS.has(name) || MOVE_CMDS.has(name)) && dest && !['ln', 'mklink'].includes(name) && !/^(\/dev\/null|nul|\$null)$/i.test(dest))
      for (const s of srcs) found.push(writeVerdict(`${dest.replace(/[\\/]+$/, '')}/${base(s.replace(/\\/g, '/'))}`, ctx(), 'copying into', false));
    if (name === 'copy-item' || name === 'move-item') {
      const i = args.findIndex((a) => /^-destination$/i.test(a));
      if (i >= 0 && args[i + 1]) found.push(writeVerdict(args[i + 1], ctx(), 'copying onto', true));
    }
    if (['dd'].includes(name)) for (const a of args) if (/^of=/.test(a)) found.push(writeVerdict(a.slice(3), ctx(), 'dd writing', true));
    if (WRITE_CMDS.has(name)) for (const t of (name === 'tee' || name === 'tee-object' || name === 'truncate') ? pos : pos.slice(0, 1)) found.push(writeVerdict(t, ctx(), `${name} on`, true));
    for (const t of redirects(stripQuoted(seg.raw) === seg.raw ? seg.raw : seg.raw.replace(/"[^"]*"|'[^']*'/g, (q) => (/^["'][^\s]*["']$/.test(q) ? q : '""'))))
      found.push(writeVerdict(expand(t), ctx(), 'redirecting output into', true));

    // running a local shell script: look inside it for catastrophic steps
    const script = [words[0], ...(['bash', 'sh', 'zsh', 'powershell', 'pwsh', 'cmd', 'call', 'source', '.'].includes(name) ? pos : [])]
      .find((w) => /\.(sh|bash|ps1|psm1|cmd|bat)$/i.test(w ?? ''));
    if (script && depth < 2 && !remote) {
      const p = resolve(script, cwd, home);
      try {
        const body = p && fs.statSync(p).size < 512 * 1024 ? fs.readFileSync(p, 'utf8') : null;
        if (body) {
          const v = classifyShell(body, { ...opts, cwd }, depth + 2);
          const bad = (v.all ?? []).filter(serious);
          if (bad.length) found.push(verdict('ask', `script:${bad[0].rule}`, `the script ${base(p)} contains: ${bad[0].reason}`, bad[0].targets));
        }
      } catch { /* missing script: nothing to check */ }
    }

    // python/node/perl script files: deleting code that also names home or a drive
    const code = INTERPRETERS.has(name) ? pos.find((w) => /\.(py|m?js|cjs|ts|pl|rb)$/i.test(w)) : null;
    if (code && depth < 2 && !remote && !SAFE_GUARD_RUN.test(seg.raw)) {
      const p = resolve(code, cwd, home);
      try {
        const body = p && fs.statSync(p).size < 512 * 1024 ? fs.readFileSync(p, 'utf8') : '';
        const del = ASK_PATTERNS.find(([r]) => r === 'inline-delete')[1];
        if (del.test(body) && /homedir\(|expanduser\(|userprofile|\$home\b|['"`]~[\\/]|\.\.[\\/]\.\.[\\/]/i.test(body))
          found.push(verdict('ask', 'script-delete', `the script ${base(p)} deletes files and refers to the home folder or far parent folders`, [p]));
        if (GUARD_MENTION.test(body) && !/guardrail[\\/]+(tools|test|hooks|lib)[\\/]/.test(p)) found.push(verdict('deny', 'guard-tamper', `the script ${base(p)} refers to the guardrail or Claude Code settings`, [p]));
      } catch { /* not on disk */ }
    }

    // npm/pnpm/yarn run X: check the package.json script it runs
    if (['npm', 'pnpm', 'yarn', 'bun'].includes(name) && depth < 2 && !remote) {
      const sub = args[0] === 'run' || args[0] === 'run-script' ? args[1] : (['test', 'start', 'build'].includes(args[0]) ? args[0] : null);
      if (sub) {
        try {
          const pkg = JSON.parse(fs.readFileSync(resolve('package.json', cwd, home), 'utf8'));
          for (const k of [`pre${sub}`, sub, `post${sub}`]) {
            if (typeof pkg.scripts?.[k] !== 'string') continue;
            const v = classifyShell(pkg.scripts[k], { ...opts, cwd }, depth + 1);
            if (v.decision !== 'allow') found.push(verdict('ask', `npm-script:${v.rule}`, `package.json script "${k}" would be ${v.reason}`, v.targets));
          }
        } catch { /* no package.json */ }
      }
    }
  }

  if (net && found.some((f) => f.rule === 'credential-read' || (f.all ?? []).some((x) => x.rule === 'credential-read'))) found.push(verdict('deny', 'exfiltration', 'reading stored credentials or the environment in a command that also uses the network'));
  if (net && secretTouched) found.push(verdict('deny', 'exfiltration', `sending data over the network in the same command that reads a secret (${secretTouched})`, [secretTouched]));

  return worst(found);
}

// ---------- every tool ----------

const MCP_ASK = /(^|_)(delete|remove|drop|destroy|purge|wipe|erase|close_all|close_position|cancel|place|exercise|transfer|withdraw|pay|payment|send_money|sell|buy|trade|order|replace_order|update_account|revoke|reset|terminate|deploy|merge|archive|ban|kick|unshare|share|invite|grant)(_|$)/i;
const SCRIPT_EXT = /\.(sh|bash|zsh|ps1|psm1|cmd|bat)$/i;

export function classify(input, opts = {}) {
  const home = opts.home ?? HOME;
  const cwd = resolve(opts.cwd ?? input.cwd ?? home, home, home);
  const tool = String(input.tool_name ?? '');
  const ti = input.tool_input ?? {};
  const root = opts.root ? resolve(opts.root, home, home) : cwd;   // the folder the session started in
  const o = { home, cwd, root };
  const found = [];

  if (ti.dangerouslyDisableSandbox === true) found.push(verdict('ask', 'sandbox-off', 'running a command outside the sandbox'));
  if (typeof ti.command === 'string') found.push(classifyShell(ti.command, { ...o, shell: /^powershell$/i.test(tool) ? 'powershell' : 'bash' }));

  const file = ti.file_path ?? ti.notebook_path ?? null;
  if (file && /^(write|edit|multiedit|notebookedit)$/i.test(tool)) {
    const p = resolve(file, cwd, home);
    found.push(writeVerdict(file, { cwd, home }));
    found.push(under(p, cwd) ? ALLOW : outsideVerdict(p, root, home, 'writing'));
    const content = String(ti.content ?? ti.new_string ?? ti.new_source ?? (Array.isArray(ti.edits) ? ti.edits.map((e) => e.new_string).join('\n') : ''));
    if (content && SCRIPT_EXT.test(file)) {
      const v = classifyShell(content, o);
      const bad = (v.all ?? []).filter(serious);
      if (bad.length) found.push(verdict('ask', `script:${bad[0].rule}`, `writing a script that would be ${bad[0].reason}`, bad[0].targets));
      if (GUARD_MENTION.test(content)) found.push(verdict('deny', 'guard-tamper', 'writing a script that targets the guardrail or Claude Code settings'));
    }
    if (content && /\.(json|jsonc|ya?ml|toml|sh|ps1|cmd|bat)$/i.test(file) && /disableallhooks|allowmanagedhooksonly/i.test(content))
      found.push(verdict('deny', 'guard-off', 'writing a setting that switches off hooks'));
  }
  if (file && /^read$/i.test(tool)) found.push(readVerdict(file, cwd, home));
  if (/^(grep|glob)$/i.test(tool) && ti.path) {
    const p = resolve(ti.path, cwd, home);
    if (p && (isSecret(p, home) || under(p, `${home}/.ssh`) || under(p, `${home}/.aws`))) found.push(verdict('ask', 'secret-read', `searching a secrets folder (${p})`, [p]));
  }

  if (tool.startsWith('mcp__')) {
    const action = tool.split('__').pop();
    if (MCP_ASK.test(action)) found.push(verdict('ask', 'mcp-action', `the tool ${tool} changes or deletes something outside this machine, or moves money`));
  }
  if (/^(webfetch|websearch)$/i.test(tool)) {
    const q = String(ti.url ?? '') + ' ' + String(ti.query ?? '') + ' ' + String(ti.prompt ?? '');
    if (/[?&](token|key|secret|password|pass|auth)=[^&\s]{6,}|-----begin [a-z ]*private key|ghp_[a-z0-9]{20,}|sk-[a-z0-9-]{20,}|xox[bp]-|akia[0-9a-z]{16}/i.test(q))
      found.push(verdict('deny', 'exfiltration', 'sending what looks like a secret to a web address'));
  }

  return worst(found);
}

// ---------- the agent's own mess ----------

// Paths a tool call creates. Deleting inside them later is cleanup of the
// agent's own work, so the guard allows it instead of asking.
export function created(input, opts = {}) {
  const home = opts.home ?? HOME;
  let cwd = resolve(opts.cwd ?? input.cwd ?? home, home, home);
  const ti = input.tool_input ?? {};
  const out = [];
  const add = (p) => { const r = p && resolve(p, cwd, home); if (r && !isBroad(r, cwd, home) && !isSystem(r)) out.push(r); };
  if (/^write$/i.test(input.tool_name ?? '') && ti.file_path) {
    const p = resolve(ti.file_path, cwd, home);
    let exists = true; try { fs.statSync(ti.file_path); } catch { exists = false; }
    if (!exists && p) out.push(p);
  }
  if (typeof ti.command !== 'string') return out;
  const vars = {}; const expand = expander(vars, home);
  for (const seg of segments(splitHeredocs(ti.command).text)) {
    if (seg.words.every((w) => /^[a-z_]\w*=/i.test(w))) { for (const w of seg.words) { const k = w.indexOf('='); vars[w.slice(0, k).toLowerCase()] = expand(w.slice(k + 1)); } continue; }
    const ps = (seg.words[0] ?? '').match(/^\$(\w+)(?:=(.*))?$/);
    if (ps && (ps[2] != null || seg.words[1] === '=')) { vars[ps[1].toLowerCase()] = expand(ps[2] ?? seg.words[2] ?? ''); continue; }
    const { name, args } = head(seg.words.map(expand));
    const pos = positional(args);
    if (['cd', 'set-location', 'sl', 'pushd'].includes(name) && pos[0]) { const n = resolve(pos[0], cwd, home); if (n) cwd = n; }
    if (['mkdir', 'md'].includes(name) || (name === 'new-item' && /directory/i.test(args.join(' ')))) pos.forEach((p) => { if (!/^directory$/i.test(p)) add(p); });
    if (name === 'unzip') { const i = args.indexOf('-d'); if (i >= 0) add(args[i + 1]); }
    if (name === 'tar') { const i = args.findIndex((a) => a === '-C' || a === '--directory'); if (i >= 0 && /x/.test(args[0] ?? '')) add(args[i + 1]); }
    if (name === 'expand-archive') { const i = args.findIndex((a) => /^-destinationpath$/i.test(a)); if (i >= 0) add(args[i + 1]); }
    if (name === 'git' && args[0] === 'clone') { const p = positional(args.slice(1)); add(p[1] ?? base(String(p[0] ?? '').replace(/\.git$/, ''))); }
    if (['cp', 'copy-item', 'xcopy', 'robocopy'].includes(name) && pos.length >= 2) add(pos.at(-1));
  }
  return out;
}

// Drops "ask" verdicts for deletions that only touch what the agent made itself,
// and for work outside the project in a folder the user already approved this session.
export function forgiveOwn(v, made = [], approved = []) {
  if ((!made?.length && !approved?.length) || !v.all?.length) return v;
  const OWN = new Set(['recursive-delete', 'outside-delete']);
  const OUT = new Set(['outside-write', 'outside-delete']);
  const covered = (x, dirs, rules) => x.decision === 'ask' && rules.has(x.rule) && (x.targets ?? []).length
    && x.targets.every((t) => dirs.some((m) => under(t, m)));
  const left = v.all.filter((x) => !covered(x, made ?? [], OWN) && !covered(x, approved ?? [], OUT));
  return left.length === v.all.length ? v : worst(left);
}

// The folders an "outside the project" question covers, so one yes covers the folder.
export function approvalScope(v, home = HOME) {
  return (v.all ?? []).filter((x) => x.decision === 'ask' && (x.rule === 'outside-write' || x.rule === 'outside-delete'))
    .flatMap((x) => x.targets ?? []).map((t) => projectOf(t, home)).filter(Boolean);
}
