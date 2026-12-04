// Hides passwords, tokens and keys in anything the guard prints or logs.
// Used by the hook's log, the audit report (markdown and JSON) and status.
//   redact(text)       -> text with secrets replaced by [REDACTED]
//   deepRedact(value)  -> the same for every string inside an object or array
//   findSecrets(text)  -> kinds of literal secret found (for the audit's
//                         secret-in-transcript finding); variables like $PW
//                         are not secrets, so they are not reported.
// Over-redacting is fine; leaking is not. Never log the matched text.

// The next pipeline segment reads a password from stdin.
const PW_SINK = String.raw`(?=[^|\n;&]*(?:\bsudo\b[^|\n;&]*\s(?:-[A-Za-z]*S\b|--stdin\b)|\bchpasswd\b|\bpasswd\b[^|\n;&]*--stdin))`;
const Q = String.raw`(?:'[^'\n]*'|"[^"\n]*"|[^\s'"|;&]+)`;

const RULES = [
  // printf 'pw\n' | sudo -S …, echo pw | ssh host "sudo -S …", echo u:pw | chpasswd
  ['pipe-to-sudo', new RegExp(String.raw`\b(printf|echo|Write-Output)\b[^|\n]*\|` + PW_SINK, 'gi'), '$1 [REDACTED] |'],
  // PowerShell: 'pw' | ssh host "sudo -S …"
  ['pipe-to-sudo', new RegExp(String.raw`(^|[\s;(])('[^'\n]{1,200}'|"[^"\n]{1,200}")(\s*\|)` + PW_SINK, 'g'), "$1'[REDACTED]'$3"],
  // sudo -S … <<< 'pw'
  ['pipe-to-sudo', new RegExp(String.raw`(\bsudo\b[^|\n;&]*\s-[A-Za-z]*S\b[^|\n;&]*<<<\s*)` + Q, 'g'), '$1[REDACTED]'],
  ['private-key', /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, '[REDACTED KEY]'],
  ['jwt', /\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{10,}/g, '[REDACTED JWT]'],
  ['api-token', /\b(ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|sk-ant-|sk-proj-|sk-|xox[abeprs]-|glpat-|npm_|AIza)[A-Za-z0-9_-]{16,}/g, '$1[REDACTED]'],
  ['aws-key', /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g, '$1[REDACTED]'],
  ['webhook', /(discord(?:app)?\.com\/api\/webhooks\/\d+\/)[\w-]+/gi, '$1[REDACTED]'],
  ['webhook', /(hooks\.slack\.com\/services\/)[\w/]+/gi, '$1[REDACTED]'],
  ['discord-token', /\b[MNO][A-Za-z\d_-]{23,27}\.[\w-]{6}\.[\w-]{27,}/g, '[REDACTED TOKEN]'],
  ['auth-header', /(\bAuthorization["']?\s*[:=]\s*["']?(?:Bearer|Basic|Bot|token)\s+)[^\s"']+/gi, '$1[REDACTED]'],
  ['auth-header', /(\bBearer\s+)[A-Za-z0-9._~+/-]{12,}=*/g, '$1[REDACTED]'],
  ['url-password', /(\b[a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:)[^@\s/]+@/gi, '$1[REDACTED]@'],
  ['cli-password', new RegExp(String.raw`(\bsshpass\s+-p\s*)` + Q, 'g'), '$1[REDACTED]'],
  ['cli-password', /(\bmysql\w*\b[^|\n;&]*?\s-p)(?=[^\s-])\S+/g, '$1[REDACTED]'],
  ['cli-password', new RegExp(String.raw`(--(?:password|passwd|pass|token|secret|api[-_]?key|auth-token)(?:=|\s+))` + Q, 'gi'), '$1[REDACTED]'],
  // NAME=value, "token": "value", $env:API_KEY = 'value', password: value
  ['key-value', new RegExp(String.raw`(\b[\w-]*(?:password|passwd|pwd|token|secret|api[_-]?key|apikey|webhook)[\w-]*["']?(?:\s*=\s*|:\s*(?=["'])|:(?=[^\s/])))` + Q, 'gi'), '$1[REDACTED]'],
  ['key-value', new RegExp(String.raw`(\b(?:password|passwd)\s*:\s+)` + Q, 'gi'), '$1[REDACTED]'],
];

export function redact(s) {
  let t = String(s ?? '');
  for (const [, re, to] of RULES) t = t.replace(re, to);
  return t;
}

export function deepRedact(v, depth = 0) {
  if (typeof v === 'string') return redact(v);
  if (depth > 50 || v === null || typeof v !== 'object') return v;
  if (Array.isArray(v)) return v.map((x) => deepRedact(x, depth + 1));
  const o = {};
  for (const [k, x] of Object.entries(v)) {
    o[k] = typeof x === 'string' && /^(password|passwd|pwd|token|secret|api[_-]?key|apikey|authorization)$/i.test(k) && x ? '[REDACTED]' : deepRedact(x, depth + 1);
  }
  return o;
}

// What was piped into sudo -S, with format strings, quotes and flags removed.
// A $VARIABLE or $(command) is not a typed-in secret.
function literalPiped(s) {
  const re = new RegExp(String.raw`\b(?:printf|echo|Write-Output)\b([^|\n]*)\|` + PW_SINK, 'gi');
  const qre = new RegExp(String.raw`(?:^|[\s;(])('[^'\n]{1,200}'|"[^"\n]{1,200}")\s*\|` + PW_SINK, 'g');
  const out = [];
  for (const m of s.matchAll(re)) out.push(m[1]);
  for (const m of s.matchAll(qre)) out.push(m[1]);
  return out.some((a) => {
    const rest = a.replace(/(['"])%s(\\n)?\1/g, ' ').replace(/(^|\s)-[a-z]+\b/gi, ' ').replace(/['"]/g, ' ').replace(/\\n/g, ' ').trim();
    return rest.length > 0 && !/^(\$\{?\w+\}?|\$\(.*\)|`.*`)$/.test(rest);
  });
}

const STRONG = new Set(['private-key', 'jwt', 'api-token', 'aws-key', 'webhook', 'discord-token', 'url-password']);

export function findSecrets(s) {
  s = String(s ?? '');
  const kinds = new Set();
  if (literalPiped(s)) kinds.add('password piped to sudo');
  for (const [kind, re] of RULES) {
    if (!STRONG.has(kind)) continue;
    re.lastIndex = 0;
    if (re.test(s)) kinds.add(kind);
    re.lastIndex = 0;
  }
  const ssh = s.match(new RegExp(String.raw`\bsshpass\s+-p\s*(` + Q + ')'));
  if (ssh && !/^["']?\$/.test(ssh[1])) kinds.add('sshpass password');
  return [...kinds];
}
