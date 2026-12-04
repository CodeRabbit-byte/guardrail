// A small, forgiving shell splitter for bash, PowerShell and cmd command lines.
// It does not try to be a real parser. It aims to over-split rather than
// under-split, so a dangerous command hidden after ";", "&&", "|", a newline or
// inside "bash -c '...'" is still seen on its own.

const OPS = ['&&', '||', ';', '|', '&', '\n', '(', ')', '{', '}'];

// Returns [{ words: [...], raw: '...', op: 'the operator before it' }]
export function segments(cmd) {
  const text = String(cmd ?? '').replace(/\\\r?\n/g, ' ').replace(/`\r?\n/g, ' ');
  const out = [];
  let words = [], word = '', raw = '', quote = null, hadWord = false, prevOp = '';
  const endWord = () => { if (hadWord) words.push(word); word = ''; hadWord = false; };
  const endSeg = (op) => {
    endWord();
    if (words.length) out.push({ words, raw: raw.trim(), op: prevOp });
    words = []; raw = ''; prevOp = op;
  };
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === quote) { quote = null; raw += c; continue; }
      word += c; raw += c; hadWord = true; continue;
    }
    if (c === '"' || c === "'") { quote = c; raw += c; hadWord = true; continue; }
    if (c === '#' && !hadWord && (i === 0 || /\s/.test(text[i - 1]))) { // comment to end of line
      while (i < text.length && text[i] !== '\n') i++;
      i--; continue;
    }
    if (c === '$' && text[i + 1] === '(') { endSeg('$('); i++; continue; }
    const op = OPS.find((o) => text.startsWith(o, i));
    if (op && !(op === '&' && (text[i - 1] === '>' || text[i + 1] === '>' || /\d/.test(text[i + 1] ?? '')))) {
      if (op === '(' && hadWord) { word += c; raw += c; continue; }      // f(x) inside a word
      if ((op === '{' || op === '}') && hadWord) { word += c; raw += c; continue; }
      endSeg(op); i += op.length - 1; continue;
    }
    if (/\s/.test(c)) { endWord(); raw += c; continue; }
    word += c; raw += c; hadWord = true;
  }
  endSeg('');
  return out;
}

const PREFIXES = new Set(['sudo', 'doas', 'nohup', 'time', 'command', 'builtin', 'exec', 'nice', 'ionice', 'stdbuf', 'timeout', 'env', '&', '.', 'call', 'start', 'runas', 'gsudo', 'xargs', 'watch', 'strace', 'unbuffer']);
const PREFIX_TAKES_ARG = { timeout: 1, nice: 0, xargs: 0 };

// The command name and its arguments, with launch prefixes stripped.
export function head(words) {
  let i = 0, viaXargs = false;
  while (i < words.length) {
    const w = words[i].toLowerCase();
    if (/^[a-z_][a-z0-9_]*=/.test(w)) { i++; continue; }            // VAR=x cmd
    if (!PREFIXES.has(w)) break;
    if (w === 'xargs') viaXargs = true;
    i++;
    while (i < words.length && words[i].startsWith('-')) i++;       // sudo -u x, xargs -0
    if (PREFIX_TAKES_ARG[w]) i += PREFIX_TAKES_ARG[w];
  }
  const name = (words[i] ?? '').replace(/\\/g, '/').split('/').pop().toLowerCase().replace(/\.(exe|com)$/, '');
  return { name, args: words.slice(i + 1), viaXargs };
}

const LAUNCHERS = new Set(['bash', 'sh', 'zsh', 'dash', 'ksh', 'fish', 'wsl', 'powershell', 'pwsh', 'cmd', 'ssh', 'invoke-expression', 'iex', 'eval', 'su', 'busybox']);

// Command strings run by another command: bash -c '...', powershell -Command "...", ssh host '...', cmd /c ...
export function nested(name, args) {
  if (!LAUNCHERS.has(name)) return [];
  if (name === 'ssh') {
    // skip options with values, then host, the rest is the remote command
    let i = 0;
    while (i < args.length && args[i].startsWith('-')) i += /^-[bcDEeFIiJLlmOopQRSWw]$/.test(args[i]) ? 2 : 1;
    const rest = args.slice(i + 1);
    return rest.length ? [rest.join(' ')] : [];
  }
  if (name === 'eval' || name === 'iex' || name === 'invoke-expression' || name === 'busybox') return [args.join(' ')];
  if (name === 'cmd') {
    const k = args.findIndex((a) => /^\/[ck]$/i.test(a));
    return k >= 0 ? [args.slice(k + 1).join(' ')] : [];
  }
  const k = args.findIndex((a) => /^(-c|-lc|-ic|-command|-c(o(m(m(a(n(d)?)?)?)?)?)?|\/c|-e|--)$/i.test(a) || /^-[a-z]*c$/i.test(a));
  if (k >= 0) return [args.slice(k + 1).join(' ')];
  if (name === 'wsl') return [args.join(' ')];
  return [];
}

// Flags and their values: is any of these flags present?
export const hasFlag = (args, re) => args.some((a) => re.test(a));

// Positional (non-flag) arguments. PowerShell -Path/-LiteralPath values count as positional.
const PS_VALUE_FLAGS = /^-(include|exclude|filter|erroraction|ea|warningaction|credential|stream|depth|name|value|type|itemtype|encoding|destination)$/i;
export function positional(args) {
  const out = [];
  let rest = false;
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (rest) { out.push(a); continue; }
    if (a === '--') { rest = true; continue; }
    if (/^-(path|literalpath|lp|p)$/i.test(a)) { if (args[i + 1] != null) out.push(args[++i]); continue; }
    if (PS_VALUE_FLAGS.test(a)) { i++; continue; }
    if (/^-/.test(a)) continue;
    if (/^\/[a-z]$/i.test(a)) continue;                                  // cmd switches /s /q /f
    if (/^[<>]|^\d?>/.test(a)) { i++; continue; }                       // a redirection and its target
    out.push(a.replace(/,$/, ''));
  }
  return out.flatMap((a) => (a.includes(',') && !/\s/.test(a) && !a.includes('/') ? a.split(',') : [a]));
}

// Redirect targets in one raw segment: "> file", ">> file", "2> file".
export function redirects(raw) {
  const out = [];
  const re = /(?:^|[^<>&])(?:\d|&)?>>?\|?\s*("[^"]+"|'[^']+'|[^\s;|&<>()]+)/g;
  let m;
  while ((m = re.exec(raw))) {
    const t = m[1].replace(/^["']|["']$/g, '');
    if (/^(&\d|\/dev\/(null|stdout|stderr|tty)|nul|\$null)$/i.test(t)) continue;
    if (!/[A-Za-z0-9_~$%]/.test(t) || /^[=,;:]/.test(t)) continue;      // "x >= 2", awk/printf text, not a file
    out.push(t);
  }
  return out;
}
