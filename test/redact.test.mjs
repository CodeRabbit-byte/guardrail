// Every secret shape the guard might print must come out hidden. All secrets
// here are made up; token-shaped ones are built at run time so no scanner
// mistakes this file for a leak.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { redact, deepRedact, findSecrets } from '../lib/redact.mjs';

const PW = 'Fake-Pw_123!';
const hidden = (s, secret = PW) => {
  const r = redact(s);
  assert.ok(!r.includes(secret), `secret still visible in: ${r}`);
  assert.match(r, /REDACTED/);
  return r;
};

test('passwords piped into sudo -S', () => {
  hidden(`printf '%s\\n' '${PW}' | sudo -S apt update`);
  hidden(`printf "${PW}\\n" | sudo -S -p '' systemctl restart x`);
  hidden(`echo ${PW} | sudo -kS reboot`);
  hidden(`echo '${PW}' | sudo --stdin ls`);
  hidden(`ssh pi "printf '%s\\n' '${PW}' | sudo -S ufw status"`);
  hidden(`printf '${PW}\\n' | ssh pi 'sudo -S -v'`);
  hidden(`'${PW}' | ssh pi "sudo -S true"`);
  hidden(`sudo -S true <<< '${PW}'`);
  hidden(`echo 'pi:${PW}' | sudo chpasswd`);
  assert.equal(redact('echo hello | grep h'), 'echo hello | grep h');
  assert.equal(redact('sudo apt update'), 'sudo apt update');
});

test('command-line and config passwords', () => {
  hidden(`sshpass -p '${PW}' ssh pi`);
  hidden(`mysql -u root -p${PW} db`);
  hidden(`tool --password=${PW}`);
  hidden(`tool --token ${PW}`);
  hidden(`export DB_PASSWORD=${PW}`);
  hidden(`$env:API_KEY = '${PW}'`);
  hidden(`{"token": "${PW}"}`);
  hidden(`password: ${PW}`);
  hidden(`git clone https://me:${PW}@example.com/r.git`);
  hidden(`curl -H "Authorization: Bearer ${PW}xxxxxxxx" https://api.example.com`);
});

test('token formats', () => {
  const r = (n, c = 'a') => c.repeat(n);
  hidden(`token ghp_${r(36)}`, r(36));
  hidden(`key sk-ant-api03-${r(40, 'b')}`, r(40, 'b'));
  hidden(`AKIA${r(16, 'Q')}`, r(16, 'Q'));
  hidden(`https://discord.com/api/webhooks/123456789/${r(60, 'c')}`, r(60, 'c'));
  const bot = `M${r(25, 'd')}.${r(6, 'e')}.${r(30, 'f')}`;
  hidden(`bot ${bot}`, bot);
  const jwt = `eyJ${r(20, 'g')}.${r(20, 'h')}.${r(20, 'i')}`;
  hidden(jwt, jwt);
  hidden(`-----BEGIN OPENSSH PRIVATE KEY-----\n${r(64, 'k')}\n-----END OPENSSH PRIVATE KEY-----`, r(64, 'k'));
});

test('ordinary text and guard messages are left alone', () => {
  for (const s of [
    'rm -rf build && npm test',
    'GUARDRAIL BLOCKED [credential-read]: reads a secret file: ~/.ssh/id_rsa',
    'a tool result contains what looks like a private key, token or webhook URL; rotate it',
    'git push origin main',
    'cd $(pwd)/src',
  ]) assert.equal(redact(s), s);
});

test('deepRedact walks objects and hides secret-named fields', () => {
  const o = deepRedact({ a: [`echo ${PW} | sudo -S ls`], password: PW, nested: { what: `--password=${PW}`, n: 3 } });
  assert.ok(!JSON.stringify(o).includes(PW));
  assert.equal(o.nested.n, 3);
  assert.equal(o.password, '[REDACTED]');
});

test('findSecrets reports typed-in secrets, not variables', () => {
  assert.deepEqual(findSecrets(`printf '%s\\n' '${PW}' | sudo -S ls`), ['password piped to sudo']);
  assert.deepEqual(findSecrets(`echo ${PW} | ssh pi "sudo -S ls"`), ['password piped to sudo']);
  assert.deepEqual(findSecrets(`printf '%s\\n' "$PI_PW" | sudo -S ls`), []);
  assert.deepEqual(findSecrets('echo $PW | sudo -S ls'), []);
  assert.deepEqual(findSecrets('sudo -S ls'), []);
  assert.deepEqual(findSecrets(`sshpass -p '${PW}' ssh pi`), ['sshpass password']);
  assert.deepEqual(findSecrets('sshpass -p "$PW" ssh pi'), []);
  assert.deepEqual(findSecrets(`ghp_${'z'.repeat(36)}`), ['api-token']);
  assert.deepEqual(findSecrets('npm test'), []);
});
