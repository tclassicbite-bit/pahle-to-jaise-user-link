import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

// database.rules.json को Firebase RTDB emulator में चलाकर जाँचता है:
//   firebase emulators:start --only database --project demo-e2e --config <firebase.json>
//   node tests/rules.test.mjs
const repoRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const base = process.env.RULES_TEST_URL || 'http://127.0.0.1:9000';
const ns = '?ns=' + (process.env.RULES_TEST_NS || 'demo-e2e-default-rtdb');
const admin = { Authorization: 'Bearer owner' };

globalThis.window = globalThis;

const results = [];

function record(name, ok, detail) {
    results.push(ok);
    console.log((ok ? 'PASS  ' : 'FAIL  ') + name + (detail ? '  [' + detail + ']' : ''));
}

async function pageHash(file, startMark, endMark, fnName, secret) {
    const text = await readFile(path.join(repoRoot, file), 'utf8');
    const start = text.indexOf(startMark);
    const end = text.indexOf(endMark, start);
    if (start < 0 || end < 0) {
        throw new Error('hash code not found in ' + file);
    }
    const build = new Function(text.slice(start, end) + '\nreturn ' + fnName + ';');
    return build()(secret);
}

const key = 't' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
const url = `${base}/users/${key}.json${ns}`;
const password = await pageHash('index.html', 'const PBKDF2_ITERATIONS', 'async function initFirebase', 'hashPassword', 'walletpass9');
const pin = await pageHash('pin.html', 'const PBKDF2_ITERATIONS', 'async function savePin', 'hashPin', '123456');

record('index.html password becomes a 64-char hash with a 32-char salt',
    /^[0-9a-f]{64}$/.test(password.passwordHash) && /^[0-9a-f]{32}$/.test(password.passwordSalt));
record('pin.html PIN becomes a 64-char hash with a 32-char salt',
    /^[0-9a-f]{64}$/.test(pin.pinHash) && /^[0-9a-f]{32}$/.test(pin.pinSalt));

let res = await fetch(url, {
    method: 'PUT',
    body: JSON.stringify({
        phone: '9876500002',
        passwordHash: password.passwordHash,
        passwordSalt: password.passwordSalt,
        passwordAlgo: password.passwordAlgo,
        passwordIterations: password.passwordIterations,
        loginTime: '12/12/2026, 6:30:00 PM',
        createdAt: Date.now()
    })
});
record('signup record the page writes is accepted by the rules', res.status === 200, 'status ' + res.status);

res = await fetch(url, {
    method: 'PATCH',
    body: JSON.stringify({
        pinHash: pin.pinHash,
        pinSalt: pin.pinSalt,
        pinAlgo: pin.pinAlgo,
        pinIterations: pin.pinIterations,
        pinTime: '12/12/2026, 6:31:00 PM',
        pinCreatedAt: Date.now()
    })
});
record('PIN fields attach to the existing record', res.status === 200, 'status ' + res.status);

const stored = await (await fetch(url, { headers: admin })).json();
record('stored record holds no plaintext password or PIN', !('password' in stored) && !('pin' in stored));
record('stored hash and salt lengths are 64 and 32',
    stored.passwordHash.length === 64 && stored.passwordSalt.length === 32 &&
    stored.pinHash.length === 64 && stored.pinSalt.length === 32);

for (const [name, target] of [
    ['root read is denied', `${base}/.json${ns}`],
    ['users list read is denied', `${base}/users.json${ns}`],
    ['single record read is denied', url]
]) {
    res = await fetch(target);
    record(name, res.status === 401, 'status ' + res.status);
}

res = await fetch(`${base}/users/${key}p.json${ns}`, {
    method: 'PUT',
    body: JSON.stringify({ phone: '9876500003', password: 'secret123', createdAt: Date.now() })
});
record('write carrying a plaintext password is denied', res.status === 401, 'status ' + res.status);

res = await fetch(`${base}/users/${key}h.json${ns}`, {
    method: 'PUT',
    body: JSON.stringify({ phone: '9876500004', passwordHash: 'abc', passwordSalt: 'bbb', createdAt: Date.now() })
});
record('write with a truncated hash is denied', res.status === 401, 'status ' + res.status);

res = await fetch(`${base}/users/${key}/phone.json${ns}`, { method: 'PUT', body: '"1111111111"' });
record('overwriting a saved record is denied', res.status === 401, 'status ' + res.status);

res = await fetch(url, { method: 'DELETE' });
record('deleting a record is denied', res.status === 401, 'status ' + res.status);

const failed = results.filter(function (ok) { return !ok; }).length;
console.log('\n' + (results.length - failed) + '/' + results.length + ' checks passed');
process.exit(failed === 0 ? 0 : 1);
