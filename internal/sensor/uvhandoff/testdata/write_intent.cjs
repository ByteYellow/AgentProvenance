'use strict';
const fs = require('node:fs');
const lines = require('node:readline').createInterface({input: process.stdin})[Symbol.asyncIterator]();
const [addon, file] = process.argv.slice(2);
const mark = require(addon);
const held = [];
const now = line => fs.writeSync(1, line + '\n');

async function gate(word) {
  if ((await lines.next()).value !== word) throw Error('controller barrier');
}

function openWithFlag(token, flag, tagged) {
  return new Promise((ok, fail) => {
    if (tagged) mark(token);
    try {
      fs.open(file, flag, (err, fd) => {
        if (err) return fail(err);
        held.push({ token, flag, fd });
        ok();
      });
    } finally {
      if (tagged) mark(0);
    }
  });
}

async function main() {
  now('ready');
  await gate('run');
  mark(0);
  await openWithFlag(1, 'r', true);
  await openWithFlag(2, 'w', true);
  await openWithFlag(3, 'a', true);
  await openWithFlag(0, 'a', false);
  mark(0xffffffff);
  now('sealed');
  await gate('done');
  for (const h of held) {
    try { fs.closeSync(h.fd); } catch (_) {}
  }
  process.exit(0);
}

main().catch(e => { console.error(e); process.exit(1); });
