'use strict';
const fs = require('node:fs');
const { AsyncLocalStorage } = require('node:async_hooks');
const { once } = require('node:events');
const { spawn } = require('node:child_process');
const lines = require('node:readline').createInterface({input: process.stdin})[Symbol.asyncIterator]();
const [addon, file, other, mode] = process.argv.slice(2);
const mark = require(addon);
const ctx = new AsyncLocalStorage();
const held = [];
const now = line => fs.writeSync(1, line + '\n');
async function gate(word) {
  if ((await lines.next()).value !== word) throw Error('controller barrier');
}
function open(id, path, tagged) {
  return ctx.run(id, () => new Promise((ok, fail) => {
    // Deliberate fault changes only the marker, never the original closure.
    const token = mode === 'swap' && id <= 2 ? 3 - id : ctx.getStore();
    if (tagged) mark(token);
    try {
      fs.open(path, 'r', (err, fd) => {
        if (err) return fail(err);
        held.push({id, fd, pid:process.pid}); // FD stays open through scoring
        ok();
      });
    } finally { if (tagged) mark(0); }
  }));
}
async function main() {
  now('ready');
  await gate('run');
  mark(0);
  const child = spawn(process.execPath, ['-e',
    "const f=require('node:fs');for(let i=0;i<16;i++) f.openSync(process.argv[1],'r')", file],
    {stdio:'ignore'});
  const external = once(child,'exit');
  for (let i=1;i<=32;i+=2) {
    await Promise.all((i%4===1 ? [i+1,i] : [i,i+1]).map(id => open(id,file,true)));
  }
  await open(100,file,false);
  await open(101,other,true);
  const read = await new Promise((ok,fail) => {
    mark(501);
    try { fs.readFile(file,(err,buf)=>err?fail(err):ok(buf.toString())); }
    finally { mark(0); }
  });
  if (read !== 'A4 fixture' || (await external)[0] !== 0) throw Error('fixture control');
  if (mode === 'duplicate') { mark(1); mark(0); }
  if (mode !== 'unsealed') mark(0xffffffff);
  now('sealed');
  await gate('witness');
  now(JSON.stringify(held));
  process.exit(0);
}
main().catch(e=>{ console.error(e); process.exit(1); });
