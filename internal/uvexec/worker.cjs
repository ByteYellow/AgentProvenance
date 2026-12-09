'use strict';
// A cooperative handler receives a first-party submit bracket, never a channel
// to the observer. Diagnostics or JSON printed by a handler are not OS input.
const fs = require('node:fs');
const { AsyncLocalStorage } = require('node:async_hooks');
const input = require('node:readline').createInterface({input:process.stdin})[Symbol.asyncIterator]();
const ctx = new AsyncLocalStorage();
async function main() {
  console.log('ready');
  const p = JSON.parse((await input.next()).value);
  const mark = require(p.Marker);
  if (p.Preload && p.PreloadCode) {
    const m = { exports: {} };
    new Function('exports', 'require', 'module', p.PreloadCode)(m.exports, require, m);
    m.exports.install(mark, ctx);
  }
  const handler = p.Module ? require(p.Module) : async ({file,submit}) => {
    const fd = await submit(() => new Promise((ok,no) => fs.open(file,'r',(e,v)=>e?no(e):ok(v))));
    fs.closeSync(fd);
  };
  mark(0);
  await Promise.all(p.Calls.map(c => ctx.run(c.Token, () => handler({
    file:p.File, request:c.Request, call:c.Call,
    submit(fn) { mark(ctx.getStore()); try { return fn(); } finally { mark(0); } }
  }))));
  mark(0xffffffff);
  console.log('sealed');
  await input.next();
}
main().then(()=>process.exit(0),()=>process.exit(1));
