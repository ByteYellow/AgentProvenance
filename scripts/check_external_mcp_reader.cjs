// Run the shipped reader against a selected external-MCP ZIP, without a daemon.
// The host supplies document/script loading; only checked-in code is executed.
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { webcrypto } = require('node:crypto');
const { readFileSync } = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const [zip, transport, retained, ...denied] = process.argv.slice(2);
const file = name => execFileSync('unzip', ['-p', zip, name], { encoding: 'utf8', maxBuffer: 16 << 20 });
const source = name => readFileSync(path.join(__dirname, '../internal/dashboard', name), 'utf8');

async function main() {
  const catalog = /^window\.AgentProvOfflineCatalog="([A-Za-z0-9+/=]+)";\s*$/.exec(file('assets/catalog.js'));
  assert.ok(catalog);
  const window = { AgentProvOfflineCatalog: catalog[1] };
  const document = {
    querySelector: () => ({ content: '../' }),
    createElement: () => ({ remove() {} }),
    head: { appendChild(script) {
      const name = new URL(script.src).pathname.slice(1);
      assert.match(name, /^data\/[a-f0-9]{64}\.js$/);
      const match = /^window\.AgentProvOffline\.accept\(("[^"]+"),("[A-Za-z0-9+/=]+")\);\s*$/.exec(file(name));
      assert.ok(match);
      window.AgentProvOffline.accept(JSON.parse(match[1]), JSON.parse(match[2]));
      script.onload();
    } },
  };
  const host = vm.createContext({ window, document, history: { replaceState() {} },
    location: { href: 'file:///en/index.html' }, atob, btoa, URL, URLSearchParams, TextEncoder, TextDecoder,
    Uint8Array, Response, DecompressionStream, structuredClone, crypto: webcrypto });
  for (const name of ['offline.js', 'digest.js', 'replay.js']) {
    const code = source(name);
    if (name !== 'digest.js') assert.equal(file('assets/' + name), code);
    vm.runInContext(code, host);
  }
  const query = window.AgentProvReplay.query;
  const scope = 'run=external-run&harness=mcp&session=logical-A';
  const entries = (await query('/api/context/entries?' + scope)).entries;
  assert.deepEqual(Array.from(entries, e => e.tool_call_id).filter(Boolean), ['reconnected']);
  const read = ref => query('/api/context/content?run=external-run&ref=' + encodeURIComponent(ref));
  const body = JSON.parse((await read(retained)).content);
  assert.equal(body.transport, transport);
  assert.equal(body.attribution.grade, 'inferred');
  assert.equal(body.attribution.hops[0].from, 'tool/reconnected');
  for (const ref of denied) await assert.rejects(read(ref));
  assert.equal(denied.length, 2);
  console.log(JSON.stringify({ transport, retained_call: 'reconnected', retained, excluded_contents: denied.length, grade: body.attribution.grade }));
}
main().catch(err => { console.error(err); process.exitCode = 1; });
