// node check_reader.cjs DIR; DIR contains the two unpacked, verified exports.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { chromium } = require('playwright');

async function main(root) {
  const read = name => JSON.parse(fs.readFileSync(path.join(root, name), 'utf8'));
  const oracle = read('cli-oracle.json'); // Used by the test, never supplied to the page.
  const browser = await chromium.launch({channel: 'chrome'});
  try {
    const summary = {browser: browser.version(), views: {}};
    for (const [view, expected] of Object.entries(oracle)) {
      const context = await browser.newContext({offline: true, locale: 'en-US',
        serviceWorkers: 'block', viewport: {width: 1440, height: 960}});
      const remote = [], errors = [];
      await context.route(/^https?:\/\//, route => { remote.push(route.request().url()); return route.abort(); });
      const page = await context.newPage();
      page.on('pageerror', e => errors.push(e.message));
      const base = pathToFileURL(path.join(root, view) + path.sep).href;
      await page.goto(base + 'index.html');
      await page.getByRole('button', {name: 'Raw', exact: true}).click();
      assert.ok(page.url().startsWith(base));
      assert.equal(await page.evaluate(() => navigator.onLine), false);
      const events = page.locator('g[data-id^="runtime_event/"]');
      await events.first().waitFor();
      assert.equal(await events.count(), 2);
      const pane = page.locator('#ins-pane');
      const rows = [];
      for (const e of expected.rows) {
        await page.locator(`g[data-id="runtime_event/${e.event}"]`).click();
        const fields = Object.fromEntries(await pane.locator('dl.kv dt').evaluateAll(
          els => els.map(el => [el.innerText, el.nextElementSibling.innerText])));
        assert.equal(fields.event_id, e.event);
        assert.equal(fields.source, 'a5_unix_peercred');
        assert.equal(fields.destination, 'unix:witness.sock');
        assert.equal(Number(fields.pid), e.pid);
        assert.equal(fields.process_id, e.process);
        assert.equal(fields.tool_call_id || null, e.owner);
        const ticks = e.process.split(':')[2];
        for (const [label, value] of Object.entries(fields)) {
          if (value.includes(ticks)) assert.doesNotMatch(label, /_ns\b|nanosecond|纳秒/i);
        }
        await page.getByRole('button', {name: 'Events', exact: true}).click();
        await pane.locator('details summary').click();
        const grade = await pane.locator('details[open] p').innerText();
        const code = pane.locator('details[open] pre');
        assert.ok(await code.isVisible());
        const text = await code.innerText();
        const payload = JSON.parse(text);
        assert.equal(payload.raw.dst, fields.destination);
        assert.match(grade, e.owner ? /Execution attribution · Bound\b/ : /Execution attribution · Ambiguous\b/);
        const corr = payload.correlation;
        const bindings = (corr.candidate_binding_ids || []).sort();
        assert.deepEqual(bindings, Object.keys(e.candidates).sort());
        if (!e.owner) {
          assert.equal(corr.candidate_count, 2);
          assert.equal(corr.ambiguous, true);
        }
        assert.doesNotMatch(text, new RegExp('(?:_ns|nanoseconds?)"\\s*:\\s*"?'+ticks+'\\b', 'i'));
        const visible = Object.values(fields).join('\n') + '\n' + text;
        rows.push({pid: e.pid, process: fields.process_id, start_ticks: Number(ticks),
          event: fields.event_id, page_grade: grade, page_owner: fields.tool_call_id || null,
          page_candidate_count: corr.candidate_count || 0, page_candidate_bindings: bindings,
          page_candidate_calls: Object.values(e.candidates).filter(id => visible.includes(id)),
          cli_binding_to_call: e.candidates});
        await page.screenshot({path: path.join(root, view + '-' + e.pid + '.png')});
      }
      assert.deepEqual(remote, []);
      assert.deepEqual(errors, []);
      const v = read(view + '-verification.json');
      summary.views[view] = {zip_sha256: expected.zip_sha256,
        exporter_binary_sha256: v.manifest.projection.implementation_sha256, integrity: v.file_integrity,
        trusted_exporter: v.derived_signature.trusted, protocol: 'file:', online: false,
        http_attempts: remote.length, excluded_records: 1, rows};
      await context.close();
    }
    fs.writeFileSync(path.join(root, 'page-summary.json'), JSON.stringify(summary, null, 2) + '\n');
  } finally { await browser.close(); }
}
main(path.resolve(process.argv[2])).catch(e => { console.error(e); process.exitCode = 1; });
