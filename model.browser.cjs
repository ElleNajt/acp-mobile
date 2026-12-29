// Run with Playwright and Chromium installed: node model.browser.cjs
const { chromium } = require('playwright');
const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');

test('select models in a mobile session', async t => {
  const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH });
  t.after(() => browser.close());
  const page = await browser.newPage({ viewport: { width: 320, height: 640 } });
  page.setDefaultTimeout(3000);
  const html = readFileSync(join(__dirname, 'index.html'), 'utf8');
  await page.route('**/*', route => route.request().resourceType() === 'document'
    ? route.fulfill({ contentType: 'text/html', body: html })
    : route.fulfill({ status: 404 }));
  await page.addInitScript(() => {
    window.WebSocket = class {
      static OPEN = 1;
      readyState = 1;
      constructor() { window.socket = this; }
      send(data) { window.request = JSON.parse(data); }
    };
  });
  await page.goto('http://localhost/');
  const receive = msg => page.evaluate(data => socket.onmessage({ data: JSON.stringify(data) }), msg);
  await page.waitForFunction(() => window.socket);
  const picker = page.locator('#model-select');
  const configs = currentValue => [{ id: 'engine', category: 'model', type: 'select',
    currentValue, options: [{ group: 'g', name: 'Provider', options: [
      { value: 'a', name: 'Large model '.repeat(10) }, { value: 'b', name: '<b>Small</b>' }
    ] }] }];
  const models = { currentModelId: 'a', availableModels: [{ modelId: 'a' }, { modelId: 'b' }] };
  await receive({ id: 1, result: { sessionId: 's', models, configOptions: configs('b') } });
  await receive({ method: 'session/update', params: { sessionId: 's',
    update: { sessionUpdate: 'config_option_update', configOptions: configs('a') } } });
  await picker.waitFor();
  assert.equal(await picker.inputValue(), 'a');
  assert.equal(await picker.locator('optgroup option').last().textContent(), '<b>Small</b>');
  assert.ok(await page.evaluate(() => document.querySelector('#model-picker').scrollWidth <= innerWidth));
  await picker.selectOption('b');
  const request = await page.evaluate(() => window.request);
  assert.equal(request.method, 'session/set_config_option');
  assert.deepEqual(request.params, { sessionId: 's', configId: 'engine', value: 'b' });
  assert.ok(await page.isDisabled('#send'));
  await receive({ id: request.id, error: { code: -32602 } });
  assert.equal(await picker.inputValue(), 'a');
  await picker.selectOption('b');
  await receive({ id: await page.evaluate(() => request.id), result: { configOptions: configs('b') } });
  assert.equal(await picker.inputValue(), 'b');
  assert.ok(await page.isEnabled('#send'));
  const update = { sessionUpdate: 'config_option_update', configOptions: configs('a') };
  await receive({ method: 'session/update', params: { sessionId: 's', update } });
  assert.equal(await picker.inputValue(), 'a');
  await receive({ id: 2, result: { sessionId: 's', models } });
  await picker.selectOption('b');
  const legacy = await page.evaluate(() => window.request);
  assert.equal(legacy.method, 'session/set_model');
  assert.equal(legacy.params.modelId, 'b');
  await receive({ id: legacy.id, result: {} });
  assert.equal(await picker.inputValue(), 'b');
  await receive({ method: 'session/update', params: { sessionId: 's',
    update: { sessionUpdate: 'current_model_update', currentModelId: 'a' } } });
  assert.equal(await picker.inputValue(), 'a');
  await receive({ id: 3, result: { sessionId: 'other' } });
  assert.ok(await picker.isHidden());
});
