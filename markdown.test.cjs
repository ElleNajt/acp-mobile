const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const read = file => readFileSync(join(__dirname, file), 'utf8');
const html = read('index.html');
const bundle = read('third_party/markdown-it/markdown-it.umd.min.js');
const renderer = html.slice(html.indexOf('const markdown ='), html.indexOf('function escHtml'));
const render = vm.runInNewContext(bundle + '\n' + renderer + '\nrenderMarkdown');

test('renders structured blocks and nested lists', () => {
  const output = render('## Plan\n\n1. First\n   - **Detail**\n2. Next\n\n> Note\n\n| A | B |\n|---|---|\n| x | y |');
  assert.match(output, /<h2>Plan<\/h2>/);
  assert.match(output, /<ol>.*<ul>.*<strong>Detail<\/strong>.*<\/ul>.*<\/ol>/s);
  assert.match(output, /<blockquote>.*Note.*<\/blockquote>/s);
  assert.match(output, /<table>.*<th>A<\/th>.*<td>y<\/td>.*<\/table>/s);
});

test('preserves code during streaming and after closing the fence', () => {
  const partial = '```js\n**literal**\n\n# <tag>\n';
  for (const input of [partial, partial + '```']) {
    assert.match(render(input), /<pre><code[^>]*>\*\*literal\*\*\n\n# &lt;tag&gt;\n<\/code><\/pre>/);
  }
  assert.match(render('`*literal*`'), /<code>\*literal\*<\/code>/);
});

test('escapes raw HTML and avoids automatic image loads', () => {
  const output = render('<img src="x">\n\n![remote](https://example.org/image)');
  assert.match(output, /&lt;img/);
  assert.doesNotMatch(output, /<img/i);
});

test('only opens explicit HTTP(S) links with an isolated opener', () => {
  for (const url of ['javascript:alert(1)', 'data:text/plain,x', '//example.org', '/files']) {
    assert.doesNotMatch(render('[link](' + url + ')'), /<a /);
  }
  assert.match(render('[link](https://example.org)'), /<a href="https:\/\/example.org" target="_blank" rel="noopener noreferrer">link<\/a>/);
});
