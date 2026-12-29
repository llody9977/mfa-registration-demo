'use strict';

// Run against the files to be published. Never print a key, QR URI or code.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const root = path.resolve(process.argv[2] || 'web');
const file = name => path.join(root, name);

async function testSite() {
  const html = fs.readFileSync(file('index.html'), 'utf8');
  for (const [, asset] of html.matchAll(/(?:src|href)="\.\/([^"?]+)(?:\?[^"]*)?"/g)) {
    assert.ok(fs.statSync(file(asset)).isFile(), 'Missing page asset');
  }
  const digest = crypto.createHash('sha384').update(fs.readFileSync(file('vendor/qr.js'))).digest('base64');
  assert.ok(html.includes('integrity="sha384-' + digest + '"'), 'QR script integrity mismatch');
  const qrCode = require(file('vendor/qr.js'));
  require(file('wasm_exec.js'));
  const go = new Go();
  const {instance} = await WebAssembly.instantiate(fs.readFileSync(file('demo.wasm')), go.importObject);
  go.run(instance);
  const call = command => JSON.parse(globalThis.demoCall(JSON.stringify(command)));

  for (const [algorithm, bits] of [['SHA1', 160], ['SHA256', 256]]) {
    const setup = call({op:'create', name:'sample', algorithm});
    const {id} = setup;
    const uri = new URL(setup.uri);
    assert.equal(uri.searchParams.get('issuer'), 'MFA Lab');
    assert.equal(uri.searchParams.get('algorithm'), algorithm);
    const qr = qrCode(0, 'M');
    qr.addData(setup.uri, 'Byte');
    qr.make();
    assert.ok(qr.getModuleCount() > 0);
    const {window} = call({op:'window', id});
    assert.equal(window.keyBits, bits);
    assert.ok(window.secret === setup.secret && window.secret === uri.searchParams.get('secret'));
    assert.ok(/^\d{6}$/.test(window.code));
    const submit = {op:'verify', id, code:window.code};
    assert.equal(call(submit).result, 'enrolled');
    assert.equal(call(submit).result, 'replay');
    assert.equal(call({op:'remove', id}).result, 'removed');
    assert.equal(call({op:'state'}).profiles.length, 0);
    console.log(algorithm + ' registration and replay checks passed');
  }
}

testSite().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
