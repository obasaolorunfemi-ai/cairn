// Every entry point loads from the built package and does its job.
import assert from 'node:assert/strict';
import * as main from '../dist/index.js';
import * as age from '../dist/age/index.js';
import * as doctor from '../dist/doctor.js';
import * as manifest from '../dist/manifest.js';
import * as redact from '../dist/redact.js';
import * as run from '../dist/run.js';
import * as store from '../dist/store.js';
import * as trust from '../dist/trust.js';

for (const [name, module, key] of [
  ['index', main, 'runTask'], ['age', age, 'encrypt'], ['doctor', doctor, 'diagnose'], ['manifest', manifest, 'loadManifest'],
  ['redact', redact, 'createRedactor'], ['run', run, 'runTask'], ['store', store, 'openStore'], ['trust', trust, 'FileTrustStore'],
]) assert.equal(typeof module[key], 'function', `${name} exports ${key}`);
const { identity, recipient } = age.generateIdentity();
assert.equal(age.decrypt(age.encrypt(Buffer.from('hello'), [recipient]), [identity]).toString(), 'hello');
assert.equal(redact.createRedactor({ KEY: 'made-up-value' }).redact('x made-up-value'), 'x [cairn:KEY]');
console.log('smoke ok');
