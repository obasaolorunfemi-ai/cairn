// Run in the release workflow before "npm publish". Asks npm whether it trusts this run, the way npm itself does, and
// says why not. Otherwise npm falls back to no token and reports only "404 Not Found". Prints what GitHub states about
// the run, never a token.
import { readFileSync } from 'node:fs';

const { ACTIONS_ID_TOKEN_REQUEST_URL: url, ACTIONS_ID_TOKEN_REQUEST_TOKEN: bearer } = process.env;
if (!url || !bearer) {
  console.error('This job cannot ask GitHub who it is: it needs "id-token: write" in its permissions.');
  process.exit(1);
}
const asked = await fetch(`${url}&audience=npm:registry.npmjs.org`, { headers: { Authorization: `Bearer ${bearer}` } });
if (!asked.ok) {
  console.error(`GitHub would not say who this job is: ${asked.status}`);
  process.exit(1);
}
const { value: idToken } = await asked.json();
const claims = JSON.parse(Buffer.from(idToken.split('.')[1], 'base64url').toString());
console.log('npm compares these with the trusted publisher on the package:');
for (const k of ['repository', 'repository_owner', 'workflow_ref', 'job_workflow_ref', 'environment', 'ref', 'event_name']) console.log(`  ${k}: ${claims[k] ?? '(none)'}`);

const { name } = JSON.parse(readFileSync('package.json', 'utf8'));
const answer = await fetch(`https://registry.npmjs.org/-/npm/v1/oidc/token/exchange/package/${name.replace('/', '%2f')}`, {
  method: 'POST',
  headers: { Authorization: `Bearer ${idToken}` },
});
if (answer.ok) {
  console.log(`npm trusts this run to publish ${name}.`);
} else {
  console.error(`npm does not trust this run to publish ${name}: ${answer.status} ${(await answer.text()).slice(0, 500)}`);
  process.exit(1);
}
