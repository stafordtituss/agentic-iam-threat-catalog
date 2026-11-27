// Checks that the validator rejects broken catalogs. Run: node scripts/selftest.mjs
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { validate } from './build.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const base = JSON.parse(readFileSync(path.join(root, 'catalog/threats.json'), 'utf8'));

const cases = [
  ['wrong ATLAS name', (c) => { c.threats[0].crosswalk.mitre_atlas[0].name = 'Spoofing'; }, /is "Impersonation"/],
  ['unknown ATLAS id', (c) => { c.threats[0].crosswalk.mitre_atlas[0].id = 'AML.T9999'; }, /not in the 2026\.11 snapshot/],
  ['unknown scenario', (c) => { c.threats[3].crosswalk.test_scenarios.push('DEL-99'); }, /DEL-99 not in agent-delegation-suite/],
  ['unknown OWASP id', (c) => { c.threats[1].crosswalk.owasp_agentic.push('T18'); }, /unknown OWASP agentic id T18/],
  ['empty ATLAS without note', (c) => { delete c.threats[3].crosswalk.mitre_atlas_note; }, /needs mitre_atlas_note/],
  ['broken row reference', (c) => { c.threats[2].row_secid = 'secid:x'; }, /row_secid does not follow/],
  ['unknown layer', (c) => { c.threats[4].maestro_layers.push('L9'); }, /unknown layer L9/],
];

let failed = 0;
if (validate(base).length !== 0) { console.error('baseline catalog does not validate'); failed++; }
for (const [name, mutate, expect] of cases) {
  const c = structuredClone(base);
  mutate(c);
  const errors = validate(c);
  const ok = errors.some((e) => expect.test(e));
  if (!ok) failed++;
  console.log(`${ok ? 'ok  ' : 'FAIL'} ${name}${ok ? '' : `: got ${JSON.stringify(errors)}`}`);
}
if (failed) process.exit(1);
console.log(`ok: validator rejects all ${cases.length} broken catalogs`);
