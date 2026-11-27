// Validates catalog/threats.json against its reference snapshots and regenerates catalog/threats.csv.
// Usage: node scripts/build.mjs          (validate + write CSV)
//        node scripts/build.mjs --check  (validate + fail if the committed CSV is stale)
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const read = (p) => JSON.parse(readFileSync(path.join(root, p), 'utf8'));
const require = createRequire(import.meta.url);

const catalog = read('catalog/threats.json');
const atlas = read('reference/atlas-techniques-2026.11.json').techniques;
const suite = JSON.parse(readFileSync(require.resolve('agent-delegation-suite/fixtures/scenarios.json'), 'utf8'));
const scenarioIds = new Set(suite.scenarios.map((s) => s.id));

const OWASP_AGENTIC = new Set(Array.from({ length: 17 }, (_, i) => `T${i + 1}`));
const LLM_TOP10 = /^LLM(0[1-9]|10):2025$/;
const AISVS_ID = /^\d{1,2}\.\d{1,2}\.\d{1,2}$/;
const LAYERS = new Set(Object.keys(catalog.maestro_layers));
const DOC_SECID = catalog.source.secid;

export function validate(cat = catalog) {
  const errors = [];
  const rows = cat.threats.map((t) => t.row);
  if (JSON.stringify(rows) !== JSON.stringify([1, 2, 3, 4, 5, 6, 7])) errors.push(`rows must be 1..7 in order, got ${rows}`);
  for (const t of cat.threats) {
    const at = `row ${t.row}`;
    if (t.row_secid !== `${DOC_SECID}/table-5/row-${t.row}`) errors.push(`${at}: row_secid does not follow the convention`);
    for (const l of t.maestro_layers) if (!LAYERS.has(l)) errors.push(`${at}: unknown layer ${l}`);
    if (t.maestro_layers.length === 0) errors.push(`${at}: no MAESTRO layers`);
    const c = t.crosswalk;
    for (const id of c.owasp_agentic) if (!OWASP_AGENTIC.has(id)) errors.push(`${at}: unknown OWASP agentic id ${id}`);
    for (const id of c.owasp_llm_top10) if (!LLM_TOP10.test(id)) errors.push(`${at}: bad LLM Top 10 id ${id}`);
    for (const a of c.mitre_atlas) {
      if (!(a.id in atlas)) errors.push(`${at}: ATLAS ${a.id} not in the 2026.11 snapshot`);
      else if (atlas[a.id] !== a.name) errors.push(`${at}: ATLAS ${a.id} is "${atlas[a.id]}", not "${a.name}"`);
    }
    if (c.mitre_atlas.length === 0 && !c.mitre_atlas_note) errors.push(`${at}: empty ATLAS mapping needs mitre_atlas_note`);
    for (const a of c.aisvs) if (!AISVS_ID.test(a.id)) errors.push(`${at}: bad AISVS id ${a.id}`);
    for (const s of c.test_scenarios) if (!scenarioIds.has(s)) errors.push(`${at}: scenario ${s} not in agent-delegation-suite`);
    const mapped = c.owasp_agentic.length + c.owasp_llm_top10.length;
    if (mapped === 0) errors.push(`${at}: no OWASP mapping`);
    if (!t.rationale || t.rationale.length < 40) errors.push(`${at}: missing rationale`);
  }
  return errors;
}

const csvCell = (v) => {
  const s = Array.isArray(v) ? v.join('; ') : String(v ?? '');
  return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
};

export function toCsv(cat = catalog) {
  const header = ['row', 'name', 'row_secid', 'maestro_layers', 'summary', 'risk_impact', 'source_mitigation', 'owasp_agentic', 'owasp_llm_top10', 'mitre_atlas', 'aisvs', 'test_scenarios'];
  const lines = [header.join(',')];
  for (const t of cat.threats) {
    const c = t.crosswalk;
    lines.push(
      [
        t.row, t.name, t.row_secid, t.maestro_layers, t.summary, t.risk_impact, t.source_mitigation,
        c.owasp_agentic, c.owasp_llm_top10, c.mitre_atlas.map((a) => a.id),
        c.aisvs.map((a) => (a.status ? `${a.id} (proposed)` : a.id)), c.test_scenarios,
      ].map(csvCell).join(','),
    );
  }
  return lines.join('\n') + '\n';
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const errors = validate();
  if (errors.length) {
    console.error(errors.map((e) => `error: ${e}`).join('\n'));
    process.exit(1);
  }
  const csvPath = path.join(root, 'catalog/threats.csv');
  const csv = toCsv();
  if (process.argv.includes('--check')) {
    if (readFileSync(csvPath, 'utf8') !== csv) {
      console.error('error: catalog/threats.csv is stale; run node scripts/build.mjs');
      process.exit(1);
    }
  } else {
    writeFileSync(csvPath, csv);
  }
  console.log(`ok: ${catalog.threats.length} threats validated`);
}
