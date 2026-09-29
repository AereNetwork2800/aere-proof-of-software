// Mecanismul comun al controalelor negative ale Proof of Software 1.3.0: o COPIE (pos.mjs + suita + sdk-pq-sign + sdk, intr-un dosar
// temporar; depozitul nu se atinge), un paznic scos in pos.mjs-ul copiei, suita rulata pe copie. Martorul (copia neatinsa) trebuie
// verde; fiecare plantare trebuie sa inroseasca EXACT proba numita, cu suita chiar rulata (rezumatul ei exista). O ancora care nu
// apare exact o data e un esec al controlului (STRICAT), nu o linie informativa.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const AICI = path.dirname(fileURLToPath(import.meta.url));
const RAD = path.resolve(AICI, '..', '..', '..');

export function controleaza(suita, plantari) {
  function copie() {
    const t = fs.mkdtempSync(path.join(os.tmpdir(), 'aere-pos-cn-'));
    for (const d of ['sdk-pq-sign', 'sdk']) fs.cpSync(path.join(RAD, d), path.join(t, d), { recursive: true });
    fs.mkdirSync(path.join(t, 'tools', 'proof-of-software', 'test'), { recursive: true });
    fs.copyFileSync(path.join(RAD, 'tools', 'proof-of-software', 'pos.mjs'), path.join(t, 'tools', 'proof-of-software', 'pos.mjs'));
    fs.copyFileSync(path.join(AICI, suita), path.join(t, 'tools', 'proof-of-software', 'test', suita));
    // 1.4.0: fixturile suitelor (dosarele fixturi-*, de ex. go.mod/go.sum reale) merg si ele in copie
    for (const d of fs.readdirSync(AICI).filter((n) => n.startsWith('fixturi') && fs.statSync(path.join(AICI, n)).isDirectory())) {
      fs.cpSync(path.join(AICI, d), path.join(t, 'tools', 'proof-of-software', 'test', d), { recursive: true });
    }
    return t;
  }
  function ruleaza(t) {
    const r = spawnSync(process.execPath, [path.join(t, 'tools', 'proof-of-software', 'test', suita)], { encoding: 'utf8', timeout: 400000 });
    const out = (r.stdout || '') + (r.stderr || '');
    return { cod: r.status, rulat: /\d+ treceri, \d+ esecuri/.test(out), picate: out.split('\n').filter((l) => l.startsWith('  ESEC')) };
  }
  let rele = 0;
  const t0 = copie(); const m = ruleaza(t0); fs.rmSync(t0, { recursive: true, force: true });
  if (m.cod === 0 && m.rulat && !m.picate.length) console.log('  OK       martorul: copia neatinsa verde'); else { rele++; console.log(`  STRICAT  martorul nu e verde (cod ${m.cod}, ${m.picate.length} esecuri)`); }
  for (const [nume, din, inl, tinta] of plantari) {
    const t = copie(); const f = path.join(t, 'tools', 'proof-of-software', 'pos.mjs'); const src = fs.readFileSync(f, 'utf8');
    if (src.split(din).length !== 2) { rele++; console.log(`  STRICAT  ${nume}: ancora apare de ${src.split(din).length - 1} ori`); fs.rmSync(t, { recursive: true, force: true }); continue; }
    fs.writeFileSync(f, src.replace(din, inl));
    const r = ruleaza(t); fs.rmSync(t, { recursive: true, force: true });
    if (!r.rulat) { rele++; console.log(`  STRICAT  ${nume}: suita nu a ajuns la rezumat (cod ${r.cod})`); continue; }
    if (r.picate.some((l) => l.includes(tinta))) console.log(`  ROSU cum trebuia  ${nume} (proba '${tinta}' pica)`);
    else { rele++; console.log(`  CONTROL CAZUT  ${nume}: proba '${tinta}' a ramas verde (${r.picate.length} esecuri altundeva)`); }
  }
  console.log(rele ? `CONTROL NEGATIV: ${rele} probleme` : `DOVEDIT: martorul verde, ${plantari.length} din ${plantari.length} paznici scosi -> proba lor rosie`);
  return rele ? 1 : 0;
}
