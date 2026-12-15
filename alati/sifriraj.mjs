// Šifrira privatno/pokemongo-rjesenje.cpp u web/prezentacija/rjesenje.enc.json (AES-256-GCM, ključ iz PIN-a preko PBKDF2-SHA256).
// Pokretanje iz korijena repozitorija:  node alati/sifriraj.mjs
// Druga datoteka ili mapa:              node alati/sifriraj.mjs privatno/Battle-Simulator web/prezentacija/simulator.enc.json
// (mapa se šifrira kao JSON {files:[{name,content}]}, main.cpp prvi, zatim ostale .cpp/.h datoteke)
// PIN se upisuje u terminalu i nigdje se ne sprema.
import { webcrypto as crypto } from 'node:crypto';
import { readFileSync, writeFileSync, statSync, readdirSync } from 'node:fs';
import readline from 'node:readline';

const SRC = process.argv[2] || 'privatno/pokemongo-rjesenje.cpp';
const OUT = process.argv[3] || 'web/prezentacija/rjesenje.enc.json';
function plaintext() {
  if (!statSync(SRC).isDirectory()) return readFileSync(SRC, 'utf8');
  const names = readdirSync(SRC).filter(n => /\.(cpp|h|hpp)$/i.test(n))
    .sort((a, b) => (b.toLowerCase() === 'main.cpp') - (a.toLowerCase() === 'main.cpp') || a.localeCompare(b));
  return JSON.stringify({ files: names.map(name => ({ name, content: readFileSync(SRC + '/' + name, 'utf8') })) });
}
const ITER = 600000;

const rl = readline.createInterface({ input: process.stdin, output: process.stdout, terminal: process.stdin.isTTY });
rl._writeToOutput = s => rl.output.write(s === '\r\n' || s === '\n' ? s : '*'.repeat(s.length ? 1 : 0)); // ne prikazuj PIN
const lines = rl[Symbol.asyncIterator]();
const ask = async q => { process.stdout.write(q); const r = await lines.next(); process.stdout.write('\n'); return (r.value || '').trim(); };

const pin = await ask('PIN: ');
const pin2 = await ask('Ponovite PIN: ');
rl.close();
if (!pin || pin !== pin2) { console.error('PIN-ovi nisu isti ili su prazni.'); process.exit(1); }
if (pin.length < 6) console.warn('Upozorenje: kratak PIN je lakše pogoditi. Preporuka: barem 6 znakova, bolje lozinka.');

const enc = new TextEncoder();
const salt = crypto.getRandomValues(new Uint8Array(16));
const iv = crypto.getRandomValues(new Uint8Array(12));
const base = await crypto.subtle.importKey('raw', enc.encode(pin), 'PBKDF2', false, ['deriveKey']);
const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: ITER, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['encrypt']);
const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc.encode(plaintext()));
const b64 = u => Buffer.from(u).toString('base64');
writeFileSync(OUT, JSON.stringify({ v: 1, kdf: 'PBKDF2-SHA256', iter: ITER, salt: b64(salt), iv: b64(iv), ct: b64(new Uint8Array(ct)) }) + '\n');
console.log('Spremljeno: ' + OUT);
