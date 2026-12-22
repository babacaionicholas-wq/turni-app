// turni-app — IN ASCOLTO dei caricamenti dell'APK di famiglia (Soupe 1.12.55). Senza chiavi, come le musiche.
// Ogni 20 s (fino a ATTESA_MIN minuti):
//   1) Firestore turni-famiglia, scheda apk_<segreto>/ultimo (scritta dalla rotella della Consultazione terzi): se la sua
//      impronta non è già pubblicata né già scartata, ricompone i pezzi apkpezzi_<segreto>/<sha16>_<n>, controlla
//      dimensione e SHA-256 e lo mette in app/ con le novità della scheda;
//   2) l'archivio stesso (git pull): un .apk caricato a mano dal sito di GitHub (pagina principale o app/) diverso da
//      quello pubblicato; le novità sono il messaggio del suo caricamento.
// Appena trova qualcosa esce con «cambi=1»: il passo dopo (app.mjs) controlla firma e versione, tiene solo l'ultima,
// cancella le altre e scrive app/aggiornamento.json.
import fs from 'node:fs'; import path from 'node:path'; import crypto from 'node:crypto'; import { execFileSync } from 'node:child_process';
const FAM = process.env.FAM_URL || 'https://firestore.googleapis.com/v1/projects/turni-famiglia-fe009/databases/(default)/documents/', S = 'MBWVthPWX5sXHmKtXBVVZLXV64LW';
const K = 'AIzaSyCqthnu6TDcVUJpkV4eWUvkOmjNrVtv6Mk';   // chiave PUBBLICA del progetto di famiglia (la stessa delle pagine)
const DIR = 'app', NOTA = process.env.NOTE_FILE || '/tmp/nota.txt';
const dorme = (ms) => new Promise(r => setTimeout(r, ms));
const leggi = (f) => { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch (_) { return null; } };
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
async function prendi(u) { for (let t = 1; ; t++) { try { const r = await fetch(u + (u.includes('?') ? '&' : '?') + 'key=' + K); if (r.status === 404) return null; if (r.ok) return r.json(); throw new Error('HTTP ' + r.status); } catch (e) { if (t >= 4) throw e; await dorme(2000 * t); } } }
function noti(quando) {   // impronte già pubblicate o già scartate: non si rifanno; un arrivo rovinato vale solo per QUEL caricamento
  const p = leggi(path.join(DIR, 'aggiornamento.json')), st = leggi(path.join(DIR, 'stato.json'));
  return new Set([p && p.sha256, ...((st && st.scartati) || []).filter(x => !x.caricato || x.caricato === quando).map(x => x.sha256), ...((st && st.storico) || [])].filter(Boolean));
}
function apkNuovi() {
  const p = leggi(path.join(DIR, 'aggiornamento.json')), out = [];
  for (const d of ['.', DIR]) { if (!fs.existsSync(d)) continue; for (const f of fs.readdirSync(d)) if (/\.apk$/i.test(f) && !(d === DIR && p && f === p.file)) out.push(path.join(d, f)); }
  return out;
}
const fine = Date.now() + Number(process.env.ATTESA_MIN || 0) * 60000;
let cambi = 0;
fs.mkdirSync(DIR, { recursive: true });
for (;;) {
  try { execFileSync('git', ['pull', '-q', '--ff-only', 'origin', 'main'], { stdio: 'ignore' }); } catch (_) { }
  // 2) caricati a mano
  const a = apkNuovi();
  if (a.length) {
    let msg = ''; try { msg = execFileSync('git', ['log', '-1', '--format=%B', '--', a[0]], { encoding: 'utf8' }); } catch (_) { }
    fs.writeFileSync(NOTA, msg); cambi = 1; console.log('caricato a mano:', a.join(', ')); break;
  }
  // 1) dalla rotella
  try {
    const d = await prendi(FAM + 'apk_' + S + '/ultimo'), f = d && d.fields;
    const quando = f && f.caricato ? Date.parse(f.caricato.timestampValue) : 0;
    if (f && f.sha256 && /^[0-9a-f]{64}$/.test(f.sha256.stringValue) && +f.pezzi.integerValue <= 70 && !noti(quando).has(f.sha256.stringValue)) {
      const h = f.sha256.stringValue, n = +f.pezzi.integerValue, byte = +f.byte.integerValue, parti = [];
      let completo = true;
      for (let i = 0; i < n; i++) { const x = await prendi(FAM + 'apkpezzi_' + S + '/' + h.slice(0, 16) + '_' + i); if (!x) { completo = false; break; } parti.push(Buffer.from(x.fields.b.bytesValue, 'base64')); }
      if (completo) {
        const b = Buffer.concat(parti), st = leggi(path.join(DIR, 'stato.json')) || {};
        if (b.length !== byte || sha(b) !== h) {
          st.scartati = [{ file: 'dalla rotella', sha256: h, caricato: quando, motivo: b.length !== byte ? `arrivato incompleto (${b.length} di ${byte} byte): ricaricalo` : 'arrivato rovinato: ricaricalo' }];
          st.controllato = new Date().toISOString(); fs.writeFileSync(path.join(DIR, 'stato.json'), JSON.stringify(st, null, 1) + '\n'); cambi = 2; break;
        }
        fs.writeFileSync(path.join(DIR, 'rotella-' + h.slice(0, 8) + '.apk'), b);
        fs.writeFileSync(NOTA, (f.note && f.note.stringValue) || '');
        cambi = 1; console.log('dalla rotella:', (f.versione && f.versione.stringValue), byte, 'byte'); break;
      }
    }
  } catch (e) { console.log('Firestore non letto:', e.message); }
  if (Date.now() >= fine) break;
  await dorme(20000);
}
fs.appendFileSync(process.env.GITHUB_OUTPUT || '/dev/null', `cambi=${cambi}\n`);
console.log('cambi', cambi);
