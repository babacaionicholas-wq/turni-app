// turni-app — AGGIORNAMENTI DELL'APP DI FAMIGLIA (Soupe 1.12.55; nato 1.12.53). Lo chiama ascolta.yml quando in app/ arriva
// un .apk (caricato dal sito di GitHub, con qualsiasi nome) nella cartella app/ OPPURE direttamente nella pagina
// principale dell'archivio (qui viene spostato in app/). Per ogni .apk di app/:
//   - legge dentro l'APK pacchetto, versionCode e versionName (AndroidManifest.xml binario);
//   - controlla la firma: apksigner (se c'è) con l'impronta del certificato di famiglia, altrimenti certificato e blocco
//     di firma v2 presenti nel file (Android comunque rifiuta un aggiornamento firmato con un'altra chiave);
//   - tiene SOLO il più alto valido: lo chiama Turni-<versionCode>.apk e cancella tutti gli altri (vecchi, doppioni,
//     sbagliati); un versionCode uguale o più basso di quello pubblicato non sostituisce mai quello pubblicato;
//   - scrive app/aggiornamento.json {version, versionCode, file, sha256, size, releaseNotes[], pubblicato} e
//     app/stato.json (esito dell'ultimo controllo, con il motivo di ogni file scartato).
// Le novità sono le righe del messaggio del caricamento (il titolo automatico «Add files via upload» si ignora).
// Nessuna chiave: il certificato è pubblico (è dentro ogni APK). Uscita: «cambi=N» per il passo che salva.
import fs from 'node:fs'; import path from 'node:path'; import zlib from 'node:zlib'; import crypto from 'node:crypto'; import { execFileSync } from 'node:child_process';

const PACCHETTO = 'it.soupeextraordinaire.turni';
const CERT_SHA256 = '2e345a5aa3e967cedc9660089c923e8515c40f34ebe083c0fdfcf51411d3849a';
const CERT_DER_B64 = 'MIIC7DCCAdSgAwIBAgIUfymcM4wxLBq6O6HqKUKSIv8ojhswDQYJKoZIhvcNAQELBQAwLzEOMAwGA1UEAwwFVHVybmkxHTAbBgNVBAoMFFNvdXBlIEV4dHJhb3JkaW5haXJlMCAXDTI2MTEwMTAwMDAwMFoYDzIwNjYxMDIyMDAwMDAwWjAvMQ4wDAYDVQQDDAVUdXJuaTEdMBsGA1UECgwUU291cGUgRXh0cmFvcmRpbmFpcmUwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCuy3KlmzICmn1QhtELv6smW8gFr75kMumK2tgJ0cKQnKB+a4w6DHYQqytHCRRvyK03XbUclgUEQ67cnVO5utkg6gdrz1tRh2MW7nqA22QXJ2akkbX/fQip4nrzVOsErURkboKNxGxovRSNq0gLggmNHwtmMW7XqYU9xHS/fDNMOW007EQ+a7/7PGsBB2ebvb5/ZHSryS9//M+8pqS7ub+6Y2qAcR4C0gcxDTW8V1KZ8XyoJXwrx1cjB0cI9ui4HR6XWTRT6y9W1MPPtPLfPFpp0eyyw/0myN44CX34NLRXRFMNetDEu7lJ8qfdy+tiOgS6o0nERsXEUL+wW17Z2pCBAgMBAAEwDQYJKoZIhvcNAQELBQADggEBACqhksJdewSfZvPJWRwIm7vNIfUcSTtyCaCAm9TF5vb7X0Civ6wzfGi2RVWlMKVS26tcsW6F0OrStTV76E6pWCpvmU8DcYjepkhhzsF05WszxeRSnMwcxR1qjVG5fz12h1kOaERUNX/8z/RhWCWT9t82pvq6dOVuOoWAqqAnfCDPXht6X540to3nCB/zuPeZJyMbv+X0mgHEEJPwnD90tsZh5ubv/z1HEwwYRfPnwVTrZwpcug64GTLnQJJ+t+kyFQ6l3fpDsde/EmOQ+2ilHrJG8HNOJJugmIaYNblSTJHBupdtj9+Ze2bXGTknCr64aXtXYVJZyx3jR348UfBNn+0=';   // certificato PUBBLICO di famiglia (nessuna chiave)
const DIR = process.env.APP_DIR || 'app';
const JS = path.join(DIR, 'aggiornamento.json'), ST = path.join(DIR, 'stato.json');

// ---- ZIP: un file per nome (directory centrale), senza librerie
function leggiZip(buf, nome) {
  let e = buf.length - 22; while (e >= 0 && buf.readUInt32LE(e) !== 0x06054b50) e--;
  if (e < 0) throw new Error('non è un file ZIP/APK');
  const n = buf.readUInt16LE(e + 10); let o = buf.readUInt32LE(e + 16);
  for (let i = 0; i < n; i++) {
    if (buf.readUInt32LE(o) !== 0x02014b50) throw new Error('directory dello ZIP rotta');
    const met = buf.readUInt16LE(o + 10), csz = buf.readUInt32LE(o + 20), ln = buf.readUInt16LE(o + 28), lx = buf.readUInt16LE(o + 30), lc = buf.readUInt16LE(o + 32), lo = buf.readUInt32LE(o + 42);
    const f = buf.toString('utf8', o + 46, o + 46 + ln);
    if (f === nome) {
      const d = lo + 30 + buf.readUInt16LE(lo + 26) + buf.readUInt16LE(lo + 28), raw = buf.subarray(d, d + csz);
      return met === 0 ? raw : met === 8 ? zlib.inflateRawSync(raw) : (() => { throw new Error('compressione ' + met); })();
    }
    o += 46 + ln + lx + lc;
  }
  throw new Error(nome + ' assente');
}
// ---- AndroidManifest.xml binario: attributi del tag <manifest>
function manifesto(x) {
  if (x.readUInt16LE(0) !== 0x0003) throw new Error('manifesto non binario');
  let o = x.readUInt16LE(2), str = [];
  while (o < x.length) {
    const t = x.readUInt16LE(o), h = x.readUInt16LE(o + 2), sz = x.readUInt32LE(o + 4);
    if (t === 0x0001) {   // string pool
      const cnt = x.readUInt32LE(o + 8), utf8 = (x.readUInt32LE(o + 16) & 0x100) !== 0, st = o + x.readUInt32LE(o + 20);
      for (let i = 0; i < cnt; i++) {
        let p = st + x.readUInt32LE(o + h + 4 * i);
        if (utf8) { p += (x[p] & 0x80) ? 2 : 1; let l = x[p]; if (l & 0x80) { l = ((l & 0x7f) << 8) | x[p + 1]; p += 2; } else p += 1; str.push(x.toString('utf8', p, p + l)); }
        else { let l = x.readUInt16LE(p); p += 2; if (l & 0x8000) { l = ((l & 0x7fff) << 16) | x.readUInt16LE(p); p += 2; } str.push(x.toString('utf16le', p, p + 2 * l)); }
      }
    } else if (t === 0x0102 && str[x.readUInt32LE(o + 20)] === 'manifest') {
      const as = x.readUInt16LE(o + 24), asz = x.readUInt16LE(o + 26), ac = x.readUInt16LE(o + 28), r = {};
      for (let i = 0; i < ac; i++) {
        const a = o + 16 + as + i * asz, nome = str[x.readUInt32LE(a + 4)], rawv = x.readInt32LE(a + 8), tipo = x[a + 15], dato = x.readUInt32LE(a + 16);
        r[nome] = tipo === 0x03 ? str[dato] : tipo >= 0x10 && tipo <= 0x1f ? dato : rawv >= 0 ? str[rawv] : dato;
      }
      return r;
    }
    o += sz;
  }
  throw new Error('tag <manifest> assente');
}
function apksigner() {
  const h = process.env.ANDROID_HOME || process.env.ANDROID_SDK_ROOT || '/usr/local/lib/android/sdk';
  try { const v = fs.readdirSync(path.join(h, 'build-tools')).sort((a, b) => a.localeCompare(b, 'en', { numeric: true })).pop(); const p = path.join(h, 'build-tools', v, 'apksigner'); return fs.existsSync(p) ? p : ''; } catch (_) { return ''; }
}
function firma(file, buf) {
  const s = apksigner();
  if (s) {
    let out = '';
    try { out = execFileSync(s, ['verify', '--min-sdk-version', '24', '--print-certs', file], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }); }
    catch (e) { return 'firma non valida (' + String(e.stderr || e.message).split('\n').find(Boolean) + ')'; }
    const d = [...out.matchAll(/certificate SHA-256 digest:\s*([0-9a-f]{64})/gi)].map(m => m[1].toLowerCase());
    return d.length === 1 && d[0] === CERT_SHA256 ? '' : 'firmato con un\'altra chiave';
  }
  const der = Buffer.from(CERT_DER_B64, 'base64');
  if (crypto.createHash('sha256').update(der).digest('hex') !== CERT_SHA256) return 'certificato di riferimento rovinato';
  return buf.includes(Buffer.from('APK Sig Block 42')) && buf.includes(der) ? '' : 'firmato con un\'altra chiave o non firmato';
}
function esamina(file) {
  const buf = fs.readFileSync(file);
  const m = manifesto(leggiZip(buf, 'AndroidManifest.xml'));
  if (m.package !== PACCHETTO) throw new Error('pacchetto ' + m.package + ' invece di ' + PACCHETTO);
  const code = Number(m.versionCode), nome = String(m.versionName || '');
  if (!Number.isInteger(code) || code <= 0) throw new Error('versionCode mancante');
  if (!/^\d+(\.\d+)*$/.test(nome)) throw new Error('versionName non valido');
  const f = firma(file, buf); if (f) throw new Error(f);
  return { code, nome, size: buf.length, sha256: crypto.createHash('sha256').update(buf).digest('hex') };
}
function note(msg) {
  return String(msg || '').split(/\r?\n/).map(r => r.replace(/^[-*•\s]+/, '').trim())
    .filter(r => r && !/^(add|upload|create|update|delete)\b.*\b(files?|via upload|app\/)/i.test(r) && !/^Signed-off-by:/i.test(r) && !/^Co-authored-by:/i.test(r))
    .map(r => r.slice(0, 160)).slice(0, 8);
}

// ---------------------------------------------------------------- principale
fs.mkdirSync(DIR, { recursive: true });
const RADICE = process.env.ROOT_DIR || '.'; let spostati = 0;
for (const f of fs.readdirSync(RADICE)) if (/\.apk$/i.test(f) && fs.statSync(path.join(RADICE, f)).isFile()) {   // caricato nella pagina principale
  let n = 'caricato-' + f.replace(/[^\w.-]+/g, '_'), k = 1; while (fs.existsSync(path.join(DIR, n))) n = `caricato-${k++}-` + f.replace(/[^\w.-]+/g, '_');
  fs.renameSync(path.join(RADICE, f), path.join(DIR, n)); spostati++;
}
const prima = (() => { try { return JSON.parse(fs.readFileSync(JS, 'utf8')); } catch (_) { return null; } })();
const apk = fs.readdirSync(DIR).filter(f => /\.apk$/i.test(f) && fs.statSync(path.join(DIR, f)).isFile());
const validi = [], scarti = [];
for (const f of apk) {
  try { validi.push({ f, ...esamina(path.join(DIR, f)) }); }
  catch (e) { scarti.push({ file: f, motivo: e.message, sha256: crypto.createHash('sha256').update(fs.readFileSync(path.join(DIR, f))).digest('hex') }); }
}
const pubb = prima && validi.find(v => v.f === prima.file && v.code === prima.versionCode && v.sha256 === prima.sha256);
// il migliore: versionCode più alto; a parità vince quello già pubblicato; un nuovo file non scavalca mai quello
// pubblicato se non ha un versionCode più alto
validi.sort((a, b) => b.code - a.code || (b === pubb) - (a === pubb));
let tiene = validi[0] || null;
if (pubb && tiene && tiene !== pubb && tiene.code <= pubb.code) tiene = pubb;
for (const v of validi) if (v !== tiene) scarti.push({ file: v.f, sha256: v.sha256, motivo: pubb && v.code <= pubb.code && v !== pubb ? `versionCode ${v.code} non più alto di quello pubblicato (${pubb.code})` : v.f === (prima && prima.file) ? 'sostituito dalla versione nuova' : `superato da ${tiene.nome}` });
let cambi = spostati;
for (const s of scarti) { fs.unlinkSync(path.join(DIR, s.file)); cambi++; }
let pubblicato = prima;
if (tiene) {
  const giusto = `Turni-${tiene.code}.apk`;
  if (tiene.f !== giusto) { fs.renameSync(path.join(DIR, tiene.f), path.join(DIR, giusto)); cambi++; }
  if (!prima || prima.versionCode !== tiene.code || prima.sha256 !== tiene.sha256 || prima.file !== giusto) {
    const n = note(process.env.NOTE_FILE && fs.existsSync(process.env.NOTE_FILE) ? fs.readFileSync(process.env.NOTE_FILE, 'utf8') : process.env.NOTE);
    pubblicato = { version: tiene.nome, versionCode: tiene.code, file: giusto, sha256: tiene.sha256, size: tiene.size,
      releaseNotes: n.length ? n : prima && prima.versionCode === tiene.code ? prima.releaseNotes || [] : [], pubblicato: new Date().toISOString() };
    fs.writeFileSync(JS, JSON.stringify(pubblicato, null, 1) + '\n'); cambi++;
  }
} else if (prima) {   // nessun APK valido (cancellato a mano): niente aggiornamento annunciato
  fs.unlinkSync(JS); pubblicato = null; cambi++;
}
const vecchioSt = (() => { try { return JSON.parse(fs.readFileSync(ST, 'utf8')); } catch (_) { return {}; } })();
const storico = [...new Set([...scarti.map(x => x.sha256), ...(vecchioSt.storico || [])].filter(Boolean))].slice(0, 50);   // impronte già rifiutate: non si rifanno
const stato = { controllato: new Date().toISOString(), pubblicato: pubblicato ? `${pubblicato.version} (versionCode ${pubblicato.versionCode})` : null, scartati: scarti, storico };
if (cambi || scarti.length) fs.writeFileSync(ST, JSON.stringify(stato, null, 1) + '\n');
console.log(JSON.stringify(stato, null, 1));
fs.appendFileSync(process.env.GITHUB_OUTPUT || '/dev/null', `cambi=${cambi}\n`);
