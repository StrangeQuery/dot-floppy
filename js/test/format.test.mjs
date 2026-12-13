// Checks for the JavaScript implementation: its own rules, then agreement with the C# command line and the
// independent Python reader.
//
//   dotnet build -c Release, in csharp/       (for the cross-implementation part)
//   npm test
//
// Without the built CLI the cross-implementation part is skipped and says so.

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { argon2id } from '@noble/hashes/argon2.js';
import * as D from '../src/floppynet.js';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const dll = process.env.FLOPPY_DLL ?? path.join(root, 'csharp/src/Floppynet.Cli/bin/Release/net11.0/floppy.dll');

let passed = 0;
const failures = [];
const section = (name) => console.log(`\n${name}`);
async function check(name, body) {
  try {
    await body();
    passed++;
    console.log(`  ok    ${name}`);
  } catch (e) {
    failures.push(name);
    console.log(`  FAIL  ${name}\n        ${e.stack?.split('\n').slice(0, 3).join('\n        ') ?? e}`);
  }
}
const assert = (condition, what) => { if (!condition) throw new Error(`expected: ${what}`); };
const same = (a, b, what = 'bytes') => assert(D.equal(a, b), `${what} to match`);
async function throws(code, body) {
  try {
    await body();
  } catch (e) {
    if (!(e instanceof D.FloppynetError)) throw new Error(`leaked ${e.constructor.name}: ${e.message}`);
    if (code && e.code !== code) throw new Error(`expected ${code}, got ${e.code}: ${e.message}`);
    return e;
  }
  throw new Error(`expected ${code ?? 'a rejection'}, but nothing was thrown`);
}

const cheap = { memoryKiB: 64, iterations: 1, difficultyBits: 2 };
const opts = { stamp: cheap };
const utf8 = (s) => new TextEncoder().encode(s);
const solid = (r, g, b) => { const p = new Uint8Array(D.Format.labelPixelBytes); for (let i = 0; i < p.length; i += 3) { p[i] = r; p[i + 1] = g; p[i + 2] = b; } return p; };
const fromHex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));

/** Record sizes and offsets for suite 1 keys and a kind 1 stamp, from the spec's layouts. The format itself has no fixed sizes. */
const Size = (() => {
  const key = 3 + 32, signature = 2 + 64, stamp = 3 + 14;
  const hopCommitment = 2 * key, hopTime = hopCommitment + 32, hopStamp = hopTime + 8, hopSigned = hopStamp + stamp;
  const hop = hopSigned + signature;
  return { key, signature, stamp, genesis: key + 16 + 8 + signature, hopFrom: 0, hopTo: key, hopCommitment, hopTime, hopStamp,
    hopNonce: hopSigned - 8, hopSigned, hop, storedHop: hop + 128, label: D.Format.labelPixelBytes + key + 32 + signature };
})();

const alice = D.KeyPair.generate(), bob = D.KeyPair.generate(), carol = D.KeyPair.generate(), mallory = D.KeyPair.generate();

async function firstTrip(sealed = true) {
  const disk = D.Disk.mint(alice, solid(200, 30, 30), 1_796_000_000);
  disk.volume.put('hello.txt', utf8('hello'), 1_796_000_000);
  disk.volume.setReadmeText('Bob,\nthe file is attached.');
  const { file } = await disk.send(alice, bob.publicKey, { stamp: cheap, sealed, now: 1_796_000_060 });
  return { disk, file };
}

// ================================================================================
section('Layout');

await check('the record sizes of version 3 with suite 1 keys and a kind 1 stamp', async () => {
  const f = D.Format;
  assert(f.version === 3 && f.hopDetailsSize === 128 && f.suite1 === 1 && f.stampKind1 === 1 && f.stampKind1Size === 14, 'version 3, 128 bytes of details');
  assert(Size.genesis === 125 && Size.hop === 193 && Size.hopSigned === 127 && Size.storedHop === 321 && Size.hopNonce === 119 && Size.label === 307_333, 'the sizes in the spec');
  const disk = D.Disk.mint(alice);
  assert(disk.genesis.length === Size.genesis && disk.label.record.length === Size.label, 'a minted disk has them');
  const hop = await D.Hop.create(alice, bob.publicKey, D.HopDetails.create(disk.id, disk.volume.hash(), disk.label.hash), 0, cheap);
  assert(hop.bytes.length === Size.hop && hop.signedBytes.length === Size.hopSigned, 'and so does a hop');
});

// ================================================================================
section('Keys');

await check('Ed25519 matches RFC 8032 test vector 1', () => {
  const key = new D.KeyPair(fromHex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60'));
  same(D.keyBytes(key.publicKey), fromHex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'), 'public key');
  same(key.publicKey, fromHex('012000d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a'), 'its encoding: suite 1, length 32');
  same(key.sign(new Uint8Array(0)), fromHex('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b'), 'signature');
});

await check('key text round-trips, tolerates case, and catches typos', async () => {
  const str = alice.toString();
  assert(str.startsWith('floppy:') && str.length === 62, 'a 62-character public key');
  same(D.parsePublicKey(`  ${str.toUpperCase().replace('FLOPPY:', 'floppy:')}\n`), alice.publicKey);
  const typo = str.slice(0, 20) + (str[20] === 'a' ? 'b' : 'a') + str.slice(21);
  await throws('BadKey', () => D.parsePublicKey(typo));
  await throws('BadKey', () => D.parsePublicKey(alice.toSecretString()));
  same(D.KeyPair.fromSecretString(alice.toSecretString()).publicKey, alice.publicKey);
  assert(alice.toSecretString().length === 69, 'a 69-character secret key');
  same(D.parsePublicKey(`\u00a0${str}\u2028`), alice.publicKey, 'Unicode white space around it is ignored');
  await throws('BadKey', () => D.parsePublicKey(str.slice(0, 30) + ' ' + str.slice(30)));
});

await check('suite 1 key text is the version 2 short form; suite 1 in the long form is refused', async () => {
  const b32 = (bytes) => { let out = '', buffer = 0, bits = 0; for (const b of bytes) { buffer = (buffer << 8) | b; bits += 8; while (bits >= 5) { out += 'abcdefghijklmnopqrstuvwxyz234567'[(buffer >> (bits - 5)) & 31]; bits -= 5; } } return bits ? out + 'abcdefghijklmnopqrstuvwxyz234567'[(buffer << (5 - bits)) & 31] : out; };
  const seed = Uint8Array.from({ length: 32 }, (_, i) => i * 5 + 1);
  const key = new D.KeyPair(seed);
  const secretPrefix = 'floppy-secret:', publicPrefix = 'floppy:';
  const version2Secret = secretPrefix + b32(D.concat(seed, D.sha256(utf8(secretPrefix), seed).subarray(0, 2)));
  assert(key.toSecretString() === version2Secret, 'secret text is exactly what version 2 wrote');
  same(D.KeyPair.fromSecretString(`  ${version2Secret}\n`).publicKey, key.publicKey, 'and reads back as the same key');
  const pub = D.keyBytes(key.publicKey);
  const version2Public = publicPrefix + b32(D.concat(pub, D.sha256(utf8(publicPrefix), pub).subarray(0, 2)));
  assert(key.toString() === version2Public, 'public text is exactly what version 2 wrote');
  const longBody = D.concat(Uint8Array.of(1), pub);
  const longChecksum = D.sha256(utf8('floppynet/key/v3\0'), utf8(publicPrefix), longBody).subarray(0, 2);
  await throws('BadKey', () => D.parsePublicKey(publicPrefix + b32(D.concat(longBody, longChecksum))));
  await throws('BadKey', () => D.KeyPair.fromSecretString(version2Secret.slice(0, -1) + (version2Secret.endsWith('a') ? 'b' : 'a')));
});

await check('keys in records say their suite and length; unknown suites are kept, reserved ones refused', async () => {
  const k = alice.publicKey;
  assert(k.length === 35 && k[0] === 1 && k[1] === 32 && k[2] === 0 && D.keySuite(k) === 1, 'suite 1, length 32');
  same(D.encodeKey(1, D.keyBytes(k)), k, 'encodeKey');
  const stranger = D.encodeKey(254, new Uint8Array(32).fill(9));
  assert(D.keySuite(stranger) === 254 && D.isValidPublicKey(stranger), 'a key of suite 254 is taken as it is');
  assert(!D.equal(stranger, D.encodeKey(253, new Uint8Array(32).fill(9))), 'the same bytes in another suite are another key');
  assert(D.publicKeyToString(stranger).length === 63, 'and can be written as text, in the long form');
  await throws('Unsupported', () => D.parsePublicKey(D.publicKeyToString(stranger)));
  await throws('BadKey', () => D.encodeKey(0, new Uint8Array(32)));
  await throws('BadKey', () => D.encodeKey(255, new Uint8Array(32)));
  await throws('BadKey', () => D.encodeKey(1, D.keyBytes(k).subarray(1)));
});

await check('the bad keys in the test vectors are refused', async () => {
  const shared = JSON.parse(fs.readFileSync(path.join(root, 'spec/vectors/vectors.json'), 'utf8'));
  assert(shared.badKeys.length === 8, 'eight bad keys');
  for (const bad of shared.badKeys) await throws(bad.unsupported ? 'Unsupported' : 'BadKey', () => D.parsePublicKey(bad.text));
});

await check('degenerate public keys are refused', () => {
  const suite1 = (bytes) => D.concat(Uint8Array.of(1, bytes.length, 0), bytes);
  const identity = new Uint8Array(32); identity[0] = 1;
  assert(!D.isValidPublicKey(suite1(identity)), 'identity point rejected');
  assert(!D.isValidPublicKey(suite1(new Uint8Array(32))), 'zero rejected');
  assert(!D.isValidPublicKey(suite1(new Uint8Array(31))), 'short key rejected');
  assert(!D.isValidPublicKey(D.keyBytes(alice.publicKey)), 'a bare 32 bytes is not an encoding');
  assert(D.isValidPublicKey(alice.publicKey), 'a real key accepted');
});

// ================================================================================
section('Contents');

const rtfBytes = (s) => Uint8Array.from(s, (ch) => ch.charCodeAt(0));
const vectors = JSON.parse(fs.readFileSync(path.join(root, 'spec/rtf-vectors.json'), 'utf8'));

await check('exactly 1,474,560 bytes fit; one more does not; the README shares the limit', async () => {
  const v = new D.Volume();
  v.put('full.bin', new Uint8Array(1_474_560));
  assert(v.freeBytes === 0, 'no bytes free');
  await throws('DiskFull', () => v.put('one-more.bin', new Uint8Array(1)));
  await throws('DiskFull', () => v.setReadmeText('x'));
  v.put('full.bin', new Uint8Array(1_474_559));
  v.put('one-more.bin', new Uint8Array(1));
  assert(v.freeBytes === 0, 'full again');

  const w = new D.Volume();
  const readme = rtfBytes('{\\rtf1 ' + 'm'.repeat(1000) + '}');
  w.setReadme(readme);
  w.put('rest.bin', new Uint8Array(1_474_560 - readme.length));
  assert(w.freeBytes === 0 && w.usedBytes === 1_474_560, 'README plus data fill it');
  await throws('DiskFull', () => w.setReadme(rtfBytes('{\\rtf1 ' + 'm'.repeat(1001) + '}')));
  w.setReadme(rtfBytes('{\\rtf1 ' + 'm'.repeat(999) + '}'));
  assert(w.freeBytes === 1, 'replacing frees the old README first');
});

await check('the README is set, replaced and cleared', async () => {
  const v = new D.Volume();
  assert(v.isEmpty && D.equal(v.serialize(), new Uint8Array(6)), 'an empty disk is six zero bytes');
  same(v.hash(), D.EMPTY_VOLUME_HASH, 'empty hash');
  v.setReadmeText('hello');
  assert(v.readmeText === 'hello' && D.isRtf(v.readme) && v.usedBytes === v.readme.length, 'stored as RTF and counted');
  await throws('BadReadme', () => v.setReadme(utf8('just some words')));
  v.put('a.txt', utf8('12345'));
  v.setReadme(new Uint8Array(0));
  assert(v.usedBytes === 5 && v.readmeText === '', 'cleared');
  v.setReadmeText('again');
  v.clear();
  assert(v.isEmpty, 'erasing takes the README too');
});

await check('224 attachments and 255-byte names are the limits, and names are free', async () => {
  const v = new D.Volume();
  for (let i = 0; i < 224; i++) v.put(String(i).padStart(3, '0') + 'n'.repeat(252), new Uint8Array(i === 0 ? 1_474_560 - 223 * 6582 : 6582));
  assert(v.usedBytes === 1_474_560, 'full disk');
  await throws('TooManyFiles', () => v.put('x', new Uint8Array(0)));
  assert(v.serialize().length === 1_534_598, 'the largest a volume can be');
  const w = new D.Volume();
  await throws('BadName', () => w.put('b'.repeat(256), utf8('x')));
  w.put('é'.repeat(127), utf8('x'));
  await throws('BadName', () => w.put('é'.repeat(128), utf8('x')));
});

await check('there are no folders: a slash in a name is refused, and so are unsafe names', async () => {
  const v = new D.Volume();
  const loneSurrogate = 'lone' + String.fromCharCode(0xd800) + 'surrogate';
  for (const bad of ['', 'docs/notes.txt', '/etc/passwd', '../up.txt', 'a\\b', 'folder/', '.', '..', 'tab\there', 'nul\0', '/', 'del' + String.fromCharCode(0x7f), loneSurrogate])
    await throws('BadName', () => v.put(bad, utf8('x')));
  assert(v.entries.length === 0, 'nothing got on');
  for (const fine of ['...', '.hidden', 'a..b', 'notes (final).txt', 'archive.zip']) v.put(fine, utf8('x'));
  assert(v.entries.length === 5, 'ordinary names are fine');
});

await check('serialization is canonical and in UTF-8 byte order', () => {
  const replacement = String.fromCharCode(0xfffd) + '.txt', floppyDisk = String.fromCodePoint(0x1f4be) + '.txt';
  const names = ['b.txt', 'a.txt', 'Z.txt', 'é.txt', floppyDisk, replacement];
  const one = new D.Volume(), two = new D.Volume();
  one.setReadmeText('same README');
  for (const n of names) one.put(n, utf8(n), 5);
  for (const n of [...names].reverse()) two.put(n, utf8(n), 5);
  two.setReadmeText('same README');
  same(one.serialize(), two.serialize());
  const order = one.entries.map((e) => e.name);
  assert(order.indexOf(replacement) < order.indexOf(floppyDisk), 'UTF-8 order, not UTF-16 order');
  const back = D.Volume.read(one.serialize()).volume;
  same(back.serialize(), one.serialize(), 'round trip');
  assert(back.readmeText === 'same README', 'the README comes back');
});

await check('a reader rejects volumes a writer could never produce', async () => {
  const u32 = (n) => Uint8Array.of(n & 255, (n >> 8) & 255, (n >> 16) & 255, (n >>> 24) & 255);
  const entry = (name, length, data = new Uint8Array(length)) => D.concat(Uint8Array.of(name.length), utf8(name), new Uint8Array(8), u32(length), data);
  const vol = (readme, count, ...entries) => D.concat(u32(readme.length), readme, Uint8Array.of(count & 255, count >> 8), ...entries);
  const none = new Uint8Array(0);
  const read = (bytes) => { const { volume, end } = D.Volume.read(bytes); if (end !== bytes.length) throw new D.FloppynetError('Malformed', 'extra'); return volume; };
  read(vol(none, 2, entry('a', 1), entry('b', 1)));
  for (const [what, bytes] of [
    ['out of order', vol(none, 2, entry('b', 1), entry('a', 1))],
    ['duplicate', vol(none, 2, entry('a', 1), entry('a', 1))],
    ['a folder', vol(none, 1, entry('a/b', 1))],
    ['not a name', vol(none, 1, entry('..', 1))],
    ['too many', vol(none, 225)],
    ['count lies', vol(none, 2, entry('a', 1))],
    ['trailing byte', D.concat(vol(none, 1, entry('a', 1)), Uint8Array.of(0))],
    ['data cut short', vol(none, 1, entry('a', 5, new Uint8Array(2)))],
    ['README is not RTF', vol(utf8('not rtf'), 0)],
    ['README cut short', Uint8Array.of(9, 0, 0, 0, 0x7b, 0x5c, 0x72)],
    ['README longer than a disk', Uint8Array.of(0x01, 0x80, 0x16, 0x00)],
    ['no count', new Uint8Array(5)],
    ['over the cap', vol(rtfBytes('{\\rtf1 x}'), 1, D.concat(Uint8Array.of(1, 0x61), new Uint8Array(8), u32(1_474_560 - 8)))],
  ]) {
    try { read(bytes); } catch (e) { if (e instanceof D.FloppynetError && e.code === 'Malformed') continue; throw new Error(`${what}: ${e.message}`); }
    throw new Error(`${what}: was accepted`);
  }
});

await check('RTF is read as plain text by the shared vectors', () => {
  assert(vectors.plainText.length === 46, '46 vectors');
  for (const v of vectors.plainText) {
    const got = D.rtfToText(rtfBytes(v.rtf));
    assert(got === v.text, `${v.name}: ${JSON.stringify(got)} to be ${JSON.stringify(v.text)}`);
  }
});

await check('plain text is written as RTF by the shared vectors, and reads back', () => {
  for (const v of vectors.fromText) {
    const rtf = D.textToRtf(v.text);
    assert(String.fromCharCode(...rtf) === v.rtf, `${v.name}: same bytes as C# writes`);
    assert(D.rtfToText(rtf) === v.text.replace(/\r\n/g, '\n').replace(/\r/g, '\n'), `${v.name}: reads back`);
  }
  assert(D.textToRtf('').length === 0, 'no text, no README');
});

await check('styles, colours, alignment and links survive writing and reading', () => {
  const plain = { b: false, i: false, u: false, s: false, size: 24, colour: null, link: null };
  const doc = { paragraphs: [
    { align: 'center', runs: [{ ...plain, text: 'Title', b: true, size: 36 }] },
    { align: 'left', runs: [{ ...plain, text: 'plain ' }, { ...plain, text: 'red italic', i: true, colour: '#c0392b' }, { ...plain, text: ' and ' },
      { ...plain, text: 'under struck', u: true, s: true, colour: '#1f4fd1' }] },
    { align: 'left', runs: [] },
    { align: 'right', runs: [{ ...plain, text: 'see ' }, { ...plain, text: 'the site', u: true, link: 'https://floppynet.org/a?b=1&c=2' },
      { ...plain, text: ' \\ {x} \t caf' + String.fromCharCode(0xe9) + ' ' + String.fromCodePoint(0x1f4be) + '\nsecond line' }] },
  ] };
  const rtf = D.docToRtf(doc);
  assert(D.isRtf(rtf) && rtf.every((b) => b < 0x7f && (b >= 0x20 || b === 0x0a)), 'RTF, and only printable ASCII');
  const back = D.parseRtf(rtf);
  const shape = (d) => JSON.stringify(d.paragraphs.map((p) => [p.align, p.runs.map((r) => [r.text, r.b, r.i, r.u, r.s, r.size, r.colour, r.link])]));
  assert(shape(back) === shape(doc), `same document back: ${shape(back)}`);
  assert(D.rtfToText(rtf) === D.docToText(doc), 'and the same plain text');
  assert(D.docToRtf({ paragraphs: [{ align: 'left', runs: [] }] }).length === 0, 'nothing to say is no README');
});

await check('what a rich text box writes is read, and what must not be shown is not', () => {
  const sample = '{\\rtf1\\ansi\\ansicpg1252\\deff0\\nouicompat\\deflang1033{\\fonttbl{\\f0\\fnil\\fcharset0 Segoe UI;}{\\f1\\fnil Consolas;}}\r\n'
    + '{\\colortbl ;\\red192\\green57\\blue43;\\red0\\green0\\blue255;}\r\n{\\*\\generator Riched20 10.0.22621}\\viewkind4\\uc1 \r\n'
    + '\\pard\\sa200\\sl276\\slmult1\\qc\\b\\f0\\fs36\\lang9 Hello\\b0\\fs22\\par\r\n'
    + '\\pard\\cf1\\i warning\\cf0\\i0  then {\\field{\\*\\fldinst{HYPERLINK "https://floppynet.org"}}{\\fldrslt{\\ul\\cf2 a link}}} and '
    + '{\\field{\\*\\fldinst{HYPERLINK "javascript:alert(1)"}}{\\fldrslt{bad link}}}\\par\r\n'
    + '{\\pict\\wmetafile8\\picw100 010009000003}{\\object\\objemb{\\*\\objdata 0105}}after\\par\r\n}\r\n';
  const doc = D.parseRtf(rtfBytes(sample));
  assert(D.docToText(doc) === 'Hello\nwarning then a link and bad link\nafter', `text: ${JSON.stringify(D.docToText(doc))}`);
  const [title, second] = doc.paragraphs;
  assert(title.align === 'center' && title.runs[0].b && title.runs[0].size === 36, 'centred bold 18pt title');
  assert(second.align === 'left' && second.runs[0].i && second.runs[0].colour === '#c0392b', 'red italic');
  const link = second.runs.find((r) => r.text === 'a link');
  assert(link.link === 'https://floppynet.org' && link.u && link.colour === '#0000ff', 'a live link with its own colour');
  assert(second.runs.find((r) => r.text.includes('bad link')).link === null, 'a javascript: address is shown as plain text');
  assert(!D.isSafeLink('file:///etc/passwd') && !D.isSafeLink('data:text/html,x') && D.isSafeLink('mailto:a@b.c'), 'only http, https and mailto are live');
});

await check('reading RTF never throws, whatever the bytes', () => {
  let seed = 1989;
  const next = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
  const pieces = ['{', '}', '\\', '\\u', '\\uc', "\\'", '\\*', '\\bin', '\\par', '-', '9', '99999999999', ' ', 'a', '\\fonttbl', '\\colortbl', ';', '\\red', '\\field', '\\fldinst', '\\fldrslt', 'HYPERLINK "', '\n', String.fromCharCode(0xe9)];
  for (let round = 0; round < 3000; round++) {
    let s = '{\\rtf1';
    for (let k = next(40); k > 0; k--) s += pieces[next(pieces.length)];
    D.parseRtf(rtfBytes(s));
  }
  for (let round = 0; round < 200; round++) D.parseRtf(Uint8Array.from({ length: 4096 }, () => next(256)));
});

section('Stamps');

await check('WebAssembly and plain JavaScript Argon2id agree', async () => {
  const body = new Uint8Array(Size.hopSigned).map((_, i) => (i * 7) & 0xff);
  D.forceJavaScriptStamps(false);
  const viaWasm = await D.stampHash(body, { memoryKiB: 256, iterations: 1, difficultyBits: 0 });
  assert(D.stampEngine() === 'webassembly', 'WebAssembly engine in use');
  D.forceJavaScriptStamps(true);
  const viaJs = await D.stampHash(body, { memoryKiB: 256, iterations: 1, difficultyBits: 0 });
  assert(D.stampEngine() === 'javascript', 'JavaScript engine in use');
  D.forceJavaScriptStamps(false);
  same(viaWasm, viaJs, 'the two engines');
});

await check('the miner carries past one byte of nonce instead of circling 256 values', async () => {
  // 14 bits needs about 16,000 tries: far more than one byte of nonce can supply.
  const hard = { memoryKiB: 8, iterations: 1, difficultyBits: 14 };
  const body = new Uint8Array(Size.hopSigned).fill(7);
  const tries = await D.mineStamp(body, hard);
  assert(await D.checkStamp(body, hard), 'mined stamp valid');
  assert(tries > 256, `needed more than 256 tries (took ${tries})`);
});

await check('a mined stamp checks out and is bound to the hop', async () => {
  const hard = { memoryKiB: 64, iterations: 1, difficultyBits: 9 };
  const body = new Uint8Array(Size.hopSigned).map(() => Math.floor(Math.random() * 256));
  let reported = 0;
  const tries = await D.mineStamp(body, hard, (n) => { reported = n; });
  assert(await D.checkStamp(body, hard), 'mined stamp valid');
  assert(tries === reported && tries >= 1, 'tries reported');
  let stillValid = 0;
  for (let i = 1; i <= 40; i++) { const other = body.slice(); other[3] ^= i; if (await D.checkStamp(other, hard)) stillValid++; }
  assert(stillValid <= 2, 'changing the hop invalidates the stamp');
});

// ================================================================================
section("A disk's life");

await check('alice to bob to carol and back', async () => {
  const { file } = await firstTrip();
  const atBob = await D.Disk.receive(file, bob, opts);
  same(atBob.holder, bob.publicKey, 'holder');
  same(atBob.volume.find('hello.txt').data, utf8('hello'));
  assert(atBob.volume.readmeText === 'Bob,\nthe file is attached.', 'the README arrives');
  atBob.volume.put('goodbye.txt', utf8('goodbye'));
  const toCarol = (await atBob.send(bob, carol.publicKey, { stamp: cheap, sealed: false })).file;
  const atCarol = await D.Disk.receive(toCarol, carol, opts);
  assert(atCarol.labelSetByCustodyIndex === 0, "label still the maker's");
  atCarol.setLabel(carol, solid(30, 30, 200));
  atCarol.volume.clear();
  const home = await D.Disk.receive((await atCarol.send(carol, alice.publicKey, { stamp: cheap })).file, alice, opts);
  await home.verify(opts);
  const custody = home.custody();
  assert(custody.length === 4 && D.equal(custody[3].holder, alice.publicKey), 'four holders, alice last');
  assert(custody[1].senderChangedContents === true && custody[2].senderChangedLabel === false, 'bob added a file and left the label');
  assert(custody[3].senderChangedContents === true && custody[3].senderChangedLabel === true, 'carol erased and relabelled');
  assert(home.labelSetByCustodyIndex === 2 && home.volume.isEmpty, "label is carol's, disk is empty");
});

await check('saving and loading at rest changes nothing', async () => {
  const { file } = await firstTrip();
  const atBob = await D.Disk.receive(file, bob, opts);
  const saved = D.saveAtRest(atBob);
  const loaded = await D.loadAtRest(saved, opts);
  same(loaded.serializeState(), atBob.serializeState(), 'state');
  same(D.saveAtRest(loaded), saved, 'file');
  await throws('WrongState', () => D.loadAtRest(file, opts));
  await throws('WrongState', () => D.Disk.receive(saved, bob, opts));
});

await check('only the holder can send or relabel; only the recipient can open', async () => {
  const { file } = await firstTrip();
  const atBob = await D.Disk.receive(file, bob, opts);
  const asAlice = await D.loadAtRest(D.saveAtRest(atBob), opts);
  await throws('NotHolder', () => asAlice.send(alice, carol.publicKey, { stamp: cheap }));
  await throws('NotHolder', () => asAlice.setLabel(alice, solid(0, 0, 0)));
  await throws('NotRecipient', () => D.Disk.receive(file, carol, opts));
  const envelope = D.Envelope.parse(file);
  await throws('CannotOpen', () => envelope.openCarried(carol, 100));
  await throws('CannotOpen', () => envelope.openCarried(alice, 100));
  await throws('CannotOpen', () => D.Disk.readOpenTransit(file, opts));
  const outside = await envelope.checkOutside(cheap);
  assert(outside.signatureValid && outside.stampValid && D.equal(envelope.hop.to, bob.publicKey), 'a carrier can check the outside');
  assert(Buffer.from(file).indexOf('hello.txt') < 0, 'no file name visible in a sealed disk');
});

// ================================================================================
section('Stamps on the wire');

const tagged = (tag, bytes) => D.concat(utf8(tag + '\0'), bytes);
const T1 = 1_796_000_060;
const timeBytes = (t) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigInt64(0, BigInt(t), true); return b; };
const kind1 = (p) => { const b = new Uint8Array(17); b[0] = 1; b[1] = 14; new DataView(b.buffer).setUint32(3, p.memoryKiB, true); b[7] = p.iterations; b[8] = p.difficultyBits; return b; };

/** A hop that states a stamp it did not pay for: its nonce does not meet the stated bits. Properly signed. */
async function unpaid(from, to, details, stated) {
  const signed = D.concat(from.publicKey, to, details.commitment, timeBytes(T1), kind1(stated));
  const dv = new DataView(signed.buffer);
  let nonce = 0n;
  do dv.setBigUint64(signed.length - 8, nonce++, true);
  while (await D.checkStamp(signed, stated));
  return new D.Hop(D.concat(signed, from.signEncoded(tagged('floppynet/hop/v3', signed))), details);
}

await check("a stamp below the recipient's minimum is refused before it is opened", async () => {
  const strict = { memoryKiB: 64, iterations: 1, difficultyBits: 12 };
  const { file } = await D.Disk.mint(alice).send(alice, bob.publicKey, { stamp: { ...cheap, difficultyBits: 0 } });
  assert(await D.Envelope.parse(file).hop.verifyStamp(), 'valid at the 0 bits it states');
  await throws('BadStamp', () => D.Disk.receive(file, bob, { stamp: strict }));
  assert(!(await D.Envelope.parse(file).checkOutside(strict)).stampValid, 'a carrier sees it too');
  await D.Disk.receive(file, bob, { stamp: strict, stamps: 'none' });
});

await check('a stamp that claims more work than it did is refused', async () => {
  const disk = D.Disk.mint(alice);
  const details = D.HopDetails.create(disk.tip, disk.volume.hash(), disk.label.hash);
  const file = D.Envelope.build(await unpaid(alice, bob.publicKey, details, { memoryKiB: 64, iterations: 1, difficultyBits: 12 }), disk.serializeState(details), true);
  await throws('BadStamp', () => D.Disk.receive(file, bob, opts));
});

await check('a stamp above the ceiling is refused without being computed', async () => {
  const { file } = await D.Disk.mint(alice).send(alice, bob.publicKey, { stamp: { memoryKiB: 64, iterations: 2, difficultyBits: 2 } });
  await throws('BadStamp', () => D.Disk.receive(file, bob, { ...opts, stampCeiling: { memoryKiB: 64, iterations: 1, difficultyBits: 255 } }));
  await D.Disk.receive(file, bob, opts);
});

await check("the stamp's parameters are signed: lowering one breaks the signature", async () => {
  const { file } = await D.Disk.mint(alice).send(alice, bob.publicKey, { stamp: cheap });
  same(file.subarray(D.Format.headerSize + Size.hopStamp, D.Format.headerSize + Size.hopStamp + 9), kind1(cheap).subarray(0, 9), 'kind 1, length 14, memory, passes, bits');
  file[D.Format.headerSize + Size.hopStamp + 8] ^= 1; // bits
  await throws('BadSignature', () => D.Disk.receive(file, bob, opts));
});

await check("a stamp of a kind this reader doesn't know is unsupported, not malformed", async () => {
  const disk = D.Disk.mint(alice);
  const details = D.HopDetails.create(disk.tip, disk.volume.hash(), disk.label.hash);
  const signed = D.concat(alice.publicKey, bob.publicKey, details.commitment, timeBytes(T1), Uint8Array.of(7, 4, 0, 1, 2, 3, 4));
  const hop = new D.Hop(D.concat(signed, alice.signEncoded(tagged('floppynet/hop/v3', signed))));
  assert(hop.stamp.kind === 7 && hop.stamp.params === null && hop.nonce === null, 'kind 7, read as it is');
  const file = D.Envelope.build(hop, disk.serializeState(details), true);
  await throws('Unsupported', () => D.Disk.receive(file, bob, opts));
  await throws('Malformed', () => new D.Hop(D.concat(signed.subarray(0, -7), Uint8Array.of(0, 4, 0, 1, 2, 3, 4), alice.signEncoded(Uint8Array.of(0)))));
  const short = D.concat(signed.subarray(0, -7), Uint8Array.of(1, 4, 0, 1, 2, 3, 4));
  await throws('Malformed', () => new D.Hop(D.concat(short, alice.signEncoded(short))));
});

await check('history stamps are checked when asked, skipped when not', async () => {
  const strict = { memoryKiB: 64, iterations: 1, difficultyBits: 12 };
  const disk = D.Disk.mint(alice);
  const details = D.HopDetails.create(disk.tip, disk.volume.hash(), disk.label.hash);
  const atBob = await D.Disk.receive(D.Envelope.build(await unpaid(alice, bob.publicKey, details, strict), disk.serializeState(details), true), bob, { stamps: 'none' });
  // bob pays properly for the second hop; the first hop in the history is still unpaid
  const toCarol = (await atBob.send(bob, carol.publicKey, { stamp: strict })).file;
  await D.Disk.receive(toCarol, carol, { stamp: strict, stamps: 'latest' });
  await throws('BadStamp', () => D.Disk.receive(toCarol, carol, { stamp: strict, stamps: 'all' }));
  // a stamp further back that is above the ceiling is skipped rather than computed
  const light = { memoryKiB: 8, iterations: 1, difficultyBits: 2 };
  const toCarolLight = (await atBob.send(bob, carol.publicKey, { stamp: light })).file;
  await throws('BadStamp', () => D.Disk.receive(toCarolLight, carol, { stamp: light, stamps: 'all' }));
  await D.Disk.receive(toCarolLight, carol, { stamp: light, stampCeiling: { memoryKiB: 63, iterations: 1, difficultyBits: 255 }, stamps: 'all' });
});

// ================================================================================
section('Tampering');

await check('every sampled single-byte change to a sealed file is rejected', async () => {
  const { file } = await firstTrip();
  let tested = 0;
  for (let i = 0; i < file.length; i += i < 300 ? 1 : 11) {
    const copy = file.slice(); copy[i] ^= 1;
    await throws(null, () => D.Disk.receive(copy, bob, opts));
    tested++;
  }
  assert(tested > 300, 'covered header, hop and payload');
});

await check('a change to an open file is rejected, or changes nothing', async () => {
  const { file } = await firstTrip(false);
  const original = (await D.Disk.receive(file, bob, opts)).serializeState();
  let rejected = 0, harmless = 0;
  for (let i = 0; i < file.length; i += 2) {
    const copy = file.slice(); copy[i] ^= 0x10;
    try {
      same((await D.Disk.receive(copy, bob, opts)).serializeState(), original, `byte ${i} accepted with different contents`);
      harmless++;
    } catch (e) {
      if (!(e instanceof D.FloppynetError)) throw e;
      rejected++;
    }
  }
  assert(rejected > 0, 'changes are caught');
  console.log(`        (${rejected} rejected, ${harmless} decoded to the identical disk)`);
});

await check('truncated and garbage files are rejected cleanly', async () => {
  const { file } = await firstTrip(false);
  for (let n = 0; n < file.length; n += n < 300 ? 1 : 17) await throws(null, () => D.Disk.receive(file.slice(0, n), bob, opts));
  await throws(null, () => D.Disk.receive(D.concat(file, Uint8Array.of(0)), bob, opts));
  let seed = 99;
  const rand = () => (seed = (seed * 1103515245 + 12345) & 0x7fffffff) / 0x7fffffff;
  for (let i = 0; i < 200; i++) {
    const junk = new Uint8Array(Math.floor(rand() * 600)).map(() => Math.floor(rand() * 256));
    if (i % 2 === 0 && junk.length >= 16) {
      junk.set(D.Format.magic); junk[8] = D.Format.version; junk[9] = i % 4; junk[10] = junk[11] = 0;
      new DataView(junk.buffer).setUint32(12, Math.max(0, junk.length - 16 - ((i % 4) & 1 ? Size.hop : 0)), true);
    }
    await throws(null, () => D.Disk.receive(junk, bob, opts));
    await throws(null, () => D.loadAtRest(junk, opts));
  }
});

// ================================================================================
section('Hop details');

await check('a hop commits to its details, and is signed and stamped over everything before its signature', async () => {
  const { disk, file } = await firstTrip(false);
  const { hop } = await D.Disk.readOpenTransit(file, opts);
  const details = hop.details;
  const bytes = hop.bytes;
  assert(bytes.length === Size.hop && details.bytes.length === 128, 'sizes');
  same(bytes, file.subarray(D.Format.headerSize, D.Format.headerSize + Size.hop), 'the hop is the 193 bytes after the header');
  same(bytes.subarray(Size.hopFrom, Size.hopFrom + Size.key), D.concat(Uint8Array.of(1, 32, 0), D.keyBytes(alice.publicKey)), 'from at 0: suite 1, length 32, the key');
  same(bytes.subarray(Size.hopTo, Size.hopTo + Size.key), bob.publicKey, 'to at 35');
  same(bytes.subarray(Size.hopCommitment, Size.hopCommitment + 32), D.sha256(tagged('floppynet/details/v3', details.bytes)), 'commitment at 70');
  assert(new DataView(bytes.buffer, bytes.byteOffset).getBigInt64(Size.hopTime, true) === BigInt(T1) && hop.time === T1, 'time at 102');
  same(bytes.subarray(Size.hopStamp, Size.hopStamp + 9), kind1(cheap).subarray(0, 9), 'stamp at 110: kind 1, length 14, memory, passes, bits');
  assert(hop.stamp.kind === 1 && hop.stamp.params.memoryKiB === cheap.memoryKiB && hop.stamp.params.iterations === cheap.iterations
    && hop.stamp.params.difficultyBits === cheap.difficultyBits, 'the stamp read back');
  same(hop.nonce, bytes.subarray(Size.hopNonce, Size.hopSigned), 'the nonce ends the signed bytes');
  same(hop.hash, D.sha256(bytes), 'hash of the whole hop');
  same(bytes.subarray(Size.hopSigned, Size.hopSigned + 2), Uint8Array.of(64, 0), 'signature length');
  assert(ed25519.verify(bytes.subarray(Size.hopSigned + 2), tagged('floppynet/hop/v3', bytes.subarray(0, Size.hopSigned)), D.keyBytes(alice.publicKey)), 'signature over the tag and bytes 0..127');
  same(await D.stampHash(bytes.slice(0, Size.hopSigned), cheap),
    argon2id(bytes.slice(0, Size.hopSigned), utf8('floppynet-stamp3'), { t: cheap.iterations, m: cheap.memoryKiB, p: 1, dkLen: 32 }), 'stamp over bytes 0..127 with the stamp3 salt');

  same(details.prev, disk.tip, 'prev is the tip');
  same(details.volumeHash, disk.volume.hash(), 'volume hash');
  same(details.labelHash, disk.label.hash, 'label hash');
  same(details.salt, details.bytes.subarray(0, 32), 'salt first');

  // in transit the state carries the envelope's details after the hops; at rest every hop is stored with its details
  const transit = disk.serializeState(details);
  same(transit.subarray(Size.genesis + 4, Size.genesis + 4 + 128), details.bytes, 'transit details after the hops');
  const atBob = await D.Disk.receive(file, bob, opts);
  const rest = atBob.serializeState();
  const first = Size.genesis + 4;
  same(rest.subarray(first, first + Size.hop), bytes, 'stored hop');
  same(rest.subarray(first + Size.hop, first + Size.storedHop), details.bytes, 'stored details');
  assert(rest.length === first + Size.storedHop + Size.label + atBob.volume.serialize().length, 'no trailing details at rest');
});

await check('two sends of the same disk have different commitments, from different salts', async () => {
  const { disk } = await firstTrip();
  const send = async () => (await D.Disk.readOpenTransit((await disk.send(alice, bob.publicKey, { stamp: cheap, sealed: false, now: T1 })).file, opts)).hop;
  const a = await send(), b = await send();
  assert(!D.equal(a.details.salt, b.details.salt), 'fresh salt');
  same(a.details.prev, b.details.prev, 'same prev');
  same(a.details.volumeHash, b.details.volumeHash, 'same contents');
  same(a.details.labelHash, b.details.labelHash, 'same label');
  assert(!D.equal(a.commitment, b.commitment), 'different commitments');
  assert(D.isForkPair(a, b), 'and the two are a fork');
  const salts = new Set();
  for (let i = 0; i < 16; i++) salts.add(D.toHex(D.HopDetails.create(disk.tip, disk.volume.hash(), disk.label.hash).salt));
  assert(salts.size === 16, 'no salt repeats');
});

await check('a sealed envelope shows nothing about what it holds', async () => {
  const { disk, file } = await firstTrip();
  const atBob = await D.Disk.receive(file, bob, opts);
  const has = (value) => Buffer.from(file).indexOf(Buffer.from(value)) >= 0;
  for (const [name, value] of [['disk ID', disk.id], ['volume hash', disk.volume.hash()], ['label hash', disk.label.hash], ['salt', atBob.chain[0].details.salt]])
    assert(!has(value), `the ${name} is not in the file`);
});

await check('a commitment that does not match its details is refused', async () => {
  const { disk, file: open } = await firstTrip(false);
  const { hop } = await D.Disk.readOpenTransit(open, opts);
  for (const at of [0, 31, 32, 64, 96, 127]) { // salt, prev, volume hash, label hash
    const wrong = hop.details.bytes.slice();
    wrong[at] ^= 0x01;
    const state = disk.serializeState(new D.HopDetails(wrong));
    await throws('Tampered', () => D.Disk.receive(D.Envelope.build(hop, state, false), bob, opts));
    await throws('Tampered', () => D.Disk.receive(D.Envelope.build(hop, state, true), bob, opts));
    await throws('Tampered', () => D.Disk.readOpenTransit(D.Envelope.build(hop, state, false), opts));
  }
  const rebuilt = await D.Disk.receive(D.Envelope.build(hop, disk.serializeState(hop.details), false), bob, opts);
  same(rebuilt.holder, bob.publicKey, 'rebuilt as sent');

  // in a chain at rest: a stored hop's details changed, even to claim different contents
  const atBob = await D.Disk.receive(open, bob, opts);
  const atCarol = await D.Disk.receive((await atBob.send(bob, carol.publicKey, { stamp: cheap })).file, carol, opts);
  const rest = atCarol.serializeState();
  const secondDetails = Size.genesis + 4 + Size.storedHop + Size.hop;
  for (const at of [0, 64, 96]) {
    const copy = rest.slice();
    copy[secondDetails + at] ^= 0x01;
    const e = await throws('Tampered', () => D.Disk.parseState(copy, 100).verify(opts));
    assert(e.message.includes('hop 2'), 'names the hop');
  }

  // a fork proof needs each hop with its own details
  const other = (await D.Disk.readOpenTransit((await disk.send(alice, carol.publicKey, { stamp: cheap, sealed: false })).file, opts)).hop;
  assert(D.isForkPair(hop, other), 'a proof with the right details');
  assert(!D.isForkPair(hop, other.withDetails(hop.details)), "not with another hop's details");
  assert(!D.isForkPair(D.Envelope.parse(open).hop, other), 'not without details');
});

await check('details whose prev does not chain are refused, though signed and stamped', async () => {
  const { disk } = await firstTrip();
  for (const prev of [new Uint8Array(32), D.Disk.mint(alice).id]) {
    const details = D.HopDetails.create(prev, disk.volume.hash(), disk.label.hash);
    const hop = await D.Hop.create(alice, bob.publicKey, details, T1, cheap);
    assert(hop.verifySignature() && (await hop.verifyStamp()) && hop.matchesDetails, 'a well-made hop');
    await throws('BrokenChain', () => D.Disk.receive(D.Envelope.build(hop, disk.serializeState(details), true), bob, opts));
  }

  // in a chain at rest: bob signs hop 2 as if hop 1 had never happened
  const { file: toBob } = await firstTrip();
  const atBob = await D.Disk.receive(toBob, bob, opts);
  const atCarol = await D.Disk.receive((await atBob.send(bob, carol.publicKey, { stamp: cheap })).file, carol, opts);
  const skipping = D.HopDetails.create(atBob.id, atBob.volume.hash(), atBob.label.hash);
  const skippingHop = await D.Hop.create(bob, carol.publicKey, skipping, T1, cheap);
  const state = atCarol.serializeState();
  const second = Size.genesis + 4 + Size.storedHop;
  state.set(skippingHop.bytes, second);
  state.set(skipping.bytes, second + Size.hop);
  const e = await throws('BrokenChain', () => D.Disk.parseState(state, 100).verify(opts));
  assert(e.message.includes('Hop 2'), 'names the hop');
});

await check('version 1 and 2 files are refused as an unsupported version', async () => {
  // Earlier versions have fixed-size hops on the envelope (240 bytes in version 1, 176 in version 2). The version byte
  // is read before anything that depends on it.
  const old = (version, flags, hopBytes, payload) => {
    const file = new Uint8Array(D.Format.headerSize + hopBytes + payload);
    file.set(D.Format.magic);
    file[8] = version;
    file[9] = flags;
    new DataView(file.buffer).setUint32(12, payload, true);
    for (let i = D.Format.headerSize; i < file.length; i++) file[i] = (i * 31 + 7) & 0xff;
    return file;
  };
  for (const file of [old(1, 0, 0, 500), old(1, 1, 240, 500), old(1, 3, 240, 500), old(2, 0, 0, 500), old(2, 1, 176, 500), old(2, 3, 176, 500)]) {
    await throws('UnsupportedVersion', () => D.Envelope.parse(file));
    await throws('UnsupportedVersion', () => D.Disk.receive(file, bob, opts));
    await throws('UnsupportedVersion', () => D.loadAtRest(file, opts));
  }
  const { file: current } = await firstTrip();
  for (const version of [0, 1, 2, 4]) {
    current[8] = version;
    await throws('UnsupportedVersion', () => D.Disk.receive(current, bob, opts));
    await throws('UnsupportedVersion', () => D.Envelope.parse(current));
  }
});

await check('a key or signature longer than this reader accepts is malformed before it is read', async () => {
  const { file } = await firstTrip(false);
  const copy = file.slice();
  copy[D.Format.headerSize + 1] = 0x01; copy[D.Format.headerSize + 2] = 0x40; // from: suite 1 with a length of 16,385
  await throws('Malformed', () => D.Envelope.parse(copy));
  const stranger = file.slice();
  stranger[D.Format.headerSize] = 200; // from: suite 200, 32 bytes, taken as it is; the signature is then read by its own length
  const envelope = D.Envelope.parse(stranger);
  assert(D.keySuite(envelope.hop.from) === 200, 'a key of an unknown suite parses');
  await throws('Unsupported', () => envelope.hop.verifySignature());
  for (const suite of [0, 255]) {
    stranger[D.Format.headerSize] = suite;
    await throws('Malformed', () => D.Envelope.parse(stranger));
  }
  const wrongLength = file.slice();
  wrongLength[D.Format.headerSize + Size.hopSigned] = 63; // a suite 1 signature of 63 bytes
  await throws('Malformed', () => D.Envelope.parse(wrongLength));
});

// ================================================================================
section('Labels, chains and forks');

await check('labels: wrong size, a stranger, a wrong moment, and an old one put back', async () => {
  const fresh = D.Disk.mint(alice);
  await throws('BadLabel', () => fresh.setLabel(alice, new Uint8Array(100)));
  const { file } = await firstTrip();
  const atBob = await D.Disk.receive(file, bob, opts);
  const alicesLabel = atBob.label.record.slice();
  const labelAt = Size.genesis + 4 + Size.storedHop;

  // signed by someone who never held the disk
  const labelMessage = (pixels, setter, setAt) => D.concat(utf8('floppynet/label/v3\0'), atBob.id, setter, setAt, D.sha256(pixels));
  const forge = (key, setAt) => {
    const pixels = solid(0, 0, 0);
    const state = atBob.serializeState();
    state.set(D.concat(pixels, key.publicKey, setAt, key.signEncoded(labelMessage(pixels, key.publicKey, setAt))), labelAt);
    return D.Disk.parseState(state);
  };
  await throws('NotHolder', () => atBob.setLabel(mallory, solid(0, 0, 0)));
  await throws('BadLabel', () => forge(mallory, atBob.tip).verify(opts));
  await throws('BadLabel', () => forge(alice, atBob.tip).verify(opts));            // a real past holder, the wrong moment
  await throws('BadLabel', () => forge(bob, new Uint8Array(32)).verify(opts));     // a moment outside this history
  await forge(bob, atBob.tip).verify(opts);                                        // the holder, now: fine

  atBob.setLabel(bob, solid(0, 200, 0));
  const atCarol = await D.Disk.receive((await atBob.send(bob, carol.publicKey, { stamp: cheap })).file, carol, opts);
  const state = atCarol.serializeState();
  state.set(alicesLabel, Size.genesis + 4 + 2 * Size.storedHop);
  const e = await throws('BadLabel', () => D.Disk.parseState(state).verify(opts));
  assert(e.message.includes('hop 2'), 'names the hop that carried a different label');

  const other = D.Disk.mint(alice, solid(9, 9, 9));
  const transplanted = D.Disk.mint(alice).serializeState();
  transplanted.set(other.label.record, Size.genesis + 4);
  await throws(null, () => D.Disk.parseState(transplanted).verify(opts));
});

await check('the incoming hop counts against the hop ceiling', async () => {
  const { file } = await firstTrip();
  const atBob = await D.Disk.receive(file, bob, opts);
  const toCarol = (await atBob.send(bob, carol.publicKey, { stamp: cheap })).file;
  // One earlier hop is carried inside and the envelope adds a second.
  await throws('Malformed', () => D.Disk.receive(toCarol, carol, { ...opts, maxHops: 1 }));
  const atCarol = await D.Disk.receive(toCarol, carol, { ...opts, maxHops: 2 });
  await D.Disk.parseState(atCarol.serializeState(), 2).verify({ ...opts, maxHops: 2 });
});

await check('hops that do not link break the chain', async () => {
  const { file } = await firstTrip();
  const atBob = await D.Disk.receive(file, bob, opts);
  const atCarol = await D.Disk.receive((await atBob.send(bob, carol.publicKey, { stamp: cheap })).file, carol, opts);
  const state = atCarol.serializeState();
  const hops = Size.genesis + 4, stored = Size.storedHop;
  // swap the two hops, each with its details
  const swapped = state.slice();
  swapped.set(state.subarray(hops, hops + stored), hops + stored);
  swapped.set(state.subarray(hops + stored, hops + 2 * stored), hops);
  await throws('BrokenChain', () => D.Disk.parseState(swapped).verify(opts));
  const regenesis = state.slice();
  regenesis.set(D.Disk.mint(alice).genesis, 0);
  await throws('BrokenChain', () => D.Disk.parseState(regenesis).verify(opts));
  await throws('Malformed', () => D.Disk.parseState(state, 1));
});

await check('a double hand-off is provable and names the key; an older copy is not a fork', async () => {
  const disk = D.Disk.mint(alice);
  const atBob = await D.Disk.receive((await disk.send(alice, bob.publicKey, { stamp: cheap })).file, bob, opts);
  const atCarol = await D.Disk.receive((await disk.send(alice, carol.publicKey, { stamp: cheap })).file, carol, opts);
  const fork = D.findFork(atBob.chain, atCarol.chain);
  assert(fork && D.equal(fork.by, alice.publicKey) && fork.hopNumber === 1, 'fork by alice at hop 1');
  assert(D.isForkPair(fork.first, fork.second), 'the two hops alone are the proof');
  const further = await D.Disk.receive((await atCarol.send(carol, mallory.publicKey, { stamp: cheap })).file, mallory, opts);
  assert(D.findFork(atCarol.chain, further.chain) === null, 'an older copy is not a fork');
  assert(D.findFork(atBob.chain, further.chain) !== null, 'the fork is found from a descendant');
});

// ================================================================================
section('Wrappers');

await check('armored text and a zip both unwrap to the same disk file', async () => {
  const { file } = await firstTrip();
  const armored = D.armor(file);
  assert(armored.startsWith('-----BEGIN FLOPPY-----\n') && armored.trimEnd().endsWith('-----END FLOPPY-----'), 'marker lines');
  assert(armored.split('\n').every((line) => line.length <= 64), 'lines of at most 64 characters');
  same(D.unarmor(armored), file);
  same(D.unarmor(`Here you go:\r\n\r\n> ${armored.replace(/\n/g, '\r\n> ')}\r\nthanks`), file, 'survives quoting and CRLF');
  same(D.unwrap(utf8(armored)), file, 'unwrap(text)');
  same(D.unwrap(D.zipDisk('taxes.to-bob', file)), file, 'unwrap(zip)');
  same(D.unwrap(file), file, 'unwrap(raw)');
  const vectors = new URL('../../spec/vectors/', import.meta.url);
  same(D.unwrap(new Uint8Array(fs.readFileSync(new URL('sealed-to-bob-finder.zip', vectors)))),
    new Uint8Array(fs.readFileSync(new URL('sealed-to-bob.floppy', vectors))), 'a zip made by macOS Finder');
  await throws('Malformed', () => D.unwrap(utf8('just some text')));
  await throws('Malformed', () => D.unwrap(D.zipFile('notes.txt', utf8('not a disk'))));
});

await check('the shell colour comes from the disk ID alone', () => {
  const disk = D.Disk.mint(alice);
  const [name, hex] = D.shellColour(disk.id);
  assert(typeof name === 'string' && /^#[0-9a-f]{6}$/.test(hex), 'a named colour');
  assert(D.shellColour(disk.id)[0] === name, 'stable');
});

// ================================================================================
section('Test vectors');

{
  const folder = path.join(root, 'spec/vectors');
  const json = JSON.parse(fs.readFileSync(path.join(folder, 'vectors.json'), 'utf8'));
  const read = (name) => new Uint8Array(fs.readFileSync(path.join(folder, name)));
  const keys = {};

  await check('the vector keys derive every listed value', () => {
    for (const [name, k] of Object.entries(json.keys)) {
      const key = D.KeyPair.fromSecretString(k.secretText);
      assert(k.suite === 1 && key.suite === 1, `${name} is suite 1`);
      assert(D.toHex(D.keyBytes(key.publicKey)) === k.public && key.toString() === k.publicText, `${name}'s public key`);
      assert(D.toHex(key.publicKey) === k.encoded, `${name}'s key encoding`);
      same(D.parsePublicKey(k.publicText), key.publicKey, `${name}'s public key text`);
      same(new D.KeyPair(fromHex(k.seed)).publicKey, key.publicKey, `${name}'s seed`);
      assert(D.toHex(key.sealingSecret()) === k.x25519Secret, `${name}'s X25519 secret`);
      assert(D.toHex(ed25519.utils.toMontgomery(D.keyBytes(key.publicKey))) === k.x25519Public, `${name}'s X25519 public key`);
      assert(D.toHex(x25519.getPublicKey(key.sealingSecret())) === k.x25519Public, `${name}'s X25519 public key, both ways`);
      keys[name] = key;
    }
  });

  for (const entry of json.disks) {
    await check(`vector ${entry.file}`, async () => {
      const bytes = read(entry.file);
      if (entry.wraps) { same(D.unwrap(bytes), read(entry.wraps), `${entry.file} unwraps`); return; }
      const f = entry.file;
      const envelope = D.Envelope.parse(bytes);
      let disk;
      if (envelope.inTransit) {
        const hop = envelope.hop;
        const recipient = keys[entry.receiveAs ?? 'bob'];
        const h = entry.hop;
        assert(D.toHex(bytes.subarray(0, 16)) === entry.header, `${f} header`);
        const hopLength = h.bytes.length / 2;
        assert(D.toHex(hop.bytes) === h.bytes && D.toHex(bytes.subarray(16, 16 + hopLength)) === h.bytes, `${f} hop bytes`);
        assert(D.toHex(hop.from) === h.from && D.toHex(hop.to) === h.to, `${f} from and to`);
        assert(D.toHex(hop.commitment) === h.commitment, `${f} commitment`);
        assert(hop.time === h.time, `${f} time`);
        const st = hop.stamp;
        assert(D.toHex(st.encoded) === h.stamp.bytes && st.kind === h.stamp.kind && st.params.memoryKiB === h.stamp.memoryKiB
          && st.params.iterations === h.stamp.passes && st.params.difficultyBits === h.stamp.bits && D.toHex(hop.nonce) === h.stamp.nonce, `${f} stamp`);
        assert(D.toHex(hop.hash) === h.hash, `${f} hop hash`);
        assert(D.toHex(tagged('floppynet/hop/v3', hop.signedBytes)) === h.signedMessage, `${f} signed message`);
        assert(hop.verifySignature(), `${f} signature`);
        assert(D.toHex(await D.stampHash(hop.signedBytes, st.params)) === h.stampHash, `${f} stamp hash`);
        assert(await hop.verifyStamp(), `${f} stamp valid`);
        assert(hop.details === null, 'the outside alone has no details');

        // The details are inside the payload: open it as the recipient and compare them field by field.
        const { disk: carried, details } = envelope.openCarried(recipient, 100_000);
        const d = entry.details;
        assert(D.toHex(details.bytes) === d.bytes && D.toHex(details.salt) === d.salt && D.toHex(details.prev) === d.prev
          && D.toHex(details.volumeHash) === d.volumeHash && D.toHex(details.labelHash) === d.labelHash, `${f} details`);
        assert(D.toHex(D.sha256(tagged('floppynet/details/v3', details.bytes))) === h.commitment, `${f} commitment is the hash of the details`);
        assert(D.toHex(carried.tip) === d.prev, `${f} prev is the carried tip`);
        assert(D.toHex(D.sha256(carried.serializeState(details))) === entry.stateBytesSha256, `${f} state`);

        if (entry.seal) {
          const s = entry.seal;
          assert(D.toHex(bytes.subarray(0, 16 + hopLength)) === s.aad, `${f} associated data`);
          assert(D.toHex(utf8('floppynet/seal/v3')) === s.hkdfInfo, `${f} HKDF info`);
          const ephemeral = bytes.subarray(16 + hopLength, 16 + hopLength + 32);
          const shared = x25519.getSharedSecret(keys[s.openWith].sealingSecret(), ephemeral);
          assert(D.toHex(ephemeral) === s.ephemeralPublic && D.toHex(shared) === s.shared, `${f} ephemeral key and shared secret`);
          assert(D.toHex(D.concat(ephemeral, ed25519.utils.toMontgomery(D.keyBytes(keys[s.openWith].publicKey)))) === s.hkdfSalt, `${f} HKDF salt`);
          assert(D.toHex(hkdf(nobleSha256, shared, fromHex(s.hkdfSalt), utf8('floppynet/seal/v3'), 32)) === s.key, `${f} seal key`);
          assert(new DataView(bytes.buffer, bytes.byteOffset).getUint32(12, true) === s.deflatedStateLength + 48, `${f} payload length`);
        }

        const received = await D.Disk.receive(bytes, recipient);
        assert(D.toHex(received.chain.at(-1).hash) === h.hash, `${f} received`);
        same(received.chain.at(-1).details.bytes, details.bytes, `${f} received with its details`);
        if (envelope.isSealed)
          same(received.serializeState(), (await D.loadAtRest(read('received-by-bob.floppy'))).serializeState(), `${f} received is received-by-bob.floppy`);
        else
          same((await D.Disk.readOpenTransit(bytes)).hop.details.bytes, details.bytes, `${f} read open`);
        disk = carried;
      } else {
        disk = await D.loadAtRest(bytes);
      }
      assert(disk.idHex === entry.diskId, `${f} disk ID`);
      assert(D.shellColour(disk.id)[1] === entry.shellColour, `${f} shell colour`);
      assert(D.toHex(disk.genesis) === entry.genesis.bytes && disk.madeAt === entry.genesis.time && D.toHex(disk.maker) === entry.genesis.maker, `${f} genesis`);
      assert(D.toHex(disk.holder) === entry.holder, `${f} holder`);
      assert(disk.chain.map((hop) => D.toHex(hop.hash)).join() === entry.hops.join(), `${f} hops`);
      assert(D.toHex(disk.label.setter) === entry.label.setter && D.toHex(disk.label.setAt) === entry.label.setAt, `${f} label setter`);
      assert(D.toHex(D.sha256(disk.label.pixels)) === entry.label.pixelsSha256 && D.toHex(disk.label.hash) === entry.label.recordSha256, `${f} label`);
      assert(D.toHex(disk.volume.serialize()) === entry.volume.bytes && D.toHex(disk.volume.hash()) === entry.volume.sha256, `${f} volume`);
      assert(D.toHex(disk.volume.readme) === entry.volume.readme && disk.volume.readmeText === entry.volume.plainText, `${f} README`);
      assert(disk.volume.entries.map((e) => [e.name, e.modified, D.toHex(e.data)].join('|')).join() === entry.volume.attachments.map((a) => [a.name, a.modified, a.data].join('|')).join(), `${f} attachments`);
    });
  }

  await check('every unsupported vector parses, and is then refused as unsupported', async () => {
    assert(json.unsupported.length === 1, 'one unsupported file');
    for (const u of json.unsupported) {
      const bytes = read(u.file);
      const envelope = D.Envelope.parse(bytes);
      const { disk } = envelope.openCarried(null, 100_000);
      assert(disk.chain.length === 2 && D.keySuite(disk.chain[0].to) === 254, `${u.file}: parsed, with a key of suite 254 in its chain`);
      if (u.load) await throws('Unsupported', () => D.loadAtRest(bytes));
      else await throws('Unsupported', () => D.Disk.receive(bytes, keys[u.receiveAs]));
    }
  });

  await check('every invalid vector is refused', async () => {
    // The error kinds are this library's, matching the C# library; the vectors only say that each file is refused.
    const expected = { 'bad-tampered.floppy': 'CannotOpen', 'bad-signature.floppy': 'BadSignature', 'bad-stamp.floppy': 'BadStamp',
      'bad-old-label.floppy': 'BadLabel', 'bad-commitment.floppy': 'Tampered', 'bad-prev.floppy': 'BrokenChain' };
    assert(json.invalid.length === 7, 'seven invalid files');
    for (const bad of json.invalid) await throws(expected[bad.file] ?? null, () => D.Disk.receive(D.unwrap(read(bad.file)), keys[bad.receiveAs]));
  });

  await check('the stamp vector', async () => {
    assert(D.toHex(utf8('floppynet-stamp3')) === json.stamp.salt, 'salt');
    const hash = await D.stampHash(fromHex(json.stamp.password));
    assert(D.toHex(hash) === json.stamp.hash && D.leadingZeroBits(hash) === json.stamp.leadingZeroBits, 'hash');
  });
}

// ================================================================================
section('Against the C# command line and the Python reader');

if (!fs.existsSync(dll)) {
  console.log(`  SKIPPED: ${dll} is not built.`);
} else {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'floppynet-js-'));
  const home = path.join(work, 'home');
  fs.mkdirSync(home);
  const floppy = (...args) => execFileSync('dotnet', [dll, ...args], { cwd: work, env: { ...process.env, FLOPPYNET_HOME: home }, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
  const web = D.KeyPair.generate();
  floppy('keygen');
  const cliKey = D.parsePublicKey(floppy('whoami'));
  floppy('contact', 'add', 'web', web.toString());
  let fromWeb;

  await check('C# writes a sealed disk; JavaScript opens and fully verifies it', async () => {
    fs.writeFileSync(path.join(work, 'hello.txt'), 'hello from C#\n');
    floppy('mint', 'd.floppy', '--fill', 'c0392b');
    floppy('attach', 'd.floppy', 'hello.txt');
    floppy('write', 'd.floppy', '--text', 'Written by C#: caf\u00e9, {braces}.');
    floppy('send', 'd.floppy', 'web');
    const file = new Uint8Array(fs.readFileSync(path.join(work, 'd.to-web.floppy')));
    const outside = await D.Envelope.parse(file).checkOutside();
    assert(outside.signatureValid && outside.stampValid, "JavaScript accepts BouncyCastle's signature and stamp");
    const disk = await D.Disk.receive(file, web); // real stamps, all of them
    same(disk.maker, cliKey, 'maker');
    same(disk.holder, web.publicKey, 'holder');
    same(disk.volume.find('hello.txt').data, utf8('hello from C#\n'), 'contents');
    assert(disk.volume.readmeText === 'Written by C#: caf\u00e9, {braces}.', `README from C#: ${disk.volume.readmeText}`);
    same(disk.label.pixels, solid(0xc0, 0x39, 0x2b), 'label');
    assert(D.shellColour(disk.id).length === 2, 'colour');

    disk.volume.put('from-js.txt', utf8('hello from JavaScript\n'), 1_796_100_000);
    const plain = { b: false, i: false, u: false, s: false, size: 24, colour: null, link: null };
    disk.volume.setReadme(D.docToRtf({ paragraphs: [
      { align: 'center', runs: [{ ...plain, text: 'Reply', b: true, size: 36 }] },
      { align: 'left', runs: [{ ...plain, text: 'Styled by JavaScript: ' }, { ...plain, text: 'na\u00efve', i: true, colour: '#c0392b' }, { ...plain, text: ' \u{1F4BE}' }] },
    ] }));
    disk.setLabel(web, solid(0x29, 0x80, 0xb9));
    const sent = await disk.send(web, cliKey);
    fromWeb = { file: sent.file, idHex: disk.idHex, tries: sent.tries };
  });

  await check('JavaScript writes a sealed disk; C# receives it and verifies every stamp', () => {
    fs.writeFileSync(path.join(work, 'back.to-cli.floppy'), fromWeb.file);
    const received = floppy('receive', 'back.to-cli.floppy');
    assert(received.includes('from web') && received.includes(fromWeb.idHex.slice(0, 16)), `received: ${received}`);
    const listing = floppy('read', 'back.floppy');
    assert(listing.includes('from-js.txt') && listing.includes('hello.txt'), `listing: ${listing}`);
    assert(listing.startsWith('Reply\nStyled by JavaScript: na\u00efve \u{1F4BE}'), `C# reads the styled README as text: ${listing}`);
    assert(floppy('verify', 'back.floppy').startsWith('OK.'), 'C# full verification');
    const chain = floppy('chain', 'back.floppy');
    assert(/Label set by web \(#1\)/.test(chain), `chain: ${chain}`);
    floppy('save', 'back.floppy', 'from-js.txt');
    assert(fs.readFileSync(path.join(work, 'from-js.txt'), 'utf8') === 'hello from JavaScript\n', 'file contents');
  });

  await check('the Python reader agrees with both about a JavaScript-written file', () => {
    const reader = path.join(root, 'python/read_disk.py');
    const keyFile = path.join(home, 'key');
    fs.writeFileSync(path.join(work, 'js-sealed.floppy'), fromWeb.file);
    const out = JSON.parse(execFileSync('python3', [reader, path.join(work, 'js-sealed.floppy'), '--key', keyFile],
      { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }));
    assert(out.disk_id === fromWeb.idHex && out.opened === true, 'same disk, opened with the recipient key');
    assert(out.custody.length === 3 && out.label.set_by_custody_index === 1, 'three holders; label set by the second');
    assert(out.attachments.map((e) => e.name).join() === 'from-js.txt,hello.txt', 'same attachments');
    assert(out.readme.text === 'Reply\nStyled by JavaScript: na\u00efve \u{1F4BE}', `Python reads the same README: ${out.readme.text}`);
  });

  await check('C# sends it back open, as text; JavaScript reads the text and receives it', async () => {
    floppy('send', 'back.floppy', 'web', '--open', '--text');
    const armored = fs.readFileSync(path.join(work, 'back.to-web.floppy.txt'));
    const file = D.unwrap(new Uint8Array(armored));
    const { carried } = await D.Disk.readOpenTransit(file);
    same(carried.holder, cliKey, 'as the sender held it');
    const disk = await D.Disk.receive(file, web);
    assert(disk.chain.length === 3 && disk.labelSetByCustodyIndex === 1, 'three hops; label still from the first web holding');
  });

  await check('a zip written by JavaScript is read directly by C#', async () => {
    const disk = D.Disk.mint(web);
    disk.volume.put('zipped.txt', utf8('in a zip\n'));
    const { file } = await disk.send(web, cliKey);
    fs.writeFileSync(path.join(work, 'gift.to-cli.floppy.zip'), D.zipDisk('gift.to-cli', file));
    const info = floppy('info', 'gift.to-cli.floppy.zip');
    assert(info.includes('in transit, sealed') && info.includes('Stamp      valid'), `info: ${info}`);
    floppy('receive', 'gift.to-cli.floppy.zip', '--out', 'gift.floppy');
    assert(floppy('read', 'gift.floppy').includes('zipped.txt'), 'contents after receive');
  });

  fs.rmSync(work, { recursive: true, force: true });
}

console.log();
if (failures.length === 0) {
  console.log(`All ${passed} checks passed.`);
} else {
  console.log(`${failures.length} FAILED, ${passed} passed:`);
  for (const name of failures) console.log(`  - ${name}`);
}
process.exit(failures.length);
