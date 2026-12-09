// The .floppy format, version 2, in JavaScript. See spec/dot-floppy.txt.
// A second implementation of the same bytes as the C# library; test/format.test.mjs checks they agree.

import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { argon2id as argon2idJs } from '@noble/hashes/argon2.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { argon2id as argon2idWasm } from 'hash-wasm';
import { deflateSync, Inflate, zipSync, unzipSync } from 'fflate';

// ---- constants ------------------------------------------------------------------

export const Format = Object.freeze({
  fileExtension: '.floppy',
  mediaType: 'application/vnd.floppynet.floppy',
  publicKeyPrefix: 'floppy:',
  secretKeyPrefix: 'floppy-secret:',
  magic: Uint8Array.of(0x89, 0x46, 0x4c, 0x50, 0x0d, 0x0a, 0x1a, 0x0a),
  version: 2,
  headerSize: 16,
  contentCapBytes: 1_474_560,
  maxEntries: 224,
  maxNameBytes: 255,
  labelWidth: 320,
  labelHeight: 320,
  labelBackRows: 58,
  labelEdgeRows: 15,
  labelFrontRows: 247,
  labelEdgeFirstRow: 58,
  labelFrontFirstRow: 73,
  labelPixelBytes: 320 * 320 * 3,
  labelRecordSize: 320 * 320 * 3 + 128,
  genesisSize: 120,
  /** from(32) to(32) commitment(32) time(8) nonce(8) signature(64) */
  hopSize: 176,
  /** Everything in a hop before the signature: what is signed and what is stamped. */
  hopSignedSize: 112,
  hopCommitmentOffset: 64,
  hopTimeOffset: 96,
  hopNonceOffset: 104,
  /** salt(32) prev(32) volumeHash(32) labelHash(32). The hop commits to them; they travel inside the payload. */
  hopDetailsSize: 128,
  /** A hop as the state stores it: hop(176) followed by its details(128). */
  storedHopSize: 176 + 128,
});

/** The format's stamp cost: 32 MiB, one pass, 5 leading zero bits. */
export const StampStandard = Object.freeze({ memoryKiB: 32 * 1024, iterations: 1, difficultyBits: 5 });

const text = new TextEncoder();
const strictUtf8 = new TextDecoder('utf-8', { fatal: true });
const GENESIS_TAG = text.encode('floppynet/genesis/v1\0');
const HOP_TAG = text.encode('floppynet/hop/v2\0');
const DETAILS_TAG = text.encode('floppynet/details/v2\0');
const LABEL_TAG = text.encode('floppynet/label/v1\0');
const SEAL_INFO = text.encode('floppynet/seal/v2');
const STAMP_SALT = text.encode('floppynet-stamp2');

export class FloppynetError extends Error {
  /** @param {string} code one of the DiskError names used by the C# library */
  constructor(code, message) {
    super(message);
    this.name = 'FloppynetError';
    this.code = code;
  }
}
const fail = (code, message) => { throw new FloppynetError(code, message); };

// ---- bytes ------------------------------------------------------------------------

export function concat(...parts) {
  let length = 0;
  for (const p of parts) length += p.length;
  const out = new Uint8Array(length);
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}

export function equal(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

function compare(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

export const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
export const sha256 = (...parts) => nobleSha256(parts.length === 1 ? parts[0] : concat(...parts));
const view = (bytes) => new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
const readTime = (bytes, at) => Number(view(bytes).getBigInt64(at, true));
const writeTime = (bytes, at, seconds) => view(bytes).setBigInt64(at, BigInt(Math.trunc(seconds)), true);
const nowSeconds = () => Math.floor(Date.now() / 1000);

function randomBytes(n) {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

// ---- base32 and key text ------------------------------------------------------------

const B32 = 'abcdefghijklmnopqrstuvwxyz234567';

function base32Encode(bytes) {
  let out = '', buffer = 0, bits = 0;
  for (const b of bytes) {
    buffer = (buffer << 8) | b;
    bits += 8;
    while (bits >= 5) { out += B32[(buffer >> (bits - 5)) & 31]; bits -= 5; }
  }
  if (bits > 0) out += B32[(buffer << (5 - bits)) & 31];
  return out;
}

function base32Decode(str) {
  const out = new Uint8Array(Math.floor(str.length * 5 / 8));
  let buffer = 0, bits = 0, n = 0;
  for (const raw of str) {
    // ASCII letters only fold, so a look-alike such as the Kelvin sign is not read as k.
    const lower = raw >= 'A' && raw <= 'Z' ? String.fromCharCode(raw.charCodeAt(0) + 32) : raw;
    const value = raw.length === 1 ? B32.indexOf(lower) : -1;
    if (value < 0) return null;
    buffer = ((buffer << 5) | value) & 0xffff;
    bits += 5;
    if (bits >= 8) { out[n++] = (buffer >> (bits - 8)) & 0xff; bits -= 8; }
  }
  if (bits >= 5 || (buffer & ((1 << bits) - 1)) !== 0 || n !== out.length) return null;
  return out;
}

function keyText(prefix, key) {
  return prefix + base32Encode(concat(key, sha256(text.encode(prefix), key).subarray(0, 2)));
}

function parseKeyText(prefix, str, what) {
  const trimmed = String(str).trim();
  if (!trimmed.toLowerCase().startsWith(prefix)) fail('BadKey', `A ${what} starts with "${prefix}".`);
  const decoded = base32Decode(trimmed.slice(prefix.length));
  if (!decoded || decoded.length !== 34) fail('BadKey', `That ${what} is the wrong length or has characters that don't belong.`);
  const key = decoded.subarray(0, 32);
  if (!equal(decoded.subarray(32), sha256(text.encode(prefix), key).subarray(0, 2)))
    fail('BadKey', `That ${what} has a typo in it: the checksum doesn't match.`);
  return key.slice();
}

/** True for a point on the curve with full order. */
export function isValidPublicKey(key) {
  if (!(key instanceof Uint8Array) || key.length !== 32) return false;
  try {
    const point = ed25519.Point.fromBytes(key);
    return !point.isSmallOrder() && point.isTorsionFree();
  } catch {
    return false;
  }
}

function requirePublicKey(key, context = 'Malformed') {
  if (!isValidPublicKey(key)) fail(context, context === 'BadKey' ? 'Not a valid public key.' : 'The file names an invalid key.');
  return key;
}

export const publicKeyToString = (key) => keyText(Format.publicKeyPrefix, key);

export function shortKey(key) {
  const body = publicKeyToString(key).slice(Format.publicKeyPrefix.length);
  return `${Format.publicKeyPrefix}${body.slice(0, 6)}..${body.slice(-4)}`;
}

export function parsePublicKey(str) {
  return requirePublicKey(parseKeyText(Format.publicKeyPrefix, str, 'public key'), 'BadKey');
}

export class KeyPair {
  #seed;
  constructor(seed) {
    if (!(seed instanceof Uint8Array) || seed.length !== 32) fail('BadKey', 'A secret key seed is 32 bytes.');
    this.#seed = seed.slice();
    this.publicKey = ed25519.getPublicKey(this.#seed);
  }
  static generate() { return new KeyPair(randomBytes(32)); }
  static fromSecretString(str) { return new KeyPair(parseKeyText(Format.secretKeyPrefix, str, 'secret key')); }
  toSecretString() { return keyText(Format.secretKeyPrefix, this.#seed); }
  toString() { return publicKeyToString(this.publicKey); }
  sign(message) { return ed25519.sign(message, this.#seed); }
  /** The X25519 secret that opens disks sealed to this key. */
  sealingSecret() { return ed25519.utils.toMontgomerySecret(this.#seed); }
}

const verifySignature = (publicKey, message, signature) => {
  try {
    return ed25519.verify(signature, message, publicKey, { zip215: false });
  } catch {
    return false;
  }
};

// ---- sealing ------------------------------------------------------------------------

function sealKey(shared, ephemeralPublic, recipientX) {
  if (shared.every((b) => b === 0)) return null;
  return hkdf(nobleSha256, shared, concat(ephemeralPublic, recipientX), SEAL_INFO, 32);
}

function seal(recipient, aad, plaintext) {
  const ephemeralSecret = randomBytes(32);
  const ephemeralPublic = x25519.getPublicKey(ephemeralSecret);
  const recipientX = ed25519.utils.toMontgomery(recipient);
  const key = sealKey(x25519.getSharedSecret(ephemeralSecret, recipientX), ephemeralPublic, recipientX);
  if (!key) fail('BadKey', "The recipient's key cannot be sealed to.");
  return concat(ephemeralPublic, chacha20poly1305(key, new Uint8Array(12), aad).encrypt(plaintext));
}

function unseal(keyPair, aad, sealed) {
  if (sealed.length < 48) fail('Malformed', 'Sealed payload is too short.');
  const ephemeralPublic = sealed.subarray(0, 32);
  const secret = keyPair.sealingSecret();
  let key;
  try {
    key = sealKey(x25519.getSharedSecret(secret, ephemeralPublic), ephemeralPublic, x25519.getPublicKey(secret));
  } catch {
    key = null;
  }
  if (!key) fail('CannotOpen', 'This key cannot open the disk.');
  try {
    return chacha20poly1305(key, new Uint8Array(12), aad).decrypt(sealed.subarray(32));
  } catch {
    fail('CannotOpen', 'This key cannot open the disk, or the file was altered.');
  }
}

// ---- stamps ---------------------------------------------------------------------------

let wasmWorks = null; // unknown until tried; a sandbox may refuse WebAssembly

/** Argon2id over the 112 signed bytes of a hop. Uses WebAssembly where it can, plain JavaScript where it cannot. */
export async function stampHash(hopSigned, params = StampStandard) {
  if (hopSigned.length !== Format.hopSignedSize) throw new Error('A stamp is computed over the 112 signed bytes of a hop.');
  if (wasmWorks !== false) {
    try {
      const out = await argon2idWasm({
        password: hopSigned, salt: STAMP_SALT, parallelism: 1, iterations: params.iterations,
        memorySize: params.memoryKiB, hashLength: 32, outputType: 'binary',
      });
      wasmWorks = true;
      return out;
    } catch (e) {
      if (wasmWorks === true) throw e;
      wasmWorks = false;
    }
  }
  return argon2idJs(hopSigned, STAMP_SALT, { t: params.iterations, m: params.memoryKiB, p: 1, dkLen: 32 });
}

/** For tests and for showing which engine is in use. */
export const stampEngine = () => (wasmWorks === null ? 'untried' : wasmWorks ? 'webassembly' : 'javascript');
export const forceJavaScriptStamps = (on) => { wasmWorks = on ? false : null; };

export function leadingZeroBits(hash) {
  let bits = 0;
  for (const b of hash) {
    if (b === 0) { bits += 8; continue; }
    bits += Math.clz32(b) - 24;
    break;
  }
  return bits;
}

export const checkStamp = async (hopSigned, params = StampStandard) =>
  leadingZeroBits(await stampHash(hopSigned, params)) >= params.difficultyBits;

/** Fills in the nonce of the 112 signed bytes so the stamp checks out. Calls onTry(count) after each attempt. */
export async function mineStamp(hopSigned, params = StampStandard, onTry = null) {
  const nonce = hopSigned.subarray(Format.hopNonceOffset, Format.hopNonceOffset + 8);
  nonce.set(randomBytes(8));
  for (let tries = 1; ; tries++) {
    const ok = await checkStamp(hopSigned, params);
    if (onTry && (await onTry(tries, ok)) === false && !ok) fail('Cancelled', 'Stamping was cancelled.');
    if (ok) return tries;
    // Little-endian increment with carry. Read the byte back after storing it: the value of `++nonce[i]`
    // is 256 on overflow, not the 0 that was stored, which would stop the carry and leave only 256 nonces to try.
    for (let i = 0; i < 8; i++) {
      nonce[i] = (nonce[i] + 1) & 0xff;
      if (nonce[i] !== 0) break;
    }
  }
}

// ---- hops -----------------------------------------------------------------------------

/**
 * What a hop hands over. 128 bytes: salt(32) prev(32) volumeHash(32) labelHash(32).
 * prev is the hash of the previous hop, or the disk ID for the first hop. The salt is fresh random bytes for every
 * hop, so the commitment on the outside cannot be checked against a guess at the contents.
 */
export class HopDetails {
  constructor(bytes) {
    if (bytes.length !== Format.hopDetailsSize) fail('Malformed', "A hop's details are 128 bytes.");
    this.bytes = bytes.slice();
    this.salt = this.bytes.subarray(0, 32);
    this.prev = this.bytes.subarray(32, 64);
    this.volumeHash = this.bytes.subarray(64, 96);
    this.labelHash = this.bytes.subarray(96, 128);
    /** SHA-256(tag("floppynet/details/v2") || details): the value the hop carries as its commitment. */
    this.commitment = sha256(DETAILS_TAG, this.bytes);
  }

  /** New details with a salt from the platform's secure random source. */
  static create(prev, volumeHash, labelHash) {
    return new HopDetails(concat(randomBytes(32), prev, volumeHash, labelHash));
  }
}

/**
 * One change of hands. 176 bytes: from(32) to(32) commitment(32) time(8) nonce(8) signature(64).
 * The signature is by `from` over the tag and the first 112 bytes; the stamp is an Argon2id hash of the same 112 bytes.
 * `details` are the HopDetails the hop commits to, where they are known: always for a hop in a disk's chain, and for
 * an envelope's hop once its payload has been opened. They are null for an envelope's hop read from the outside alone.
 */
export class Hop {
  constructor(bytes, details = null) {
    if (bytes.length !== Format.hopSize) fail('Malformed', 'A hop record is 176 bytes.');
    this.bytes = bytes.slice();
    this.from = requirePublicKey(this.bytes.subarray(0, 32));
    this.to = requirePublicKey(this.bytes.subarray(32, 64));
    this.commitment = this.bytes.subarray(Format.hopCommitmentOffset, Format.hopCommitmentOffset + 32);
    this.time = readTime(this.bytes, Format.hopTimeOffset);
    this.nonce = this.bytes.subarray(Format.hopNonceOffset, Format.hopNonceOffset + 8);
    this.signature = this.bytes.subarray(Format.hopSignedSize, Format.hopSize);
    this.hash = sha256(this.bytes);
    this.details = details;
  }

  /** The same hop with its details attached. Whether they match the commitment is checked by verification, not here. */
  withDetails(details) {
    const hop = new Hop(this.bytes, details);
    if (this.tries !== undefined) hop.tries = this.tries;
    return hop;
  }

  /** True if the hop's details are known and hash to its commitment. */
  get matchesDetails() { return this.details !== null && equal(this.details.commitment, this.commitment); }

  verifySignature() { return verifySignature(this.from, concat(HOP_TAG, this.bytes.subarray(0, Format.hopSignedSize)), this.signature); }
  verifyStamp(params = StampStandard) { return checkStamp(this.bytes.subarray(0, Format.hopSignedSize), params); }

  /** Builds the hop for the given details, stamps it and signs it. The stamp is the slow part. */
  static async create(keyPair, to, details, time, params = StampStandard, onTry = null) {
    const bytes = new Uint8Array(Format.hopSize);
    bytes.set(keyPair.publicKey, 0);
    bytes.set(to, 32);
    bytes.set(details.commitment, Format.hopCommitmentOffset);
    writeTime(bytes, Format.hopTimeOffset, time);
    const tries = await mineStamp(bytes.subarray(0, Format.hopSignedSize), params, onTry);
    bytes.set(keyPair.sign(concat(HOP_TAG, bytes.subarray(0, Format.hopSignedSize))), Format.hopSignedSize);
    const hop = new Hop(bytes, details);
    hop.tries = tries;
    return hop;
  }
}

// ---- README: RTF ------------------------------------------------------------------------

/** Windows-1252 for bytes 0x80 to 0x9F. The five unassigned bytes map to themselves. */
const CP1252_HIGH = [0x20ac, 0x81, 0x201a, 0x0192, 0x201e, 0x2026, 0x2020, 0x2021, 0x02c6, 0x2030, 0x0160, 0x2039, 0x0152, 0x8d,
  0x017d, 0x8f, 0x90, 0x2018, 0x2019, 0x201c, 0x201d, 0x2022, 0x2013, 0x2014, 0x02dc, 0x2122, 0x0161, 0x203a, 0x0153, 0x9d,
  0x017e, 0x0178];
/** Groups whose text is never shown. Any other group that starts with \* is skipped as well. */
const RTF_SKIPPED = new Set(['fonttbl', 'stylesheet', 'info', 'pict', 'object', 'header', 'headerl', 'headerr', 'headerf',
  'footer', 'footerl', 'footerr', 'footerf', 'footnote', 'annotation', 'filetbl', 'revtbl', 'listtable', 'listoverridetable',
  'themedata', 'datastore', 'generator']);
const RTF_CHARACTERS = { par: 0x0a, line: 0x0a, tab: 0x09, emdash: 0x2014, endash: 0x2013, bullet: 0x2022,
  lquote: 0x2018, rquote: 0x2019, ldblquote: 0x201c, rdblquote: 0x201d };
const RTF_SIGNATURE = Uint8Array.of(0x7b, 0x5c, 0x72, 0x74, 0x66, 0x31); // {\rtf1
const DEFAULT_SIZE = 24; // half points

export function isRtf(bytes) {
  return bytes.length >= 6 && RTF_SIGNATURE.every((b, i) => bytes[i] === b);
}

/** A link is live only for these. */
export function isSafeLink(url) {
  return typeof url === 'string' && /^(https?:\/\/|mailto:)/i.test(url) && !/[\u0000-\u0020"<>\\{}]/.test(url);
}

const isLetter = (b) => (b >= 0x61 && b <= 0x7a) || (b >= 0x41 && b <= 0x5a);
const isDigit = (b) => b >= 0x30 && b <= 0x39;
const hexValue = (b) => (b >= 0x30 && b <= 0x39 ? b - 0x30 : b >= 0x61 && b <= 0x66 ? b - 0x57 : b >= 0x41 && b <= 0x46 ? b - 0x37 : -1);
const sameStyle = (a, b) => a.b === b.b && a.i === b.i && a.u === b.u && a.s === b.s && a.size === b.size && a.colour === b.colour && a.link === b.link;

/**
 * Reads a README into paragraphs of styled runs: the part of RTF a Floppynet reader shows. Everything else
 * is skipped. Never throws: RTF that is cut off or malformed is read as far as it goes.
 *
 * Returns { paragraphs: [{ align: 'left' | 'center' | 'right', runs: [{ text, b, i, u, s, size, colour, link }] }] }.
 * size is in half points; colour is '#rrggbb' or null for the reader's own ink; link is a URL or null.
 */
export function parseRtf(rtf) {
  const paragraphs = [];
  let runs = [];
  let align = 'left';
  const colours = [];
  let colourPart = null; // the entry of the colour table being read
  const groups = [];
  // dest: null shows text; 'skip' drops it; 'colortbl' and 'fldinst' read it for themselves
  let g = { dest: null, uc: 1, b: false, i: false, u: false, s: false, size: DEFAULT_SIZE, cf: 0, field: null, link: null, instRoot: false };
  let pending = 0, star = false;

  const endParagraph = () => { paragraphs.push({ align, runs }); runs = []; };
  const emit = (code) => {
    if (pending > 0) { pending--; return; }
    if (g.dest === 'skip') return;
    if (g.dest === 'colortbl') {
      if (code === 0x3b) { colours.push(colourPart ? '#' + [colourPart.r, colourPart.g, colourPart.b].map((v) => v.toString(16).padStart(2, '0')).join('') : null); colourPart = null; }
      return;
    }
    if (g.dest === 'fldinst') { if (g.field && g.field.inst.length < 4096) g.field.inst += String.fromCharCode(code); return; }
    const style = { b: g.b, i: g.i, u: g.u, s: g.s, size: g.size, colour: colours[g.cf] ?? null, link: g.link?.url ?? null };
    const last = runs[runs.length - 1];
    if (last && sameStyle(last, style)) last.text += String.fromCharCode(code);
    else runs.push({ text: String.fromCharCode(code), ...style });
  };
  const closeGroup = () => {
    if (g.instRoot && g.field) {
      const m = /HYPERLINK\s+(?:"([^"]*)"|(\S+))/i.exec(g.field.inst);
      const url = m ? (m[1] ?? m[2]) : null;
      g.field.url = isSafeLink(url) ? url : null;
    }
    if (groups.length) g = groups.pop();
  };

  let i = 0;
  const n = rtf.length;
  while (i < n) {
    const b = rtf[i++];
    if (b === 0x7b) {
      groups.push(g);
      g = { ...g, instRoot: false };
      pending = 0; star = false;
    } else if (b === 0x7d) {
      closeGroup();
      pending = 0; star = false;
    } else if (b === 0x5c) {
      if (i >= n) break;
      const c = rtf[i];
      if (isLetter(c)) {
        const start = i;
        while (i < n && i - start < 32 && isLetter(rtf[i])) i++;
        const word = String.fromCharCode(...rtf.subarray(start, i));
        let negative = false, number = null, digits = 0;
        if (i + 1 < n && rtf[i] === 0x2d && isDigit(rtf[i + 1])) { negative = true; i++; }
        while (i < n && digits < 10 && isDigit(rtf[i])) { number = (number ?? 0) * 10 + (rtf[i] - 0x30); i++; digits++; }
        if (negative) number = -number;
        if (i < n && rtf[i] === 0x20) i++;
        const on = number !== 0;

        if (word === 'bin') { // raw bytes follow; step over them so they are not read as RTF
          if (number !== null && number > 0) i = Math.min(n, i + number);
          star = false;
          continue;
        }
        if (star) {
          star = false;
          if (word === 'fldinst' && g.dest !== 'skip') { g.dest = 'fldinst'; g.instRoot = true; } else g.dest = 'skip';
          continue;
        }
        if (pending > 0) { pending--; continue; }
        if (word === 'uc') g.uc = number === null ? 1 : Math.max(0, Math.min(1000, number));
        else if (word === 'u') {
          if (number !== null) { emit(((number % 65536) + 65536) % 65536); pending = g.uc; }
        } else if (word === 'par') { if (g.dest === null) endParagraph(); }
        else if (word in RTF_CHARACTERS) emit(RTF_CHARACTERS[word]);
        else if (RTF_SKIPPED.has(word)) g.dest = 'skip';
        else if (word === 'colortbl') { if (g.dest !== 'skip') { g.dest = 'colortbl'; colours.length = 0; colourPart = null; } }
        else if (word === 'fldinst') { if (g.dest !== 'skip') { g.dest = 'fldinst'; g.instRoot = true; } }
        else if (g.dest === 'colortbl') {
          if (word === 'red' || word === 'green' || word === 'blue') {
            colourPart ??= { r: 0, g: 0, b: 0 };
            colourPart[word[0]] = Math.max(0, Math.min(255, number ?? 0));
          }
        } else if (g.dest === null) {
          if (word === 'field') g.field = { inst: '', url: null };
          else if (word === 'fldrslt') g.link = g.field;
          else if (word === 'b') g.b = on;
          else if (word === 'i') g.i = on;
          else if (word === 'ul') g.u = on;
          else if (word === 'ulnone') g.u = false;
          else if (word === 'strike') g.s = on;
          else if (word === 'fs') g.size = Math.max(2, Math.min(400, number ?? DEFAULT_SIZE));
          else if (word === 'cf') g.cf = Math.max(0, number ?? 0);
          else if (word === 'plain') { g.b = g.i = g.u = g.s = false; g.size = DEFAULT_SIZE; g.cf = 0; }
          else if (word === 'pard') align = 'left';
          else if (word === 'ql' || word === 'qj') align = 'left';
          else if (word === 'qc') align = 'center';
          else if (word === 'qr') align = 'right';
        }
      } else {
        i++;
        if (c === 0x2a) { star = true; continue; }
        star = false;
        if (c === 0x27) {
          if (i + 1 < n && hexValue(rtf[i]) >= 0 && hexValue(rtf[i + 1]) >= 0) {
            const byte = hexValue(rtf[i]) * 16 + hexValue(rtf[i + 1]);
            i += 2;
            emit(byte >= 0x80 && byte <= 0x9f ? CP1252_HIGH[byte - 0x80] : byte);
          }
        } else if (c === 0x5c || c === 0x7b || c === 0x7d) emit(c);
        else if (c === 0x7e) emit(0xa0);
        else if (c === 0x5f) emit(0x2011);
        else if (c === 0x0d || c === 0x0a) { // a backslash at the end of a line is \par
          if (pending > 0) pending--; else if (g.dest === null) endParagraph();
        }
      }
    } else if (b === 0x0d || b === 0x0a) {
      // line breaks in the file mean nothing
    } else if (b >= 0x20) {
      star = false;
      emit(b >= 0x80 && b <= 0x9f ? CP1252_HIGH[b - 0x80] : b);
    }
  }
  if (runs.length) endParagraph();

  // \u writes UTF-16 one unit at a time; a half of a pair on its own cannot be shown
  for (const paragraph of paragraphs) {
    const whole = paragraph.runs.map((r) => r.text).join('');
    if (isWellFormed(whole)) continue;
    const fixed = Array.from({ length: whole.length }, (_, k) => {
      const u = whole.charCodeAt(k);
      if (u >= 0xd800 && u <= 0xdbff) { const next = whole.charCodeAt(k + 1); return next >= 0xdc00 && next <= 0xdfff ? whole[k] : String.fromCharCode(0xfffd); }
      if (u >= 0xdc00 && u <= 0xdfff) { const before = whole.charCodeAt(k - 1); return before >= 0xd800 && before <= 0xdbff ? whole[k] : String.fromCharCode(0xfffd); }
      return whole[k];
    }).join('');
    let at = 0;
    for (const run of paragraph.runs) { run.text = fixed.slice(at, at + run.text.length); at += run.text.length; }
  }
  return { paragraphs };
}

/** The plain text of parsed paragraphs: runs joined, paragraphs joined by line feeds. */
export function docToText(doc) {
  return doc.paragraphs.map((p) => p.runs.map((r) => r.text).join('')).join('\n');
}

/** The README as plain text, by the rule in the format's description. */
export function rtfToText(rtf) {
  return docToText(parseRtf(rtf));
}

function escapeRtf(textToEscape) {
  let out = '';
  for (let k = 0; k < textToEscape.length; k++) {
    const c = textToEscape.charCodeAt(k);
    if (c === 0x5c || c === 0x7b || c === 0x7d) out += '\\' + textToEscape[k];
    else if (c === 0x09) out += '\\tab ';
    else if (c === 0x0a) out += '\\line ';
    else if (c >= 0x20 && c < 0x7f) out += textToEscape[k];
    else if (c >= 0x7f) out += '\\u' + (c > 32767 ? c - 65536 : c) + '?';
    // other control characters are dropped
  }
  return out;
}

const RTF_HEAD = '{\\rtf1\\ansi\\ansicpg1252\\deff0\\uc1{\\fonttbl{\\f0\\fswiss Helvetica;}}';
const asciiBytes = (s) => Uint8Array.from(s, (ch) => ch.charCodeAt(0));

/** Writes plain text as an RTF README. Empty text gives an empty README. */
export function textToRtf(plain) {
  if (!plain) return new Uint8Array(0);
  let out = RTF_HEAD + '\\pard\\f0\\fs24 ';
  for (const line of plain.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n')) out += escapeRtf(line) + '\\par\n';
  return asciiBytes(out + '}');
}

/** Writes paragraphs of styled runs (the shape parseRtf returns) as an RTF README. Nothing to say gives an empty README. */
export function docToRtf(doc) {
  const paragraphs = doc.paragraphs ?? [];
  if (!paragraphs.some((p) => p.runs.some((r) => r.text.length > 0))) return new Uint8Array(0);
  const colours = [];
  for (const p of paragraphs) for (const r of p.runs) {
    if (r.colour && /^#[0-9a-f]{6}$/i.test(r.colour) && !colours.includes(r.colour.toLowerCase())) colours.push(r.colour.toLowerCase());
  }
  let out = RTF_HEAD;
  if (colours.length) {
    out += '{\\colortbl ;' + colours.map((c) => `\\red${parseInt(c.slice(1, 3), 16)}\\green${parseInt(c.slice(3, 5), 16)}\\blue${parseInt(c.slice(5, 7), 16)};`).join('') + '}';
  }
  for (const p of paragraphs) {
    out += '\\pard' + (p.align === 'center' ? '\\qc' : p.align === 'right' ? '\\qr' : '') + '\\f0\\fs24 ';
    for (const r of p.runs) {
      if (!r.text) continue;
      let words = '';
      if (r.b) words += '\\b';
      if (r.i) words += '\\i';
      if (r.u) words += '\\ul';
      if (r.s) words += '\\strike';
      const size = Math.round(r.size ?? DEFAULT_SIZE);
      if (size !== DEFAULT_SIZE && size >= 2 && size <= 400) words += '\\fs' + size;
      const cf = r.colour ? colours.indexOf(r.colour.toLowerCase()) + 1 : 0;
      if (cf > 0) words += '\\cf' + cf;
      const inner = words ? `{${words} ${escapeRtf(r.text)}}` : escapeRtf(r.text);
      out += r.link && isSafeLink(r.link) ? `{\\field{\\*\\fldinst HYPERLINK "${r.link}"}{\\fldrslt ${inner}}}` : inner;
    }
    out += '\\par\n';
  }
  return asciiBytes(out + '}');
}

// ---- volume ---------------------------------------------------------------------------

/** Name rules: 1 to 255 bytes of UTF-8; no slash of either kind, because there are no folders; not "." or ".."; no control characters. */
function validateName(name) {
  if (typeof name !== 'string' || name.length === 0) fail('BadName', 'A name cannot be empty.');
  if (!isWellFormed(name)) fail('BadName', 'The name is not valid text.');
  const bytes = text.encode(name);
  if (bytes.length > Format.maxNameBytes)
    fail('BadName', `"${name}" is ${bytes.length} bytes long; a name can be at most ${Format.maxNameBytes}.`);
  for (const ch of name) {
    const c = ch.codePointAt(0);
    if (c < 0x20 || c === 0x7f) fail('BadName', 'A name cannot contain control characters.');
    if (ch === '/' || ch === '\\') fail('BadName', `"${name}": a disk has no folders, so a name cannot contain a slash. To keep folders, attach an archive.`);
  }
  if (name === '.' || name === '..') fail('BadName', `"${name}" is not a name a file can have.`);
  return bytes;
}

function isWellFormed(str) {
  for (let i = 0; i < str.length; i++) {
    const c = str.charCodeAt(i);
    if (c >= 0xd800 && c <= 0xdbff) {
      const next = str.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      i++;
    } else if (c >= 0xdc00 && c <= 0xdfff) return false;
  }
  return true;
}

const grouped = (n) => n.toLocaleString('en-US');

/**
 * What is on the floppy: one README and the files attached to it, like an email. The README is RTF.
 * Up to 224 attachments in one flat list, names up to 255 bytes, and 1,474,560 bytes for the README and the
 * attachments' data together. Names are free.
 */
export class Volume {
  constructor() {
    /** The README, as RTF. Empty when there is none. */
    this.readme = new Uint8Array(0);
    /** @type {{name: string, nameBytes: Uint8Array, modified: number, data: Uint8Array}[]} */
    this.entries = [];
    this.usedBytes = 0;
  }
  get freeBytes() { return Format.contentCapBytes - this.usedBytes; }
  get isEmpty() { return this.readme.length === 0 && this.entries.length === 0; }
  /** The README as plain text. */
  get readmeText() { return rtfToText(this.readme); }

  #indexOf(nameBytes) {
    let low = 0, high = this.entries.length - 1;
    while (low <= high) {
      const mid = (low + high) >>> 1;
      const order = compare(this.entries[mid].nameBytes, nameBytes);
      if (order === 0) return mid;
      if (order < 0) low = mid + 1; else high = mid - 1;
    }
    return ~low;
  }

  /** Replaces the README. The bytes must be RTF, or empty to remove it. */
  setReadme(rtf) {
    if (rtf.length !== 0 && !isRtf(rtf)) fail('BadReadme', 'A README is RTF: it starts with {\\rtf1.');
    const used = this.usedBytes - this.readme.length + rtf.length;
    if (used > Format.contentCapBytes) {
      const over = used - Format.contentCapBytes;
      fail('DiskFull', `Disk full: the README is ${grouped(rtf.length)} bytes and there are ${grouped(this.freeBytes + this.readme.length)} free. It is ${grouped(over)} bytes too big.`);
    }
    this.readme = rtf.slice();
    this.usedBytes = used;
  }

  /** Replaces the README with plain text, written as RTF. */
  setReadmeText(plain) { this.setReadme(textToRtf(plain)); }

  /** Attaches a file, or replaces the attachment that already has that name. */
  put(name, data, modified = nowSeconds()) {
    const nameBytes = validateName(name);
    const index = this.#indexOf(nameBytes);
    const existing = index >= 0 ? this.entries[index].data.length : 0;
    const used = this.usedBytes - existing + data.length;
    if (used > Format.contentCapBytes) {
      const over = used - Format.contentCapBytes;
      fail('DiskFull', `Disk full: "${name}" is ${grouped(data.length)} bytes and there are ${grouped(this.freeBytes + existing)} free. It is ${grouped(over)} bytes too big.`);
    }
    if (index < 0 && this.entries.length >= Format.maxEntries) fail('TooManyFiles', `A disk holds at most ${Format.maxEntries} attachments.`);
    const entry = { name, nameBytes, modified: Math.trunc(modified), data: data.slice() };
    if (index >= 0) this.entries[index] = entry; else this.entries.splice(~index, 0, entry);
    this.usedBytes = used;
  }

  remove(name) {
    const index = this.#indexOf(text.encode(name));
    if (index < 0) return false;
    this.usedBytes -= this.entries[index].data.length;
    this.entries.splice(index, 1);
    return true;
  }

  /** Erases the disk: the README and every attachment. */
  clear() { this.entries = []; this.readme = new Uint8Array(0); this.usedBytes = 0; }
  find(name) { const i = this.#indexOf(text.encode(name)); return i >= 0 ? this.entries[i] : null; }

  serialize() {
    let size = 4 + this.readme.length + 2;
    for (const e of this.entries) size += 1 + e.nameBytes.length + 12 + e.data.length;
    const out = new Uint8Array(size);
    const dv = view(out);
    dv.setUint32(0, this.readme.length, true);
    out.set(this.readme, 4);
    let at = 4 + this.readme.length;
    dv.setUint16(at, this.entries.length, true); at += 2;
    for (const e of this.entries) {
      out[at++] = e.nameBytes.length;
      out.set(e.nameBytes, at); at += e.nameBytes.length;
      dv.setBigInt64(at, e.modifiedExact ?? BigInt(e.modified), true); at += 8;
      dv.setUint32(at, e.data.length, true); at += 4;
      out.set(e.data, at); at += e.data.length;
    }
    return out;
  }

  hash() { return sha256(this.serialize()); }

  /** Reads one volume starting at `at`. Returns the volume and where it ended. */
  static read(bytes, at = 0) {
    const short = () => fail('Malformed', "The file ends before the disk's contents do.");
    const tooMuch = () => fail('Malformed', `The disk holds more than ${grouped(Format.contentCapBytes)} bytes.`);
    const dv = view(bytes);
    if (at + 4 > bytes.length) short();
    const readmeLength = dv.getUint32(at, true); at += 4;
    if (readmeLength > Format.contentCapBytes) tooMuch();
    if (at + readmeLength + 2 > bytes.length) short();
    const volume = new Volume();
    volume.readme = bytes.slice(at, at + readmeLength); at += readmeLength;
    if (readmeLength !== 0 && !isRtf(volume.readme)) fail('Malformed', 'The README is not RTF.');
    const count = dv.getUint16(at, true); at += 2;
    if (count > Format.maxEntries) fail('Malformed', `The disk claims ${count} attachments; the limit is ${Format.maxEntries}.`);
    let used = readmeLength, previous = null;
    for (let i = 0; i < count; i++) {
      if (at + 1 > bytes.length) short();
      const nameLength = bytes[at++];
      if (nameLength === 0) fail('Malformed', 'An attachment has an empty name.');
      if (at + nameLength + 12 > bytes.length) short();
      const nameBytes = bytes.slice(at, at + nameLength); at += nameLength;
      let name;
      try { name = strictUtf8.decode(nameBytes); } catch { fail('Malformed', "An attachment's name is not valid UTF-8."); }
      try { validateName(name); } catch (e) { fail('Malformed', e.message); }
      if (previous && compare(previous, nameBytes) >= 0) fail('Malformed', 'Attachments are out of order or duplicated.');
      previous = nameBytes;
      // All 64 bits are kept for writing the volume back, so its hash is the sender's even for a time a double cannot hold.
      const modifiedExact = dv.getBigInt64(at, true); at += 8;
      const modified = Number(modifiedExact);
      const length = dv.getUint32(at, true); at += 4;
      used += length;
      if (used > Format.contentCapBytes) tooMuch();
      if (at + length > bytes.length) short();
      const data = bytes.slice(at, at + length); at += length;
      volume.entries.push({ name, nameBytes, modified, modifiedExact, data });
    }
    volume.usedBytes = used;
    return { volume, end: at };
  }
}

/** The hash of a disk with no README and no attachments: six zero bytes. */
export const EMPTY_VOLUME_HASH = sha256(new Uint8Array(6));

// ---- label ----------------------------------------------------------------------------

export function blankLabelPixels() {
  return new Uint8Array(Format.labelPixelBytes).fill(0xff);
}

function labelMessage(diskId, setAt, pixels) {
  return concat(LABEL_TAG, diskId, setAt, sha256(pixels));
}

function makeLabel(keyPair, diskId, setAt, pixels) {
  if (!(pixels instanceof Uint8Array) || pixels.length !== Format.labelPixelBytes)
    fail('BadLabel', `A label is ${Format.labelWidth}x${Format.labelHeight} pixels of 24-bit RGB.`);
  return concat(pixels, keyPair.publicKey, setAt, keyPair.sign(labelMessage(diskId, setAt, pixels)));
}

class Label {
  constructor(record) {
    if (record.length !== Format.labelRecordSize) fail('Malformed', 'A label record is the wrong size.');
    this.record = record.slice();
    const p = Format.labelPixelBytes;
    this.pixels = this.record.subarray(0, p);
    this.setter = requirePublicKey(this.record.subarray(p, p + 32));
    this.setAt = this.record.subarray(p + 32, p + 64);
    this.signature = this.record.subarray(p + 64, p + 128);
    this.hash = sha256(this.record);
  }
  verifySignature(diskId) { return verifySignature(this.setter, labelMessage(diskId, this.setAt, this.pixels), this.signature); }
}

/** 320x320 RGB to RGBA, for a canvas ImageData. */
export function labelToRgba(pixels) {
  const out = new Uint8ClampedArray(Format.labelWidth * Format.labelHeight * 4);
  for (let i = 0, o = 0; i < pixels.length; i += 3, o += 4) {
    out[o] = pixels[i]; out[o + 1] = pixels[i + 1]; out[o + 2] = pixels[i + 2]; out[o + 3] = 255;
  }
  return out;
}

/** Canvas RGBA to 320x320 RGB. Alpha is flattened onto white. */
export function rgbaToLabel(rgba) {
  const out = new Uint8Array(Format.labelPixelBytes);
  for (let i = 0, o = 0; o < out.length; i += 4, o += 3) {
    const a = rgba[i + 3];
    out[o] = Math.round((rgba[i] * a + 255 * (255 - a)) / 255);
    out[o + 1] = Math.round((rgba[i + 1] * a + 255 * (255 - a)) / 255);
    out[o + 2] = Math.round((rgba[i + 2] * a + 255 * (255 - a)) / 255);
  }
  return out;
}

// ---- container ---------------------------------------------------------------------------

function deflate(state) { return deflateSync(state, { level: 9 }); }

function inflate(deflated, cap) {
  const chunks = [];
  let total = 0;
  const inflater = new Inflate();
  inflater.ondata = (chunk) => {
    total += chunk.length;
    if (total > cap) fail('Malformed', 'The disk unpacks to more than a disk can hold.');
    chunks.push(chunk);
  };
  try {
    inflater.push(deflated, true);
  } catch (e) {
    if (e instanceof FloppynetError) throw e;
    fail('Malformed', "The disk's data is corrupt.");
  }
  return concat(...chunks);
}

const maxVolumeBytes = 4 + 2 + Format.maxEntries * (1 + Format.maxNameBytes + 12) + Format.contentCapBytes;
const maxStateBytes = (maxHops) =>
  Format.genesisSize + 4 + maxHops * Format.storedHopSize + Format.hopDetailsSize + Format.labelRecordSize + maxVolumeBytes;

export class Envelope {
  /** Reads the outside of any file. Needs no key and decrypts nothing. */
  static parse(file) {
    const m = Format.magic;
    if (!(file instanceof Uint8Array) || file.length < Format.headerSize || !equal(file.subarray(0, 8), m))
      fail('Malformed', 'This is not a disk file.');
    if (file[8] !== Format.version) fail('UnsupportedVersion', `This disk uses format version ${file[8]}; this reader knows version ${Format.version}.`);
    const flags = file[9];
    if ((flags & ~3) !== 0 || file[10] !== 0 || file[11] !== 0) fail('Malformed', 'The file header has bits set that this version does not define.');
    const inTransit = (flags & 1) !== 0, isSealed = (flags & 2) !== 0;
    if (isSealed && !inTransit) fail('Malformed', 'A disk can only be sealed while in transit.');
    const payloadLength = view(file).getUint32(12, true);
    const bodyStart = Format.headerSize + (inTransit ? Format.hopSize : 0);
    if (file.length < bodyStart || file.length - bodyStart < payloadLength) fail('Malformed', 'The file is cut short.');
    if (file.length - bodyStart > payloadLength) fail('Malformed', 'The file has extra data at the end.');
    const envelope = new Envelope();
    envelope.header = file.slice(0, Format.headerSize);
    envelope.hop = inTransit ? new Hop(file.subarray(Format.headerSize, bodyStart)) : null;
    envelope.inTransit = inTransit;
    envelope.isSealed = isSealed;
    envelope.payload = file.slice(bodyStart);
    envelope.fileLength = file.length;
    return envelope;
  }

  /** What a carrier can check without opening anything. */
  async checkOutside(params = StampStandard) {
    if (!this.hop) fail('WrongState', 'This disk is not in transit.');
    return { signatureValid: this.hop.verifySignature(), stampValid: await this.hop.verifyStamp(params) };
  }

  /**
   * Opens the payload. Returns { disk, details }: the disk as it was carried (for a disk in transit, as the sender
   * held it, before the envelope's hop is added) and, in transit, the envelope's hop's details, or null at rest.
   * Does not verify the history; callers do.
   */
  openCarried(keyPair, maxHops) {
    let deflated = this.payload;
    if (this.isSealed) {
      if (!keyPair) fail('CannotOpen', 'This disk is sealed. Only its recipient can open it.');
      deflated = unseal(keyPair, concat(this.header, this.hop.bytes), this.payload);
    }
    return readState(inflate(deflated, maxStateBytes(maxHops)), maxHops, this.inTransit);
  }

  /**
   * Puts a state in a file. For a disk in transit the state has to carry the hop's details after its hops, as
   * Disk.serializeState(details) writes them.
   */
  static build(hop, state, isSealed) {
    if (isSealed && !hop) fail('WrongState', 'A disk can only be sealed while in transit.');
    const deflated = deflate(state);
    const header = new Uint8Array(Format.headerSize);
    header.set(Format.magic, 0);
    header[8] = Format.version;
    header[9] = (hop ? 1 : 0) | (isSealed ? 2 : 0);
    view(header).setUint32(12, deflated.length + (isSealed ? 48 : 0), true);
    const payload = isSealed ? seal(hop.to, concat(header, hop.bytes), deflated) : deflated;
    return hop ? concat(header, hop.bytes, payload) : concat(header, payload);
  }
}

// ---- disk -----------------------------------------------------------------------------

const defaults = (options) => ({ stamp: StampStandard, stamps: 'all', maxHops: 100_000, ...options });

/**
 * A disk at rest. "Having" it means being the key at the end of its chain: anyone with the bytes can read them,
 * only the holder can sign the next hop.
 */
export class Disk {
  constructor(genesis, chain, label, volume) {
    this.genesis = genesis;
    this.id = sha256(genesis);
    this.maker = requirePublicKey(genesis.subarray(0, 32));
    this.madeAt = readTime(genesis, 48);
    /** @type {Hop[]} */
    this.chain = chain;
    this.label = label;
    this.volume = volume;
  }

  get idHex() { return toHex(this.id); }
  get holder() { return this.chain.length ? this.chain[this.chain.length - 1].to : this.maker; }
  get tip() { return this.chain.length ? this.chain[this.chain.length - 1].hash : this.id; }

  /** Makes a new, empty disk. Minting is free. */
  static mint(keyPair, labelPixels = null, now = nowSeconds()) {
    const genesis = new Uint8Array(Format.genesisSize);
    genesis.set(keyPair.publicKey, 0);
    genesis.set(randomBytes(16), 32);
    writeTime(genesis, 48, now);
    genesis.set(keyPair.sign(concat(GENESIS_TAG, genesis.subarray(0, 56))), 56);
    const id = sha256(genesis);
    const label = new Label(makeLabel(keyPair, id, id, labelPixels ?? blankLabelPixels()));
    return new Disk(genesis, [], label, new Volume());
  }

  #requireHolder(keyPair) {
    if (!equal(keyPair.publicKey, this.holder))
      fail('NotHolder', "Only the current holder can do that. This disk's chain ends at a different key.");
  }

  /** Replaces the label. The old one is gone; the new one is attributed to the holder. */
  setLabel(keyPair, pixels) {
    this.#requireHolder(keyPair);
    this.label = new Label(makeLabel(keyPair, this.id, this.tip, pixels));
  }

  /**
   * Signs the disk over and returns the file to send. Computes the stamp, so it takes a few seconds.
   * The disk object is unchanged: an honest client removes it from the caddy once the file is written.
   * options: { sealed = true, stamp = StampStandard, now, onTry(count) }
   */
  async send(keyPair, to, options = {}) {
    this.#requireHolder(keyPair);
    requirePublicKey(to, 'BadKey');
    const details = HopDetails.create(this.tip, this.volume.hash(), this.label.hash);
    const hop = await Hop.create(keyPair, to, details, options.now ?? nowSeconds(), options.stamp ?? StampStandard, options.onTry ?? null);
    const file = Envelope.build(hop, this.serializeState(details), options.sealed ?? true);
    return { file, hop, tries: hop.tries };
  }

  /** Takes delivery of a disk in transit. The result is a disk held by keyPair. */
  static async receive(file, keyPair, options = {}) {
    const o = defaults(options);
    const envelope = Envelope.parse(file);
    const hop = envelope.hop ?? fail('WrongState', 'This disk is not in transit, so there is nothing to receive.');
    if (!equal(hop.to, keyPair.publicKey)) fail('NotRecipient', 'This disk is addressed to a different key.');
    if (!hop.verifySignature()) fail('BadSignature', "The sender's signature on the envelope is not valid.");
    if (o.stamps !== 'none' && !(await hop.verifyStamp(o.stamp))) fail('BadStamp', 'The envelope is not stamped.');
    const { disk, details } = envelope.openCarried(keyPair, o.maxHops);
    await disk.#accept(hop.withDetails(details), o);
    return disk;
  }

  /**
   * Reads a disk that was sent open, without being its recipient. Returns { carried, hop }: the disk as the sender
   * held it, and the envelope's hop with its details.
   */
  static async readOpenTransit(file, options = {}) {
    const o = defaults(options);
    const envelope = Envelope.parse(file);
    const hop = envelope.hop ?? fail('WrongState', 'This disk is not in transit.');
    if (envelope.isSealed) fail('CannotOpen', 'This disk is sealed. Only its recipient can open it.');
    if (!hop.verifySignature()) fail('BadSignature', "The sender's signature on the envelope is not valid.");
    if (o.stamps !== 'none' && !(await hop.verifyStamp(o.stamp))) fail('BadStamp', 'The envelope is not stamped.');
    const { disk: carried, details } = envelope.openCarried(null, o.maxHops);
    const full = hop.withDetails(details);
    // Everything is verified on a copy, so `carried` stays as the sender held it.
    await Disk.parseState(carried.serializeState(), o.maxHops).#accept(full, o);
    return { carried, hop: full };
  }

  async #accept(hop, o) {
    await this.verify({ ...o, stamps: o.stamps === 'all' ? 'all' : 'none' });
    if (!hop.matchesDetails) fail('Tampered', "The envelope's details are not what the sender signed.");
    const details = hop.details;
    if (!equal(details.prev, this.tip)) fail('BrokenChain', "The envelope does not follow from the disk's history.");
    if (!equal(hop.from, this.holder)) fail('BrokenChain', 'The sender was not holding this disk.');
    if (!equal(details.volumeHash, this.volume.hash())) fail('Tampered', 'The contents are not what the sender signed.');
    if (!equal(details.labelHash, this.label.hash)) fail('Tampered', 'The label is not what the sender signed.');
    // The incoming hop counts too, or a disk received at the ceiling would be refused the next time it is read.
    if (this.chain.length >= o.maxHops) fail('Malformed', 'With this hop the chain would be longer than this reader accepts.');
    this.chain.push(hop);
  }

  /** options: { stamp = StampStandard, stamps: 'all' | 'latest' | 'none' } */
  async verify(options = {}) {
    const o = defaults(options);
    if (!verifySignature(this.maker, concat(GENESIS_TAG, this.genesis.subarray(0, 56)), this.genesis.subarray(56, 120)))
      fail('BadSignature', "The maker's signature on the disk is not valid.");
    let holder = this.maker, prev = this.id;
    let labelPosition = equal(this.label.setAt, this.id) ? -1 : null;
    for (let i = 0; i < this.chain.length; i++) {
      const hop = this.chain[i];
      if (!hop.matchesDetails) fail('Tampered', `The details of hop ${i + 1} are not what its sender signed.`);
      if (!equal(hop.details.prev, prev)) fail('BrokenChain', `Hop ${i + 1} does not follow from the one before it.`);
      if (!equal(hop.from, holder)) fail('BrokenChain', `Hop ${i + 1} is signed by a key that was not holding the disk.`);
      if (!hop.verifySignature()) fail('BadSignature', `The signature on hop ${i + 1} is not valid.`);
      const check = o.stamps === 'all' || (o.stamps === 'latest' && i === this.chain.length - 1);
      if (check && !(await hop.verifyStamp(o.stamp))) fail('BadStamp', `Hop ${i + 1} is not stamped.`);
      holder = hop.to;
      prev = hop.hash;
      if (labelPosition === null && equal(this.label.setAt, prev)) labelPosition = i;
    }
    if (labelPosition === null) fail('BadLabel', "The label was not set at any point in this disk's history.");
    if (!this.label.verifySignature(this.id)) fail('BadSignature', 'The signature on the label is not valid.');
    const expected = labelPosition < 0 ? this.maker : this.chain[labelPosition].to;
    if (!equal(this.label.setter, expected)) fail('BadLabel', 'The label is signed by a key that was not holding the disk at the time.');
    for (let i = labelPosition + 1; i < this.chain.length; i++) {
      if (!equal(this.chain[i].details.labelHash, this.label.hash))
        fail('BadLabel', `The label claims to be untouched since it was set, but hop ${i + 1} carried a different one.`);
    }
  }

  /** Index into custody() of the holder who set the current label. */
  get labelSetByCustodyIndex() {
    if (equal(this.label.setAt, this.id)) return 0;
    const i = this.chain.findIndex((hop) => equal(this.label.setAt, hop.hash));
    return i < 0 ? -1 : i + 1;
  }

  /** Everyone who has held the disk, oldest first. Entry 0 is the maker. */
  custody() {
    const list = [{ holder: this.maker, since: this.madeAt, receivedFrom: null, senderChangedContents: null, senderChangedLabel: null }];
    this.chain.forEach((hop, i) => {
      list.push({
        holder: hop.to,
        since: hop.time,
        receivedFrom: hop.from,
        senderChangedContents: !equal(hop.details.volumeHash, i === 0 ? EMPTY_VOLUME_HASH : this.chain[i - 1].details.volumeHash),
        senderChangedLabel: i === 0 ? null : !equal(hop.details.labelHash, this.chain[i - 1].details.labelHash),
      });
    });
    return list;
  }

  /**
   * The state as a file carries it: genesis(120) hopCount(u32) hops(304 each: hop(176) details(128)), then, in
   * transit only, the envelope's hop's details(128), then label(307,328) and volume. `transitDetails` are those
   * details; null for a disk at rest.
   */
  serializeState(transitDetails = null) {
    const count = new Uint8Array(4);
    view(count).setUint32(0, this.chain.length, true);
    const hops = this.chain.flatMap((hop) => [hop.bytes, hop.details.bytes]);
    const extra = transitDetails ? [transitDetails.bytes] : [];
    return concat(this.genesis, count, ...hops, ...extra, this.label.record, this.volume.serialize());
  }

  /** Parses the state of a disk at rest. */
  static parseState(state, maxHops = 100_000) {
    return readState(state, maxHops, false).disk;
  }
}

/**
 * Reads one state. Returns { disk, details }: a state in transit has the envelope's hop's details after the hops,
 * returned beside the disk; at rest details is null.
 */
function readState(state, maxHops, inTransit) {
  const short = () => fail('Malformed', 'The file ends before the disk does.');
  if (state.length < Format.genesisSize + 4) short();
  const genesis = state.slice(0, Format.genesisSize);
  const hopCount = view(state).getUint32(Format.genesisSize, true);
  if (hopCount > maxHops) fail('Malformed', `The disk claims ${hopCount.toLocaleString('en-US')} hops, more than this reader accepts.`);
  let at = Format.genesisSize + 4;
  const detailsBytes = inTransit ? Format.hopDetailsSize : 0;
  if (at + hopCount * Format.storedHopSize + detailsBytes + Format.labelRecordSize > state.length) short();
  const chain = [];
  for (let i = 0; i < hopCount; i++, at += Format.storedHopSize) {
    const details = new HopDetails(state.subarray(at + Format.hopSize, at + Format.storedHopSize));
    chain.push(new Hop(state.subarray(at, at + Format.hopSize), details));
  }
  let transitDetails = null;
  if (inTransit) {
    transitDetails = new HopDetails(state.subarray(at, at + Format.hopDetailsSize));
    at += Format.hopDetailsSize;
  }
  const label = new Label(state.subarray(at, at + Format.labelRecordSize));
  at += Format.labelRecordSize;
  const { volume, end } = Volume.read(state, at);
  if (end !== state.length) fail('Malformed', "There is extra data after the disk's contents.");
  return { disk: new Disk(genesis, chain, label, volume), details: transitDetails };
}

/** The copy in your own caddy. */
export const saveAtRest = (disk) => Envelope.build(null, disk.serializeState(), false);

export async function loadAtRest(file, options = {}) {
  const o = defaults(options);
  const envelope = Envelope.parse(file);
  if (envelope.inTransit) fail('WrongState', 'This disk is in transit. Receive it first.');
  const { disk } = envelope.openCarried(null, o.maxHops);
  await disk.verify(o);
  return disk;
}

// ---- forks ----------------------------------------------------------------------------

/**
 * True if the two hops with their details, on their own, prove a double hand-off: each hop matches its details, the
 * details have the same prev, the same key signed both, both signatures are valid, and the 176 bytes of the hops
 * differ. A hop whose details are not known proves nothing.
 */
export function isForkPair(x, y) {
  return !equal(x.bytes, y.bytes) && x.matchesDetails && y.matchesDetails && equal(x.details.prev, y.details.prev)
    && equal(x.from, y.from) && x.verifySignature() && y.verifySignature();
}

/** Compares two histories of the same disk. Null if one is just an older copy of the other. */
export function findFork(chainA, chainB) {
  const shared = Math.min(chainA.length, chainB.length);
  for (let i = 0; i < shared; i++) {
    if (equal(chainA[i].bytes, chainB[i].bytes)) continue;
    return isForkPair(chainA[i], chainB[i]) ? { by: chainA[i].from, hopNumber: i + 1, first: chainA[i], second: chainB[i] } : null;
  }
  return null;
}

// ---- wrappers ---------------------------------------------------------------------------
// A disk file is binary. Two wrappers get it through channels that only take text or common file types.

const ARMOR_BEGIN = '-----BEGIN FLOPPY-----';
const ARMOR_END = '-----END FLOPPY-----';

function toBase64(bytes) {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

function fromBase64(str) {
  const binary = atob(str);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) out[i] = binary.charCodeAt(i);
  return out;
}

/** A disk as text: base64 between two marker lines. For pasting into anything that carries text. */
export function armor(file) {
  const lines = toBase64(file).match(/.{1,64}/g) ?? [];
  return [ARMOR_BEGIN, ...lines, ARMOR_END, ''].join('\n');
}

export function unarmor(str) {
  const begin = str.indexOf(ARMOR_BEGIN), end = str.indexOf(ARMOR_END);
  if (begin < 0 || end < begin) fail('Malformed', 'That text does not contain a disk.');
  const body = str.slice(begin + ARMOR_BEGIN.length, end).replace(/[^A-Za-z0-9+/=]/g, '');
  try {
    return fromBase64(body);
  } catch {
    fail('Malformed', 'The disk text is damaged.');
  }
}

/** A zip holding one disk file, stored. */
export function zipDisk(name, file) {
  return zipSync({ [name.endsWith(Format.fileExtension) ? name : name + Format.fileExtension]: [file, { level: 0 }] });
}

/** A zip holding one ordinary file. */
export function zipFile(name, data) {
  return zipSync({ [name]: [data, { level: 6 }] });
}

/** What macOS adds to a zip it makes: the folder __MACOSX and "._" files holding each file's extra attributes. */
const isMacMetadata = (name) => name.startsWith('__MACOSX/') || name.split('/').pop().startsWith('._');

/** Accepts a raw disk file, a zip with one disk in it, or armored text, and returns the raw disk file. */
export function unwrap(bytes) {
  if (bytes.length >= 8 && equal(bytes.subarray(0, 8), Format.magic)) return bytes;
  if (bytes.length >= 4 && bytes[0] === 0x50 && bytes[1] === 0x4b && bytes[2] === 0x03 && bytes[3] === 0x04) {
    let files;
    try {
      files = unzipSync(bytes, { filter: (f) => f.name.toLowerCase().endsWith(Format.fileExtension) && !isMacMetadata(f.name) && f.originalSize <= 64 * 1024 * 1024 });
    } catch {
      fail('Malformed', 'That zip file is damaged.');
    }
    const names = Object.keys(files);
    if (names.length !== 1) fail('Malformed', names.length ? 'That zip holds more than one disk. Unzip it and open them one at a time.' : 'That zip does not hold a disk.');
    return files[names[0]];
  }
  let asText = null;
  try { asText = strictUtf8.decode(bytes.subarray(0, Math.min(bytes.length, 8 * 1024 * 1024))); } catch { /* not text */ }
  if (asText && asText.includes(ARMOR_BEGIN)) return unarmor(asText);
  fail('Malformed', 'This is not a disk file.');
}

// ---- conventions an app may share ----------------------------------------------------------

/**
 * The colour of a disk's plastic. Not stored anywhere: it is picked from the disk ID, so the same disk is the
 * same colour for everyone who ever holds it.
 */
export const SHELL_COLOURS = Object.freeze([
  ['charcoal', '#23252b'], ['slate', '#5b6470'], ['bone', '#d8d2c2'], ['red', '#c0392b'], ['orange', '#dd7a1e'],
  ['yellow', '#e6b422'], ['green', '#2e8b57'], ['teal', '#1f8a8a'], ['blue', '#2456c5'], ['violet', '#6b4bb0'],
]);
export const shellColour = (diskId) => SHELL_COLOURS[diskId[0] % SHELL_COLOURS.length];
