// The .floppy format, version 3, in JavaScript. See spec/dot-floppy.txt.
// A second implementation of the same bytes as the C# library; test/format.test.mjs checks they agree.

import { ed25519, x25519 } from '@noble/curves/ed25519.js';
import { sha256 as nobleSha256 } from '@noble/hashes/sha2.js';
import { hkdf } from '@noble/hashes/hkdf.js';
import { argon2id as argon2idJs } from '@noble/hashes/argon2.js';
import { chacha20poly1305 } from '@noble/ciphers/chacha.js';
import { argon2id as argon2idWasm } from 'hash-wasm';
import { deflateSync, Inflate, zipSync, unzipSync } from 'fflate';

// ---- constants ------------------------------------------------------------------

/**
 * Constants of format version 3. Records have no fixed sizes: keys, signatures and stamps say their own lengths.
 * A suite 1 key is 35 bytes in a record and a suite 1 signature 66, so with a kind 1 stamp a genesis record is 125
 * bytes, a hop 193 and a label record 307,333.
 */
export const Format = Object.freeze({
  fileExtension: '.floppy',
  mediaType: 'application/vnd.floppynet.floppy',
  publicKeyPrefix: 'floppy:',
  secretKeyPrefix: 'floppy-secret:',
  magic: Uint8Array.of(0x89, 0x46, 0x4c, 0x50, 0x0d, 0x0a, 0x1a, 0x0a),
  version: 3,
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
  /** Ed25519 signing, X25519 sealing with HKDF-SHA256 and ChaCha20-Poly1305. */
  suite1: 1,
  /** A suite 1 public key or seed. */
  suite1KeySize: 32,
  suite1SignatureSize: 64,
  /** Argon2id over the hop. */
  stampKind1: 1,
  /** memoryKiB(u32) passes(1) bits(1) nonce(8) */
  stampKind1Size: 14,
  /** salt(32) prev(32) volumeHash(32) labelHash(32). The hop commits to them; they travel inside the payload. */
  hopDetailsSize: 128,
  /** This reader's ceiling, not a format limit: the longest key, signature or stamp it takes, whatever its suite or kind. */
  maxFieldBytes: 16_384,
  /** This reader's ceiling, not a format limit: the most bytes of hops, details included, it takes in one state. */
  maxChainBytes: 64 * 1024 * 1024,
});

/**
 * The recommended stamp, and this reader's minimum for an envelope's stamp: kind 1, 32 MiB, one pass, 5 leading zero
 * bits. These numbers are a starting point to tune on real phones, not a measured optimum.
 */
export const StampStandard = Object.freeze({ memoryKiB: 32 * 1024, iterations: 1, difficultyBits: 5 });

/** This reader's ceiling: checking a stamp costs one hash at its own parameters, so it refuses costlier ones. */
export const StampCeiling = Object.freeze({ memoryKiB: 1024 * 1024, iterations: 16, difficultyBits: 255 });

const text = new TextEncoder();
const strictUtf8 = new TextDecoder('utf-8', { fatal: true });
const KEY_TAG = text.encode('floppynet/key/v3\0');
const GENESIS_TAG = text.encode('floppynet/genesis/v3\0');
const HOP_TAG = text.encode('floppynet/hop/v3\0');
const DETAILS_TAG = text.encode('floppynet/details/v3\0');
const LABEL_TAG = text.encode('floppynet/label/v3\0');
const SEAL_INFO = text.encode('floppynet/seal/v3');
const STAMP_SALT = text.encode('floppynet-stamp3');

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
const u16 = (n) => Uint8Array.of(n & 0xff, n >>> 8);

function randomBytes(n) {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

/**
 * Reads records field by field from bytes, from `at` on. Every length is checked against this reader's ceilings
 * before anything is read for it. A read past the end is malformed.
 */
class RecordReader {
  constructor(bytes, at = 0) {
    this.bytes = bytes;
    this.at = at;
  }

  read(count) {
    if (this.at + count > this.bytes.length) fail('Malformed', 'The file ends before the disk does.');
    const out = this.bytes.subarray(this.at, this.at + count);
    this.at += count;
    return out;
  }

  byte() { return this.read(1)[0]; }
  u16() { const b = this.read(2); return b[0] | (b[1] << 8); }

  field(length) {
    if (length > Format.maxFieldBytes)
      fail('Malformed', `A key, signature or stamp of ${grouped(length)} bytes is longer than this reader accepts.`);
    return this.read(length);
  }

  /** suite(1) length(u16) bytes. Returns the whole encoding. A key of a suite this reader implements is checked here. */
  key(what) {
    const start = this.at;
    const suite = this.byte();
    this.field(this.u16());
    const encoded = this.bytes.slice(start, this.at);
    try {
      return checkKey(encoded);
    } catch (e) {
      if (e instanceof FloppynetError && e.code === 'BadKey') fail('Malformed', `${what} is not a valid key.`);
      throw e;
    }
  }

  /** length(u16) bytes, by `signer`; for a suite this reader implements the length is checked. */
  signature(signer) {
    const length = this.u16();
    if (isSupportedSuite(keySuite(signer)) && length !== signatureSize(keySuite(signer)))
      fail('Malformed', 'A signature is the wrong length for its key.');
    return this.field(length);
  }

  /** kind(1) length(u16) bytes. */
  stamp() {
    const start = this.at;
    const kind = this.byte();
    const bytes = this.field(this.u16());
    return parseStamp(kind, bytes, this.bytes.subarray(start, this.at));
  }
}

const grouped = (n) => n.toLocaleString('en-US');

// ---- suites and keys ------------------------------------------------------------------
// A public key is passed around as its record encoding: suite(1) length(u16) bytes, a Uint8Array. Two keys are the
// same key when their encodings are the same bytes, so equal() compares keys.

/** True if this reader implements the suite. */
export const isSupportedSuite = (suite) => suite === Format.suite1;

const notImplemented = (suite) =>
  new FloppynetError('Unsupported', `This uses a key of suite ${suite}, which this version of Floppynet doesn't know. A newer version may.`);

function signatureSize(suite) {
  if (suite === Format.suite1) return Format.suite1SignatureSize;
  throw notImplemented(suite);
}

/** The suite of an encoded key. */
export const keySuite = (key) => key[0];
/** The key's own bytes, without its suite and length. */
export const keyBytes = (key) => key.subarray(3);

function isValidEd25519(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length !== 32) return false;
  try {
    const point = ed25519.Point.fromBytes(bytes);
    return !point.isSmallOrder() && point.isTorsionFree();
  } catch {
    return false;
  }
}

/**
 * The record encoding of a key: suite(1) length(u16) bytes. Throws BadKey for suite 0 or 255, and for a suite 1 key
 * that is not 32 bytes or not a point of full order. A key of a suite this reader does not implement is taken as it is.
 */
export function encodeKey(suite, bytes) {
  if (!Number.isInteger(suite) || suite < 0 || suite > 255) fail('BadKey', 'A suite is a number from 1 to 254.');
  if (suite === 0 || suite === 255) fail('BadKey', `Suite ${suite} is reserved.`);
  if (!(bytes instanceof Uint8Array) || bytes.length > 0xffff) fail('BadKey', 'A key is at most 65,535 bytes.');
  if (suite === Format.suite1) {
    if (bytes.length !== Format.suite1KeySize) fail('BadKey', 'A suite 1 public key is 32 bytes.');
    if (!isValidEd25519(bytes)) fail('BadKey', 'Not a valid public key.');
  }
  return concat(Uint8Array.of(suite), u16(bytes.length), bytes);
}

/** Checks a whole key encoding and returns a copy. Throws BadKey. */
function checkKey(encoded) {
  if (!(encoded instanceof Uint8Array) || encoded.length < 3) fail('BadKey', 'Not a key.');
  const length = encoded[1] | (encoded[2] << 8);
  if (encoded.length !== 3 + length) fail('BadKey', 'Not a key: its length does not match.');
  return encodeKey(encoded[0], encoded.slice(3));
}

/** True for a well-formed key encoding: for suite 1, a point on the curve with full order. */
export function isValidPublicKey(key) {
  try {
    checkKey(key);
    return true;
  } catch {
    return false;
  }
}

/** Verifies a signature under the key's suite. Throws Unsupported for a suite this reader does not implement. */
function verifyWith(key, message, signature) {
  if (keySuite(key) !== Format.suite1) throw notImplemented(keySuite(key));
  try {
    return ed25519.verify(signature, message, keyBytes(key), { zip215: false });
  } catch {
    return false;
  }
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

/** Lowercases ASCII letters only. */
const asciiLower = (s) => s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
/** Removes characters with the Unicode White_Space property from both ends. */
const trimWhiteSpace = (s) => String(s).replace(/^\p{White_Space}+|\p{White_Space}+$/gu, '');

/** First two bytes of SHA-256(tag("floppynet/key/v3") || prefix || suite || key). */
const keyChecksum = (prefix, body) => sha256(KEY_TAG, text.encode(prefix), body).subarray(0, 2);

/** prefix + base32(suite || key || checksum). Key text has no length field: the suite gives the key's length. */
function keyText(prefix, suite, key) {
  const body = concat(Uint8Array.of(suite), key);
  return prefix + base32Encode(concat(body, keyChecksum(prefix, body)));
}

/** Returns the base32 bytes after the prefix, or null if the text does not start with it or is not base32. */
function keyTextBytes(prefix, str) {
  const trimmed = trimWhiteSpace(str);
  if (asciiLower(trimmed.slice(0, prefix.length)) !== prefix) return { prefixed: false, decoded: null };
  return { prefixed: true, decoded: base32Decode(trimmed.slice(prefix.length)) };
}

/** Reads key text. Returns { suite, key }. Throws BadKey, or Unsupported for a well-formed key of a suite this reader does not implement. */
function parseKeyText(prefix, str, what) {
  const { prefixed, decoded } = keyTextBytes(prefix, str);
  if (!prefixed) fail('BadKey', `A ${what} starts with "${prefix}".`);
  if (!decoded || decoded.length < 3) fail('BadKey', `That ${what} is the wrong length or has characters that don't belong.`);
  const body = decoded.subarray(0, decoded.length - 2);
  if (!equal(decoded.subarray(decoded.length - 2), keyChecksum(prefix, body)))
    fail('BadKey', `That ${what} has a typo in it: the checksum doesn't match.`);
  const suite = body[0];
  if (suite === 0 || suite === 255) fail('BadKey', `That ${what} names suite ${suite}, which is reserved.`);
  if (!isSupportedSuite(suite)) throw notImplemented(suite);
  if (body.length - 1 !== Format.suite1KeySize) fail('BadKey', `That ${what} is the wrong length.`);
  return { suite, key: body.slice(1) };
}

/** The string people paste to each other: prefix, then base32 of the suite, the key and a two-byte checksum. */
export const publicKeyToString = (key) => keyText(Format.publicKeyPrefix, keySuite(key), keyBytes(key));

/** Shortened form for display only. */
export function shortKey(key) {
  const body = publicKeyToString(key).slice(Format.publicKeyPrefix.length);
  return `${Format.publicKeyPrefix}${body.slice(0, 6)}..${body.slice(-4)}`;
}

/** Reads public key text into a key encoding. Throws BadKey, or Unsupported for a key of a suite this reader does not implement. */
export function parsePublicKey(str) {
  const { suite, key } = parseKeyText(Format.publicKeyPrefix, str, 'public key');
  return encodeKey(suite, key);
}

/** A suite 1 signing key: an Ed25519 seed. The same key opens disks sealed to its public half. */
export class KeyPair {
  #seed;
  constructor(seed) {
    if (!(seed instanceof Uint8Array) || seed.length !== Format.suite1KeySize) fail('BadKey', 'A secret key seed is 32 bytes.');
    this.#seed = seed.slice();
    this.suite = Format.suite1;
    /** The public key as records write it: suite(1) length(u16) bytes. */
    this.publicKey = encodeKey(Format.suite1, ed25519.getPublicKey(this.#seed));
  }
  static generate() { return new KeyPair(randomBytes(32)); }
  static fromSecretString(str) { return new KeyPair(parseKeyText(Format.secretKeyPrefix, str, 'secret key').key); }

  /**
   * Reads a secret key an app kept for its own user: key text of this version, or the version 2 form (prefix, then
   * base32 of seed(32) and SHA-256(prefix || seed)[0..2]), which older apps wrote. The seed is the same either way.
   * Returns { keyPair, old }: old says the text was the old form, so the caller can write it back as toSecretString().
   * For keys an app kept, not for text a person pastes.
   */
  static parseKeptSecret(str) {
    try {
      return { keyPair: KeyPair.fromSecretString(str), old: false };
    } catch (e) {
      if (!(e instanceof FloppynetError) || e.code !== 'BadKey') throw e;
      const prefix = Format.secretKeyPrefix;
      const { decoded } = keyTextBytes(prefix, str);
      if (!decoded || decoded.length !== 34
        || !equal(decoded.subarray(32), sha256(text.encode(prefix), decoded.subarray(0, 32)).subarray(0, 2))) throw e;
      return { keyPair: new KeyPair(decoded.slice(0, 32)), old: true };
    }
  }

  toSecretString() { return keyText(Format.secretKeyPrefix, this.suite, this.#seed); }
  toString() { return publicKeyToString(this.publicKey); }
  /** A bare signature, 64 bytes. */
  sign(message) { return ed25519.sign(message, this.#seed); }
  /** The signature as records write it: length(u16) bytes. */
  signEncoded(message) { const signature = this.sign(message); return concat(u16(signature.length), signature); }
  /** The X25519 secret that opens disks sealed to this key. */
  sealingSecret() { return ed25519.utils.toMontgomerySecret(this.#seed); }
}

// ---- sealing ------------------------------------------------------------------------

/** Suite 1 sealing overhead: ephemeral public key(32) and tag(16). */
const SEAL_OVERHEAD = 48;

function sealKey(shared, ephemeralPublic, recipientX) {
  if (shared.every((b) => b === 0)) return null;
  return hkdf(nobleSha256, shared, concat(ephemeralPublic, recipientX), SEAL_INFO, 32);
}

/** Seals under the suite of the recipient's key. Throws Unsupported for a suite this reader does not implement. */
function seal(recipient, aad, plaintext) {
  if (keySuite(recipient) !== Format.suite1) throw notImplemented(keySuite(recipient));
  const ephemeralSecret = randomBytes(32);
  const ephemeralPublic = x25519.getPublicKey(ephemeralSecret);
  const recipientX = ed25519.utils.toMontgomery(keyBytes(recipient));
  const key = sealKey(x25519.getSharedSecret(ephemeralSecret, recipientX), ephemeralPublic, recipientX);
  if (!key) fail('BadKey', "The recipient's key cannot be sealed to.");
  return concat(ephemeralPublic, chacha20poly1305(key, new Uint8Array(12), aad).encrypt(plaintext));
}

function unseal(keyPair, recipient, aad, sealed) {
  if (keySuite(recipient) !== Format.suite1) throw notImplemented(keySuite(recipient));
  if (sealed.length < SEAL_OVERHEAD) fail('Malformed', 'Sealed payload is too short.');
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

/**
 * Argon2id over a hop's bytes from its start through the nonce (everything the signature covers), at the given
 * parameters. Uses WebAssembly where it can, plain JavaScript where it cannot.
 */
export async function stampHash(hopSigned, params = StampStandard) {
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

/** Fills in the 8-byte nonce that ends `hopSigned` so the stamp checks out. Calls onTry(count, ok) after each attempt. */
export async function mineStamp(hopSigned, params = StampStandard, onTry = null) {
  const nonce = hopSigned.subarray(hopSigned.length - 8);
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

/** True if every parameter of `params` is at least the minimum's. */
export const stampMeets = (params, minimum) =>
  params.memoryKiB >= minimum.memoryKiB && params.iterations >= minimum.iterations && params.difficultyBits >= minimum.difficultyBits;

/** True if memory and passes are at most the ceiling's. */
export const stampWithin = (params, ceiling) => params.memoryKiB <= ceiling.memoryKiB && params.iterations <= ceiling.iterations;

/**
 * A hop's stamp as written: kind(1) length(u16) bytes. Kind 1 is memoryKiB(u32) passes(1) bits(1) nonce(8).
 * Returns { kind, encoded, bytes, params, nonce }: params ({ memoryKiB, iterations, difficultyBits }) and nonce are
 * null for a kind this reader does not implement.
 */
function parseStamp(kind, bytes, encoded) {
  if (kind === 0 || kind === 255) fail('Malformed', `Stamp kind ${kind} is reserved.`);
  const stamp = { kind, encoded: encoded.slice(), bytes: bytes.slice(), params: null, nonce: null };
  if (kind !== Format.stampKind1) return stamp;
  if (bytes.length !== Format.stampKind1Size) fail('Malformed', 'A kind 1 stamp is 14 bytes.');
  const memoryKiB = view(bytes).getUint32(0, true);
  if (memoryKiB < 8 || bytes[4] === 0) fail('Malformed', 'A kind 1 stamp needs at least 8 KiB and one pass.');
  stamp.params = Object.freeze({ memoryKiB, iterations: bytes[4], difficultyBits: bytes[5] });
  stamp.nonce = stamp.bytes.subarray(6, 14);
  return stamp;
}

/** A kind 1 stamp's encoding with a zero nonce: kind(1) length(u16) memory(4) passes(1) bits(1) nonce(8). */
function kind1Template(params) {
  const { memoryKiB, iterations, difficultyBits } = params;
  if (!Number.isInteger(memoryKiB) || memoryKiB < 8 || memoryKiB > 0xffffffff || !Number.isInteger(iterations) || iterations < 1
    || iterations > 255 || !Number.isInteger(difficultyBits) || difficultyBits < 0 || difficultyBits > 255)
    throw new RangeError('A kind 1 stamp needs at least 8 KiB, 1 to 255 passes and 0 to 255 bits.');
  const encoded = new Uint8Array(3 + Format.stampKind1Size);
  encoded[0] = Format.stampKind1;
  encoded.set(u16(Format.stampKind1Size), 1);
  view(encoded).setUint32(3, memoryKiB, true);
  encoded[7] = iterations;
  encoded[8] = difficultyBits;
  return encoded;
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
    /** SHA-256(tag("floppynet/details/v3") || details): the value the hop carries as its commitment. */
    this.commitment = sha256(DETAILS_TAG, this.bytes);
  }

  /** New details with a salt from the platform's secure random source. */
  static create(prev, volumeHash, labelHash) {
    return new HopDetails(concat(randomBytes(32), prev, volumeHash, labelHash));
  }
}

/**
 * One change of hands: from(key) to(key) commitment(32) time(8) stamp signature. Keys, stamp and signature say their
 * own lengths (193 bytes for suite 1 keys and a kind 1 stamp).
 * The signature is by `from`, under its suite, over the tag and every byte before it; a kind 1 stamp is an Argon2id
 * hash of the same bytes. `details` are the HopDetails the hop commits to, where they are known: always for a hop in a
 * disk's chain, and for an envelope's hop once its payload has been opened. They are null for an envelope's hop read
 * from the outside alone.
 */
export class Hop {
  /** Reads a hop that fills `bytes` exactly. */
  constructor(bytes, details = null) {
    const reader = new RecordReader(bytes.slice());
    Hop.#fill(this, reader);
    if (reader.at !== bytes.length) fail('Malformed', 'A hop has extra bytes after its signature.');
    this.details = details;
  }

  static #fill(hop, reader) {
    const start = reader.at;
    hop.from = reader.key("The sender's key");
    hop.to = reader.key("The recipient's key");
    hop.commitment = reader.read(32).slice();
    hop.time = readTime(reader.read(8), 0);
    hop.stamp = reader.stamp();
    hop.signedLength = reader.at - start;
    hop.signature = reader.signature(hop.from).slice();
    hop.bytes = reader.bytes.slice(start, reader.at);
    hop.hash = sha256(hop.bytes);
  }

  /** Reads one hop from a record reader, leaving the reader after it. */
  static read(reader) {
    const hop = Object.create(Hop.prototype);
    Hop.#fill(hop, reader);
    hop.details = null;
    return hop;
  }

  /** Every byte before the signature: what is signed and what is stamped. */
  get signedBytes() { return this.bytes.subarray(0, this.signedLength); }
  /** The nonce of a kind 1 stamp; null for a kind this reader does not implement. */
  get nonce() { return this.stamp.nonce; }

  /** The same hop with its details attached. Whether they match the commitment is checked by verification, not here. */
  withDetails(details) {
    const hop = Object.assign(Object.create(Hop.prototype), this);
    hop.details = details;
    return hop;
  }

  /** True if the hop's details are known and hash to its commitment. */
  get matchesDetails() { return this.details !== null && equal(this.details.commitment, this.commitment); }

  /** Throws Unsupported if the sender's suite is one this reader does not implement. */
  verifySignature() { return verifyWith(this.from, concat(HOP_TAG, this.signedBytes), this.signature); }

  /**
   * True if the stamp is valid at the parameters it states. Throws Unsupported for a stamp kind this reader does not
   * implement. Whether those parameters are enough is the caller's question.
   */
  verifyStamp() {
    if (this.stamp.kind !== Format.stampKind1)
      throw new FloppynetError('Unsupported', `This disk carries a stamp of kind ${this.stamp.kind}, which this version of Floppynet doesn't know. A newer version may.`);
    return checkStamp(this.signedBytes, this.stamp.params);
  }

  /** Builds the hop for the given details with a kind 1 stamp at `params`, stamps it and signs it. The stamp is the slow part. */
  static async create(keyPair, to, details, time, params = StampStandard, onTry = null) {
    const timeBytes = new Uint8Array(8);
    writeTime(timeBytes, 0, time);
    const signed = concat(keyPair.publicKey, to, details.commitment, timeBytes, kind1Template(params));
    const tries = await mineStamp(signed, params, onTry);
    const hop = new Hop(concat(signed, keyPair.signEncoded(concat(HOP_TAG, signed))), details);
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

// ---- genesis --------------------------------------------------------------------------

/**
 * The record that brings a disk into existence: maker(key) random(16) time(8) signature, 125 bytes for a suite 1
 * maker. The disk's ID is the SHA-256 of the whole record.
 */
class Genesis {
  static read(reader) {
    const start = reader.at;
    const maker = reader.key("The maker's key");
    reader.read(16);
    const time = readTime(reader.read(8), 0);
    const signedLength = reader.at - start;
    const signature = reader.signature(maker).slice();
    const bytes = reader.bytes.slice(start, reader.at);
    return { bytes, maker, time, signedLength, signature };
  }

  /** Reads a genesis record that fills `bytes` exactly. */
  static parse(bytes) {
    const reader = new RecordReader(bytes);
    const genesis = Genesis.read(reader);
    if (reader.at !== bytes.length) fail('Malformed', 'The genesis record has extra bytes after its signature.');
    return genesis;
  }

  static create(keyPair, now) {
    const signed = concat(keyPair.publicKey, randomBytes(16), new Uint8Array(8));
    writeTime(signed, signed.length - 8, now);
    return concat(signed, keyPair.signEncoded(concat(GENESIS_TAG, signed)));
  }
}

// ---- label ----------------------------------------------------------------------------

export function blankLabelPixels() {
  return new Uint8Array(Format.labelPixelBytes).fill(0xff);
}

/** tag("floppynet/label/v3") || diskId || setter's whole key encoding || setAt || SHA-256(pixels) */
function labelMessage(diskId, setter, setAt, pixels) {
  return concat(LABEL_TAG, diskId, setter, setAt, sha256(pixels));
}

function makeLabel(keyPair, diskId, setAt, pixels) {
  if (!(pixels instanceof Uint8Array) || pixels.length !== Format.labelPixelBytes)
    fail('BadLabel', `A label is ${Format.labelWidth}x${Format.labelHeight} pixels of 24-bit RGB.`);
  return concat(pixels, keyPair.publicKey, setAt, keyPair.signEncoded(labelMessage(diskId, keyPair.publicKey, setAt, pixels)));
}

/**
 * The outside of the floppy: pixels(307,200) setter(key) setAt(32) signature; 307,333 bytes for a suite 1 setter.
 * setAt is the chain tip the setter was holding the disk under.
 */
class Label {
  /** Reads a label record that fills `record` exactly. */
  constructor(record) {
    const reader = new RecordReader(record.slice());
    Label.#fill(this, reader);
    if (reader.at !== record.length) fail('Malformed', 'The label record has extra bytes after its signature.');
  }

  static #fill(label, reader) {
    const start = reader.at;
    reader.read(Format.labelPixelBytes);
    label.setter = reader.key("The label's setter");
    label.setAt = reader.read(32).slice();
    label.signature = reader.signature(label.setter).slice();
    label.record = reader.bytes.slice(start, reader.at);
    label.pixels = label.record.subarray(0, Format.labelPixelBytes);
    label.hash = sha256(label.record);
  }

  static read(reader) {
    const label = Object.create(Label.prototype);
    Label.#fill(label, reader);
    return label;
  }

  /** Throws Unsupported if the setter's suite is one this reader does not implement. */
  verifySignature(diskId) { return verifyWith(this.setter, labelMessage(diskId, this.setter, this.setAt, this.pixels), this.signature); }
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
    if (total > cap) fail('Malformed', 'The disk unpacks to more than this reader accepts.');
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

// The most a state can hold within this reader's ceilings, so inflation can be bounded before the state is parsed:
// every key, signature and stamp at most maxFieldBytes, hops (with their details) at most maxChainBytes in all.
const maxVolumeBytes = 4 + 2 + Format.maxEntries * (1 + Format.maxNameBytes + 12) + Format.contentCapBytes;
const maxKeyBytes = 3 + Format.maxFieldBytes;
const maxSignatureBytes = 2 + Format.maxFieldBytes;
const maxGenesisBytes = maxKeyBytes + 16 + 8 + maxSignatureBytes;
const maxStoredHopBytes = 2 * maxKeyBytes + 32 + 8 + 3 + Format.maxFieldBytes + maxSignatureBytes + Format.hopDetailsSize;
const maxLabelBytes = Format.labelPixelBytes + maxKeyBytes + 32 + maxSignatureBytes;
const maxStateBytes = (maxHops) => maxGenesisBytes + 4 + Math.min(Format.maxChainBytes, maxHops * maxStoredHopBytes)
  + Format.hopDetailsSize + maxLabelBytes + maxVolumeBytes;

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
    const hop = inTransit ? Hop.read(new RecordReader(file, Format.headerSize)) : null;
    const bodyStart = Format.headerSize + (hop ? hop.bytes.length : 0);
    if (file.length - bodyStart < payloadLength) fail('Malformed', 'The file is cut short.');
    if (file.length - bodyStart > payloadLength) fail('Malformed', 'The file has extra data at the end.');
    const envelope = new Envelope();
    envelope.header = file.slice(0, Format.headerSize);
    envelope.hop = hop;
    envelope.inTransit = inTransit;
    envelope.isSealed = isSealed;
    envelope.payload = file.slice(bodyStart);
    envelope.fileLength = file.length;
    return envelope;
  }

  /**
   * What a carrier can check without opening anything: the signature, and whether the stamp is of a kind this reader
   * knows, meets `minimum` (the recommended stamp by default), is within this reader's ceiling, and is valid.
   */
  async checkOutside(minimum = StampStandard) {
    if (!this.hop) fail('WrongState', 'This disk is not in transit.');
    const stated = this.hop.stamp.params;
    const stampValid = stated !== null && stampMeets(stated, minimum) && stampWithin(stated, StampCeiling) && (await this.hop.verifyStamp());
    return { signatureValid: this.hop.verifySignature(), stampValid };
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
      deflated = unseal(keyPair, this.hop.to, concat(this.header, this.hop.bytes), this.payload);
    }
    return readState(inflate(deflated, maxStateBytes(maxHops)), maxHops, this.inTransit);
  }

  /**
   * Puts a state in a file. For a disk in transit the state has to carry the hop's details after its hops, as
   * Disk.serializeState(details) writes them.
   */
  static build(hop, state, isSealed) {
    if (isSealed && !hop) fail('WrongState', 'A disk can only be sealed while in transit.');
    if (isSealed && keySuite(hop.to) !== Format.suite1) throw notImplemented(keySuite(hop.to));
    const deflated = deflate(state);
    const header = new Uint8Array(Format.headerSize);
    header.set(Format.magic, 0);
    header[8] = Format.version;
    header[9] = (hop ? 1 : 0) | (isSealed ? 2 : 0);
    view(header).setUint32(12, deflated.length + (isSealed ? SEAL_OVERHEAD : 0), true);
    const payload = isSealed ? seal(hop.to, concat(header, hop.bytes), deflated) : deflated;
    return hop ? concat(header, hop.bytes, payload) : concat(header, payload);
  }
}

// ---- disk -----------------------------------------------------------------------------

/**
 * options: stamp, the least an envelope's stamp must cost to be accepted (stamps further back are checked at what
 * they state); stampCeiling, the most a stamp may cost to check (an envelope's stamp above it is refused, one further
 * back is not checked); stamps, 'all' | 'latest' | 'none'; maxHops, this reader's ceiling on the chain.
 */
const defaults = (options) => ({ stamp: StampStandard, stampCeiling: StampCeiling, stamps: 'all', maxHops: 100_000, ...options });

/** The envelope's signature, then its stamp: a kind this reader knows, costing at least the minimum and no more than the ceiling, and valid. */
async function checkEnvelope(hop, o) {
  if (!hop.verifySignature()) fail('BadSignature', "The sender's signature on the envelope is not valid.");
  if (o.stamps === 'none') return;
  const stated = hop.stamp.params;
  if (stated === null) await hop.verifyStamp(); // throws Unsupported
  if (!stampMeets(stated, o.stamp)) fail('BadStamp', "The envelope's stamp costs less than this reader accepts.");
  if (!stampWithin(stated, o.stampCeiling)) fail('BadStamp', "The envelope's stamp would cost more to check than this reader allows.");
  if (!(await hop.verifyStamp())) fail('BadStamp', 'The envelope is not stamped.');
}

/**
 * A disk at rest. "Having" it means being the key at the end of its chain: anyone with the bytes can read them,
 * only the holder can sign the next hop.
 */
export class Disk {
  /** `genesis` is the genesis record's bytes, or a record already read. */
  constructor(genesis, chain, label, volume) {
    const g = genesis instanceof Uint8Array ? Genesis.parse(genesis) : genesis;
    this.genesis = g.bytes;
    this.id = sha256(g.bytes);
    this.maker = g.maker;
    this.madeAt = g.time;
    this.#genesisSigned = g.bytes.subarray(0, g.signedLength);
    this.#genesisSignature = g.signature;
    /** @type {Hop[]} */
    this.chain = chain;
    this.label = label;
    this.volume = volume;
  }

  #genesisSigned;
  #genesisSignature;

  get idHex() { return toHex(this.id); }
  get holder() { return this.chain.length ? this.chain[this.chain.length - 1].to : this.maker; }
  get tip() { return this.chain.length ? this.chain[this.chain.length - 1].hash : this.id; }

  /** Makes a new, empty disk. Minting is free. */
  static mint(keyPair, labelPixels = null, now = nowSeconds()) {
    const genesis = Genesis.create(keyPair, now);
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
   * `to` is a key encoding, as parsePublicKey returns.
   * options: { sealed = true, stamp = StampStandard, now, onTry(count) }; the stamp's parameters are written into the hop.
   */
  async send(keyPair, to, options = {}) {
    this.#requireHolder(keyPair);
    to = checkKey(to);
    const sealed = options.sealed ?? true;
    if (sealed && !isSupportedSuite(keySuite(to))) throw notImplemented(keySuite(to));
    const details = HopDetails.create(this.tip, this.volume.hash(), this.label.hash);
    const hop = await Hop.create(keyPair, to, details, options.now ?? nowSeconds(), options.stamp ?? StampStandard, options.onTry ?? null);
    const file = Envelope.build(hop, this.serializeState(details), sealed);
    return { file, hop, tries: hop.tries };
  }

  /** Takes delivery of a disk in transit. The result is a disk held by keyPair. */
  static async receive(file, keyPair, options = {}) {
    const o = defaults(options);
    const envelope = Envelope.parse(file);
    const hop = envelope.hop ?? fail('WrongState', 'This disk is not in transit, so there is nothing to receive.');
    if (!equal(hop.to, keyPair.publicKey)) fail('NotRecipient', 'This disk is addressed to a different key.');
    // Cheapest checks first, so junk is rejected before anything is decrypted.
    await checkEnvelope(hop, o);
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
    await checkEnvelope(hop, o);
    const { disk: carried, details } = envelope.openCarried(null, o.maxHops);
    const full = hop.withDetails(details);
    // Everything is verified on a copy, so `carried` stays as the sender held it.
    await Disk.parseState(carried.serializeState(), o.maxHops).#accept(full, o);
    return { carried, hop: full };
  }

  async #accept(hop, o) {
    // The envelope's stamp was already checked. History stamps are checked only under 'all'.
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

  /**
   * Checks everything that can be checked about a disk at rest, in the spec's order. A signature by a key of a suite
   * this reader does not implement, or a stamp of a kind it does not implement, throws Unsupported where it would be
   * verified. options: { stampCeiling = StampCeiling, stamps: 'all' | 'latest' | 'none' }. Stamps are checked at the
   * parameters they state; one above the ceiling is skipped.
   */
  async verify(options = {}) {
    const o = defaults(options);
    if (!verifyWith(this.maker, concat(GENESIS_TAG, this.#genesisSigned), this.#genesisSignature))
      fail('BadSignature', "The maker's signature on the disk is not valid.");
    let holder = this.maker, prev = this.id;
    let labelPosition = equal(this.label.setAt, this.id) ? -1 : null;
    for (let i = 0; i < this.chain.length; i++) {
      const hop = this.chain[i];
      if (!hop.matchesDetails) fail('Tampered', `The details of hop ${i + 1} are not what its sender signed.`);
      if (!equal(hop.details.prev, prev)) fail('BrokenChain', `Hop ${i + 1} does not follow from the one before it.`);
      if (!equal(hop.from, holder)) fail('BrokenChain', `Hop ${i + 1} is signed by a key that was not holding the disk.`);
      if (!hop.verifySignature()) fail('BadSignature', `The signature on hop ${i + 1} is not valid.`);
      const check = (o.stamps === 'all' || (o.stamps === 'latest' && i === this.chain.length - 1))
        && (hop.stamp.params === null || stampWithin(hop.stamp.params, o.stampCeiling));
      if (check && !(await hop.verifyStamp())) fail('BadStamp', `Hop ${i + 1} is not stamped.`);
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
   * The state as a file carries it: genesis, hopCount(u32), each hop followed by its details(128), then, in transit
   * only, the envelope's hop's details(128), then the label and the volume. `transitDetails` are those details; null
   * for a disk at rest.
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
 * Reads one state front to back, every record saying its own length, within this reader's ceilings. Returns
 * { disk, details }: a state in transit has the envelope's hop's details after the hops, returned beside the disk;
 * at rest details is null.
 */
function readState(state, maxHops, inTransit) {
  const reader = new RecordReader(state);
  const genesis = Genesis.read(reader);
  const hopCount = view(reader.read(4)).getUint32(0, true);
  if (hopCount > maxHops) fail('Malformed', `The disk claims ${grouped(hopCount)} hops, more than this reader accepts.`);
  const chain = [];
  const chainStart = reader.at;
  for (let i = 0; i < hopCount; i++) {
    const hop = Hop.read(reader);
    chain.push(hop.withDetails(new HopDetails(reader.read(Format.hopDetailsSize))));
    if (reader.at - chainStart > Format.maxChainBytes) fail('Malformed', "The disk's history is larger than this reader accepts.");
  }
  const transitDetails = inTransit ? new HopDetails(reader.read(Format.hopDetailsSize)) : null;
  const label = Label.read(reader);
  const { volume, end } = Volume.read(state, reader.at);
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
 * details have the same prev, the same key signed both, both signatures are valid, and the bytes of the hops differ.
 * A hop whose details are not known, or whose signature this reader cannot check, proves nothing.
 */
export function isForkPair(x, y) {
  return !equal(x.bytes, y.bytes) && x.matchesDetails && y.matchesDetails && equal(x.details.prev, y.details.prev)
    && equal(x.from, y.from) && isSupportedSuite(keySuite(x.from)) && x.verifySignature() && y.verifySignature();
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
