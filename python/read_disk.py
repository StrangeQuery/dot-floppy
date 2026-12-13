#!/usr/bin/env python3
"""
An independent reader for the .floppy format, version 3, written from the spec (spec/dot-floppy.txt) against different libraries
than the C# implementation uses (libsodium via PyNaCl, the reference Argon2 via argon2-cffi,
OpenSSL via cryptography). If this and the C# library agree on a file, the format is what the
spec says it is. It implements suite 1 and stamp kind 1; anything else parses and is refused as unsupported.

    pip install pynacl argon2-cffi cryptography
    python3 python/read_disk.py <file> [--key <file holding a floppy-secret: string>]

Prints one JSON object describing the disk. Exits 1 if anything fails to verify, 2 if the disk is unsupported.
"""
import argparse
import base64
import collections
import hashlib
import json
import struct
import sys
import zlib

import argon2.low_level
import nacl.bindings
import nacl.exceptions
import nacl.signing
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

MAGIC = bytes([0x89, 0x46, 0x4C, 0x50, 0x0D, 0x0A, 0x1A, 0x0A])
VERSION = 3
HEADER = 16
DETAILS = 128
PUBLIC_PREFIX = "floppy:"
SECRET_PREFIX = "floppy-secret:"
KEY_TEXT_TAG = b"floppynet/key/v3\0"
GENESIS_TAG = b"floppynet/genesis/v3\0"
HOP_TAG = b"floppynet/hop/v3\0"
DETAILS_TAG = b"floppynet/details/v3\0"
LABEL_TAG = b"floppynet/label/v3\0"
SEAL_INFO = b"floppynet/seal/v3"
STAMP_SALT = b"floppynet-stamp3"
SUITE_1 = 1  # Ed25519 signing; X25519, HKDF-SHA256 and ChaCha20-Poly1305 sealing
SUITE_1_KEY = 32
SUITE_1_SIGNATURE = 64
STAMP_KIND_1 = 1  # Argon2id over the hop: memoryKiB(u32) passes(1) bits(1) nonce(8)
STAMP_KIND_1_SIZE = 14
RESERVED = (0, 255)  # suites and stamp kinds that are never valid
LABEL_PIXELS = 320 * 320 * 3
CONTENT_CAP = 1_474_560
MAX_ENTRIES = 224

# This reader's ceilings, not format limits; the same as the generating implementation's.
MAX_HOPS = 100_000
MAX_FIELD = 16_384  # bytes in one key, signature or stamp, whatever its suite or kind
MAX_CHAIN_BYTES = 64 * 1024 * 1024  # bytes of hops, details included, in one state
# The envelope's stamp must cost at least the minimum, and no stamp is computed above the ceiling.
STAMP_MINIMUM = {"memory_kib": 32 * 1024, "passes": 1, "bits": 5}
STAMP_CEILING = {"memory_kib": 1024 * 1024, "passes": 16}

# The most a state can inflate to within those ceilings and the volume's limits.
_MAX_KEY, _MAX_SIGNATURE = 3 + MAX_FIELD, 2 + MAX_FIELD
MAX_STATE = ((_MAX_KEY + 16 + 8 + _MAX_SIGNATURE) + 4 + MAX_CHAIN_BYTES + DETAILS
             + (LABEL_PIXELS + _MAX_KEY + 32 + _MAX_SIGNATURE)
             + (4 + 2 + MAX_ENTRIES * (1 + 255 + 8 + 4) + CONTENT_CAP))


class Invalid(Exception):
    """The file is malformed or fails a rule: refused."""


class Unsupported(Exception):
    """The file uses a version, suite or stamp kind this reader does not implement: refused, but a newer reader may accept it."""


def need(condition, message):
    if not condition:
        raise Invalid(message)


def sha256(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


# A key: its suite, its own bytes, and its whole encoding as records write it, suite(1) length(u16) bytes.
# Two keys are the same key when their encodings are the same bytes.
Key = collections.namedtuple("Key", "suite raw encoded")


def make_key(suite, raw):
    return Key(suite, raw, bytes([suite]) + struct.pack("<H", len(raw)) + raw)


def valid_suite_1_key(raw):
    """A point on Ed25519 in canonical encoding, of order exactly L (section 3.4.1)."""
    return len(raw) == SUITE_1_KEY and nacl.bindings.crypto_core_ed25519_is_valid_point(raw)


def check_key(suite, raw, what):
    """The checks a key in a record gets (section 3.2): a reserved suite, or a bad key of suite 1, is malformed."""
    need(suite not in RESERVED, f"{what} names suite {suite}, which is reserved")
    if suite == SUITE_1:
        need(len(raw) == SUITE_1_KEY, f"{what} is the wrong length for suite 1")
        need(valid_suite_1_key(raw), f"{what} is not a valid key")
    return make_key(suite, raw)


def decode_key(encoded, what="key"):
    """A whole key encoding, as vectors.json lists them."""
    reader = Reader(encoded, what)
    key = reader.key(what)
    need(reader.at == len(encoded), f"{what} has extra bytes")
    return key


def suite_name(suite):
    return f"suite {suite}, which this reader does not implement"


def short_checksum(prefix, key):
    """The suite 1 key text checksum, exactly version 2's: SHA-256(prefix || key)[0..2]."""
    return sha256(prefix.encode("ascii"), key)[:2]


def long_checksum(prefix, body):
    """The checksum of long-form key text, over suite || key."""
    return sha256(KEY_TEXT_TAG, prefix.encode("ascii"), body)[:2]


def key_text(prefix, key):
    """Key text (section 3.3), lowercase, no padding. key is a Key or a seed's (suite, bytes).
    Suite 1 is the short form, prefix + base32(key || checksum); other suites the long form, prefix + base32(suite || key || checksum)."""
    suite, raw = key[0], key[1]
    if suite == SUITE_1:
        data = raw + short_checksum(prefix, raw)
    else:
        body = bytes([suite]) + raw
        data = body + long_checksum(prefix, body)
    return prefix + base64.b32encode(data).decode("ascii").lower().rstrip("=")


# White space by the Unicode White_Space property (section 3.3), which str.strip() does not follow exactly.
WHITE_SPACE = "\t\n\v\f\r \x85\xa0 " + "".join(chr(c) for c in range(0x2000, 0x200B)) + "    　"
BASE32 = "abcdefghijklmnopqrstuvwxyz234567"
ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def base32_decode(text):
    """Unpadded base32, either case of ASCII letters only. None for anything outside the alphabet or non-zero spare bits."""
    buffer, bits, out = 0, 0, bytearray()
    for c in text.translate(ASCII_LOWER):
        value = BASE32.find(c)
        if value < 0:
            return None
        buffer = (buffer << 5) | value
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((buffer >> bits) & 0xFF)
            buffer &= (1 << bits) - 1
    if bits >= 5 or buffer != 0:  # a whole unused character, or spare bits that are not zero
        return None
    return bytes(out)


def parse_key_text(prefix, text):
    """Key text (section 3.3) to (suite, key bytes). Raises Invalid, or Unsupported for a well-formed key of a suite this reader does not implement."""
    text = text.strip(WHITE_SPACE)
    need(text[:len(prefix)].translate(ASCII_LOWER) == prefix, f"expected a key starting with {prefix}")
    raw = base32_decode(text[len(prefix):])
    need(raw is not None and len(raw) >= 3, "key text has characters outside the alphabet or the wrong length")
    if len(raw) == SUITE_1_KEY + 2 and raw[SUITE_1_KEY:] == short_checksum(prefix, raw[:SUITE_1_KEY]):
        key = raw[:SUITE_1_KEY]
        need(prefix != PUBLIC_PREFIX or valid_suite_1_key(key), "not a valid public key")
        return SUITE_1, key
    body, checksum = raw[:-2], raw[-2:]
    need(checksum == long_checksum(prefix, body), "key checksum mismatch")
    suite = body[0]
    need(suite not in RESERVED and suite != SUITE_1, f"key text names suite {suite}, which is never written this way")
    raise Unsupported(f"key text of {suite_name(suite)}")


def verify(key, message, signature):
    """Verifies a signature under the key's suite. PyNaCl (libsodium) checks the cofactorless equation; see the spec, 11.7."""
    if key.suite != SUITE_1:
        raise Unsupported(f"a signature by a key of {suite_name(key.suite)}")
    try:
        nacl.signing.VerifyKey(key.raw).verify(message, signature)
        return True
    except nacl.exceptions.BadSignatureError:
        return False


class Reader:
    """Reads records front to back from bytes, refusing a length above this reader's ceilings before taking it."""

    def __init__(self, data, what="state", at=0):
        self.data, self.what, self.at = data, what, at

    def take(self, count):
        need(self.at + count <= len(self.data), f"{self.what} cut short")
        out = self.data[self.at:self.at + count]
        self.at += count
        return out

    def u8(self):
        return self.take(1)[0]

    def u16(self):
        return struct.unpack("<H", self.take(2))[0]

    def u32(self):
        return struct.unpack("<I", self.take(4))[0]

    def i64(self):
        return struct.unpack("<q", self.take(8))[0]

    def field(self, length):
        need(length <= MAX_FIELD, f"a key, signature or stamp of {length} bytes is longer than this reader accepts")
        return self.take(length)

    def key(self, what):
        """suite(1) length(u16) bytes."""
        suite = self.u8()
        raw = self.field(self.u16())
        return check_key(suite, raw, what)

    def signature(self, signer):
        """length(u16) bytes; for a suite this reader implements, the length is the suite's."""
        length = self.u16()
        need(signer.suite != SUITE_1 or length == SUITE_1_SIGNATURE, "a signature is the wrong length for its key")
        return self.field(length)

    def stamp(self):
        """kind(1) length(u16) bytes (section 6.4)."""
        kind = self.u8()
        raw = self.field(self.u16())
        need(kind not in RESERVED, f"stamp kind {kind} is reserved")
        stamp = {"kind": kind, "bytes": raw}
        if kind == STAMP_KIND_1:
            need(len(raw) == STAMP_KIND_1_SIZE, "a kind 1 stamp is 14 bytes")
            memory, passes, bits = struct.unpack_from("<IBB", raw, 0)
            need(memory >= 8 and passes >= 1, "a kind 1 stamp needs at least 8 KiB and one pass")
            stamp.update({"memory_kib": memory, "passes": passes, "bits": bits, "nonce": raw[6:14]})
        return stamp


def leading_zero_bits(digest):
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits


def stamp_hash(signed, memory_kib, passes):
    """Argon2id over a hop's bytes before its signature. Argon2-cffi calls the password argument "secret"."""
    return argon2.low_level.hash_secret_raw(
        secret=signed, salt=STAMP_SALT, time_cost=passes, memory_cost=memory_kib,
        parallelism=1, hash_len=32, type=argon2.low_level.Type.ID, version=0x13)


def stamp_ok(hop):
    """True if the stamp is valid at the parameters it states. Raises Unsupported for a kind this reader does not implement."""
    stamp = hop["stamp"]
    if stamp["kind"] != STAMP_KIND_1:
        raise Unsupported(f"a stamp of kind {stamp['kind']}, which this reader does not implement")
    return leading_zero_bits(stamp_hash(hop["signed"], stamp["memory_kib"], stamp["passes"])) >= stamp["bits"]


def within_ceiling(stamp):
    return stamp["memory_kib"] <= STAMP_CEILING["memory_kib"] and stamp["passes"] <= STAMP_CEILING["passes"]


def parse_genesis(reader):
    """maker(key) random(16) time(8) signature."""
    start = reader.at
    maker = reader.key("the maker's key")
    reader.take(16)
    time = reader.i64()
    signed_end = reader.at
    signature = reader.signature(maker)
    raw = reader.data[start:reader.at]
    return {"raw": raw, "signed": raw[:signed_end - start], "maker": maker, "time": time, "signature": signature}


def parse_hop(reader):
    """from(key) to(key) commitment(32) time(8) stamp signature (section 6.2)."""
    start = reader.at
    sender = reader.key("the sender's key")
    recipient = reader.key("the recipient's key")
    commitment = reader.take(32)
    time = reader.i64()
    stamp = reader.stamp()
    signed_end = reader.at
    signature = reader.signature(sender)
    raw = reader.data[start:reader.at]
    return {
        "raw": raw, "hash": sha256(raw), "signed": raw[:signed_end - start],
        "from": sender, "to": recipient, "commitment": commitment, "time": time, "stamp": stamp,
        "signature": signature, "details": None,
    }


def parse_details(raw):
    """A hop's 128-byte details: salt, prev, volumeHash, labelHash."""
    need(len(raw) == DETAILS, f"hop details are not {DETAILS} bytes")
    return {"raw": raw, "salt": raw[0:32], "prev": raw[32:64], "volume_hash": raw[64:96], "label_hash": raw[96:128]}


def parse_label(reader):
    """pixels(307200) setter(key) setAt(32) signature (section 6.5)."""
    start = reader.at
    pixels = reader.take(LABEL_PIXELS)
    setter = reader.key("the label's setter")
    set_at = reader.take(32)
    signature = reader.signature(setter)
    return {"raw": reader.data[start:reader.at], "pixels": pixels, "setter": setter, "set_at": set_at,
            "signature": signature}


def commitment(details):
    return sha256(DETAILS_TAG, details["raw"])


def hop_signature_ok(hop):
    return verify(hop["from"], HOP_TAG + hop["signed"], hop["signature"])


def unseal(seed, aad, sealed):
    """Suite 1 opening (section 5)."""
    need(len(sealed) >= 48, "sealed payload too short")
    ephemeral_public, ciphertext = sealed[:32], sealed[32:]
    ed_public, ed_secret = nacl.bindings.crypto_sign_seed_keypair(seed)
    x_secret = nacl.bindings.crypto_sign_ed25519_sk_to_curve25519(ed_secret)
    x_public = nacl.bindings.crypto_sign_ed25519_pk_to_curve25519(ed_public)
    shared = nacl.bindings.crypto_scalarmult(x_secret, ephemeral_public)
    need(shared != bytes(32), "the payload does not open for this key")
    key = HKDF(algorithm=hashes.SHA256(), length=32, salt=ephemeral_public + x_public,
               info=SEAL_INFO).derive(shared)
    return ChaCha20Poly1305(key).decrypt(b"\0" * 12, ciphertext, aad)


CP1252_HIGH = [0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x8D,
               0x017D, 0x8F, 0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A,
               0x0153, 0x9D, 0x017E, 0x0178]
RTF_SKIPPED = {"fonttbl", "colortbl", "stylesheet", "info", "pict", "object", "header", "headerl", "headerr", "headerf",
               "footer", "footerl", "footerr", "footerf", "footnote", "annotation", "filetbl", "revtbl", "listtable",
               "listoverridetable", "fldinst", "themedata", "datastore", "generator"}
RTF_CHARACTERS = {"par": 0x0A, "line": 0x0A, "tab": 0x09, "emdash": 0x2014, "endash": 0x2013, "bullet": 0x2022,
                  "lquote": 0x2018, "rquote": 0x2019, "ldblquote": 0x201C, "rdblquote": 0x201D}
LETTERS = frozenset(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
DIGITS = frozenset(b"0123456789")
HEX = {c: int(chr(c), 16) for c in b"0123456789abcdefABCDEF"}


def rtf_to_text(rtf):
    """The plain text of a README, by the rule in the spec (section 7.4). Works in UTF-16 code units, as RTF does."""
    units, groups = [], []
    paragraph_end = -1  # where the text stood after the last \par
    skip, uc, pending, star = False, 1, 0, False
    cp1252 = lambda b: CP1252_HIGH[b - 0x80] if 0x80 <= b <= 0x9F else b
    i, n = 0, len(rtf)
    while i < n:
        b = rtf[i]
        i += 1
        if b == 0x7B:  # {
            groups.append((skip, uc))
            pending, star = 0, False
        elif b == 0x7D:  # }
            if groups:
                skip, uc = groups.pop()
            pending, star = 0, False
        elif b == 0x5C:  # backslash
            if i >= n:
                break
            c = rtf[i]
            if c in LETTERS:
                start = i
                while i < n and i - start < 32 and rtf[i] in LETTERS:
                    i += 1
                word = rtf[start:i].decode("ascii")
                negative, number = False, None
                if i + 1 < n and rtf[i] == 0x2D and rtf[i + 1] in DIGITS:
                    negative = True
                    i += 1
                digits = 0
                while i < n and digits < 10 and rtf[i] in DIGITS:
                    number = (number or 0) * 10 + (rtf[i] - 0x30)
                    i += 1
                    digits += 1
                if negative:
                    number = -number
                if i < n and rtf[i] == 0x20:
                    i += 1
                if word == "bin":
                    if number is not None and number > 0:
                        i = min(n, i + number)
                    star = False
                elif star:
                    skip, star = True, False
                elif pending > 0:
                    pending -= 1
                elif word == "uc":
                    uc = 1 if number is None else max(0, min(1000, number))
                elif word == "u":
                    if number is not None:
                        if not skip:
                            units.append(number % 65536)
                        pending = uc
                elif word in RTF_CHARACTERS:
                    if not skip:
                        units.append(RTF_CHARACTERS[word])
                        if word == "par":
                            paragraph_end = len(units)
                elif word in RTF_SKIPPED:
                    skip = True
            else:
                i += 1
                if c == 0x2A:  # *
                    star = True
                    continue
                star = False
                shown = None
                if c == 0x27:  # '
                    if i + 1 < n and rtf[i] in HEX and rtf[i + 1] in HEX:
                        shown = cp1252(HEX[rtf[i]] * 16 + HEX[rtf[i + 1]])
                        i += 2
                elif c in (0x5C, 0x7B, 0x7D):
                    shown = c
                elif c == 0x7E:
                    shown = 0xA0
                elif c == 0x5F:
                    shown = 0x2011
                elif c in (0x0D, 0x0A):
                    shown = 0x0A
                if shown is not None:
                    if pending > 0:
                        pending -= 1
                    elif not skip:
                        units.append(shown)
                        if c in (0x0D, 0x0A):
                            paragraph_end = len(units)
        elif b in (0x0D, 0x0A):
            pass
        elif b >= 0x20:
            star = False
            if pending > 0:
                pending -= 1
            elif not skip:
                units.append(cp1252(b))
    # each \par ends a paragraph, so a \par at the very end adds none; a \line there stays
    if units and len(units) == paragraph_end:
        units.pop()
    out, k = [], 0
    while k < len(units):
        u = units[k]
        if 0xD800 <= u <= 0xDBFF and k + 1 < len(units) and 0xDC00 <= units[k + 1] <= 0xDFFF:
            out.append(chr(0x10000 + ((u - 0xD800) << 10) + (units[k + 1] - 0xDC00)))
            k += 2
            continue
        out.append("\ufffd" if 0xD800 <= u <= 0xDFFF else chr(u))
        k += 1
    text = "".join(out)
    return text


def parse_volume(raw):
    need(len(raw) >= 6, "volume cut short")
    readme_length = struct.unpack_from("<I", raw, 0)[0]
    need(readme_length <= CONTENT_CAP, "over the content cap")
    readme = raw[4:4 + readme_length]
    need(len(readme) == readme_length, "volume cut short")
    need(readme_length == 0 or readme.startswith(b"{\\rtf1"), "the README is not RTF")
    at = 4 + readme_length
    need(at + 2 <= len(raw), "volume cut short")
    count = struct.unpack_from("<H", raw, at)[0]
    need(count <= 224, "too many attachments")
    at += 2
    used, previous, entries = readme_length, None, []
    for _ in range(count):
        need(at < len(raw), "volume cut short")
        length = raw[at]
        at += 1
        need(1 <= length, "empty name")
        name_bytes = raw[at:at + length]
        need(len(name_bytes) == length, "volume cut short")
        at += length
        need(previous is None or previous < name_bytes, "attachments out of order")
        previous = name_bytes
        name = name_bytes.decode("utf-8")
        need(name not in (".", "..") and "/" not in name and "\\" not in name
             and all(ord(c) >= 0x20 and ord(c) != 0x7F for c in name),
             f"bad name {name!r}")
        need(at + 12 <= len(raw), "volume cut short")
        modified, size = struct.unpack_from("<qI", raw, at)
        at += 12
        used += size
        need(used <= CONTENT_CAP, "over the content cap")
        data = raw[at:at + size]
        need(len(data) == size, "volume cut short")
        at += size
        entries.append({"name": name, "modified": modified, "size": size,
                        "sha256": hashlib.sha256(data).hexdigest()})
    need(at == len(raw), "extra data after the volume")
    return readme, entries, used


def parse_state(state, in_transit):
    """Reads an inflated state front to back into its records and parses the volume. Nothing is verified here."""
    reader = Reader(state)
    genesis = parse_genesis(reader)
    hop_count = reader.u32()
    need(hop_count <= MAX_HOPS, "more hops than this reader accepts")
    need(not in_transit or hop_count + 1 <= MAX_HOPS, "with the envelope's hop the chain would be longer than this reader accepts")
    chain_start = reader.at
    hops = []
    for _ in range(hop_count):
        hop = parse_hop(reader)
        hop["details"] = parse_details(reader.take(DETAILS))
        hops.append(hop)
        need(reader.at - chain_start <= MAX_CHAIN_BYTES, "the hops are larger than this reader accepts")
    transit_details = None
    if in_transit:
        transit_details = parse_details(reader.take(DETAILS))
    label = parse_label(reader)
    volume = state[reader.at:]
    readme, entries, used = parse_volume(volume)
    return genesis, hops, transit_details, label, volume, readme, entries, used


def inflate(payload):
    """Raw DEFLATE, never more than a state within this reader's ceilings. Bytes after the final block are ignored."""
    inflater = zlib.decompressobj(-15)
    state = inflater.decompress(payload, MAX_STATE + 1)
    need(len(state) <= MAX_STATE, "the state inflates to more than this reader accepts")
    need(inflater.eof, "deflate stream did not end")
    return state


def check_envelope_stamp(transit):
    """Receiving, step 2: the envelope's stamp is of a kind this reader knows, meets the minimum, is within the ceiling, and is valid."""
    stamp = transit["stamp"]
    if stamp["kind"] != STAMP_KIND_1:
        raise Unsupported(f"the envelope carries a stamp of kind {stamp['kind']}, which this reader does not implement")
    need(all(stamp[k] >= v for k, v in STAMP_MINIMUM.items()), "envelope stamp below this reader's minimum")
    need(within_ceiling(stamp), "envelope stamp above this reader's ceiling")
    need(stamp_ok(transit), "envelope not stamped")


def stamp_json(stamp):
    if stamp["kind"] != STAMP_KIND_1:
        return {"kind": stamp["kind"], "bytes": stamp["bytes"].hex()}
    return {"kind": stamp["kind"], "memory_kib": stamp["memory_kib"], "passes": stamp["passes"], "bits": stamp["bits"],
            "nonce": stamp["nonce"].hex()}


def read(file_bytes, seed=None):
    """Reads a disk file. With seed, the file is received as that key: a file in transit must be addressed to it."""
    # header (section 4.1), in the spec's order
    need(len(file_bytes) >= HEADER and file_bytes[:8] == MAGIC, "not a disk file")
    if file_bytes[8] != VERSION:
        raise Unsupported(f"unsupported version {file_bytes[8]}")
    flags = file_bytes[9]
    need(flags in (0, 1, 3) and file_bytes[10:12] == b"\0\0", "bad header")
    in_transit, is_sealed = bool(flags & 1), bool(flags & 2)
    payload_length = struct.unpack("<I", file_bytes[12:16])[0]
    transit = None
    body_at = HEADER
    if in_transit:
        envelope = Reader(file_bytes, "the envelope's hop", HEADER)
        transit = parse_hop(envelope)
        body_at = envelope.at
    need(len(file_bytes) == body_at + payload_length, "length does not match the header")
    payload = file_bytes[body_at:]

    result = {"state": "in transit, sealed" if is_sealed else "in transit, open" if in_transit else "at rest"}
    if in_transit:
        # receiving, step 2 (section 8.4)
        if seed is not None:
            own = make_key(SUITE_1, nacl.bindings.crypto_sign_seed_keypair(seed)[0])
            need(transit["to"].encoded == own.encoded, "addressed to a different key")
        need(hop_signature_ok(transit), "envelope signature invalid")
        check_envelope_stamp(transit)
        result["envelope"] = {"from": key_text(PUBLIC_PREFIX, transit["from"]), "to": key_text(PUBLIC_PREFIX, transit["to"]),
                              "time": transit["time"], "signature": "valid", "stamp": "valid",
                              "stamp_fields": stamp_json(transit["stamp"]),
                              "commitment": transit["commitment"].hex(), "hash": transit["hash"].hex(),
                              "length": len(transit["raw"])}
    if is_sealed:
        if seed is None:
            result["opened"] = False
            return result
        # step 3: sealed under the suite of the hop's "to", which is this reader's own suite 1 key;
        # the associated data is the header and the hop on the envelope
        payload = unseal(seed, file_bytes[:body_at], payload)

    state = inflate(payload)
    result["opened"] = True
    genesis, hops, transit_details, label, volume, readme, entries, used = parse_state(state, in_transit)

    # a valid disk, rules 1 to 4 (section 8.3)
    maker = genesis["maker"]
    need(verify(maker, GENESIS_TAG + genesis["signed"], genesis["signature"]), "genesis signature invalid")
    disk_id = sha256(genesis["raw"])

    holder, tip = maker, disk_id
    for i, hop in enumerate(hops):
        need(commitment(hop["details"]) == hop["commitment"], f"hop {i + 1} details do not match its commitment")
        need(hop["details"]["prev"] == tip, f"hop {i + 1} does not link")
        need(hop["from"].encoded == holder.encoded, f"hop {i + 1} signed by a non-holder")
        try:
            need(hop_signature_ok(hop), f"hop {i + 1} signature invalid")
            # chain stamps are checked at the parameters they state, and skipped above the ceiling (section 8.5)
            if hop["stamp"]["kind"] != STAMP_KIND_1 or within_ceiling(hop["stamp"]):
                need(stamp_ok(hop), f"hop {i + 1} not stamped")
        except Unsupported as e:
            raise Unsupported(f"hop {i + 1}: {e}") from None
        holder, tip = hop["to"], hop["hash"]

    setter, set_at = label["setter"], label["set_at"]
    label_hash = sha256(label["raw"])
    if set_at == disk_id:
        position, expected = -1, maker
    else:
        matches = [i for i, hop in enumerate(hops) if hop["hash"] == set_at]
        need(matches, "label set at a point outside this history")
        position, expected = matches[0], hops[matches[0]]["to"]
    need(verify(setter, LABEL_TAG + disk_id + setter.encoded + set_at + sha256(label["pixels"]), label["signature"]),
         "label signature invalid")
    need(setter.encoded == expected.encoded, "label set by a non-holder")
    for i in range(position + 1, len(hops)):
        need(hops[i]["details"]["label_hash"] == label_hash, f"hop {i + 1} carried a different label")

    carried_holder = holder
    if transit is not None:
        # receiving, step 5
        details = transit_details
        need(commitment(details) == transit["commitment"], "envelope details do not match its commitment")
        need(details["prev"] == tip, "envelope does not follow the history")
        need(transit["from"].encoded == holder.encoded, "envelope signed by a non-holder")
        need(details["volume_hash"] == sha256(volume), "contents are not what the sender signed")
        need(details["label_hash"] == label_hash, "label is not what the sender signed")
        transit["details"] = details
        result["envelope"]["details"] = {"salt": details["salt"].hex(), "prev": details["prev"].hex(),
                                         "volume_hash": details["volume_hash"].hex(),
                                         "label_hash": details["label_hash"].hex()}
        hops.append(transit)
        holder = transit["to"]

    result.update({
        "disk_id": disk_id.hex(),
        "state_sha256": hashlib.sha256(state).hexdigest(),
        "maker": key_text(PUBLIC_PREFIX, maker),
        "holder": key_text(PUBLIC_PREFIX, holder),
        "carried_holder": key_text(PUBLIC_PREFIX, carried_holder),
        "custody": [key_text(PUBLIC_PREFIX, maker)] + [key_text(PUBLIC_PREFIX, h["to"]) for h in hops],
        "chain": [h["hash"].hex() for h in hops],
        "stamps": [stamp_json(h["stamp"]) for h in hops],
        "label": {"setter": key_text(PUBLIC_PREFIX, setter), "set_by_custody_index": position + 1,
                  "set_at": set_at.hex(), "pixels_sha256": hashlib.sha256(label["pixels"]).hexdigest(),
                  "record_sha256": label_hash.hex()},
        "used_bytes": used,
        "volume_sha256": hashlib.sha256(volume).hexdigest(),
        "readme": {"size": len(readme), "sha256": hashlib.sha256(readme).hexdigest(), "text": rtf_to_text(readme)},
        "attachments": entries,
    })
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("file")
    parser.add_argument("--key", help="file containing a floppy-secret: string, to open a sealed disk")
    args = parser.parse_args()
    seed = None
    try:
        if args.key:
            with open(args.key) as f:
                seed = parse_key_text(SECRET_PREFIX, f.read())[1]
        with open(args.file, "rb") as f:
            data = f.read()
        print(json.dumps(read(data, seed), indent=2))
    except Unsupported as e:
        print(f"UNSUPPORTED: {e}", file=sys.stderr)
        sys.exit(2)
    except Invalid as e:
        print(f"INVALID: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:  # decryption failures, truncated structs, bad UTF-8
        print(f"INVALID: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
