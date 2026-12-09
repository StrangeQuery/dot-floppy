#!/usr/bin/env python3
"""
An independent reader for the .floppy format, version 2, written from the spec (spec/dot-floppy.txt) against different libraries
than the C# implementation uses (libsodium via PyNaCl, the reference Argon2 via argon2-cffi,
OpenSSL via cryptography). If this and the C# library agree on a file, the format is what the
spec says it is.

    pip install pynacl argon2-cffi cryptography
    python3 python/read_disk.py <file> [--key <file holding a floppy-secret: string>]

Prints one JSON object describing the disk. Exits non-zero if anything fails to verify.
"""
import argparse
import base64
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
VERSION = 2
HEADER = 16
HOP = 176
HOP_SIGNED = 112  # bytes 0..112: the part the signature and the stamp cover
DETAILS = 128
GENESIS = 120
HOP_TAG = b"floppynet/hop/v2\0"
DETAILS_TAG = b"floppynet/details/v2\0"
SEAL_INFO = b"floppynet/seal/v2"
STAMP_SALT = b"floppynet-stamp2"
MAX_HOPS = 100_000  # this reader's ceiling on the chain, the same as the generating implementation's
LABEL_PIXELS = 320 * 320 * 3
LABEL_RECORD = LABEL_PIXELS + 32 + 32 + 64
CONTENT_CAP = 1_474_560
STAMP_BITS = 5


class Invalid(Exception):
    pass


def need(condition, message):
    if not condition:
        raise Invalid(message)


def sha256(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def key_text(prefix, key):
    body = key + sha256(prefix.encode("ascii"), key)[:2]
    return prefix + base64.b32encode(body).decode("ascii").lower().rstrip("=")


def parse_key_text(prefix, text):
    text = text.strip()
    need(text.lower().startswith(prefix), f"expected a key starting with {prefix}")
    body = text[len(prefix):].upper()
    raw = base64.b32decode(body + "=" * (-len(body) % 8))
    need(len(raw) == 34, "key has the wrong length")
    key, checksum = raw[:32], raw[32:]
    need(checksum == sha256(prefix.encode("ascii"), key)[:2], "key checksum mismatch")
    return key


def verify(public_key, message, signature):
    try:
        nacl.signing.VerifyKey(public_key).verify(message, signature)
        return True
    except nacl.exceptions.BadSignatureError:
        return False


def leading_zero_bits(digest):
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits


def stamp_hash(signed):
    """Argon2id over hop bytes 0..112. Argon2-cffi calls the password argument "secret"."""
    return argon2.low_level.hash_secret_raw(
        secret=signed, salt=STAMP_SALT, time_cost=1, memory_cost=32 * 1024,
        parallelism=1, hash_len=32, type=argon2.low_level.Type.ID, version=0x13)


def stamp_ok(hop):
    return leading_zero_bits(stamp_hash(hop["raw"][:HOP_SIGNED])) >= STAMP_BITS


def parse_hop(raw):
    """A 176-byte hop: from, to, commitment, time, nonce, signature."""
    need(len(raw) == HOP, f"hop is not {HOP} bytes")
    return {
        "raw": raw, "hash": sha256(raw),
        "from": raw[0:32], "to": raw[32:64], "commitment": raw[64:96],
        "time": struct.unpack("<q", raw[96:104])[0], "nonce": raw[104:112],
        "signature": raw[112:176], "details": None,
    }


def parse_details(raw):
    """A hop's 128-byte details: salt, prev, volumeHash, labelHash."""
    need(len(raw) == DETAILS, f"hop details are not {DETAILS} bytes")
    return {"raw": raw, "salt": raw[0:32], "prev": raw[32:64], "volume_hash": raw[64:96], "label_hash": raw[96:128]}


def commitment(details):
    return sha256(DETAILS_TAG, details["raw"])


def hop_signature_ok(hop):
    return verify(hop["from"], HOP_TAG + hop["raw"][:HOP_SIGNED], hop["signature"])


def unseal(seed, aad, sealed):
    need(len(sealed) >= 48, "sealed payload too short")
    ephemeral_public, ciphertext = sealed[:32], sealed[32:]
    ed_public, ed_secret = nacl.bindings.crypto_sign_seed_keypair(seed)
    x_secret = nacl.bindings.crypto_sign_ed25519_sk_to_curve25519(ed_secret)
    x_public = nacl.bindings.crypto_sign_ed25519_pk_to_curve25519(ed_public)
    shared = nacl.bindings.crypto_scalarmult(x_secret, ephemeral_public)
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
    """Splits an inflated state into its records and parses the volume. Nothing is verified here."""
    need(len(state) >= GENESIS + 4, "state cut short")
    genesis = state[:GENESIS]
    hop_count = struct.unpack_from("<I", state, GENESIS)[0]
    need(hop_count <= MAX_HOPS, "more hops than this reader accepts")
    need(not in_transit or hop_count + 1 <= MAX_HOPS, "with the envelope's hop the chain would be longer than this reader accepts")
    at = GENESIS + 4
    hops = []
    for _ in range(hop_count):
        hop = parse_hop(state[at:at + HOP])
        hop["details"] = parse_details(state[at + HOP:at + HOP + DETAILS])
        hops.append(hop)
        at += HOP + DETAILS
    transit_details = None
    if in_transit:
        transit_details = parse_details(state[at:at + DETAILS])
        at += DETAILS
    label = state[at:at + LABEL_RECORD]
    need(len(label) == LABEL_RECORD, "label cut short")
    at += LABEL_RECORD
    volume = state[at:]
    readme, entries, used = parse_volume(volume)
    return genesis, hops, transit_details, label, volume, readme, entries, used


def read(file_bytes, seed=None):
    """Reads a disk file. With seed, the file is received as that key: a file in transit must be addressed to it."""
    # header (section 4.1), in the spec's order
    need(len(file_bytes) >= HEADER and file_bytes[:8] == MAGIC, "not a disk file")
    need(file_bytes[8] == VERSION, f"unsupported version {file_bytes[8]}")
    flags = file_bytes[9]
    need(flags in (0, 1, 3) and file_bytes[10:12] == b"\0\0", "bad header")
    in_transit, is_sealed = bool(flags & 1), bool(flags & 2)
    payload_length = struct.unpack("<I", file_bytes[12:16])[0]
    body_at = HEADER + (HOP if in_transit else 0)
    need(len(file_bytes) == body_at + payload_length, "length does not match the header")
    payload = file_bytes[body_at:]

    result = {"state": "in transit, sealed" if is_sealed else "in transit, open" if in_transit else "at rest"}
    transit = None
    if in_transit:
        # receiving, steps 1 and 2 (section 8.4)
        transit = parse_hop(file_bytes[HEADER:body_at])
        if seed is not None:
            own = nacl.bindings.crypto_sign_seed_keypair(seed)[0]
            need(transit["to"] == own, "addressed to a different key")
        need(hop_signature_ok(transit), "envelope signature invalid")
        need(stamp_ok(transit), "envelope not stamped")
        result["envelope"] = {"from": key_text("floppy:", transit["from"]), "to": key_text("floppy:", transit["to"]),
                              "time": transit["time"], "signature": "valid", "stamp": "valid",
                              "commitment": transit["commitment"].hex(), "nonce": transit["nonce"].hex(),
                              "hash": transit["hash"].hex()}
    if is_sealed:
        if seed is None:
            result["opened"] = False
            return result
        # step 3: the associated data is the header and the hop on the envelope
        payload = unseal(seed, file_bytes[:body_at], payload)

    inflater = zlib.decompressobj(-15)
    state = inflater.decompress(payload)
    need(inflater.eof, "deflate stream did not end")
    result["opened"] = True
    genesis, hops, transit_details, label, volume, readme, entries, used = parse_state(state, in_transit)

    # a valid disk, rules 1 to 4 (section 8.3)
    maker = genesis[:32]
    need(verify(maker, b"floppynet/genesis/v1\0" + genesis[:56], genesis[56:120]), "genesis signature invalid")
    disk_id = sha256(genesis)

    holder, tip = maker, disk_id
    for i, hop in enumerate(hops):
        need(commitment(hop["details"]) == hop["commitment"], f"hop {i + 1} details do not match its commitment")
        need(hop["details"]["prev"] == tip, f"hop {i + 1} does not link")
        need(hop["from"] == holder, f"hop {i + 1} signed by a non-holder")
        need(hop_signature_ok(hop), f"hop {i + 1} signature invalid")
        need(stamp_ok(hop), f"hop {i + 1} not stamped")
        holder, tip = hop["to"], hop["hash"]

    pixels, setter = label[:LABEL_PIXELS], label[LABEL_PIXELS:LABEL_PIXELS + 32]
    set_at, label_signature = label[LABEL_PIXELS + 32:LABEL_PIXELS + 64], label[LABEL_PIXELS + 64:]
    label_hash = sha256(label)
    if set_at == disk_id:
        position, expected = -1, maker
    else:
        matches = [i for i, hop in enumerate(hops) if hop["hash"] == set_at]
        need(matches, "label set at a point outside this history")
        position, expected = matches[0], hops[matches[0]]["to"]
    need(verify(setter, b"floppynet/label/v1\0" + disk_id + set_at + sha256(pixels), label_signature),
         "label signature invalid")
    need(setter == expected, "label set by a non-holder")
    for i in range(position + 1, len(hops)):
        need(hops[i]["details"]["label_hash"] == label_hash, f"hop {i + 1} carried a different label")

    carried_holder = holder
    if transit is not None:
        # receiving, step 5
        details = transit_details
        need(commitment(details) == transit["commitment"], "envelope details do not match its commitment")
        need(details["prev"] == tip, "envelope does not follow the history")
        need(transit["from"] == holder, "envelope signed by a non-holder")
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
        "maker": key_text("floppy:", maker),
        "holder": key_text("floppy:", holder),
        "carried_holder": key_text("floppy:", carried_holder),
        "custody": [key_text("floppy:", maker)] + [key_text("floppy:", h["to"]) for h in hops],
        "chain": [h["hash"].hex() for h in hops],
        "label": {"setter": key_text("floppy:", setter), "set_by_custody_index": position + 1,
                  "set_at": set_at.hex(), "pixels_sha256": hashlib.sha256(pixels).hexdigest(),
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
    if args.key:
        with open(args.key) as f:
            seed = parse_key_text("floppy-secret:", f.read())
    with open(args.file, "rb") as f:
        data = f.read()
    try:
        print(json.dumps(read(data, seed), indent=2))
    except Invalid as e:
        print(f"INVALID: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:  # decryption failures, truncated structs, bad UTF-8
        print(f"INVALID: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
