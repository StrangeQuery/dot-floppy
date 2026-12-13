#!/usr/bin/env python3
"""
Cross-implementation check: the shared test vectors (spec/vectors) and disks written by the C# command
line must be read, opened and fully verified by python/read_disk.py, an independent reader built on
different libraries; the invalid vectors must be refused, and the unsupported ones refused as unsupported.

    dotnet build -c Release, in csharp/
    pip install pynacl argon2-cffi cryptography
    python3 python/check.py
"""
import hashlib
import json
import os
import pathlib
import struct
import subprocess
import sys
import tempfile
import zlib

import nacl.bindings
import nacl.signing

ROOT = pathlib.Path(__file__).resolve().parents[1]
DLL = pathlib.Path(os.environ.get("FLOPPY_DLL", ROOT / "csharp/src/Floppynet.Cli/bin/Release/net11.0/floppy.dll"))
READER = ROOT / "python/read_disk.py"
passed = 0


def ok(message):
    global passed
    passed += 1
    print(f"   ok  {message}")


def expect(condition, message):
    if not condition:
        print(f"   FAIL  {message}", file=sys.stderr)
        sys.exit(1)
    ok(message)


def refused(read_disk, data, seed=None):
    """The reason read_disk refuses the bytes, or None if it accepts them."""
    try:
        read_disk.read(bytes(data), seed)
        return None
    except read_disk.Unsupported as e:
        return f"unsupported: {e}"
    except read_disk.Invalid as e:
        return str(e)
    except Exception as e:  # decryption failures, truncated structs, bad UTF-8
        return f"{type(e).__name__}: {e}"


def refused_key(read_disk, prefix, text):
    """True if the key text is refused, as bad or as unsupported."""
    try:
        read_disk.parse_key_text(prefix, text)
        return False
    except (read_disk.Invalid, read_disk.Unsupported):
        return True


def check_vectors(read_disk):
    vectors_dir = ROOT / "spec/vectors"
    vectors = json.loads((vectors_dir / "vectors.json").read_text())
    seeds = {name: bytes.fromhex(k["seed"]) for name, k in vectors["keys"].items()}
    disks = {d["file"]: d for d in vectors["disks"] if "state" in d}
    text = lambda encoded: read_disk.key_text(read_disk.PUBLIC_PREFIX, read_disk.decode_key(bytes.fromhex(encoded)))

    print("\n== The keys, derived from their seeds")
    for name, k in vectors["keys"].items():
        suite, seed = read_disk.parse_key_text(read_disk.SECRET_PREFIX, k["secretText"])
        public, secret = nacl.bindings.crypto_sign_seed_keypair(seed)
        key = read_disk.make_key(suite, public)
        expect(suite == k["suite"] == 1 and seed == seeds[name] and public.hex() == k["public"]
               and key.encoded.hex() == k["encoded"] and key.encoded[:3] == bytes([1, 32, 0])
               and read_disk.key_text(read_disk.SECRET_PREFIX, (suite, seed)) == k["secretText"]
               and read_disk.key_text(read_disk.PUBLIC_PREFIX, key) == k["publicText"] and len(k["publicText"]) == 62
               and len(k["secretText"]) == 69 and read_disk.parse_key_text(read_disk.PUBLIC_PREFIX, k["publicText"]) == (1, public)
               and nacl.bindings.crypto_sign_ed25519_sk_to_curve25519(secret).hex() == k["x25519Secret"]
               and nacl.bindings.crypto_sign_ed25519_pk_to_curve25519(public).hex() == k["x25519Public"],
               f"{name}: suite 1, its encoding 01 2000 || key, its key text (62 and 69 characters) and its X25519 keys")

    print("\n== The version 3 constants, against the vectors")
    stamp = vectors["stamp"]
    password = bytes.fromhex(stamp["password"])
    expect(bytes.fromhex(stamp["salt"]) == read_disk.STAMP_SALT == b"floppynet-stamp3"
           and read_disk.stamp_hash(password, 32768, 1).hex() == stamp["hash"]
           and read_disk.leading_zero_bits(bytes.fromhex(stamp["hash"])) == stamp["leadingZeroBits"]
           and password == bytes.fromhex(disks["open-to-bob.floppy"]["hop"]["bytes"])[:127],
           "the stamp vector: Argon2id over open-to-bob's hop before its signature, at 32768 KiB and 1 pass, salt floppynet-stamp3")
    sealed = disks["sealed-to-bob.floppy"]
    hop = bytes.fromhex(sealed["hop"]["bytes"])
    parsed = read_disk.parse_hop(read_disk.Reader(hop, "hop"))
    expect(len(hop) == 193 and parsed["raw"] == hop and len(parsed["signed"]) == 127
           and bytes.fromhex(sealed["hop"]["signedMessage"]) == b"floppynet/hop/v3\0" + hop[:127]
           and hop[127:129] == bytes([64, 0]) and parsed["signature"] == hop[129:],
           "a suite 1 hop with a kind 1 stamp is 193 bytes, signed over tag(\"floppynet/hop/v3\") || every byte before the signature")
    s = sealed["hop"]["stamp"]
    expect(hop[110:127].hex() == s["bytes"] and hop[110:113] == bytes([1, 14, 0])
           and (parsed["stamp"]["kind"], parsed["stamp"]["memory_kib"], parsed["stamp"]["passes"], parsed["stamp"]["bits"],
                parsed["stamp"]["nonce"].hex()) == (s["kind"], s["memoryKiB"], s["passes"], s["bits"], s["nonce"])
           and read_disk.stamp_hash(parsed["signed"], s["memoryKiB"], s["passes"]).hex() == sealed["hop"]["stampHash"],
           "the stamp is kind(1) length(u16) memory passes bits nonce, hashed at the parameters it states")
    details = bytes.fromhex(sealed["details"]["bytes"])
    expect(len(details) == 128 and parsed["commitment"] == hashlib.sha256(b"floppynet/details/v3\0" + details).digest()
           == bytes.fromhex(sealed["hop"]["commitment"]),
           "the commitment is SHA-256 of tag(\"floppynet/details/v3\") || the 128 bytes of details")
    expect(bytes.fromhex(sealed["seal"]["hkdfInfo"]) == read_disk.SEAL_INFO == b"floppynet/seal/v3"
           and bytes.fromhex(sealed["seal"]["aad"]) == bytes.fromhex(sealed["header"]) + hop,
           "sealing: HKDF info floppynet/seal/v3, associated data header(16) || the whole hop")

    print("\n== The valid vectors, read and verified")
    for name, d in disks.items():
        data = (vectors_dir / name).read_bytes()
        seed = seeds.get(d.get("receiveAs"))
        why = refused(read_disk, data, seed)
        if why is not None:
            expect(False, f"{name} is accepted ({why})")
        got = read_disk.read(data, seed)
        carried = d["hops"]
        same = (got["state"] == d["state"] and got["opened"] and got["disk_id"] == d["diskId"]
                and hashlib.sha256(bytes.fromhex(d["genesis"]["bytes"])).hexdigest() == d["diskId"]
                and got["maker"] == text(d["genesis"]["maker"])
                and got["carried_holder"] == text(d["holder"])
                and got["label"]["set_at"] == d["label"]["setAt"]
                and got["label"]["pixels_sha256"] == d["label"]["pixelsSha256"]
                and got["label"]["record_sha256"] == d["label"]["recordSha256"]
                and got["label"]["setter"] == text(d["label"]["setter"])
                and got["volume_sha256"] == d["volume"]["sha256"]
                and got["readme"]["text"] == d["volume"]["plainText"]
                and [a["name"] for a in got["attachments"]] == [a["name"] for a in d["volume"]["attachments"]]
                and [a["sha256"] for a in got["attachments"]]
                == [hashlib.sha256(bytes.fromhex(a["data"])).hexdigest() for a in d["volume"]["attachments"]])
        if "hop" in d:
            env, det, h = got["envelope"], got["envelope"]["details"], d["hop"]
            hop_bytes = bytes.fromhex(h["bytes"])
            same = (same and data[:16].hex() == d["header"] and data[16:16 + len(hop_bytes)] == hop_bytes
                    and env["length"] == len(hop_bytes)
                    and env["from"] == text(h["from"]) and env["to"] == text(h["to"])
                    and env["hash"] == h["hash"] and env["commitment"] == h["commitment"] and env["time"] == h["time"]
                    and env["stamp_fields"] == {"kind": h["stamp"]["kind"], "memory_kib": h["stamp"]["memoryKiB"],
                                                "passes": h["stamp"]["passes"], "bits": h["stamp"]["bits"],
                                                "nonce": h["stamp"]["nonce"]}
                    and det["salt"] == d["details"]["salt"] and det["prev"] == d["details"]["prev"]
                    and det["volume_hash"] == d["details"]["volumeHash"] and det["label_hash"] == d["details"]["labelHash"]
                    and got["state_sha256"] == d["stateBytesSha256"]
                    and got["chain"] == carried + [h["hash"]]
                    and got["holder"] == text(h["to"]))
        else:
            same = same and got["chain"] == carried and got["holder"] == got["carried_holder"]
        expect(same, f"{name}: {d['state']}, {len(got['chain'])} hop(s), every field as in vectors.json")
    received = read_disk.read((vectors_dir / "sealed-to-bob.floppy").read_bytes(), seeds["bob"])
    at_rest = read_disk.read((vectors_dir / "received-by-bob.floppy").read_bytes())
    expect(all(received[k] == at_rest[k] for k in ("disk_id", "holder", "chain", "label", "volume_sha256", "readme", "attachments")),
           "sealed-to-bob.floppy received as bob is the disk in received-by-bob.floppy")

    print("\n== The unsupported vectors, parsed and refused as unsupported")
    for u in vectors["unsupported"]:
        data = (vectors_dir / u["file"]).read_bytes()
        seed = None if u.get("load") else seeds[u["receiveAs"]]
        try:
            read_disk.read(data, seed)
            why, unsupported = None, False
        except read_disk.Unsupported as e:
            why, unsupported = str(e), True
        except Exception as e:
            why, unsupported = f"{type(e).__name__}: {e}", False
        expect(unsupported, f"{u['file']}: {why}")
    expect("hop 2" in (refused(read_disk, (vectors_dir / "unknown-suite.floppy").read_bytes()) or ""),
           "unknown-suite.floppy passes rule 1 and hop 1, and is refused at hop 2's signature")

    print("\n== The invalid vectors, refused")
    for bad in vectors["invalid"]:
        why = refused(read_disk, (vectors_dir / bad["file"]).read_bytes(), seeds[bad["receiveAs"]])
        expect(why is not None and not why.startswith("unsupported:"), f"{bad['file']} as {bad['receiveAs']}: {why}")
    expect("commitment" in (refused(read_disk, (vectors_dir / "bad-commitment.floppy").read_bytes(), seeds["bob"]) or ""),
           "bad-commitment.floppy is refused because its details do not match the commitment")
    expect("does not follow" in (refused(read_disk, (vectors_dir / "bad-prev.floppy").read_bytes(), seeds["bob"]) or ""),
           "bad-prev.floppy is refused because its details' prev is not the carried disk's tip")

    print("\n== Bad keys and signatures")
    for bad in vectors["badKeys"]:
        try:
            read_disk.parse_key_text(read_disk.PUBLIC_PREFIX, bad["text"])
            outcome = "accepted"
        except read_disk.Unsupported:
            outcome = "unsupported"
        except read_disk.Invalid:
            outcome = "bad"
        expect(outcome == ("unsupported" if bad.get("unsupported") else "bad"), f"refused as {outcome}: {bad['why']}")
    for sig in vectors["badSignatures"]:
        key = read_disk.make_key(1, bytes.fromhex(sig["publicKey"]))
        expect(read_disk.verify(key, bytes.fromhex(sig["message"]), bytes.fromhex(sig["signature"])) == sig["valid"],
               f"{'accepted' if sig['valid'] else 'refused'}: {sig['why']}")
    public_text = vectors["keys"]["alice"]["publicText"]
    expect(read_disk.parse_key_text(read_disk.PUBLIC_PREFIX, "  " + public_text.upper() + " \n")[1].hex()
           == vectors["keys"]["alice"]["public"], "key text in upper case, inside Unicode white space, is read")
    expect(refused_key(read_disk, read_disk.SECRET_PREFIX, public_text) and
           refused_key(read_disk, read_disk.PUBLIC_PREFIX, vectors["keys"]["alice"]["secretText"]),
           "public key text is refused where secret key text is expected, and the reverse")

    print("\n== The version 3 rules, on changed copies of the vectors")
    minted = (vectors_dir / "minted.floppy").read_bytes()
    for version in (1, 2, 4):
        old = bytearray(minted)
        old[8] = version
        why = refused(read_disk, old)
        expect(why == f"unsupported: unsupported version {version}", f"a version {version} header is refused as unsupported")
    open_file = bytearray((vectors_dir / "open-to-bob.floppy").read_bytes())
    for at, field in ((70, "commitment"), (102, "time"), (113, "stamp's memory"), (118, "stamp's bits"), (119, "nonce")):
        changed = bytearray(open_file)
        changed[16 + at] ^= 1
        why = refused(read_disk, changed)
        expect(why == "envelope signature invalid", f"the signature covers the hop's {field}")
    changed = bytearray(open_file)
    changed[16 + 129] ^= 1
    expect(refused(read_disk, changed) == "envelope signature invalid", "a changed signature is refused")
    expect(refused(read_disk, open_file[:-1]) == "length does not match the header",
           "the length is checked against the hop as it parses")

    def resigned(stamp_bytes):
        """open-to-bob.floppy with its envelope's stamp replaced and the hop signed again by alice."""
        hop = bytes(open_file[16:16 + 110]) + stamp_bytes
        signature = nacl.signing.SigningKey(seeds["alice"]).sign(read_disk.HOP_TAG + hop).signature
        hop += bytes([64, 0]) + signature
        return bytes(open_file[:16]) + hop + bytes(open_file[16 + 193:])

    kind1 = lambda memory, passes, bits: bytes([1, 14, 0]) + struct.pack("<IBB", memory, passes, bits) + bytes(8)
    expect(refused(read_disk, resigned(kind1(32768, 1, 4))) == "envelope stamp below this reader's minimum",
           "an envelope stamp below the minimum (4 bits) is refused before it is computed")
    expect(refused(read_disk, resigned(kind1(16384, 1, 5))) == "envelope stamp below this reader's minimum",
           "an envelope stamp below the minimum (16 MiB) is refused")
    expect(refused(read_disk, resigned(kind1(2 * 1024 * 1024, 1, 5))) == "envelope stamp above this reader's ceiling",
           "an envelope stamp above the ceiling (2 GiB) is refused without being computed")
    expect(refused(read_disk, resigned(kind1(32768, 17, 5))) == "envelope stamp above this reader's ceiling",
           "an envelope stamp above the ceiling (17 passes) is refused")
    why = refused(read_disk, resigned(bytes([2, 14, 0]) + bytes(14)))
    expect(why is not None and why.startswith("unsupported:") and "kind 2" in why,
           "an envelope stamp of a kind this reader does not implement is refused as unsupported")
    expect("reserved" in (refused(read_disk, resigned(bytes([0, 14, 0]) + bytes(14))) or ""),
           "stamp kind 0 is malformed")
    expect("14 bytes" in (refused(read_disk, resigned(bytes([1, 15, 0]) + kind1(32768, 1, 5)[3:] + bytes(1))) or ""),
           "a kind 1 stamp of other than 14 bytes is malformed")
    expect("one pass" in (refused(read_disk, resigned(kind1(32768, 0, 5))) or ""), "a kind 1 stamp of 0 passes is malformed")

    def rest(state):
        packer = zlib.compressobj(9, zlib.DEFLATED, -15)
        payload = packer.compress(bytes(state)) + packer.flush()
        return bytes(minted[:12]) + len(payload).to_bytes(4, "little") + payload

    rest_file = (vectors_dir / "relabelled-by-bob.floppy").read_bytes()
    state = zlib.decompressobj(-15).decompress(rest_file[16:])
    for at, field in ((125 + 4 + 193, "salt"), (125 + 4 + 193 + 32, "prev")):
        s2 = bytearray(state)
        s2[at] ^= 1
        expect(refused(read_disk, rest(s2)) == "hop 1 details do not match its commitment",
               f"a disk at rest whose stored hop has a changed {field} in its details is refused")
    minted_state = bytearray(zlib.decompressobj(-15).decompress(minted[16:]))
    expect(refused(read_disk, rest(minted_state)) is None, "minted.floppy, deflated again, is accepted")
    order_two = (bytes.fromhex("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"))  # y = -1, order 2
    for change, reason, what in (
            (lambda s: s.__setitem__(0, 0), "reserved", "a maker's key of suite 0 is malformed"),
            (lambda s: s.__setitem__(0, 255), "reserved", "a maker's key of suite 255 is malformed"),
            (lambda s: s.__setitem__(slice(3, 35), order_two), "not a valid key",
             "a maker's key of order 2 is malformed, before any signature is checked"),
            (lambda s: s.__setitem__(slice(1, 3), (33).to_bytes(2, "little")), "wrong length",
             "a suite 1 key of 33 bytes is malformed"),
            (lambda s: s.__setitem__(slice(59, 61), (63).to_bytes(2, "little")), "wrong length",
             "a suite 1 signature of 63 bytes is malformed"),
            (lambda s: s.__setitem__(slice(0, 3), bytes([254]) + (16385).to_bytes(2, "little")), "longer than this reader",
             "a key longer than 16,384 bytes is refused before it is read"),
            (lambda s: s.__setitem__(slice(125, 129), (100_001).to_bytes(4, "little")), "more hops",
             "a hop count above 100,000 is refused")):
        s2 = bytearray(minted_state)
        change(s2)
        why = refused(read_disk, rest(s2))
        expect(why is not None and reason in why and not why.startswith("unsupported:"), f"{what} ({why})")
    s2 = bytearray(minted_state)
    s2[0] = 254
    why = refused(read_disk, rest(s2))
    expect(why is not None and why.startswith("unsupported:"),
           "a maker's key of an unknown suite parses, and the disk is refused as unsupported at rule 1")
    expect(refused(read_disk, rest(minted_state + b"\0")) is not None, "a byte left over after the volume is malformed")
    sealed_file = (vectors_dir / "sealed-to-bob.floppy").read_bytes()
    expect(refused(read_disk, sealed_file, seeds["alice"]) == "addressed to a different key",
           "a sealed disk is refused by a key it is not addressed to")


def main():
    if not DLL.exists():
        sys.exit("Build the CLI first: dotnet build -c Release, in csharp/")
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp)
        for who in ("alice", "bob"):
            (work / who / "home").mkdir(parents=True)

        def floppy(who, *args, check=True):
            env = dict(os.environ, FLOPPYNET_HOME=str(work / who / "home"))
            done = subprocess.run(["dotnet", str(DLL), *args], cwd=work / who, env=env, capture_output=True, text=True)
            if check and done.returncode != 0:
                sys.exit(f"floppy {' '.join(args)} failed: {done.stderr}")
            return done.stdout.strip()

        def read(path, key=None, expect_ok=True):
            command = [sys.executable, str(READER), str(path)]
            if key:
                command += ["--key", str(key)]
            done = subprocess.run(command, capture_output=True, text=True)
            if expect_ok and done.returncode != 0:
                sys.exit(f"python reader rejected {path}: {done.stderr}")
            return json.loads(done.stdout) if done.returncode == 0 else None

        floppy("alice", "keygen")
        floppy("bob", "keygen")
        alice, bob = floppy("alice", "whoami"), floppy("bob", "whoami")
        floppy("alice", "contact", "add", "bob", bob)
        floppy("bob", "contact", "add", "alice", alice)

        print("\n== RTF read as plain text: the shared vectors, through this file's own reader")
        sys.path.insert(0, str(READER.parent))
        import read_disk
        vectors = json.loads((ROOT / "spec/rtf-vectors.json").read_text())["plainText"]
        wrong = [v["name"] for v in vectors if read_disk.rtf_to_text(v["rtf"].encode("latin-1")) != v["text"]]
        expect(not wrong and len(vectors) == 46, f"all {len(vectors)} vectors read the same as in C# {wrong or ''}")

        check_vectors(read_disk)

        files = {"hello.txt": b"hello\n", "写真 東京 2026.bin": os.urandom(50_000)}
        for name, data in files.items():
            (work / "alice" / name).write_bytes(data)
        text = "Bob \u2014 the figures are attached.\n\n\tTabs, {braces}, a back\\slash and \U0001F4BE all survive.\nLast line."
        (work / "alice" / "readme.txt").write_text(text, encoding="utf-8")

        print("\n== A disk at rest, written by C#, read by Python")
        floppy("alice", "mint", "d.floppy", "--fill", "c0392b")
        floppy("alice", "attach", "d.floppy", *files)
        floppy("alice", "write", "d.floppy", "--file", "readme.txt")
        floppy("alice", "read", "d.floppy", "--rtf", "readme.rtf")
        readme = (work / "alice" / "readme.rtf").read_bytes()
        info = floppy("alice", "info", "d.floppy")
        got = read(work / "alice" / "d.floppy")
        expect(got["state"] == "at rest" and got["opened"], "state is at rest")
        expect(f"Disk       {got['disk_id'][:16]}" in info, "same disk ID (SHA-256 of the genesis record)")
        expect(got["maker"] == alice and got["holder"] == alice, "same maker and holder, same key text encoding")
        expect({e["name"]: e["sha256"] for e in got["attachments"]} ==
               {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
               "same attachments, byte for byte, including a UTF-8 name")
        expect(got["readme"]["sha256"] == hashlib.sha256(readme).hexdigest() and readme.startswith(b"{\\rtf1"),
               "same README, byte for byte, and it is RTF")
        expect(got["readme"]["text"] == text, "Python reads the RTF C# wrote back to the same text")
        expect(floppy("alice", "read", "d.floppy").startswith(text.rstrip("\n")), "and so does C#")
        expect(got["used_bytes"] == len(readme) + sum(len(d) for d in files.values()), "same byte count: README plus attachments")
        expect(got["label"]["pixels_sha256"] == hashlib.sha256(bytes([0xC0, 0x39, 0x2B]) * (320 * 320)).hexdigest(),
               "same label pixels")

        print("\n== A sealed disk in transit")
        floppy("alice", "send", "d.floppy", "bob")
        sealed = work / "alice" / "d.to-bob.floppy"
        outside = read(sealed)
        expect(outside["state"] == "in transit, sealed" and outside["opened"] is False, "without a key, only the envelope")
        expect(outside["envelope"]["from"] == alice and outside["envelope"]["to"] == bob, "envelope names sender and recipient")
        expect(outside["envelope"]["signature"] == "valid", "libsodium accepts the Ed25519 signature")
        expect(outside["envelope"]["stamp"] == "valid", "the reference Argon2 accepts the stamp")
        inside = read(sealed, key=work / "bob" / "home" / "key")
        expect(inside["opened"], "bob's key opens it: Ed25519 to X25519, HKDF and ChaCha20-Poly1305 all agree")
        expect(inside["disk_id"] == got["disk_id"] and inside["holder"] == bob, "same disk, now bob's")
        expect(inside["attachments"] == got["attachments"] and inside["readme"] == got["readme"], "same contents inside")
        expect(read(sealed, key=work / "alice" / "home" / "key", expect_ok=False) is None, "the sender's key cannot receive it")

        raw = bytearray(sealed.read_bytes())
        raw[300] ^= 1
        (work / "tampered.floppy").write_bytes(raw)
        expect(read(work / "tampered.floppy", key=work / "bob" / "home" / "key", expect_ok=False) is None,
               "Python rejects a tampered file too")

        print("\n== A second hop, sent open, with a new label")
        os.replace(sealed, work / "bob" / "d.to-bob.floppy")
        floppy("bob", "receive", "d.to-bob.floppy")
        floppy("bob", "label", "set", "d.floppy", "--fill", "2980b9")
        floppy("bob", "detach", "d.floppy", "hello.txt")
        floppy("bob", "write", "d.floppy", "--text", "Sending it back.")
        floppy("bob", "send", "d.floppy", "alice", "--open")
        opened = read(work / "bob" / "d.to-alice.floppy")
        expect(opened["state"] == "in transit, open" and opened["opened"], "open transit needs no key")
        expect(opened["custody"] == [alice, bob, alice], "same custody chain: alice, bob, alice")
        expect(opened["label"]["setter"] == bob and opened["label"]["set_by_custody_index"] == 1,
               "label attributed to bob, under the hop that brought it to him")
        expect([e["name"] for e in opened["attachments"]] == ["写真 東京 2026.bin"] and opened["readme"]["text"] == "Sending it back.",
               "bob's changes to the contents are there: one attachment gone, a new README")

        os.replace(work / "bob" / "d.to-alice.floppy", work / "alice" / "d.to-alice.floppy")
        floppy("alice", "receive", "d.to-alice.floppy")
        home = read(work / "alice" / "d.floppy")
        expect(home["state"] == "at rest" and home["holder"] == alice and len(home["custody"]) == 3,
               "back at rest with alice after two hops, both stamps valid under the reference Argon2")

    print(f"\nAll {passed} cross-implementation checks passed.")


if __name__ == "__main__":
    main()
