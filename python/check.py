#!/usr/bin/env python3
"""
Cross-implementation check: the shared test vectors (spec/vectors) and disks written by the C# command
line must be read, opened and fully verified by python/read_disk.py, an independent reader built on
different libraries, and the invalid vectors must be refused.

    dotnet build -c Release, in csharp/
    pip install pynacl argon2-cffi cryptography
    python3 python/check.py
"""
import hashlib
import json
import os
import pathlib
import subprocess
import sys
import tempfile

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
    except read_disk.Invalid as e:
        return str(e)
    except Exception as e:  # decryption failures, truncated structs, bad UTF-8
        return f"{type(e).__name__}: {e}"


def check_vectors(read_disk):
    vectors_dir = ROOT / "spec/vectors"
    vectors = json.loads((vectors_dir / "vectors.json").read_text())
    seeds = {name: bytes.fromhex(k["seed"]) for name, k in vectors["keys"].items()}
    disks = {d["file"]: d for d in vectors["disks"] if "state" in d}

    print("\n== The version 2 constants, against the vectors")
    stamp = vectors["stamp"]
    password = bytes.fromhex(stamp["password"])
    expect(len(password) == read_disk.HOP_SIGNED and bytes.fromhex(stamp["salt"]) == read_disk.STAMP_SALT
           and read_disk.stamp_hash(password).hex() == stamp["hash"]
           and read_disk.leading_zero_bits(bytes.fromhex(stamp["hash"])) == stamp["leadingZeroBits"],
           "the stamp vector: Argon2id over hop bytes 0..112 with salt floppynet-stamp2")
    sealed = disks["sealed-to-bob.floppy"]
    hop = bytes.fromhex(sealed["hop"]["bytes"])
    expect(len(hop) == 176 and bytes.fromhex(sealed["hop"]["signedMessage"]) == b"floppynet/hop/v2\0" + hop[:112],
           "a hop is 176 bytes, signed over tag(\"floppynet/hop/v2\") || bytes 0..112")
    details = bytes.fromhex(sealed["details"]["bytes"])
    expect(len(details) == 128 and hop[64:96] == hashlib.sha256(b"floppynet/details/v2\0" + details).digest()
           == bytes.fromhex(sealed["hop"]["commitment"]),
           "the commitment is SHA-256 of tag(\"floppynet/details/v2\") || the 128 bytes of details")
    expect(bytes.fromhex(sealed["seal"]["hkdfInfo"]) == read_disk.SEAL_INFO == b"floppynet/seal/v2"
           and bytes.fromhex(sealed["seal"]["aad"]) == bytes.fromhex(sealed["header"]) + hop,
           "sealing: HKDF info floppynet/seal/v2, associated data header(16) || hop(176)")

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
                and got["maker"] == read_disk.key_text("floppy:", bytes.fromhex(d["genesis"]["maker"]))
                and got["carried_holder"] == read_disk.key_text("floppy:", bytes.fromhex(d["holder"]))
                and got["label"]["set_at"] == d["label"]["setAt"]
                and got["label"]["pixels_sha256"] == d["label"]["pixelsSha256"]
                and got["label"]["record_sha256"] == d["label"]["recordSha256"]
                and got["label"]["setter"] == read_disk.key_text("floppy:", bytes.fromhex(d["label"]["setter"]))
                and got["volume_sha256"] == d["volume"]["sha256"]
                and got["readme"]["text"] == d["volume"]["plainText"]
                and [a["name"] for a in got["attachments"]] == [a["name"] for a in d["volume"]["attachments"]]
                and [a["sha256"] for a in got["attachments"]]
                == [hashlib.sha256(bytes.fromhex(a["data"])).hexdigest() for a in d["volume"]["attachments"]])
        if "hop" in d:
            env, det = got["envelope"], got["envelope"]["details"]
            same = (same and data[:16].hex() == d["header"] and data[16:192].hex() == d["hop"]["bytes"]
                    and env["hash"] == d["hop"]["hash"] and env["commitment"] == d["hop"]["commitment"]
                    and env["time"] == d["hop"]["time"] and env["nonce"] == d["hop"]["nonce"]
                    and det["salt"] == d["details"]["salt"] and det["prev"] == d["details"]["prev"]
                    and det["volume_hash"] == d["details"]["volumeHash"] and det["label_hash"] == d["details"]["labelHash"]
                    and got["state_sha256"] == d["stateBytesSha256"]
                    and got["chain"] == carried + [d["hop"]["hash"]]
                    and got["holder"] == read_disk.key_text("floppy:", bytes.fromhex(d["hop"]["to"])))
        else:
            same = same and got["chain"] == carried and got["holder"] == got["carried_holder"]
        expect(same, f"{name}: {d['state']}, {len(got['chain'])} hop(s), every field as in vectors.json")

    print("\n== The invalid vectors, refused")
    for bad in vectors["invalid"]:
        why = refused(read_disk, (vectors_dir / bad["file"]).read_bytes(), seeds[bad["receiveAs"]])
        expect(why is not None, f"{bad['file']} as {bad['receiveAs']}: {why}")
    expect("commitment" in (refused(read_disk, (vectors_dir / "bad-commitment.floppy").read_bytes(), seeds["bob"]) or ""),
           "bad-commitment.floppy is refused because its details do not match the commitment")
    expect("does not follow" in (refused(read_disk, (vectors_dir / "bad-prev.floppy").read_bytes(), seeds["bob"]) or ""),
           "bad-prev.floppy is refused because its details' prev is not the carried disk's tip")

    print("\n== The version 2 rules, on changed copies of the vectors")
    minted = (vectors_dir / "minted.floppy").read_bytes()
    for version in (1, 3):
        old = bytearray(minted)
        old[8] = version
        why = refused(read_disk, old)
        expect(why is not None and "unsupported version" in why, f"a version {version} header is refused as unsupported")
    open_file = bytearray((vectors_dir / "open-to-bob.floppy").read_bytes())
    for at, field in ((64, "commitment"), (96, "time"), (104, "nonce")):
        changed = bytearray(open_file)
        changed[16 + at] ^= 1
        why = refused(read_disk, changed)
        expect(why == "envelope signature invalid", f"the signature covers the hop's {field}")
    changed = bytearray(open_file)
    changed[16 + 112] ^= 1
    expect(refused(read_disk, changed) == "envelope signature invalid", "a changed signature is refused")
    expect(refused(read_disk, open_file[:-1]) == "length does not match the header",
           "the length is checked against a 176-byte hop")
    rest = bytearray((vectors_dir / "relabelled-by-bob.floppy").read_bytes())
    state = read_disk.zlib.decompressobj(-15).decompress(bytes(rest[16:]))
    for at, field, reason in ((124 + 176, "salt", "hop 1 details do not match its commitment"),
                              (124 + 176 + 32, "prev", "hop 1 details do not match its commitment")):
        s2 = bytearray(state)
        s2[at] ^= 1
        packer = read_disk.zlib.compressobj(9, read_disk.zlib.DEFLATED, -15)
        payload = packer.compress(bytes(s2)) + packer.flush()
        file = bytearray(rest[:12]) + len(payload).to_bytes(4, "little") + payload
        expect(refused(read_disk, file) == reason, f"a disk at rest whose stored hop has a changed {field} in its details is refused")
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
