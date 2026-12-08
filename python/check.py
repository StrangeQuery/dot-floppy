#!/usr/bin/env python3
"""
Cross-implementation check: disks written by the C# command line must be read, opened and fully
verified by python/read_disk.py, an independent reader built on different libraries.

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

        files = {"hello.txt": b"hello\n", "写真 東京 2026.bin": os.urandom(50_000)}
        for name, data in files.items():
            (work / "alice" / name).write_bytes(data)
        message = "Bob \u2014 the figures are attached.\n\n\tTabs, {braces}, a back\\slash and \U0001F4BE all survive.\nLast line."
        (work / "alice" / "message.txt").write_text(message, encoding="utf-8")

        print("\n== A disk at rest, written by C#, read by Python")
        floppy("alice", "mint", "d.floppy", "--fill", "c0392b")
        floppy("alice", "attach", "d.floppy", *files)
        floppy("alice", "write", "d.floppy", "--file", "message.txt")
        floppy("alice", "read", "d.floppy", "--rtf", "message.rtf")
        body = (work / "alice" / "message.rtf").read_bytes()
        info = floppy("alice", "info", "d.floppy")
        got = read(work / "alice" / "d.floppy")
        expect(got["state"] == "at rest" and got["opened"], "state is at rest")
        expect(f"Disk       {got['disk_id'][:16]}" in info, "same disk ID (SHA-256 of the genesis record)")
        expect(got["maker"] == alice and got["holder"] == alice, "same maker and holder, same key text encoding")
        expect({e["name"]: e["sha256"] for e in got["attachments"]} ==
               {name: hashlib.sha256(data).hexdigest() for name, data in files.items()},
               "same attachments, byte for byte, including a UTF-8 name")
        expect(got["body"]["sha256"] == hashlib.sha256(body).hexdigest() and body.startswith(b"{\\rtf1"),
               "same message body, byte for byte, and it is RTF")
        expect(got["body"]["text"] == message, "Python reads the RTF C# wrote back to the same text")
        expect(floppy("alice", "read", "d.floppy").startswith(message.rstrip("\n")), "and so does C#")
        expect(got["used_bytes"] == len(body) + sum(len(d) for d in files.values()), "same byte count: message plus attachments")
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
        expect(inside["attachments"] == got["attachments"] and inside["body"] == got["body"], "same contents inside")
        expect(read(sealed, key=work / "alice" / "home" / "key", expect_ok=False) is None, "the sender's key does not open it")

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
        expect([e["name"] for e in opened["attachments"]] == ["写真 東京 2026.bin"] and opened["body"]["text"] == "Sending it back.",
               "bob's changes to the contents are there: one attachment gone, a new message")

        os.replace(work / "bob" / "d.to-alice.floppy", work / "alice" / "d.to-alice.floppy")
        floppy("alice", "receive", "d.to-alice.floppy")
        home = read(work / "alice" / "d.floppy")
        expect(home["state"] == "at rest" and home["holder"] == alice and len(home["custody"]) == 3,
               "back at rest with alice after two hops, both stamps valid under the reference Argon2")

    print(f"\nAll {passed} cross-implementation checks passed.")


if __name__ == "__main__":
    main()
