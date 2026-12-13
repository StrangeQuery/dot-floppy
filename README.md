# .floppy

The .floppy format, version 3. A .floppy file is a virtual 3.5-inch floppy disk: an object that
holds one README and up to 224 attached files in 1,474,560 bytes, carries a 320x320 picture as its
label, and records in a signed chain every key that has held it. A disk is handed from one holder to
the next by a signed record that costs a small proof of work, and it is sealed to its recipient by
default. The format needs no server, no registry and no account: identity is a key that each user
generates, and everything that makes a disk that particular disk travels inside the file. Keys,
signatures and sealing belong to numbered suites, so the cryptography can change over the life of a
disk; suite 1 is Ed25519, X25519, HKDF-SHA256 and ChaCha20-Poly1305.

This repository holds the specification, test vectors, four independent implementations that read
each other's disks in both directions, and `floppy`, a command-line tool over the C# library.

## Layout

```
spec/
  dot-floppy.xml            the specification (xml2rfc v3 source)
  dot-floppy.txt  .html     the specification, rendered
  vectors/                  disk files and every value in them, down to sealing and stamping intermediates
  rtf-vectors.json          RTF READMEs with the plain text each must read as
csharp/                     the reference library, the floppy tool and their tests (see csharp/README.md)
  Floppynet.sln
  src/Floppynet/            the library, namespace Floppynet
  src/Floppynet.Cli/        floppy
  tests/Floppynet.Tests/    console runner, no test framework; checks every rule in the spec and the vectors
  tests/e2e.sh              three people with separate keys driving floppy
swift/                      FloppynetKit, a Swift package with no dependencies
  Sources/FloppynetKit/
  Tests/FloppynetKitTests/  includes InteropTests, which drive floppy and the Python reader
js/                         the format in JavaScript, plus the RTF reader and writer
  src/floppynet.js
  test/format.test.mjs
python/
  read_disk.py              an independent reader, on PyNaCl, argon2-cffi and cryptography
  check.py                  disks written by floppy, read and verified by read_disk.py
```

## Build and check

The C# build comes first: the end-to-end, Python, JavaScript and Swift suites all drive the built
`floppy.dll` (`FLOPPY_DLL` overrides where they look for it). The JavaScript and Swift suites also
call the Python reader through `python3` (the Swift tests take `FLOPPYNET_PYTHON` to point at another
one), so it needs the pip packages below. The JavaScript and Python suites mine stamps at the real
cost; a few minutes is normal.

```
cd csharp                                                    # needs the .NET 11 SDK
dotnet build -c Release
dotnet run --project tests/Floppynet.Tests -c Release        # 67 checks
tests/e2e.sh                                                 # 52 checks
cd ..

pip install pynacl argon2-cffi cryptography
python3 python/check.py                                      # 93 checks

cd js && npm ci && npm test                                  # 65 checks
cd ..

cd swift && swift test                                       # 69 tests, macOS 15 or later
```

Build .NET from inside `csharp/`, not the repository root. The Swift tests are run with Xcode's
toolchain; if `xcode-select -p` points at the Command Line Tools, prefix the command with
`DEVELOPER_DIR=/Applications/Xcode.app/Contents/Developer`.

`dotnet run --project tests/Floppynet.Tests -c Release -- --write-vectors` regenerates
`spec/vectors/`. It makes new random IDs, so run it only when the format changes, and then run every
other suite against the new files.

## The floppy tool

```
cd csharp
dotnet build -c Release
alias floppy="dotnet $PWD/src/Floppynet.Cli/bin/Release/net11.0/floppy.dll"
```

A person's contacts live in `~/.floppynet`, or in `$FLOPPYNET_HOME` if it is set. The secret key is kept where the app keeps it: in Windows Credential Manager on Windows, in the login keychain on macOS, and in `~/.floppynet/key` elsewhere. With `$FLOPPYNET_HOME` set, it is the `key` file in that folder on every system.

```
floppy keygen                               # once
floppy whoami                               # the line of text you give people
floppy contact add bob floppy:...           # the line of text Bob gave you

floppy mint taxes.floppy --fill c0392b
floppy write taxes.floppy --text "Bob, the figures are attached."
floppy attach taxes.floppy figures.csv scan.png
floppy label template label.png             # draw on this, then:
floppy label set taxes.floppy --png label.png
floppy send taxes.floppy bob                # stamps it, seals it to Bob, removes your copy
```

`send` writes `taxes.to-bob.floppy`. Email it, post it, put it on a USB stick. Bob runs:

```
floppy receive taxes.to-bob.floppy
floppy read taxes.floppy                    # the README, then what is attached
floppy save taxes.floppy figures.csv
floppy chain taxes.floppy                   # everyone who has held it
```

To answer disks sent to a key kept in a file, `reply` takes in the disk, adds one line to the
README, and sends it straight back to whoever sent it, whose key is on the outside:

```
floppy keygen --out jane.key                # prints the public key to hand out
floppy reply hello.to-jane.floppy --as jane.key
```

It writes `hello.to-<sender>.floppy`, keeps no copy, and answers disks from strangers too. Without
`--as` it replies as you; `--line` sets the line.

`floppy help` lists everything. `write --rtf` takes a README with styling, and `read --rtf` gives
one back. `--open` sends a disk anyone can read. `receive` refuses disks from keys that are not in
your contacts unless you pass `--stranger`.

## Rendering the specification

```
pip install xml2rfc
xml2rfc --v3 --text --html spec/dot-floppy.xml -p spec/
```

## License

The code in this repository is under the MIT License; see `LICENSE`.
