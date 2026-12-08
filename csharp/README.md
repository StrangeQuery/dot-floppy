# Floppynet in C#

The reference implementation of the format, the `floppy` command line, and the test suite that
checks every rule in the spec. The library is the oracle the Swift, JavaScript and Python
implementations are tested against.

## Build and check

Needs the .NET 11 SDK. Build from this folder, not the repository root. The library's one dependency
is `BouncyCastle.Cryptography` 2.7.0.

```
dotnet build -c Release
dotnet run --project tests/Floppynet.Tests -c Release     # every rule in the spec
tests/e2e.sh                                             # three people driving floppy
```

| | |
|---|---|
| `src/Floppynet` | The library: keys, disks, labels, contents, stamps, sealing, verification, fork detection. `Format.cs` holds every constant; `Primitives.cs` is the only file that touches crypto. |
| `src/Floppynet.Cli` | `floppy`, a command line over the library. |
| `tests/Floppynet.Tests` | A plain console runner, no test framework. |
| `tests/e2e.sh` | Three people with separate keys and address books. |

## A disk's life, at the command line

```
floppy keygen                               # once
floppy whoami                               # the line of text you give people
floppy contact add bob floppy:...             # the line of text Bob gave you

floppy mint taxes.floppy --fill c0392b
floppy write taxes.floppy --text "Bob, the figures are attached."
floppy attach taxes.floppy figures.csv scan.png
floppy label template label.png             # draw on this, then:
floppy label set taxes.floppy --png label.png
floppy send taxes.floppy bob              # stamps it, seals it to Bob, removes your copy
```

`send` writes `taxes.to-bob.floppy`. Email it, post it, put it on a USB stick. Bob runs:

```
floppy receive taxes.to-bob.floppy
floppy read taxes.floppy                  # the README, then what is attached
floppy save taxes.floppy figures.csv
floppy chain taxes.floppy                 # everyone who has held it
```

To give someone something to try Floppynet against, keep a key in a file and answer what is sent to
it. `reply` takes in the disk, adds one line to the README, and sends it straight back to whoever
sent it, whose key is on the outside:

```
floppy keygen --out jane.key                # prints the public key to hand out
floppy reply hello.to-jane.floppy --as jane.key
```

It writes `hello.to-<sender>.floppy`, keeps no copy, and answers disks from strangers too. Without
`--as` it replies as you; `--line` sets the line.

`floppy help` lists everything. `write --rtf` takes a README with styling, and `read --rtf` gives
one back. `--open` sends a disk anyone can read. `receive` refuses disks from
keys that are not in your contacts unless you pass `--stranger`.

## Using the library

```csharp
using Floppynet;

var alice = KeyPair.Generate();
var bob = KeyPair.Generate();

var disk = Disk.Mint(alice);
disk.Volume.SetReadmeText("Bob, the file is attached."); // or SetReadme(rtf) with styling
disk.Volume.Put("hello.txt", "hello"u8, DateTimeOffset.UtcNow);
byte[] inTransit = disk.Send(alice, bob.Public);     // stamped and sealed

Disk bobs = Disk.Receive(inTransit, bob);            // verified, now held by Bob
byte[] atRest = DiskFile.Save(bobs);

Envelope outside = Envelope.Parse(inTransit);        // what a carrier can see, no key needed
var (signed, stamped) = outside.CheckOutside();
```

A disk's contents are a README and a flat list of attachments, like an email. The README is RTF,
which is what a Windows rich text box reads and writes: `Volume.Readme` goes straight into one and
`SetReadme` takes what comes out. `Rtf.ToPlainText` and `Rtf.FromPlainText` cover everything else.
Attachments are `Put`, `Find`, `Remove` and `Entries`. Opening one is copying it to a temp folder
and asking the OS to open it. Dropping a file on a disk is `Put`.
