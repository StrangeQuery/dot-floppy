#!/usr/bin/env bash
# End-to-end run of the floppy command line with three people, each with their own key and address book.
# Build first:  dotnet build -c Release, in csharp/
# Then:         csharp/tests/e2e.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
dll="${FLOPPY_DLL:-$root/csharp/src/Floppynet.Cli/bin/Release/net11.0/floppy.dll}"
[ -f "$dll" ] || { echo "Build the CLI first: dotnet build -c Release, in csharp/" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work"/{alice,bob,carol}/home "$work/files"

as()  { local who="$1"; shift; (cd "$work/$who" && FLOPPYNET_HOME="$work/$who/home" dotnet "$dll" "$@"); }
step() { printf '\n== %s\n' "$*"; }
pass=0
ok()  { pass=$((pass + 1)); printf '   ok  %s\n' "$*"; }
die() { printf '   FAIL  %s\n' "$*" >&2; exit 1; }

# must_fail <expected text> <who> <args...>: the command has to fail and say why
must_fail() {
  local want="$1"; shift
  local out
  if out="$(as "$@" 2>&1)"; then die "expected failure: $* -> $out"; fi
  grep -qi -- "$want" <<<"$out" || die "expected \"$want\" in: $out"
  ok "refused: $want"
}
has() { grep -q -- "$1" <<<"$2" || die "expected \"$1\" in: $2"; }

step "Three people make keys and trade them as plain text"
for who in alice bob carol; do as "$who" keygen >/dev/null; done
alice_key="$(as alice whoami)"; bob_key="$(as bob whoami)"; carol_key="$(as carol whoami)"
[[ "$alice_key" == floppy:* && ${#alice_key} -eq 63 ]] || die "public key shape: $alice_key"
ok "a public key is one 63-character line: ${alice_key:0:16}..."
must_fail "already have a key" alice keygen
as alice contact add bob "$bob_key" >/dev/null
as alice contact add carol "$carol_key" >/dev/null
as bob contact add alice "$alice_key" >/dev/null
as bob contact add carol "$carol_key" >/dev/null
as carol contact add alice "$alice_key" >/dev/null     # carol does not know bob yet
typo="x"; [ "${bob_key:30:1}" = x ] && typo="y"     # always a different character
must_fail "typo" alice contact add oops "${bob_key:0:30}${typo}${bob_key:31}"

step "Alice makes a disk, labels it, writes a README and attaches a file"
as alice mint taxes.floppy --fill c0392b >/dev/null
must_fail "already exists" alice mint taxes.floppy
as alice label template template.png >/dev/null
as alice label set taxes.floppy --png template.png >/dev/null
as alice label get taxes.floppy back.png >/dev/null
{ cmp -s "$work/alice/template.png" "$work/alice/back.png"; } || die "a PNG label round-trips byte for byte"
ok "a PNG label round-trips byte for byte"
printf 'hello\n' > "$work/alice/hello.txt"
as alice attach taxes.floppy hello.txt >/dev/null
out="$(as alice read taxes.floppy)"; has "hello.txt" "$out"; has "No README, 1 attachment, 6 bytes used, 1,474,554 free" "$out"
ok "read, before there is a README: $(tail -1 <<<"$out")"
as alice write taxes.floppy --text "Bob, the figures are attached." >/dev/null
out="$(as alice read taxes.floppy)"; has "Bob, the figures are attached." "$out"; has "hello.txt" "$out"; has "A README of " "$out"; has "1 attachment," "$out"
ok "read shows the README, then what is attached"
free="$(sed -n 's/.* \([0-9,]*\) free\..*/\1/p' <<<"$out" | tr -d ,)"
[ "$free" -gt 1474000 ] && [ "$free" -lt 1474554 ] || die "the README should count against the disk: $free free"
ok "the README counts against the disk: $free bytes free"
mkdir -p "$work/alice/a-folder"
must_fail "no folders" alice attach taxes.floppy a-folder
must_fail "no folders" alice attach taxes.floppy hello.txt --as docs/hello.txt
printf 'just words' > "$work/alice/not.rtf"
must_fail "RTF" alice write taxes.floppy --rtf not.rtf
out="$(as alice info taxes.floppy)"; has "Holder     you" "$out"; has "0 hops" "$out"
ok "info says alice holds it"

step "The 1.44MB limit covers the README and the attachments, and it is exact"
head -c "$free" /dev/urandom > "$work/files/fills-it.bin"
head -c "$((free + 1))" /dev/urandom > "$work/files/one-too-many.bin"
must_fail "1 bytes too big" alice attach taxes.floppy "$work/files/one-too-many.bin"
as alice attach taxes.floppy "$work/files/fills-it.bin" >/dev/null
out="$(as alice read taxes.floppy)"; has "1,474,560 bytes used, 0 free" "$out"; ok "filled to the last byte"
must_fail "bytes too big" alice write taxes.floppy --text "Bob, the figures are attached, and one more word."
as alice detach taxes.floppy fills-it.bin >/dev/null
must_fail "no \"fills-it.bin\"" alice detach taxes.floppy fills-it.bin
printf '\x89PNG\r\n\x1a\n' > "$work/files/not-really.png"
must_fail "cut short" alice label set taxes.floppy --png "$work/files/not-really.png"

step "Alice sends it to Bob, sealed"
out="$(as alice send taxes.floppy bob 2>/dev/null)"; has "sealed to bob" "$out"; has "left your hands" "$out"
{ [ ! -e "$work/alice/taxes.floppy" ]; } || die "the disk is gone from alice's folder"
ok "the disk is gone from alice's folder"
sent="$work/alice/taxes.to-bob.floppy"; [ -f "$sent" ] || die "no transit file"
if grep -qa "hello.txt" "$sent"; then die "file name visible in a sealed disk"; fi
if grep -qa "figures" "$sent"; then die "README visible in a sealed disk"; fi
ok "the sealed file shows no file names and none of the README"
cp "$sent" "$work/carol/intercepted.floppy"
out="$(as carol info intercepted.floppy)"; has "in transit, sealed" "$out"; has "Signature  valid" "$out"; has "Stamp      valid" "$out"
ok "a bystander sees who, to whom, and that it is stamped"
must_fail "addressed to" carol receive intercepted.floppy --stranger
must_fail "sealed" carol read intercepted.floppy
out="$(as carol verify intercepted.floppy)"; has "OK from the outside" "$out"; ok "a carrier can verify the outside only"

step "Tampering in transit"
python3 - "$sent" "$work/bob/tampered.floppy" <<'PY'
import sys
data = bytearray(open(sys.argv[1], 'rb').read())
data[-20] ^= 1
open(sys.argv[2], 'wb').write(data)
PY
must_fail "altered" bob receive tampered.floppy
python3 - "$sent" "$work/bob/readdressed.floppy" <<'PY'
import sys
data = bytearray(open(sys.argv[1], 'rb').read())
data[16 + 38] ^= 1   # the recipient key of the hop (after the 35-byte sender and its own suite and length)
open(sys.argv[2], 'wb').write(data)
PY
if as bob receive readdressed.floppy >/dev/null 2>&1; then die "a re-addressed envelope was accepted"; fi
ok "refused: a changed recipient"
python3 - "$sent" "$work/bob/recommitted.floppy" <<'PY'
import sys
data = bytearray(open(sys.argv[1], 'rb').read())
data[16 + 70] ^= 1   # the commitment field of the hop
open(sys.argv[2], 'wb').write(data)
PY
must_fail "signature" bob receive recommitted.floppy

step "Bob receives it, reads it, writes his own README, attaches a file, and passes it on open"
mv "$sent" "$work/bob/"
out="$(as bob receive taxes.to-bob.floppy)"; has "from alice" "$out"; has "yours now" "$out"
{ [ ! -e "$work/bob/taxes.to-bob.floppy" ] && [ -f "$work/bob/taxes.floppy" ]; } || die "envelope consumed, disk in bob's folder"
ok "envelope consumed, disk in bob's folder"
out="$(as bob read taxes.floppy)"; has "Bob, the figures are attached." "$out"; ok "the README came through"
as bob save taxes.floppy hello.txt >/dev/null
{ cmp -s "$work/bob/hello.txt" "$work/alice/hello.txt"; } || die "hello.txt came through intact"
ok "hello.txt came through intact"
printf 'goodbye\n' > "$work/bob/goodbye.txt"
as bob attach taxes.floppy goodbye.txt >/dev/null
printf 'Carol \xe2\x80\x94 passing this on.\n{Braces} and a back\\slash survive.\n' > "$work/bob/reply.txt"
as bob write taxes.floppy --file reply.txt >/dev/null
out="$(as bob read taxes.floppy)"
has "passing this on." "$out"; grep -qF '{Braces} and a back\slash survive.' <<<"$out" || die "braces and a backslash survive: $out"; has "goodbye.txt" "$out"; has "2 attachments" "$out"
if grep -q "figures" <<<"$out"; then die "the old README should be gone"; fi
ok "a new README replaces the old one; attachments are one flat list"
out="$(as bob send taxes.floppy carol --open 2>/dev/null)"; has "readable by anyone" "$out"
open="$work/bob/taxes.to-carol.floppy"
cp "$open" "$work/alice/seen.floppy"
out="$(as alice read seen.floppy)"; has "passing this on." "$out"; has "goodbye.txt" "$out"; ok "anyone can read an open disk"
must_fail "addressed to carol" alice receive seen.floppy
out="$(as alice chain seen.floppy)"; has "in transit" "$out"; ok "its history is readable too"

step "Carol does not open disks from keys she does not know"
mv "$open" "$work/carol/"
must_fail "key you don't know" carol receive taxes.to-carol.floppy
as carol contact add bob "$bob_key" >/dev/null
as carol receive taxes.to-carol.floppy >/dev/null
out="$(as carol chain taxes.floppy)"
has "alice" "$out"; has "bob" "$out"; has "you" "$out"; has "Label set by alice (#0)" "$out"
ok "carol's view of the chain: alice, bob, you; label still alice's"
echo "$out" | sed 's/^/      /'
out="$(as carol verify taxes.floppy)"; has "OK. Disk" "$out"; ok "full verification passes, every stamp included"
as carol extract taxes.floppy out >/dev/null
{ cmp -s "$work/carol/out/goodbye.txt" "$work/bob/goodbye.txt" && cmp -s "$work/carol/out/hello.txt" "$work/alice/hello.txt"; } || die "extract copies every attachment out"
ok "extract copies every attachment out"
as carol read taxes.floppy --rtf readme.rtf >/dev/null
[ "$(head -c 6 "$work/carol/readme.rtf")" = '{\rtf1' ] || die "the README is stored as RTF"
as carol write taxes.floppy --clear >/dev/null
out="$(as carol read taxes.floppy)"; has "No README, 2 attachments" "$out"
as carol write taxes.floppy --rtf readme.rtf >/dev/null
out="$(as carol read taxes.floppy)"; has "passing this on." "$out"
ok "the README comes out as an RTF file and goes back in as one"
as carol erase taxes.floppy >/dev/null
out="$(as carol info taxes.floppy)"; has "No README, 0 attachments" "$out"; has "set by alice, untouched for 2 hops" "$out"
ok "erasing wipes the README and attachments and leaves the label and history"

step "Only the holder can change a disk or pass it on"
cp "$work/carol/taxes.floppy" "$work/bob/copy-of-carols.floppy"
must_fail "held by carol" bob attach copy-of-carols.floppy goodbye.txt
must_fail "held by carol" bob write copy-of-carols.floppy --text "mine now"
must_fail "held by carol" bob send copy-of-carols.floppy alice
must_fail "held by carol" bob label set copy-of-carols.floppy --fill 000000
out="$(as bob read copy-of-carols.floppy)"; ok "but a copy can still be read"

step "A disk as text, for channels that only carry text"
as carol send taxes.floppy alice --text >/dev/null 2>&1
armored="$work/carol/taxes.to-alice.floppy.txt"
head -1 "$armored" | grep -q -- "-----BEGIN FLOPPY-----" || die "armor header"
ok "send --text writes a text file with marker lines"
{ printf 'Here it is:\r\n\r\n'; sed 's/^/> /; s/$/\r/' "$armored"; } > "$work/alice/quoted-in-an-email.txt"
out="$(as alice receive quoted-in-an-email.txt --out taxes-back.floppy)"; has "from carol" "$out"
out="$(as alice chain taxes-back.floppy)"; has "you" "$out"
ok "it survives being quoted in an email and is received as a disk"

step "A fork: Alice keeps a copy and sends the same disk twice"
as alice mint gift.floppy >/dev/null
as alice send gift.floppy bob --keep >/dev/null 2>&1
as alice send gift.floppy carol >/dev/null 2>&1
mv "$work/alice/gift.to-bob.floppy" "$work/bob/"; mv "$work/alice/gift.to-carol.floppy" "$work/carol/"
as bob receive gift.to-bob.floppy >/dev/null
as carol receive gift.to-carol.floppy >/dev/null
out="$(as bob verify gift.floppy)"; has "OK" "$out"; out="$(as carol verify gift.floppy)"; has "OK" "$out"
ok "each copy verifies on its own"
cp "$work/carol/gift.floppy" "$work/bob/carols-gift.floppy"
set +e; out="$(as bob fork gift.floppy carols-gift.floppy)"; code=$?; set -e
[ "$code" -eq 3 ] || die "fork exit code $code: $out"
has "signed over twice at hop 1 by alice" "$out"
ok "side by side, the fork is proven and names alice"
out="$(as bob fork gift.floppy gift.floppy)"; has "No fork" "$out"; ok "a disk compared with itself is not a fork"

step "A reply: a key kept in a file answers what is sent to it"
out="$(as bob keygen --out responder.key)"; responder="$(grep -o 'floppy:[a-z0-9]*' <<<"$out")"
as alice contact add responder "$responder" >/dev/null
as alice mint ping.floppy >/dev/null
as alice write ping.floppy --text "Anyone there?" >/dev/null
as alice send ping.floppy responder >/dev/null 2>&1
mv "$work/alice/ping.to-responder.floppy" "$work/bob/"
must_fail "not to you" bob reply ping.to-responder.floppy
out="$(as bob reply ping.to-responder.floppy --as responder.key --line "Yes, here." 2>/dev/null)"; has "Yes, here." "$out"
[ ! -e "$work/bob/ping.to-responder.floppy" ] || die "the disk sent to the responder is still there"
ok "reply --as answers with one line, and keeps no copy"
mv "$work/bob/"ping.to-*.floppy "$work/alice/ping-back.floppy"
out="$(as alice receive ping-back.floppy --out ping.floppy)"; has "from responder" "$out"
out="$(as alice read ping.floppy)"; has "Anyone there?" "$out"; has "Yes, here." "$out"
ok "the sender gets it back with the line added, below their own"

[ "$pass" -eq 52 ] || die "expected 52 checks, ran $pass"
printf '\nAll %d end-to-end checks passed.\n' "$pass"
