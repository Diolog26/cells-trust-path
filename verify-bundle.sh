#!/bin/bash
# Checks one published trust-path bundle (plan 2.4, decision 2026-11-30-cells-trust-path-source). It sits at the top of
# the public repository rather than inside a release's directory, and it trusts nothing in the bundle: the keys are the
# ones you give it, and verify-bundle.mjs beside it carries its own copy of every check.
#
#   ./verify-bundle.sh <bundle directory> --rekor-key <rekor.pem> --release-key <diolog-release.pem>
#
# Get Rekor's log key from Sigstore's own trust root and Diolog's release key from Diolog, not from the bundle; the run
# prints the SPKI SHA-256 of each so you can compare them with what those two publish.
#
# Needs node 22 or newer and a sha256sum or shasum. Recomputing the PCRs needs nitro-tpm-pcr-compute at the version
# tools.json pins; without it that one check says it was skipped and the rest still run.
#
# Exit 0 when every check passed, 3 when they all passed but the export's entry is not in the public log yet, 1 when a
# check failed, 2 when the bundle or a key could not be read.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
DIR=${1:-}
[ -n "$DIR" ] && [ "${DIR:0:2}" != "--" ] || { echo "verify-bundle: usage: $0 <bundle directory> --rekor-key <pem> --release-key <pem>" >&2; exit 2; }
shift
REKOR_KEY='' RELEASE_KEY=''
while [ $# -gt 0 ]; do
  case $1 in
    --rekor-key) REKOR_KEY=${2:-}; shift 2;;
    --release-key) RELEASE_KEY=${2:-}; shift 2;;
    *) echo "verify-bundle: unknown argument $1" >&2; exit 2;;
  esac
done
[ -n "$REKOR_KEY" ] && [ -n "$RELEASE_KEY" ] || { echo "verify-bundle: --rekor-key and --release-key are required; take them from Sigstore's trust root and from Diolog, not from the bundle" >&2; exit 2; }
[ -d "$DIR" ] || { echo "verify-bundle: no such directory: $DIR" >&2; exit 2; }
for f in MANIFEST.sha256 release.json rekor-entry.json pcr_measurements.json uki.efi tools.json; do
  [ -f "$DIR/$f" ] || { echo "verify-bundle: $DIR holds no $f" >&2; exit 2; }
done
if command -v sha256sum >/dev/null 2>&1; then SUM=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then SUM=(shasum -a 256)
else echo "verify-bundle: neither sha256sum nor shasum is on the PATH" >&2; exit 2; fi
command -v node >/dev/null 2>&1 || { echo "verify-bundle: node is not on the PATH" >&2; exit 2; }

TMP=$(mktemp -d) || exit 2
trap 'rm -rf "$TMP"' EXIT
rc=0
unpublished=0

# A symlink in a bundle points at a file the manifest never hashed, and would redirect every read below, so the run
# stops here rather than following one. Nothing in a bundle is ever executed or loaded as code: it is read as data.
links=$(find "$DIR" -type l | head -5)
if [ -n "$links" ]; then
  echo "symlinks: FAILED, a published bundle holds no symlinks:"
  echo "$links"
  echo "verify-bundle: FAIL"
  exit 1
fi

# The hashes the manifest names. verify-bundle.mjs separately checks that it names every file in the bundle. The sums
# tool writes a summary warning to stderr whenever a line failed, so the streams are kept apart and only the per-file
# lines are counted.
(cd "$DIR" && "${SUM[@]}" -c --strict MANIFEST.sha256) > "$TMP/manifest.out" 2> "$TMP/manifest.err"
sums_rc=$?
total=$(grep -c . "$DIR/MANIFEST.sha256")
good=$(grep -c ': OK$' "$TMP/manifest.out" || true)
if [ "$sums_rc" -eq 0 ] && [ "$good" -eq "$total" ]; then
  echo "manifest: OK, $total files"
else
  echo "manifest: FAILED, $good of $total files verified (the sums tool exited $sums_rc)"
  grep -v ': OK$' "$TMP/manifest.out" | head -10
  head -3 "$TMP/manifest.err"
  rc=1
fi

COMPUTED=()
if command -v nitro-tpm-pcr-compute >/dev/null 2>&1; then
  if nitro-tpm-pcr-compute --image "$DIR/uki.efi" > "$TMP/computed.json" 2>"$TMP/computed.err"; then
    COMPUTED=(--computed "$TMP/computed.json")
  else
    echo "pcrs: FAILED, nitro-tpm-pcr-compute could not read uki.efi: $(head -1 "$TMP/computed.err")"
    rc=1
  fi
else
  # The pinned version is read out of the bundle's tools.json as data. `require` would load a file the bundle names.
  pinned=$(node -e 'const fs = require("node:fs"); process.stdout.write(String(JSON.parse(fs.readFileSync(process.argv[1], "utf8")).pcrCompute.version))' "$DIR/tools.json" 2>/dev/null)
  echo "pcrs: recomputation SKIPPED, nitro-tpm-pcr-compute is not on the PATH (cargo install --locked nitro-tpm-pcr-compute --version ${pinned:-<the version tools.json pins>})"
fi

node "$HERE/verify-bundle.mjs" --bundle "$DIR" --rekor-key "$REKOR_KEY" --release-key "$RELEASE_KEY" ${COMPUTED[@]+"${COMPUTED[@]}"}
node_rc=$?
# Fail closed: 0 passed and 3 is the export's entry not yet being in the log. Every other status — a failed check, a
# usage error, a crash, a signal — is a failure, because a verifier that did not finish has verified nothing.
case $node_rc in
  0) ;;
  3) unpublished=1 ;;
  *) echo "verify-bundle.mjs exited $node_rc"; rc=1 ;;
esac

if [ "$rc" -ne 0 ]; then
  echo "verify-bundle: FAIL"
  exit 1
fi
if [ "$unpublished" -eq 1 ]; then
  echo "verify-bundle: INCOMPLETE — every check passed, but the export's entry is not in the public log yet"
  exit 3
fi
echo "verify-bundle: PASS"
