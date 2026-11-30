#!/bin/bash
# Builds one sealed cell image on an image builder (apps/infra/cells/image/src/image-build.ts), from the release's
# source, and writes its outputs under <release>/builder-<builder>/ in the staging bucket:
#   pcr_measurements.json  what nitro-tpm-pcr-compute reports for the image's unified kernel image (UKI)
#   uki.efi                the UKI itself, so the publisher can compute the PCRs again rather than trust this file
#   image.sha256           the raw image's digest
#   snapshot.json          the EBS snapshot made from the raw image, tagged with this builder
# The publisher, not this script, compares the two builders and registers the image.
#
# Everything that goes into the image is pinned: the base packages to one Amazon Linux repository snapshot, k3s and the
# tools to tools.json's checksums, the cell's images to the release's digests, file times to SOURCE_DATE_EPOCH.
#
#   build-image.sh <staging-bucket> <release> <builder>
set -euo pipefail
BUCKET=${1:?staging bucket} RELEASE=${2:?release} BUILDER=${3:?builder}
[[ "$BUILDER" =~ ^[ab]$ ]] || { echo "the builder is a or b" >&2; exit 64; }
HERE=$(cd "$(dirname "$0")" && pwd)
IMAGE=$(cd "$HERE/.." && pwd)
WORK=/opt/build/work
OUT="s3://$BUCKET/$RELEASE/builder-$BUILDER"
mkdir -p "$WORK"
# crane's login and its pulls read one config named here, not one found through $HOME, which cloud-init leaves unset.
export DOCKER_CONFIG="$WORK/docker"

# The release's manifest: the repository snapshot, the build time, the cell's images by digest.
MANIFEST="$IMAGE/release.json"
[ -f "$MANIFEST" ] || { echo "the release has no apps/infra/cells/image/release.json" >&2; exit 1; }
field() { python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); [v:=v[k] for k in sys.argv[2].split(".")]; print(v)' "$MANIFEST" "$1"; }
tool() { python3 -c 'import json,sys; v=json.load(open(sys.argv[1])); [v:=v[k] for k in sys.argv[2].split(".")]; print(v)' "$HERE/tools.json" "$1"; }
SNAPSHOT=$(field al2023Snapshot)
[[ "$SNAPSHOT" =~ ^[0-9a-f]{64}$ ]] || { echo "al2023Snapshot is not a repository GUID" >&2; exit 1; }
export SOURCE_DATE_EPOCH; SOURCE_DATE_EPOCH=$(field sourceDateEpoch)
[[ "$SOURCE_DATE_EPOCH" =~ ^[0-9]{10}$ ]] || { echo "sourceDateEpoch is not a Unix time" >&2; exit 1; }

# Build tools, from the builder's own pinned base image.
dnf install -y -q kiwi-cli python3-kiwi kiwi-systemdeps-core python3-poetry-core qemu-img veritysetup erofs-utils cargo aws-nitro-tpm-tools jq zstd mtools dosfstools glibc-gconv-extra
cargo install --locked --quiet --root "$WORK/cargo" coldsnap --version "$(tool coldsnap.version)"

fetch() { # url sha256 destination
  curl -fsSL --retry 3 -o "$3" "$1"
  echo "$2  $3" | sha256sum -c --quiet - || { echo "checksum mismatch for $1" >&2; exit 1; }
}

# What the image carries, staged into a copy of the description's root.
DESC="$WORK/description"
rm -rf "$DESC"; cp -a "$IMAGE/description" "$DESC"
sed -i "s/__AL2023_SNAPSHOT__/$SNAPSHOT/" "$DESC/appliance.kiwi"
mkdir -p "$DESC/root/usr/local/bin" "$DESC/root/usr/share/diolog/images" "$DESC/root/usr/share/diolog/charts"
fetch "$(tool k3s.binary.url)" "$(tool k3s.binary.sha256)" "$DESC/root/usr/local/bin/k3s"
fetch "$(tool k3s.images.url)" "$(tool k3s.images.sha256)" "$DESC/root/usr/share/diolog/images/k3s-airgap-images.tar.zst"
fetch "$(tool crane.url)" "$(tool crane.sha256)" "$WORK/crane.tar.gz"
tar -xzf "$WORK/crane.tar.gz" -C "$WORK" crane

# The cell's images, by digest only, with the builder's own role. A reference without a digest is refused.
REGISTRY=$(field registry)
[[ "$REGISTRY" =~ ^[0-9]{12}\.dkr\.ecr\.([a-z0-9-]+)\.amazonaws\.com$ ]] || { echo "registry is not an ECR registry: $REGISTRY" >&2; exit 1; }
aws ecr get-login-password --region "${BASH_REMATCH[1]}" | "$WORK/crane" auth login "$REGISTRY" -u AWS --password-stdin
for name in $(python3 -c 'import json,sys; print(" ".join(sorted(json.load(open(sys.argv[1]))["images"])))' "$MANIFEST"); do
  ref=$(field "images.$name")
  [[ "$ref" =~ ^[a-z0-9.-]+/[a-z0-9/_-]+@sha256:[0-9a-f]{64}$ ]] || { echo "images.$name is not pinned by digest: $ref" >&2; exit 1; }
  "$WORK/crane" pull --platform linux/arm64 --format tarball "$ref" "$WORK/$name.tar"
  zstd -q -19 --no-progress -o "$DESC/root/usr/share/diolog/images/$name.tar.zst" "$WORK/$name.tar"
done

# What a sealed node runs that is not Diolog's (tools.json upstream): the cluster add-ons' charts, checked against their
# sha256, and their images and the database's, by digest, with no credentials (all public registries).
mkdir -p "$DESC/root/usr/share/diolog/charts/vendor"
for chart in $(python3 -c 'import json,sys; print(" ".join(sorted(json.load(open(sys.argv[1]))["upstream"]["charts"])))' "$HERE/tools.json"); do
  fetch "$(tool "upstream.charts.$chart.url")" "$(tool "upstream.charts.$chart.sha256")" "$DESC/root/usr/share/diolog/charts/vendor/$chart.tgz"
done
for name in $(python3 -c 'import json,sys; print(" ".join(sorted(json.load(open(sys.argv[1]))["upstream"]["images"])))' "$HERE/tools.json"); do
  ref=$(tool "upstream.images.$name")
  [[ "$ref" =~ ^[a-z0-9.-]+/[a-z0-9/_.-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$ ]] || { echo "upstream.images.$name is not pinned by digest: $ref" >&2; exit 1; }
  "$WORK/crane" pull --platform linux/arm64 --format tarball "${ref%%:*}@${ref##*@}" "$WORK/upstream-$name.tar"
  zstd -q -19 --no-progress -o "$DESC/root/usr/share/diolog/images/upstream-$name.tar.zst" "$WORK/upstream-$name.tar"
done

# The charts, one gzipped tar each with fixed order, owners and times, so both builders make the same bytes; the node
# agent hands each to k3s as a HelmChart's chartContent.
for chart in app data addons; do
  tar --sort=name --mtime="@$SOURCE_DATE_EPOCH" --owner=0 --group=0 --numeric-owner -C "$IMAGE/../charts" -cf - "$chart" \
    | gzip -n -9 > "$DESC/root/usr/share/diolog/charts/$chart.tgz"
done
# The images the node agent puts in the charts' values, by digest: the document can never name one.
python3 -I -c 'import json,sys; m=json.load(open(sys.argv[1])); u=json.load(open(sys.argv[3]))["upstream"]["images"]
assert not set(m["images"]) & set(u), "a release image shares a name with an upstream one"
json.dump(dict(sorted({**m["images"], **u}.items())), open(sys.argv[2],"w"), sort_keys=True)' \
  "$MANIFEST" "$DESC/root/usr/share/diolog/images.json" "$HERE/tools.json"
# The image's pins (builder/write-pins.py): the account its cell runs in, the release and log keys a release is
# checked against, and Diolog's settings key, which the agent applies only documents signed by. A release build takes
# the account and the two log keys from the description as committed and the settings key from this release's
# manifest; RESEARCH=1 takes all four from research.json, for a build a researcher boots in their own account
# (apps/infra/cells/research/README.md). Measured with the image, like everything else.
PINS=()
if [ "${RESEARCH:-0}" = 1 ]; then
  [ -f "$IMAGE/research.json" ] || { echo "RESEARCH=1 needs apps/infra/cells/image/research.json (apps/infra/cells/research/README.md)" >&2; exit 1; }
  PINS=(--research "$IMAGE/research.json")
elif [ -f "$IMAGE/research.json" ]; then
  echo "this source carries apps/infra/cells/image/research.json: build it with RESEARCH=1, or take it out" >&2; exit 1
fi
python3 -I "$HERE/write-pins.py" --description "$DESC" --manifest "$MANIFEST" ${PINS[@]+"${PINS[@]}"}
find "$DESC/root" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +

# The image, and its PCRs (edit_boot_install.sh runs nitro-tpm-pcr-compute on the UKI it makes). KIWI seeds the EFI
# file system's UUID from SOURCE_DATE_EPOCH but not the read-only root's, the partitions' GUIDs or the verity salt; builder/shims fixes
# those the same way, or the two builders' initrds, and so their PCR4, differ (release r20261129-d58d75757b46).
rm -rf "$WORK/image"
PATH="$HERE/shims:$PATH" kiwi-ng --loglevel 20 system build --description "$DESC" --target-dir "$WORK/image"
RAW=$(ls "$WORK"/image/*.raw)
PCRS="$WORK/image/pcr_measurements.json"
jq -e '.Measurements.PCR4 and .Measurements.PCR12' "$PCRS" >/dev/null || { echo "the build produced no PCR4 and PCR12" >&2; exit 1; }

# The UKI, taken out of the image's EFI partition for the publisher to measure again.
LOOP=$(losetup --show -fP "$RAW")
# The builder's user data shuts the instance down when this script exits; this only releases the loop device.
trap 'umount -q /mnt/efi 2>/dev/null || true; losetup -d "$LOOP" 2>/dev/null || true' EXIT
# Partition 1 is KIWI's EFI partition (efipartsize in appliance.kiwi); blkid reads the device itself, where lsblk's
# partition type comes from udev and is empty for a loop device on the builder (release r20261129-b41b840bd7c0).
EFI_PART="${LOOP}p1"
[ "$(blkid -s TYPE -o value "$EFI_PART")" = vfat ] || { echo "$EFI_PART is not the EFI partition's vfat" >&2; exit 1; }
mkdir -p /mnt/efi
mount -o ro "$EFI_PART" /mnt/efi
cp /mnt/efi/EFI/BOOT/BOOTAA64.EFI "$WORK/uki.efi"
umount /mnt/efi

# The EFI partition, made again so two builders write the same bytes (release r20261129-d993bfcdf8ce differed there and
# nowhere else): the UKI carries its build's wall-clock time in its PE header, which PCR4 measures, and the file system
# carries each entry's creation and change times, bootctl's deleted temporary names and systemd-boot's 32-byte random
# seed, none of which a UKI booted as BOOTAA64.EFI uses. So the UKI is stamped with SOURCE_DATE_EPOCH, the partition is
# zeroed and formatted again by mtools (which takes its times from SOURCE_DATE_EPOCH) with KIWI's serial and label, which
# the root's fstab names, and the UKI is its only file. PCR4 is then measured from that UKI.
python3 -I "$HERE/pe-stamp.py" "$WORK/uki.efi"
touch -d "@$SOURCE_DATE_EPOCH" "$WORK/uki.efi"
EFI_SERIAL=$(blkid -s UUID -o value "$EFI_PART" | tr -d '-')
EFI_LABEL=$(blkid -s LABEL -o value "$EFI_PART")
[[ "$EFI_SERIAL" =~ ^[0-9A-Fa-f]{8}$ && -n "$EFI_LABEL" ]] || { echo "the EFI partition has no serial or label to keep" >&2; exit 1; }
EFI_BYTES=$(blockdev --getsize64 "$EFI_PART")
(( EFI_BYTES % 1048576 == 0 )) || { echo "the EFI partition is not a whole number of MiB" >&2; exit 1; }
dd if=/dev/zero of="$EFI_PART" bs=1M count=$(( EFI_BYTES / 1048576 )) status=none conv=fsync
export MTOOLS_SKIP_CHECK=1
mformat -i "$EFI_PART" -F -v "$EFI_LABEL" -N "$EFI_SERIAL" -T "$(blockdev --getsz "$EFI_PART")" -h 64 -s 32 ::
mmd -i "$EFI_PART" ::/EFI ::/EFI/BOOT
mcopy -i "$EFI_PART" -m "$WORK/uki.efi" ::/EFI/BOOT/BOOTAA64.EFI
mount -o ro "$EFI_PART" /mnt/efi
[ "$(sha256sum < /mnt/efi/EFI/BOOT/BOOTAA64.EFI)" = "$(sha256sum < "$WORK/uki.efi")" ] || { echo "the rebuilt EFI partition does not hold the stamped UKI" >&2; exit 1; }
[ "$(find /mnt/efi -type f | wc -l)" = 1 ] || { echo "the rebuilt EFI partition holds more than the UKI" >&2; exit 1; }
umount /mnt/efi
nitro-tpm-pcr-compute --image "$WORK/uki.efi" > "$PCRS"
jq -e '.Measurements.PCR4 and .Measurements.PCR12' "$PCRS" >/dev/null || { echo "the stamped UKI gave no PCR4 and PCR12" >&2; exit 1; }

# The snapshot, through the EBS direct APIs, tagged as this builder's.
SNAP=$("$WORK/cargo/bin/coldsnap" upload --wait --description "diolog-cell $RELEASE builder $BUILDER" \
  --tag "Key=Project,Value=diolog-cells-image" --tag "Key=Builder,Value=$BUILDER" --tag "Key=Release,Value=$RELEASE" "$RAW")
[[ "$SNAP" =~ ^snap-[0-9a-f]+$ ]] || { echo "coldsnap returned no snapshot id: $SNAP" >&2; exit 1; }

sha256sum "$RAW" | cut -d' ' -f1 > "$WORK/image.sha256"
jq -n --arg snapshot "$SNAP" --arg release "$RELEASE" --arg builder "$BUILDER" '{snapshot: $snapshot, release: $release, builder: $builder}' > "$WORK/snapshot.json"
for f in "$PCRS" "$WORK/uki.efi" "$WORK/image.sha256" "$WORK/snapshot.json"; do aws s3 cp --only-show-errors "$f" "$OUT/$(basename "$f")"; done
echo "builder $BUILDER: release $RELEASE built, snapshot $SNAP"
