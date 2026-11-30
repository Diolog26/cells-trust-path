#!/usr/bin/python3 -I
"""Publishes a sealed cell image the two builders made (docs/decisions/2026-11-28-cells-image-pipeline.html): it trusts
neither builder, and registers the image only when both made the same thing and it can check that thing itself.

  publish-image.py --bucket <staging bucket> --release <release id> --region <region> --out <dir> [--register]

1. Both builders' outputs (<release>/builder-a/ and builder-b/): the raw image's sha256, the UKI, the PCRs each
   computed, and the snapshot each uploaded.
2. The raw images must have the same digest and the UKIs the same bytes, so the build reproduced.
3. The PCRs are computed again here from the UKI (nitro-tpm-pcr-compute, AWS's own tool) and must equal both
   builders' reports.
4. Builder a's snapshot is read back block by block (coldsnap download) and its sha256 must be the raw image's, so the
   snapshot is the image both builders made and not something builder a uploaded beside it.
5. With --register, the AMI is registered from that snapshot: arm64, UEFI, NitroTPM 2.0, ENA, IMDSv2 only, tagged with
   the release. Without it, nothing in the account changes.

Writes <out>/release-record.json, the release as the feed publisher takes it (registry/src/publish-release.ts add),
less the fields it adds: id, pcr4, pcr12, source (the commit), amis. Needs aws, coldsnap and nitro-tpm-pcr-compute.
"""
import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

BUILDERS = ("a", "b")


class Refused(Exception):
    pass


def run(*args, capture=True):
    r = subprocess.run(list(args), capture_output=capture)
    if r.returncode != 0:
        raise Refused(f"{args[0]} {args[1] if len(args) > 1 else ''} failed: {r.stderr.decode(errors='replace').strip()[:300]}")
    return r.stdout


def fetch(bucket, release, builder, name, into):
    dst = os.path.join(into, f"{builder}-{name}")
    run("aws", "s3", "cp", "--only-show-errors", f"s3://{bucket}/{release}/builder-{builder}/{name}", dst)
    return dst


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def measurements(doc, who):
    m = doc.get("Measurements") if isinstance(doc, dict) else None
    if not isinstance(m, dict):
        raise Refused(f"{who} reported no Measurements")
    out = {}
    for pcr in ("PCR4", "PCR12"):
        v = str(m.get(pcr, "")).lower()
        if not re.fullmatch(r"[0-9a-f]{64}|[0-9a-f]{96}", v):
            raise Refused(f"{who} reported no {pcr}")
        out[pcr] = v
    return out


def pinned_pcr_tool():
    """The publisher computes PCRs with the version tools.json pins, so two publishers agree on what a UKI gives."""
    with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools.json")) as f:
        want = json.load(f)["pcrCompute"]["version"]
    have = run("nitro-tpm-pcr-compute", "--version").decode().split()[-1]
    if have != want:
        raise Refused(f"nitro-tpm-pcr-compute is {have}, not the {want} tools.json pins")


def publish(bucket, release, region, out_dir, register):
    if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,62}", release):
        raise Refused("the release id is not a release id")
    pinned_pcr_tool()
    with tempfile.TemporaryDirectory() as d:
        got = {}
        for b in BUILDERS:
            got[b] = {name: fetch(bucket, release, b, name, d) for name in ("image.sha256", "uki.efi", "pcr_measurements.json", "snapshot.json")}
        digests = {b: open(got[b]["image.sha256"]).read().strip() for b in BUILDERS}
        for b, v in digests.items():
            if not re.fullmatch(r"[0-9a-f]{64}", v):
                raise Refused(f"builder {b} reported no image digest")
        if digests["a"] != digests["b"]:
            raise Refused(f"the builders made different images ({digests['a'][:12]} and {digests['b'][:12]}): the build did not reproduce")
        if sha256_file(got["a"]["uki.efi"]) != sha256_file(got["b"]["uki.efi"]):
            raise Refused("the builders made different UKIs")
        reported = {b: measurements(json.load(open(got[b]["pcr_measurements.json"])), f"builder {b}") for b in BUILDERS}
        computed = measurements(json.loads(run("nitro-tpm-pcr-compute", "--image", got["a"]["uki.efi"])), "nitro-tpm-pcr-compute here")
        for b in BUILDERS:
            if reported[b] != computed:
                raise Refused(f"builder {b}'s PCRs are not the ones the UKI gives")
        snap = json.load(open(got["a"]["snapshot.json"]))
        if not isinstance(snap, dict) or snap.get("release") != release or snap.get("builder") != "a" or not re.fullmatch(r"snap-[0-9a-f]{8,17}", str(snap.get("snapshot"))):
            raise Refused("builder a's snapshot.json does not name its snapshot for this release")
        raw = os.path.join(d, "readback.raw")
        run("coldsnap", "--region", region, "download", snap["snapshot"], raw)
        if sha256_file(raw) != digests["a"]:
            raise Refused(f"snapshot {snap['snapshot']} is not the image the builders made")
        record = {"id": release, "pcr4": computed["PCR4"], "pcr12": computed["PCR12"], "imageSha256": digests["a"], "snapshot": snap["snapshot"], "amis": {}}
        if register:
            name = f"diolog-cell-{release}"
            ami = json.loads(run("aws", "ec2", "register-image", "--region", region, "--name", name, "--description", f"Diolog sealed cell image {release}",
                                 "--architecture", "arm64", "--virtualization-type", "hvm", "--root-device-name", "/dev/xvda",
                                 "--block-device-mappings", json.dumps([{"DeviceName": "/dev/xvda", "Ebs": {"SnapshotId": snap["snapshot"], "VolumeType": "gp3", "DeleteOnTermination": True}}]),
                                 "--ena-support", "--boot-mode", "uefi", "--tpm-support", "v2.0", "--imds-support", "v2.0",
                                 "--tag-specifications", json.dumps([{"ResourceType": "image", "Tags": [{"Key": "Release", "Value": release}, {"Key": "Project", "Value": "diolog-cells"}, {"Key": "ManagedBy", "Value": "publish-image"}]}]),
                                 "--output", "json"))["ImageId"]
            if not re.fullmatch(r"ami-[0-9a-f]{8,17}", ami):
                raise Refused(f"register-image returned no image id: {ami}")
            record["amis"][region] = ami
    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "release-record.json"), "w") as f:
        json.dump(record, f, indent=1, sort_keys=True)
    return record


def main(argv):
    ap = argparse.ArgumentParser()
    ap.add_argument("--bucket", required=True)
    ap.add_argument("--release", required=True)
    ap.add_argument("--region", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--register", action="store_true")
    a = ap.parse_args(argv[1:])
    try:
        record = publish(a.bucket, a.release, a.region, a.out, a.register)
    except Refused as e:
        print(f"publish-image: refusing to publish: {e}", file=sys.stderr)
        return 1
    print(f"publish-image: {a.release} verified (PCR4 {record['pcr4'][:12]}, PCR12 {record['pcr12'][:12]})" + (f"; registered {record['amis'][a.region]}" if record["amis"] else "; not registered (pass --register)"))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
