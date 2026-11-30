# Diolog sealed cell release r20261130-95e9510da27b — the trust path

The code and the measurements that decide who gets a company's content key, for one release of Diolog's sealed cell
image. The image itself and the application's images are not here.

## What is in this directory

| file | what it is |
|---|---|
| `source/` | the trust path at commit `95e9510da27b7285f524b783bb5a8ecef4fd3dca`, exactly the paths the exporter's allowlist names |
| `tools.json` | what the build pins, by version and sha256, at that commit |
| `release.json` | the release as the feed serves it: its id, PCR4 and PCR12, source commit, AMI and application images by digest |
| `uki.efi` | the unified kernel image the two builders made, as the publisher took it from the image's EFI partition |
| `pcr_measurements.json` | what `nitro-tpm-pcr-compute` reported for that UKI on the builder |
| `build-manifest.json` | what the builders read: the Amazon Linux repository snapshot, the build time, the images by digest and the settings key the image pins |
| `rekor-entry.json` | the release's entry in Sigstore's public transparency log (Rekor v1, rekor.sigstore.dev) |
| `MANIFEST.sha256` | the SHA-256 of every file above |
| `trust-path-export.json` | the statement binding that manifest to this release and commit |
| `trust-path-export.rekor.json` | that statement's entry in the public log, once it is published |

## Checking it

`verify-bundle.sh` is at the top of this repository, not in this directory, and it reads nothing in here as code. Get
Rekor's log key from Sigstore's own trust root and Diolog's release key from Diolog, then compare the SPKI SHA-256 the
run prints with what each publishes:

    ../verify-bundle.sh . --rekor-key <rekor.pem> --release-key <diolog-release.pem>

It needs `node` 22 or newer and a `sha256sum` or `shasum`. Recomputing the PCRs needs nitro-tpm-pcr-compute
1.2.0 (`cargo install --locked nitro-tpm-pcr-compute --version 1.2.0`); without it that one check
says it was skipped and the rest still run.

## What the checks prove

- **These are the files Diolog published for r20261130-95e9510da27b, if the export's entry verifies.** `MANIFEST.sha256` gives
  every file's SHA-256, `trust-path-export.json` carries the manifest's own SHA-256 with the release id and commit, and
  that statement is signed by Diolog's release key and entered in Sigstore's public log. The verifier also refuses a
  bundle holding any file the manifest does not list. Until the export's entry is published, the manifest says only
  that the files agree with each other.
- **The measurements in `release.json` are the ones this UKI gives.** `nitro-tpm-pcr-compute --image uki.efi` returns

      PCR4  df12e3c1febea119fd479baf45e39e1acddf4295dae01c05aedf6f01eb16cd3af2824d9182f131938636b565bc6d11ef
      PCR12 000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000

  and those are what a cell's node must report, in a Nitro attestation, before the key broker will use the company's
  content key.
- **The release itself is in the public log.** `rekor-entry.json` is a hashedrekord over the release statement built
  from `release.json`'s id, measurements, commit and image digests, signed by Diolog's release key, with an inclusion
  proof against a checkpoint the log signed. A company's acceptor refuses any release that is not there.
- **You can read the code.** `source/` carries the image description (the node agent, its units, the log filter and the
  environment and settings schemas), the key broker, the acceptor that runs in the company's own account, the network
  policies, and the build recipe with its pins and the two gates that bound the environment and the logs.

## What they do not prove

- **That this UKI was built from this source.** The link is the build, which two independent builders ran and agreed on
  byte for byte. `source/apps/infra/cells/image/builder/build-image.sh` is that build and `build-manifest.json` is what
  it read, so the recipe and its inputs are here — but redoing it needs the application images, whose bytes go into the
  image's verified root. Reviewers and researchers get those by digest, which `release.json` names, rather than publicly.
- **That the keys you used are the right keys.** The verifier only checks that the entries were signed by the keys you
  gave it. Where those keys came from is the part you have to establish yourself.
- **Anything about one company's cell.** There is no settings document, certificate, key or company data here. The
  schemas say what such a document may contain; what any company's says is between Diolog and that company.
