# Diolog cells: the trust path, per release

Each `r…` directory is one release of Diolog's sealed cell image, as published to its release feed. It holds
the code that decides who can use a company's content key, the unified kernel image (UKI) that code is measured into,
and the release's entries in Sigstore's public log. The image itself and Diolog's application images are not here.

| release | published | Sigstore log entries |
|---|---|---|
| [`r20261129-217195fc81cc`](r20261129-217195fc81cc/) | 30 November 2026 | release 4186023094, export 4186763332 |
| [`r20261130-95e9510da27b`](r20261130-95e9510da27b/) | 30 November 2026 | release 4187079145, export 4187096571 |
| [`r20261130-f3c72f771a66`](r20261130-f3c72f771a66/) | 30 November 2026 | release 4188283634, export 4188333174 |
| [`r20261130-f9db51e974a4`](r20261130-f9db51e974a4/) | 30 November 2026 | release 4189009424, export 4189944918 |

## Checking a release

The verifier is at the top of this repository and reads nothing inside a release directory as code:

    ./verify-bundle.sh r20261129-217195fc81cc --rekor-key <rekor.pem> --release-key <diolog-release.pem>

It needs `node` 22 or newer and `sha256sum` or `shasum`. Recomputing the PCRs also needs `nitro-tpm-pcr-compute` 1.2.0;
without it that one check reports that it was skipped. It exits 0 only when every check passes.

Take both keys from sources other than this repository, then compare the SPKI SHA-256 the verifier prints:

- **Rekor's log key**, from Sigstore's own trust root. Its SPKI SHA-256 is
  `c0d23d6ad406973f9559f3ba2d1ca01f84147d8ffc5b8445c224f98b9591801d`.
- **Diolog's release key**, from the release's own entry on rekor.sigstore.dev (`rekor-cli get --log-index 4186023094`
  prints it). Its SPKI SHA-256 is `7f8ee07f8a207724d2f22b9e18a933dd08aeee6bc41e72ed103b6eb84cb1352c`.

`keys/` holds copies of both for convenience. A copy in the same repository as the files it checks proves nothing.

## What a check proves

A pass proves that the files are the ones
Diolog published for that release, that the UKI gives the measurements a cell's node must report before its key is used,
and that the release is in Sigstore's log. It does not prove that the UKI was built from this source. That needs a
rebuild with the application images, which Diolog gives outside reviewers and researchers by digest. Each release's own
README sets out both lists in full.

This repository is published so its contents can be checked. It carries no licence.
