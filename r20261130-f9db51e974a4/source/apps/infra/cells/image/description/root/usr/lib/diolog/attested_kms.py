"""KMS under a company's content key, opened only through this node's NitroTPM attestation: the boot steps' share of
what apps/key-broker does for the pods (diolog-node-data for the data volume, diolog-node-secrets for the cell's own
secrets).

Each call makes a fresh RSA key in a private directory, has the TPM attest to its public half, and passes that
attestation to KMS as the recipient, so KMS returns the data key only in a CMS envelope for that key, and only when the
node's PCRs are the ones the company's acceptor wrote into the content key's policy. The plaintext never crosses the
network or the command line.

The encryption context always names the cell and the host purpose as diolog:cell and diolog:host. The key broker only
ever asks with diolog:cell and diolog:purpose, so nothing a pod can reach through it opens a key made here.
"""
import base64
import json
import os
import re
import subprocess

HOST_PURPOSES = ("data-volume", "node-secrets")


class Refused(Exception):
    """A refusal, carrying the exit status of the command behind it where there was one (0 where there was none), which
    a boot step puts in its boot.failed record (decision docs/decisions/2026-11-30-cells-boot-failure-visibility.html)."""
    exit = 0


class CmsFailed(Refused):
    """KMS answered, and the envelope it made for this node's attested key would not open: a different failure from a
    call KMS refused, so a boot step reports it under its own code."""


def run(args, data=None):
    r = subprocess.run(args, input=data, capture_output=True)
    if r.returncode != 0:
        refused = Refused(f"{args[0]} {args[1] if len(args) > 1 else ''} failed: {r.stderr.decode(errors='replace').strip()[:300]}")
        refused.exit = r.returncode
        raise refused
    return r.stdout


class Kms:
    def __init__(self, key_arn, cell, purpose, d):
        if not re.fullmatch(r"arn:aws:kms:[a-z0-9-]+:\d{12}:key/[0-9a-f-]{36}", str(key_arn)):
            raise Refused("the binding's content key is not a KMS key ARN")
        if purpose not in HOST_PURPOSES:
            raise Refused(f"{purpose} is not a host purpose")
        self.key_arn, self.d = key_arn, d
        self.context = json.dumps({"diolog:cell": cell, "diolog:host": purpose}, sort_keys=True)
        self.region = key_arn.split(":")[3]
        self.private = os.path.join(d, f"recipient-{purpose}.pem")
        run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", self.private])
        public_der = run(["openssl", "pkey", "-in", self.private, "-pubout", "-outform", "DER"])
        self.attestation = os.path.join(d, f"attestation-{purpose}.cbor")
        with open(self.attestation, "wb") as f:
            f.write(run(["nitro-tpm-attest", "--public-key", "/dev/stdin"], public_der))

    def _call(self, op, *extra):
        # The CLI reads file:// and fileb:// only as a whole parameter value, never inside shorthand, so the recipient goes
        # as a JSON file holding the attestation document in base64 (found on the demo cell, 30 November 2026: the
        # shorthand form failed in the CLI with "Invalid base64" and no request reached KMS).
        with open(self.attestation, "rb") as f:
            document = base64.b64encode(f.read()).decode()
        recipient = os.path.join(self.d, "recipient.json")
        fd = os.open(recipient, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump({"KeyEncryptionAlgorithm": "RSAES_OAEP_SHA_256", "AttestationDocument": document}, f)
        out = json.loads(run(["aws", "kms", op, "--region", self.region, "--key-id", self.key_arn, *extra,
                              "--encryption-context", self.context,
                              "--recipient", f"file://{recipient}", "--output", "json"]))
        if not out.get("CiphertextForRecipient"):
            raise Refused(f"KMS {op} returned no key for this node")
        cms = os.path.join(self.d, "cms.der")
        with open(cms, "wb") as f:
            f.write(base64.b64decode(out["CiphertextForRecipient"]))
        try:
            key = run(["openssl", "cms", "-decrypt", "-inform", "DER", "-in", cms, "-inkey", self.private])
        except Refused as e:
            raise CmsFailed(str(e)) from e
        os.unlink(cms)
        if len(key) != 32:
            raise Refused("KMS's data key is not 32 bytes")
        return key, out.get("CiphertextBlob")

    def new_key(self):
        """A new 256-bit data key: the plaintext, and the copy wrapped under the content key (base64) to store."""
        key, blob = self._call("generate-data-key", "--key-spec", "AES_256")
        if not blob:
            raise Refused("KMS returned no wrapped key")
        return key, blob

    def open_key(self, blob):
        b = os.path.join(self.d, "blob.bin")
        with open(b, "wb") as f:
            f.write(base64.b64decode(blob, validate=True))
        key, _ = self._call("decrypt", "--ciphertext-blob", f"fileb://{b}")
        return key
