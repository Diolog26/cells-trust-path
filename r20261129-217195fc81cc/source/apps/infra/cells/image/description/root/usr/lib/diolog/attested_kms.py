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
    pass


def run(args, data=None):
    r = subprocess.run(args, input=data, capture_output=True)
    if r.returncode != 0:
        raise Refused(f"{args[0]} {args[1] if len(args) > 1 else ''} failed: {r.stderr.decode(errors='replace').strip()[:300]}")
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
        out = json.loads(run(["aws", "kms", op, "--region", self.region, "--key-id", self.key_arn, *extra,
                              "--encryption-context", self.context,
                              "--recipient", f"KeyEncryptionAlgorithm=RSAES_OAEP_SHA_256,AttestationDocument=fileb://{self.attestation}", "--output", "json"]))
        if not out.get("CiphertextForRecipient"):
            raise Refused(f"KMS {op} returned no key for this node")
        cms = os.path.join(self.d, "cms.der")
        with open(cms, "wb") as f:
            f.write(base64.b64decode(out["CiphertextForRecipient"]))
        key = run(["openssl", "cms", "-decrypt", "-inform", "DER", "-in", cms, "-inkey", self.private])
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
