"""The boot steps' keys when the company holds its own key (docs/decisions/2026-11-30-cells-held-data-volume.html):
asked of the host holder (diolog-holder) over its root-only socket, never of KMS. The same interface as attested_kms.Kms
(new_key, open_key), so diolog-node-data and diolog-node-secrets choose one by the cell's custody and use it alike.

The holder scopes these as host keys (host:data-volume, host:node-secrets), which the in-cluster broker never asks for,
so nothing a pod can reach through the broker opens a key made here, as under KMS. Until the holder holds the master
key (the keeper's hand-off, the company's first enrolment, or an admin's recovery) this waits: the volume is never made
or opened under anything else.
"""
import base64
import http.client
import json
import os
import socket
import sys
import time

from attested_kms import HOST_PURPOSES, Refused

SOCKET = os.environ.get("DIOLOG_HOLDER_SOCKET", "/run/diolog/holder/holder.sock")
CUSTODY = os.path.join(os.environ.get("DIOLOG_RUN_DIR", "/run/diolog"), "custody")


def custody():
    """The cell's custody as the node agent read it from the verified settings (diolog-node-agent holder-inputs)."""
    try:
        with open(CUSTODY) as f:
            value = f.read().strip()
    except FileNotFoundError:
        raise Refused(f"{CUSTODY} is missing: the holder inputs did not run, so the custody is not known")
    if value not in ("kms", "held"):
        raise Refused(f"{CUSTODY} holds {value!r}, not kms or held")
    return value


class _Unix(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__("holder", timeout=15)
        self.path = path

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(15)
        self.sock.connect(self.path)


def _call(method, route, payload=None, path=None):
    c = _Unix(path or SOCKET)
    try:
        body = json.dumps(payload) if payload is not None else None
        c.request(method, route, body=body, headers={"content-type": "application/json"} if body else {})
        r = c.getresponse()
        return r.status, json.loads(r.read() or b"{}")
    finally:
        c.close()


class Held:
    def __init__(self, purpose, wait_s=None, path=None):
        if purpose not in HOST_PURPOSES:
            raise Refused(f"{purpose} is not a host purpose")
        self.purpose, self.path = purpose, path
        self.wait_s = wait_s if wait_s is not None else float(os.environ.get("DIOLOG_HOLDER_WAIT_S", "inf"))

    def _ask(self, route, payload):
        start, said = time.monotonic(), 0.0
        while True:
            try:
                status, body = _call("POST", route, {**payload, "purpose": self.purpose, "host": True}, self.path)
            except (OSError, http.client.HTTPException, ValueError) as e:
                status, body = 0, {"error": f"the holder is not answering: {e}"}
            if status == 200:
                return body
            if status not in (0, 503):
                raise Refused(f"the holder refused the {self.purpose} key: {body.get('error', status)}")
            waited = time.monotonic() - start
            if waited >= self.wait_s:
                raise Refused(f"the holder held no key after {int(waited)}s: {body.get('error')}")
            if waited - said >= 60 or said == 0:
                print(f"waiting for the holder to hold the company's key: {body.get('error')}", file=sys.stderr)
                said = waited or 0.001
            time.sleep(5)

    def new_key(self):
        """A new 256-bit data key: the plaintext, and the copy wrapped under the master key (base64) to store."""
        b = self._ask("/data-key", {})
        key = base64.b64decode(b["plaintext"], validate=True)
        if len(key) != 32:
            raise Refused("the holder's data key is not 32 bytes")
        return key, b["ciphertextBlob"]

    def open_key(self, blob):
        key = base64.b64decode(self._ask("/unwrap", {"ciphertextBlob": blob})["plaintext"], validate=True)
        if len(key) != 32:
            raise Refused("the holder's data key is not 32 bytes")
        return key
