"""The one filter a sealed cell's records leave through, shared by diolog-log-shipper and the boot steps
(decisions docs/decisions/2026-11-30-cells-log-filter.html and -boot-failure-visibility.html).

`declared()` is the builder: given an event name and a mapping of fields, it writes the record afresh from the fields
the image's log schema (/usr/share/diolog/log-schema.json) declares for that event, of its kind and within its closed
lists, and refuses anything else. The shipper rebuilds each pod's log line with it (`keep`), and a boot step builds its
boot.failed record with it (`boot_failed`), so there is one filter rather than two that could drift.

`boot_failed(unit, stage, code, exit_status)` is what a failed boot step says. The shipper cannot carry it: it needs the
node's binding, the network and AWS, which are the very things the early steps set up, so the record goes

  - to the serial console at once, needing nothing but the port the kernel command line names (appliance.kiwi), which
    is what EC2's console output captures; and
  - to a root-only queue under /run, which diolog-log-shipper sends to the cell's log group and truncates once sent.

It never raises. A boot step's exit status says the step failed, and nothing about reporting that may change it, so a
console that will not open or a full queue is printed to stderr and the step carries on failing as it was.
"""
import json
import math
import os
import re
import sys

# The schema measured beside this file (/usr/share/diolog from /usr/lib/diolog), found from this file's own place as the
# boot steps find this module.
SCHEMA = os.environ.get("DIOLOG_LOG_SCHEMA", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "share", "diolog", "log-schema.json"))
RUN = os.environ.get("DIOLOG_RUN_DIR", "/run/diolog")
# The serial port the kernel command line gives as the console (image/description/appliance.kiwi: console=ttyS0) and the
# one EC2 returns from GetConsoleOutput. It is written to by name rather than through /dev/console, which is whichever
# console the kernel registered last and would send the record elsewhere if that command line ever gained another.
CONSOLE = os.environ.get("DIOLOG_CONSOLE", "/dev/ttyS0")
QUEUE = os.path.join(RUN, "boot-failed.jsonl")
# A node that fails every boot writes one record a boot into tmpfs, so the queue is bounded: about 250 records, after
# which the console still carries them.
QUEUE_BYTES = 32 * 1024
BOOT_EVENT = "boot.failed"


class Undeclared(Exception):
    """A record the log schema does not declare, which the filter builds nothing from."""


def load(path=None):
    """The log schema and its kinds, as the filter reads them."""
    with open(path or SCHEMA) as f:
        schema = json.load(f)
    return schema, kinds_of(schema)


def kinds_of(schema):
    """One test per kind the schema defines: a bounded integer, a bounded number, or a full match of its pattern."""
    out = {}
    for name, spec in schema["kinds"].items():
        if spec == "integer":
            out[name] = lambda v: isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 10**12
        elif spec == "number":
            out[name] = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v) and 0 <= v <= 10**9
        else:
            pattern = re.compile(spec, re.ASCII)
            out[name] = lambda v, p=pattern: isinstance(v, str) and p.fullmatch(v) is not None
    for event in schema["events"].values():
        for kind in event["fields"].values():
            if kind not in out:
                raise ValueError(f"the log schema names an unknown kind {kind}")
    return out


def declared(event, fields, schema, kinds):
    """The record this event may leave as, built afresh from the fields the schema declares for it, or Undeclared.

    A field the event does not declare, a value outside its kind, and a value outside a closed list the event declares
    for that field all refuse the whole record: nothing unexpected is passed on, since a record is only ever built from
    what is declared."""
    spec = schema["events"].get(event)
    if spec is None:
        raise Undeclared(f"{event} is not an event the log schema declares")
    record = {"event": event}
    for key, value in fields.items():
        kind = spec["fields"].get(key)
        if kind is None:
            raise Undeclared(f"{event} does not declare {key}")
        if not kinds[kind](value):
            raise Undeclared(f"{event}'s {key} is not a {kind}")
        record[key] = value
    for key, allowed in (spec.get("values") or {}).items():
        if key not in record:
            continue
        by = (spec.get("valuesOf") or {}).get(key)
        if by is not None:
            allowed = allowed.get(record.get(by))
            if allowed is None:
                raise Undeclared(f"{event} declares no {key} for {by} {record.get(by)!r}")
        if record[key] not in allowed:
            raise Undeclared(f"{event} does not declare {key} {record[key]!r}")
    return record


def keep(message, schema, kinds):
    """The record a log message may leave as, rebuilt from its declared fields, or None."""
    try:
        obj = json.loads(message)
    except ValueError:
        return None
    if not isinstance(obj, dict) or not isinstance(obj.get("event"), str):
        return None
    try:
        return declared(obj["event"], {k: v for k, v in obj.items() if k != "event"}, schema, kinds)
    except Undeclared:
        return None


def _to_console(line):
    data = (line + "\n").encode("ascii")
    # O_NONBLOCK so a serial port nothing is reading cannot hold the step open; the record is far shorter than the
    # port's buffer, so a short write means the console took it only in part and is reported as a failure. O_APPEND
    # does nothing to a tty, and keeps every record when the console is a file.
    fd = os.open(CONSOLE, os.O_WRONLY | os.O_NOCTTY | os.O_NONBLOCK | os.O_APPEND)
    try:
        if os.write(fd, data) != len(data):
            raise OSError(f"{CONSOLE} took only part of the record")
    finally:
        os.close(fd)


def _to_queue(line):
    data = (line + "\n").encode("ascii")
    os.makedirs(RUN, mode=0o755, exist_ok=True)
    fd = os.open(QUEUE, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
    try:
        if os.fstat(fd).st_size + len(data) > QUEUE_BYTES:
            raise OSError(f"{QUEUE} is full at {QUEUE_BYTES} bytes")
        os.write(fd, data)
    finally:
        os.close(fd)


def boot_failed(unit, stage, code, exit_status=0):
    """One declared boot.failed record for a boot step that refused: to the serial console, and to the queue the log
    shipper sends. Returns whether either took it; it raises nothing, whatever fails here."""
    try:
        schema, kinds = load()
        # A command killed by a signal has no exit status of its own; Python reports -N, which is 128+N as a shell
        # reports it and as a count the schema declares.
        status = 128 - exit_status if isinstance(exit_status, int) and exit_status < 0 else exit_status
        record = declared(BOOT_EVENT, {"unit": unit, "stage": stage, "code": code, "exit": status}, schema, kinds)
        line = json.dumps(record, sort_keys=True, separators=(",", ":"))
    except (OSError, ValueError, KeyError, Undeclared) as e:
        print(f"diolog-log-filter: no {BOOT_EVENT} record for {unit}/{stage}/{code}: {e}", file=sys.stderr)
        return False
    written = False
    for write in (_to_console, _to_queue):
        try:
            write(line)
            written = True
        except OSError as e:
            print(f"diolog-log-filter: {e}", file=sys.stderr)
    return written


def boot_step(unit, refused):
    """A boot step's refusal maker: `refuse(stage, code, message)` writes one declared boot.failed record and returns
    the step's own refusal to raise, so the journal keeps the message the step has always printed and the record
    carries only the declared stage and code. The refusal is marked `recorded`, so a step that also guards a shared
    helper's refusals can tell which of them still need a record and give each failure exactly one."""
    def refuse(stage, code, message, exit_status=0):
        boot_failed(unit, stage, code, exit_status)
        e = refused(message)
        e.recorded = True
        return e
    return refuse


def queued():
    """The queued boot.failed lines, and how many bytes of the queue they came from."""
    try:
        fd = os.open(QUEUE, os.O_RDONLY | os.O_NOFOLLOW)
    except OSError:
        return [], 0
    with os.fdopen(fd, "rb") as f:
        data = f.read(QUEUE_BYTES)
    end = data.rfind(b"\n") + 1
    return [line.decode("utf-8", errors="replace") for line in data[:end].split(b"\n")[:-1]], end


def sent(count):
    """Drops the first `count` bytes of the queue, the ones `queued` read and the shipper has sent, keeping whatever a
    boot step appended since."""
    if count <= 0:
        return
    try:
        fd = os.open(QUEUE, os.O_RDWR | os.O_NOFOLLOW)
    except OSError:
        return
    with os.fdopen(fd, "r+b") as f:
        rest = f.read()[count:]
        f.seek(0)
        f.write(rest)
        f.truncate()


def main(argv):
    if len(argv) != 6 or argv[1] != "boot-failed":
        print("usage: log_filter.py boot-failed <unit> <stage> <code> <exit>", file=sys.stderr)
        return 2
    unit, stage, code, status = argv[2], argv[3], argv[4], argv[5]
    boot_failed(unit, stage, code, int(status) if re.fullmatch(r"-?[0-9]{1,4}", status) else 0)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
