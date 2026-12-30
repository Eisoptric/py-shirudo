"""The original and the patched function on the same input, side by side.

Runs inside the sandbox, called by ``harness.py``. While the oracle makes an
ordinary call, the target function is entered; at that moment the process is
forked, once for each trial:

    first     the original
    again     the original once more: what differs already here is noise
    patched   the upatch

Every trial starts from the same memory, so nothing has to be copied, and
whatever a trial changes ends with it. Compared are the answer, the type of
the exception, and the arguments as the call leaves them. Then the real call
goes on, with the original.

A fork does not separate what lies outside the process. A trial that opens a
file for writing, uses the network, starts a program or the like is stopped
at that point by an audit hook, before it has an effect, and the call is
reported as ``unsafe`` and not compared. The same goes for a call whose
process holds an open connection or a file open for writing.

Not seen: changes to globals of a module, threads, how long a call took, and
effects that a C extension has without telling the interpreter.
"""

import fcntl
import hashlib
import io
import json
import os
import signal
import stat
import sys
import time

TRIAL_TIMEOUT = 2         # seconds for one trial
CALLS_PER_PAYLOAD = 5     # calls of the target that are compared for one payload
PAYLOAD_TIMEOUT = 3 * CALLS_PER_PAYLOAD * TRIAL_TIMEOUT + 5

SAME, DIFFERENT, REFUSED = "same", "different", "refused"
UNSAFE, UNSTEADY, UNFINISHED = "unsafe", "unsteady", "unfinished"
NOT_REACHED = "not_reached"

_DEPTH, _ITEMS = 12, 20000
_EFFECTS = ("socket.", "subprocess.", "shutil.", "sqlite3.", "smtplib.", "ftplib.", "imaplib.",
            "poplib.", "telnetlib.", "urllib.Request", "http.client.", "webbrowser.", "ctypes.",
            "tempfile.", "os.system", "os.exec", "os.posix_spawn", "os.spawn", "os.fork", "os.kill",
            "os.remove", "os.rename", "os.mkdir", "os.rmdir", "os.link", "os.symlink", "os.chmod",
            "os.chown", "os.truncate", "os.utime", "os.setxattr", "os.removexattr", "os.chflags",
            "os.lockf", "fcntl.", "mmap.", "syslog.", "signal.pthread_kill")
_WRITING = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


# -- one value, written down ------------------------------------------------------

def describe(value):
    """A value as nested lists of plain text, the same for equal values in two
    processes. Objects are described by their type and attributes; one met
    before by when it was met, so that cycles end and sharing shows."""
    met, count = {}, [0]

    def walk(item, depth):
        kind = type(item)
        if item is None or kind in (bool, int, float, complex, str, bytes):
            return [kind.__name__, repr(item) if kind is not int else hex(item)]
        if id(item) in met:
            return ["met", met[id(item)]]
        count[0] += 1
        if depth > _DEPTH or count[0] > _ITEMS:
            return ["not followed", kind.__qualname__]
        met[id(item)] = len(met)
        keep.append(item)
        name = f"{kind.__module__}.{kind.__qualname__}"
        said = [name]
        if isinstance(item, (bytearray, memoryview)):
            return said + [bytes(item).hex()]
        if isinstance(item, io.BytesIO) or isinstance(item, io.StringIO):
            return said + (["closed"] if item.closed else [repr(item.getvalue()), item.tell()])
        if isinstance(item, (type, type(walk), type(len), type(sys))):
            return said + [getattr(item, "__qualname__", getattr(item, "__name__", "?"))]
        if isinstance(item, type(met_method)):
            return said + [item.__func__.__qualname__, walk(item.__self__, depth + 1)]
        if isinstance(item, dict):
            said.append([[walk(k, depth + 1), walk(v, depth + 1)] for k, v in dict.items(item)])
        elif isinstance(item, (list, tuple)):
            said.append([walk(one, depth + 1) for one in kind.__iter__(item)])
        elif isinstance(item, (set, frozenset)):
            said.append(sorted(json.dumps(walk(one, depth + 1)) for one in item))
        for plain in (str, bytes, int, float):
            if isinstance(item, plain):
                said.append(plain.__repr__(item))
        attributes = {}
        for base in kind.__mro__:
            slots = base.__dict__.get("__slots__", ())
            for slot in (slots,) if isinstance(slots, str) else slots:
                try:
                    attributes[slot] = object.__getattribute__(item, slot)
                except AttributeError:
                    pass
        attributes.update(getattr(item, "__dict__", None) or {})
        attributes.pop("__weakref__", None)
        attributes.pop("__dict__", None)
        if isinstance(item, BaseException):
            attributes["args"] = item.args
        said.append([[key, walk(attributes[key], depth + 1)] for key in sorted(attributes, key=str)])
        return said

    class _Bound:
        def method(self):
            pass

    met_method, keep = _Bound().method, []
    return walk(value, 0)


def _digest(value):
    return hashlib.sha256(json.dumps(describe(value)).encode("utf-8", "replace")).hexdigest()[:16]


def _left_behind(args, kwargs):
    """What a call leaves of its arguments: ``{place: digest}``, one place for
    each attribute of an argument, so that a difference can be named."""
    places = {}
    for name, value in list(enumerate(args, 1)) + sorted(kwargs.items()):
        places[f"argument {name}"] = _digest(value)
        for attribute, held in (getattr(value, "__dict__", None) or {}).items():
            places[f"argument {name}.{attribute}"] = _digest(held)
    return places


# -- what may not be tried twice --------------------------------------------------

def _open_files(not_ours):
    """``(offsets, reason)``: where each file open for reading stands, so that
    it can be put back between trials, and why a trial would not be safe."""
    offsets = {}
    for number in range(3, min(os.sysconf("SC_OPEN_MAX"), 1024)):
        if number in not_ours:
            continue
        try:
            mode = os.fstat(number).st_mode
            access = fcntl.fcntl(number, fcntl.F_GETFL)
        except OSError:
            continue
        if stat.S_ISSOCK(mode):
            return offsets, "the process holds an open connection"
        if stat.S_ISREG(mode):
            if access & os.O_ACCMODE != os.O_RDONLY:
                return offsets, "the process holds a file open for writing"
            offsets[number] = os.lseek(number, 0, os.SEEK_CUR)
    return offsets, None


class _Effect(BaseException):
    """Stops a trial. Not an Exception, so that the code under trial is less
    likely to catch it; ``seen`` counts even if it does."""


def _watch_effects(seen):
    def hook(event, args):
        if not seen["on"]:
            return
        writes = False
        if event == "open":
            path, mode, flags = (tuple(args) + (None,) * 3)[:3]
            writes = bool((flags or 0) & _WRITING) or any(c in str(mode or "") for c in "wax+")
            writes = writes and path != os.devnull
        if writes or event.startswith(_EFFECTS):
            seen["what"] = seen["what"] or ("writes a file" if writes else event)
            raise _Effect(seen["what"])

    sys.addaudithook(hook)


# -- the trials -------------------------------------------------------------------

def _arguments(frame):
    """The values a function was just entered with, as ``(args, kwargs)``."""
    code, given = frame.f_code, frame.f_locals
    names = list(code.co_varnames)
    count, only = code.co_argcount, code.co_kwonlyargcount
    args = [given[name] for name in names[:count]]
    kwargs = {name: given[name] for name in names[count:count + only]}
    after = count + only
    if code.co_flags & 0x04:
        args += given[names[after]]
        after += 1
    if code.co_flags & 0x08:
        kwargs.update(given[names[after]])
    return args, kwargs


def _trial(func, args, kwargs, install, blocked_type):
    """One call in a forked child, as a small dictionary."""
    read_end, write_end = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(read_end)
            sys.setprofile(None)
            signal.signal(signal.SIGALRM, signal.SIG_DFL)
            signal.alarm(TRIAL_TIMEOUT)
            quiet = os.open(os.devnull, os.O_WRONLY)
            os.dup2(quiet, 1)
            os.dup2(quiet, 2)
            if install is not None:
                install()
            seen = {"on": False, "what": None}
            _watch_effects(seen)
            seen["on"] = True
            try:
                answer = func(*args, **kwargs)
                said = {"kind": "returned"}
            except _Effect:
                said, answer = {"kind": "stopped"}, None
            except Exception as error:
                answer = None
                refusal = error if isinstance(error, blocked_type) else error.__cause__
                if isinstance(refusal, blocked_type):
                    said = {"kind": "refused", "as": type(error).__name__,
                            "detail": str(refusal)[:200]}
                else:
                    said = {"kind": "raised", "as": type(error).__name__}
            seen["on"] = False
            if seen["what"]:
                said = {"kind": "stopped", "detail": seen["what"]}
            elif hasattr(answer, "__next__") or hasattr(answer, "__await__"):
                said = {"kind": "stopped", "detail": "the answer is consumed later"}
            elif said["kind"] != "stopped":
                said["answer"] = _digest(answer)
                said["arguments"] = _left_behind(args, kwargs)
        except BaseException as error:
            said = {"kind": "unfinished", "detail": f"{type(error).__name__} in the comparison"}
        try:
            data = json.dumps(said).encode()
            while data:
                data = data[os.write(write_end, data):]
        finally:
            os._exit(0)
    os.close(write_end)
    heard, status = _hear(pid, read_end)
    try:
        return json.loads(heard)
    except ValueError:
        return {"kind": "unfinished", "detail": f"wait status {status}"}


def _hear(pid, descriptor):
    """Everything a child says until it ends, and how it ended."""
    heard = b""
    while True:
        chunk = os.read(descriptor, 65536)
        if not chunk:
            break
        heard += chunk
    os.close(descriptor)
    return heard, os.waitpid(pid, 0)[1]


def judge(first, again, patched):
    """``(verdict, detail)`` on three trials of one call."""
    for trial in (first, again, patched):
        if trial["kind"] == "stopped":
            return UNSAFE, trial.get("detail", "an effect outside the process")
    if first["kind"] == "unfinished" or again["kind"] == "unfinished":
        return UNFINISHED, f"the original did not finish ({first.get('detail') or again.get('detail')})"
    if first != again:
        return UNSTEADY, "the original does not do the same twice"
    if patched["kind"] == "unfinished":
        return DIFFERENT, "the patched function did not finish"
    if patched["kind"] == "refused":
        return REFUSED, patched["detail"]
    if (first["kind"], first.get("as")) != (patched["kind"], patched.get("as")):
        return DIFFERENT, f"{_said(first)}; with the upatch: {_said(patched)}"
    if first["answer"] != patched["answer"]:
        return DIFFERENT, "another answer"
    if first["arguments"] != patched["arguments"]:
        changed = _changed(first["arguments"], patched["arguments"])
        return DIFFERENT, f"the same answer, but it leaves another state: {', '.join(changed)}"
    return SAME, None


def _changed(first, second):
    """The places that differ, by attribute where that is known."""
    places = sorted(place for place in first.keys() | second.keys()
                    if first.get(place) != second.get(place))
    finer = [place for place in places if "." in place]
    return finer + [place for place in places if "." not in place
                    and not any(one.startswith(place + ".") for one in finer)]


def _said(trial):
    return f"raised {trial['as']}" if trial["kind"] == "raised" else trial["kind"]


def _compare_call(func, frame, install, blocked_type, not_ours):
    offsets, reason = _open_files(not_ours)
    if reason:
        return UNSAFE, reason
    args, kwargs = _arguments(frame)
    said = []
    for loader in (None, None, install):
        said.append(_trial(func, args, kwargs, loader, blocked_type))
        for number, offset in offsets.items():
            os.lseek(number, offset, os.SEEK_SET)
        if said[-1]["kind"] == "stopped":
            return judge(*(said + [said[-1]] * (3 - len(said))))
    return judge(*said)


def payload(oracle, func, ctx, one, install, blocked_type, not_ours=()):
    """What came of each call of the target while the oracle made one ordinary
    call: a list of ``[verdict, detail]``."""
    read_end, write_end = os.pipe()
    pid = os.fork()
    if pid == 0:
        try:
            os.close(read_end)
            signal.signal(signal.SIGALRM, signal.SIG_DFL)
            signal.alarm(PAYLOAD_TIMEOUT)
            code, done = func.__code__, [0]

            def watch(frame, event, _arg):
                if event == "call" and frame.f_code is code and done[0] < CALLS_PER_PAYLOAD:
                    done[0] += 1
                    found = _compare_call(func, frame, install, blocked_type, not_ours)
                    os.write(write_end, json.dumps(found).encode() + b"\n")

            sys.setprofile(watch)
            try:
                oracle.invoke(func, ctx, one)
            except Exception:
                pass
            sys.setprofile(None)
        finally:
            os._exit(0)
    os.close(write_end)
    heard, _ = _hear(pid, read_end)
    return [json.loads(line) for line in heard.splitlines()] or [[NOT_REACHED, None]]


def run(oracle, func, ctx, payloads, install, blocked_type, not_ours=()):
    """Compare on every payload. ``install`` loads the upatch into the process
    it is called in. ``not_ours`` are open files that the code under trial cannot
    know. The totals say how much was compared, not only how it went."""
    before, started = os.times(), time.perf_counter()
    totals, examples = {}, []
    for number, one in enumerate(payloads, 1):
        for verdict, detail in payload(oracle, func, ctx, one, install, blocked_type, not_ours):
            totals[verdict] = totals.get(verdict, 0) + 1
            if verdict != SAME and len(examples) < 20:
                examples.append({"input": number, "verdict": verdict, "detail": detail})
    after = os.times()
    return {"inputs": len(payloads), "calls": totals, "examples": examples,
            "seconds": round(time.perf_counter() - started, 3),
            "cpu_seconds": round(sum(after[:4]) - sum(before[:4]), 3)}
