"""Spawn the engine process, send requests, and stream notifications."""
import collections, concurrent.futures, json, logging, os, subprocess, threading, time, uuid, weakref

log = logging.getLogger("state_loop_client")


class EngineError(Exception):
    """Raised when the engine rejects a request. `retry` is one of: no, refresh, wait, human.

    `E_ENGINE_GONE` and `E_ENGINE_TIMEOUT` are raised by this SDK when the engine does not reply
    and the outcome is unknown. Operations with a `key` can be safely retried with the same payload.
    """

    def __init__(self, code, message, retry="no", details=None):
        super().__init__(f"{code}: {message}")
        self.code, self.message, self.retry, self.details = code, message, retry, details or {}


def find_engine(path=None):
    """Locate the engine binary: explicit path, STATE_LOOP_ENGINE env var, bundled bin/, or PATH."""
    name = "state-loop-engine.exe" if os.name == "nt" else "state-loop-engine"
    if path or os.environ.get("STATE_LOOP_ENGINE"):
        path = os.path.abspath(path or os.environ["STATE_LOOP_ENGINE"])
        if os.path.isfile(path):
            return path
        raise FileNotFoundError(f"Engine binary not found: {path}")
    # Avoid shutil.which: on Windows it searches the current working directory first, which is a CWD hijacking risk.
    for folder in [os.path.join(os.path.dirname(os.path.abspath(__file__)), "bin"), *os.environ.get("PATH", "").split(os.pathsep)]:
        if os.path.isabs(folder) and os.path.isfile(os.path.join(folder, name)):
            return os.path.join(folder, name)
    raise FileNotFoundError(f"{name} not found. Set STATE_LOOP_ENGINE or pass engine=")


class _Process:
    """Managed engine subprocess that retains recent stderr lines for crash diagnostics."""

    def __init__(self, command):
        # Detach from terminal Ctrl-C so the parent can shut down cleanly; closing stdin exits the engine.
        alone = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {"start_new_session": True}
        self.popen = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **alone)
        self.last_errors = collections.deque(maxlen=20)
        self._drain = threading.Thread(target=self._keep_errors, daemon=True)
        self._drain.start()

    def _keep_errors(self):
        with self.popen.stderr:
            for line in self.popen.stderr:
                self.last_errors.append(line.decode("utf-8", "replace").rstrip())

    def read(self):
        """Read the next complete newline-terminated line, or b"" on EOF or truncated output."""
        line = self.popen.stdout.readline()
        return line if line.endswith(b"\n") else b""

    def close(self):
        try:
            self.popen.stdin.close()
        except OSError:
            pass
        try:
            self.popen.wait(5)
        except subprocess.TimeoutExpired:
            self.popen.kill()
            self.popen.wait()

    def gone(self):
        self.close()
        self._drain.join(2)
        reason = "\n".join(self.last_errors) or f"exit code {self.popen.returncode}"
        return EngineError("E_ENGINE_GONE", f"Engine exited: {reason}", "wait")


class Engine:
    """Thread-safe handle to an engine subprocess and its ledger. Starts lazily and restarts on crash."""

    def __init__(self, db, config, *, engine=None, timeout=30):
        self._files = ["--db", os.path.abspath(db), "--config", os.path.abspath(config)]
        self._program, self._timeout = find_engine(engine), timeout
        self._closed = False
        self._forget()
        _engines.add(self)

    def agent(self, id, *, tenant):
        return Actor(self, "agent", id, tenant)

    def human(self, id, *, tenant, roles=()):
        return Actor(self, "human", id, tenant, roles)

    def service(self, id, *, tenant):
        return Actor(self, "service", id, tenant)

    def worker(self, id, *, tenant, **options):
        """Create a Worker for host checks and external system execution."""
        from .worker import Worker
        return Worker(self.service(id, tenant=tenant), **options)

    def close(self):
        with self._lock:
            self._closed, process, self._process = True, self._process, None
        if process:
            process.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def _forget(self):
        self._lock, self._process, self._waiting = threading.Lock(), None, None

    def _request(self, actor, op, fields):
        request = {"actor": actor, "now": time.time_ns() // 1_000_000, "req": {"v": 1, "id": uuid.uuid4().hex, "op": op, "input": fields}}
        line = json.dumps(request, allow_nan=False).encode() + b"\n"
        # Restart and resend the same request line if the engine crashes; the engine deduplicates by request id.
        for last in (False, True):
            process, answer = self._send(line)
            try:
                reply = answer.result(self._timeout)
            except concurrent.futures.TimeoutError:
                raise EngineError("E_ENGINE_TIMEOUT", f"Engine did not respond within {self._timeout}s", "wait") from None
            if reply is not None:
                break
            if last or self._closed:
                raise process.gone()
        if reply["ok"]:
            return reply["result"]
        error = reply["error"]
        raise EngineError(error["code"], error["message"], error["retry"], error.get("details"))

    def _send(self, line):
        answer = concurrent.futures.Future()
        with self._lock:
            if self._closed:
                raise EngineError("E_ENGINE_GONE", "Engine is closed")
            if self._process is None:
                self._process, self._waiting = _Process([self._program, *self._files]), collections.deque()
                threading.Thread(target=self._read, args=(self._process, self._waiting), daemon=True).start()
            process = self._process
            self._waiting.append(answer)
            try:
                process.popen.stdin.write(line)
                process.popen.stdin.flush()
            except OSError:
                pass  # Process exited; _read will wake pending futures
        return process, answer

    def _read(self, process, waiting):
        # Replies arrive in FIFO request order. Do not match by id because malformed input replies have id=null.
        with process.popen.stdout:
            for line in iter(process.read, b""):
                waiting.popleft().set_result(json.loads(line))
        with self._lock:
            if self._process is process:
                self._process = None
            left = list(waiting)
        process.close()
        for answer in left:
            answer.set_result(None)


# After fork (e.g. gunicorn preload), child processes must not share the parent's engine pipe.
_engines = weakref.WeakSet()
if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=lambda: [engine._forget() for engine in list(_engines)])


class Actor:
    """Identity handle for engine requests. Always construct from trusted host authentication, never user/agent input."""

    def __init__(self, engine, kind, id, tenant, roles=()):
        self.engine, self.name = engine, f"{kind}:{id}"
        self._who = {"kind": kind, "id": id, "tenant": tenant, **({"roles": list(roles)} if roles else {})}

    def call(self, op, /, **fields):
        """Send an operation and return its `result`. Raises `EngineError` on rejection."""
        return self.engine._request(self._who, op, fields)

    def list(self, op, /, **fields):
        """Iterate through all pages of a list operation (e.g. `change.list`)."""
        cursor = {}
        while cursor is not None:
            page = self.call(op, limit=100, **fields, **cursor)
            yield from next(value for value in page.values() if isinstance(value, list))
            cursor = {"cursor": page["cursor"]} if page["cursor"] else None

    def watch(self, after=None):
        """Stream notifications relevant to this actor, resuming after `event.seq` if provided."""
        command = [self.engine._program, "watch", *self.engine._files, "--as", self.name, "--tenant", self._who["tenant"]]
        if self._who.get("roles"):
            command += ["--roles", ",".join(self._who["roles"])]
        return Watch(command + (["--after", str(after)] if after is not None else []))


class Watch:
    """Notification iterator (`for news in amy.watch():`). Raises `EngineError` if the engine stops unexpectedly."""

    def __init__(self, command):
        self._process, self._closed = _Process(command), False

    def __iter__(self):
        return self

    def __next__(self):
        try:
            line = self._process.read()
        except ValueError:
            line = b""  # Closed from another thread
        if line:
            return json.loads(line)
        if self._closed:
            raise StopIteration
        raise self._process.gone()

    def close(self):
        self._closed = True
        self._process.close()
        self._process.popen.stdout.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()
