"""Worker loop for host checks, external system writes, and uncertain-outcome reconciliation."""
import json, logging, queue, threading, time

from .client import EngineError

log = logging.getLogger("state_loop_client")

SWEEP = 60  # Fallback sweep interval in seconds to catch anything missed by notifications

# Engine wire limits; truncate client-side so oversized reports are not rejected outright.
REASON, RECEIPT, MOST_ISSUES = 4000, 512, 1000
OF_ISSUE = {"message": REASON, "path": 1024}
ALL_ISSUES = 3_000_000  # Serialized byte budget for all issues (engine line limit is 4 MB)


class Refused(Exception):
    """The external system permanently rejected the content; returned to the proposer for revision."""


class NotDone(Exception):
    """Definitely not applied (e.g. unreachable); safe to retry later with the same payload."""


class _System:
    def __init__(self, entity, read, write, find):
        self.entity, self.read, self.write, self.find = entity, read, write, find

    def covers(self, entity):
        return entity.startswith(self.entity[:-1]) if self.entity.endswith("*") else entity == self.entity


class Worker:
    """Create via `engine.worker(...)`, register checks and external systems, then call `run()`.

    Use a distinct ID per process. For slow writes, split checks and writes into separate processes
    so agents receive check feedback immediately.
    """

    def __init__(self, service, lease=60, retry=10):
        """`lease`: lease duration in seconds. `retry`: backoff in seconds after NotDone or unknown outcomes."""
        self._me, self._lease, self._wait = service, lease, retry
        self._checks, self._systems, self._retry = {}, [], {}

    def check(self, name, function):
        """Register a host check matching a policy `hostChecks` entry.

        `function(change, content)` returns a list of strings or
        `{"severity": "error" | "warning", "message": ..., "path": ...}` dicts.
        `change["before"]` holds `{"version", "content"}` or None if unknown.
        """
        self._checks[name] = function

    def system(self, entity, *, read, write, find=None):
        """Register an external system using the same entity pattern syntax as policies (e.g. `price/*`).

        - `read(entity)` -> `(version, content)`, or `("0", None)` if absent.
        - `write(change, content)` -> `(receipt, new_version)`. `content` is None for deletions.
          Raise `Refused(reason)` on permanent refusal, `NotDone(reason)` if definitely not applied;
          any other exception is treated as unknown outcome.
        - `find(change, content)` -> `(receipt, new_version)` if applied, else None.
          Requires persisting `change["change"]` during `write`; if omitted, uncertain changes await human action.
        """
        self._systems.append(_System(entity, read, write, find))
        # Match engine policy precedence: exact match first, then longest prefix.
        self._systems.sort(key=lambda s: (s.entity.endswith("*"), -len(s.entity)))

    def run(self, stop=None):
        """Run until `stop` (`threading.Event`) is set."""
        self.tick()  # Fail fast on invalid config before entering retry loop
        woken = queue.Queue()
        stop, watch, next_sweep = stop or threading.Event(), None, time.monotonic() + SWEEP
        try:
            while not stop.is_set():
                if watch is None:
                    watch = self._me.watch()
                    threading.Thread(target=_listen, args=(watch, woken), daemon=True).start()
                try:
                    news = woken.get(timeout=.5)
                except queue.Empty:
                    news = None
                if isinstance(news, EngineError):
                    log.error("Notification stream stopped, retrying in %ss: %s", self._wait, news)
                    watch = watch.close()
                    stop.wait(self._wait)
                    next_sweep = 0
                elif news:
                    self._handle(news["change"])
                for id in [id for id, due in self._retry.items() if due <= time.monotonic()]:
                    self._handle({"change": id})
                if next_sweep <= time.monotonic():
                    next_sweep = time.monotonic() + SWEEP
                    try:
                        self.tick()
                    except EngineError as error:
                        log.error("Sweep failed, retrying in %ss: %s", SWEEP, error)
        finally:
            if watch:
                watch.close()

    def tick(self):
        """Process all currently actionable changes once and return. Suitable for scheduled jobs."""
        for state in ("draft", "approved", "uncertain"):
            for change in self._me.list("change.list", state=state):
                if self._retry.get(change["change"], 0) <= time.monotonic():
                    self._handle(change)

    def _handle(self, change):
        """Advance a change until no further local step applies."""
        id = change["change"]
        self._retry.pop(id, None)
        try:
            if "state" not in change:
                change = self._me.call("change.get", change=id)["change"]
            while change:
                change = self._step(change)
        except EngineError as error:
            if error.retry == "wait":
                self._later(id, error)
            elif error.retry == "refresh":
                log.info("%s no longer actionable: %s", id, error)
            else:
                log.error("%s failed: %s", id, error)
        except NotDone as reason:
            self._later(id, reason)
        except Exception:
            log.exception("%s raised an unexpected error, retrying in %ss", id, self._wait)
            self._retry[id] = time.monotonic() + self._wait

    def _later(self, id, reason):
        log.warning("Retrying %s in %ss: %s", id, self._wait, reason)
        self._retry[id] = time.monotonic() + self._wait

    def _step(self, change):
        system = next((s for s in self._systems if s.covers(change["entity"])), None)
        if change["state"] == "draft":
            names = [n[5:] for n, verdict in change["checks"].items() if verdict == "pending" and n.startswith("host:") and n[5:] in self._checks]
            return self._check(change, names[0], system) if names else None
        if change["state"] == "approved" and system:
            return self._execute(change, system)
        if change["state"] == "uncertain" and system and system.find:
            return self._settle(change, system)

    def _content(self, change):
        """Target content for this change (or prior content for compensating undo; external ref dict if not inline)."""
        after = change["after"]
        if "inline" not in after:
            return after
        if change.get("undoOf") and isinstance(after["inline"], dict) and "compensate" in after["inline"]:
            before = self._me.call("change.get", change=change["undoOf"])["change"].get("before")
            if before is None:
                raise Refused("Ledger has no recorded before-state for this change; cannot undo automatically")
            return before["content"]
        return after["inline"]

    def _check(self, change, name, system):
        report = {"change": change["change"], "check": name, "digest": change["digest"]}
        if system:
            version, content = system.read(change["entity"])
            change["before"] = {"version": _text(version), "content": content}
        elif not change.get("before"):
            now = self._me.call("state.read", entity=change["entity"])
            change["before"] = {"version": now["version"], "content": now["content"]} if now["version"] else None
        try:
            issues = self._checks[name](change, self._content(change)) or []
        except Refused as reason:
            issues = [str(reason)]
        report["issues"] = _fitting([{"severity": "error", "message": i} if isinstance(i, str) else i for i in issues])
        if system and "inline" in change["after"]:
            try:
                return self._did(change, f"check {name}", self._me.call("change.report", **report, before=change["before"]))
            except EngineError as error:
                if error.code != "E_LIMIT":  # Omit before-state if it exceeds the engine size limit
                    raise
        return self._did(change, f"check {name}", self._me.call("change.report", **report))

    def _execute(self, change, system):
        id, lease = change["change"], round(self._lease * 1000)
        version = system.read(change["entity"])[0]
        change = self._me.call("change.begin", change=id, currentVersion=_text(version), leaseMs=lease)["change"]
        mine = {"change": id, "fence": change["fence"]}
        done = threading.Event()
        threading.Thread(target=self._renew, args=(done, {**mine, "leaseMs": lease}), daemon=True).start()
        try:
            receipt, version = system.write(change, self._content(change))
            outcome = {"outcome": "done", "receipt": _short(_text(receipt), RECEIPT), "newVersion": _text(version)}
        except Refused as reason:
            outcome = {"outcome": "refused", "reason": _short(str(reason), REASON) if str(reason).strip() else "External system gave no reason"}
        except NotDone as reason:
            outcome = {"outcome": "not_done", "reason": _short(str(reason), REASON)}
        except Exception:
            log.exception("%s write outcome unknown", change["entity"])
            outcome = {"outcome": "unknown"}
        finally:
            done.set()
        change = self._did(change, "write", self._me.call("change.finish", **mine, **outcome))
        if outcome["outcome"] in ("not_done", "unknown"):
            self._retry[id] = time.monotonic() + self._wait
            return None
        return change

    def _renew(self, done, lease):
        while not done.wait(self._lease / 3):
            try:
                self._me.call("change.renew", **lease)
            except EngineError as error:
                log.warning("Failed to renew lease: %s", error)

    def _settle(self, change, system):
        found = system.find(change, self._content(change))
        if found:
            answer = {"outcome": "done", "evidence": {"source": self._me.name, "receipt": _short(_text(found[0]), RECEIPT), "newVersion": _text(found[1])}}
        else:
            answer = {"outcome": "not_done", "evidence": {"source": self._me.name, "note": "Change not found in external system"}}
        return self._did(change, "reconcile", self._me.call("change.reconcile", change=change["change"], **answer))

    def _did(self, change, what, result):
        log.info("%s %s: %s", change["entity"], what, result["change"]["state"])
        return result["change"]


def _text(value):
    return None if value is None else str(value)


def _short(value, most):
    """Cap strings to `most` chars (suffixing `...`) and replace lone surrogates with `?` so the engine accepts them."""
    if not isinstance(value, str):
        return value
    value = value[:most + 1].encode("utf-8", "replace").decode("utf-8")
    return value if len(value) <= most else value[:most - 3] + "..."


def _fitting(issues):
    """Trim issue list to engine limits, appending a summary entry if anything was omitted."""
    kept, room = [], ALL_ISSUES
    for issue in issues[:MOST_ISSUES - 1 if len(issues) > MOST_ISSUES else MOST_ISSUES]:
        issue = {name: _short(value, OF_ISSUE[name]) if name in OF_ISSUE else value for name, value in issue.items() if value is not None}
        room -= len(json.dumps(issue))  # Match wire encoding where non-ASCII expands to \uXXXX
        if room < 0:
            break
        kept.append(issue)
    left = issues[len(kept):]
    if not left:
        return kept
    severity = "error" if any(issue.get("severity") == "error" for issue in left) else "warning"
    return [*kept, {"severity": severity, "message": f"{len(left)} more issues omitted"}]


def _listen(watch, woken):
    try:
        for news in watch:
            woken.put(news)
    except EngineError as error:
        woken.put(error)
