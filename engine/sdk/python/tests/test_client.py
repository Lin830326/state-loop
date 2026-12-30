"""Run with: python -m unittest discover -s tests (set STATE_LOOP_ENGINE to the engine binary)."""
import json, logging, os, shutil, sys, tempfile, threading, time, unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src"))
from state_loop_client import Engine, EngineError, NotDone, Refused, Watch, find_engine

logging.disable(logging.CRITICAL)
CONFIG = {"policies": [
    {"entity": "note/*", "execution": "engine", "undo": {"mode": "restore"}},
    {"entity": "doc/*", "execution": "engine", "hostChecks": ["seen"]},
    {"entity": "gate/*", "execution": "engine", "approval": {"count": 1, "roles": ["finance"]}},
    {"entity": "price/*", "execution": "worker", "hostChecks": ["positive"], "undo": {"mode": "compensate"}},
    {"entity": "price/slow*", "execution": "worker", "undo": {"mode": "compensate"}},
]}

# Truncates the first reply and every watch notification, then replies normally on subsequent requests.
BROKEN = """
import json, os, sys
ids = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ids")
if "watch" in sys.argv:
    sys.stdout.write('{"event": {"se')
    sys.exit(1)
for line in sys.stdin:
    id = json.loads(line)["req"]["id"]
    with open(ids, "a") as file:
        file.write(id + "\\n")
    reply = json.dumps({"v": 1, "id": id, "ok": True, "result": {}})
    if len(open(ids).readlines()) == 1:
        sys.stdout.write(reply[:20])
        sys.exit(1)
    print(reply, flush=True)
"""


class Shop:
    """Mock external system; `mood` queues faults for subsequent writes."""

    def __init__(self):
        self.rows, self.done, self.writes, self.mood = {"price/7": (3, {"price": 120})}, {}, [], []

    def read(self, entity):
        version, content = self.rows.get(entity, (0, None))
        return version, content

    def write(self, change, content):
        mood = self.mood.pop(0) if self.mood else None
        if mood and mood is not TimeoutError:
            raise mood
        version = self.rows.get(change["entity"], (0,))[0] + 1
        self.rows[change["entity"]] = (version, content)
        self.writes.append(change["change"])
        self.done[change["change"]] = (f"S-{version}", version)
        if mood:
            raise TimeoutError("Write committed, but reply was lost")
        return self.done[change["change"]]

    def find(self, change, content):
        return self.done.get(change["change"])


class Case(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)  # Windows AV may briefly hold file handles
        self.engine = self.start(CONFIG)
        self.bot, self.amy = self.engine.agent("bot", tenant="t1"), self.engine.human("amy", tenant="t1", roles=["finance"])

    def start(self, config, name="config.json"):
        with open(os.path.join(self.dir, name), "w", encoding="utf-8") as file:
            json.dump(config, file)
        engine = Engine(os.path.join(self.dir, "ledger.db"), os.path.join(self.dir, name))
        self.addCleanup(engine.close)
        return engine

    def propose(self, entity, content, base="0", key=None):
        return self.bot.call("change.propose", entity=entity, key=key or f"{entity}@{base}", baseVersion=base, after={"inline": content})["change"]

    def get(self, change):
        return self.amy.call("change.get", change=change["change"])["change"]

    def bridge(self, shop, id="bridge", **options):
        worker = self.engine.worker(id, tenant="t1", **{"retry": .1, **options})
        worker.check("positive", lambda change, content: [] if content is None or content["price"] > 0 else ["Price must be greater than 0"])
        worker.system("price/*", read=shop.read, write=shop.write, find=shop.find)
        return worker

    def later(self, worker):
        time.sleep(.15)
        worker.tick()


class Client(Case):
    def test_result_and_error(self):
        self.assertEqual(self.propose("note/1", {"a": "caf\u00e9\u2028na\u00efve"})["state"], "done")
        self.assertEqual(self.bot.call("state.read", entity="note/1")["content"], {"a": "caf\u00e9\u2028na\u00efve"})
        with self.assertRaises(EngineError) as caught:
            self.propose("note/1", {"a": 2}, key="other")
        self.assertEqual((caught.exception.code, caught.exception.retry, caught.exception.details["currentVersion"]), ("E_STALE", "refresh", "1"))

    def test_what_cannot_be_sent(self):
        with self.assertRaises(ValueError):
            self.propose("note/1", {"a": float("nan")})
        with self.assertRaises(EngineError) as caught:
            self.propose("note/1", {"a": "\ud800"})
        self.assertEqual(caught.exception.code, "E_INPUT")
        self.assertEqual(self.propose("note/1", {"a": 1})["state"], "done")

    def test_bad_config_says_why(self):
        with self.assertRaises(EngineError) as caught:
            self.start({"policies": [{"entity": "a/*", "execution": "engine", "nope": 1}]}, "bad.json").service("x", tenant="t").call("engine.describe")
        self.assertEqual(caught.exception.code, "E_ENGINE_GONE")
        self.assertIn("nope", caught.exception.message)

    def test_many_threads(self):
        wrong = []
        def work(n):
            for i in range(20):
                change = self.propose(f"note/{n}-{i}", {"n": n, "i": i})
                if change["entity"] != f"note/{n}-{i}" or change["after"] != {"inline": {"n": n, "i": i}}:
                    wrong.append(change)
        threads = [threading.Thread(target=work, args=(n,)) for n in range(8)]
        [t.start() for t in threads], [t.join() for t in threads]
        self.assertEqual(wrong, [])
        self.assertEqual(len(list(self.bot.list("change.list"))), 160)

    def test_engine_killed_while_busy(self):
        failed = []
        def work(n):
            for i in range(10):
                try:
                    self.propose(f"note/{n}-{i}", {"n": n})
                except EngineError as error:
                    failed.append(error)
        threads = [threading.Thread(target=work, args=(n,)) for n in range(6)]
        [t.start() for t in threads]
        while self.engine._process is None:
            time.sleep(.01)
        time.sleep(.1)
        self.engine._process.popen.kill()
        [t.join() for t in threads]
        self.assertEqual(failed, [])
        changes = list(self.bot.list("change.list"))
        self.assertEqual((len(changes), {c["state"] for c in changes}), (60, {"done"}))

    def broken(self):
        script = os.path.join(self.dir, "broken.py")
        with open(script, "w", encoding="utf-8") as file:
            file.write(BROKEN)
        engine = Engine("ledger.db", "config.json", engine=sys.executable, timeout=5)
        self.addCleanup(engine.close)
        engine._files = [script]
        return engine

    def test_half_a_reply_is_sent_again(self):
        bot = self.broken().agent("a", tenant="t")
        self.assertEqual([bot.call("x"), bot.call("x")], [{}, {}])
        with open(os.path.join(self.dir, "ids"), encoding="utf-8") as file:
            first, again, other = file.read().split()
        self.assertEqual(first, again)
        self.assertNotEqual(first, other)

    def test_half_a_notice_is_not_news(self):
        with Watch([sys.executable, *self.broken()._files, "watch"]) as news, self.assertRaises(EngineError) as caught:
            list(news)
        self.assertEqual(caught.exception.code, "E_ENGINE_GONE")

    def test_timeout_does_not_mix_up_replies(self):
        self.propose("note/1", {"a": 1})
        self.engine._timeout = 0
        with self.assertRaises(EngineError) as caught:
            self.propose("note/2", {"a": 2})
        self.assertEqual((caught.exception.code, caught.exception.retry), ("E_ENGINE_TIMEOUT", "wait"))
        self.engine._timeout = 30
        self.assertEqual(self.bot.call("state.read", entity="note/1")["content"], {"a": 1})
        self.assertEqual(self.propose("note/2", {"a": 2})["state"], "done")

    def test_closed(self):
        self.propose("note/1", {"a": 1})
        self.engine.close()
        with self.assertRaises(EngineError):
            self.propose("note/2", {"a": 1})

    def test_find_engine(self):
        with self.assertRaises(FileNotFoundError):
            find_engine(os.path.join(self.dir, "nothing"))
        old = {name: os.environ.pop(name, None) for name in ("STATE_LOOP_ENGINE", "PATH")}
        here = os.getcwd()
        try:
            os.environ["PATH"] = "."
            os.chdir(self.dir)
            open("state-loop-engine.exe" if os.name == "nt" else "state-loop-engine", "w").close()
            with self.assertRaises(FileNotFoundError):  # Must not pick up a binary from CWD
                find_engine()
        finally:
            os.chdir(here)
            os.environ.update({name: value for name, value in old.items() if value})

    def test_watch(self):
        with self.amy.watch() as news:
            self.propose("gate/1", {"a": 1})
            first = next(iter(news))
        self.assertEqual((first["change"]["entity"], first["waitingFor"][0]["kind"]), ("gate/1", "approval"))
        self.propose("gate/2", {"a": 1})
        with self.amy.watch(after=first["event"]["seq"]) as news:
            self.assertEqual(next(iter(news))["change"]["entity"], "gate/2")
            news._process.popen.kill()
            with self.assertRaises(EngineError):
                list(news)
        with self.engine.human("bob", tenant="t1").watch() as news:  # Not in finance role; receives nothing
            threading.Timer(1.2, news.close).start()
            self.assertEqual(list(news), [])

    @unittest.skipUnless(hasattr(os, "fork"), "fork is only available on macOS and Linux")
    def test_fork(self):
        self.propose("note/1", {"a": 1})
        children = []
        for n in range(3):
            pid = os.fork()
            if not pid:
                try:
                    os._exit(0 if all(self.propose(f"note/f{n}-{i}", {})["entity"] == f"note/f{n}-{i}" for i in range(20)) else 1)
                finally:
                    os._exit(2)
            children.append(pid)
        self.assertEqual(self.propose("note/p", {})["state"], "done")
        self.assertEqual([os.waitpid(pid, 0)[1] for pid in children], [0, 0, 0])


class WorkerCase(Case):
    def test_check_write_undo(self):
        shop = Shop()
        worker = self.bridge(shop)
        change = self.propose("price/7", {"price": -1}, "3")
        worker.tick()
        self.assertEqual([i["message"] for i in self.get(change)["issues"]], ["Price must be greater than 0"])
        self.assertEqual(self.get(change)["before"], {"version": "3", "content": {"price": 120}})
        self.bot.call("change.revise", change=change["change"], baseVersion="3", after={"inline": {"price": 130}})
        worker.tick()
        done = self.get(change)
        self.assertEqual((done["state"], done["receipt"], done["newVersion"], shop.read("price/7")), ("done", "S-4", "4", (4, {"price": 130})))
        self.bot.call("change.undo", change=change["change"], key="u1", reason="Mistake")
        worker.tick()
        self.assertEqual((self.get(change)["state"], shop.read("price/7")), ("undone", (5, {"price": 120})))

    def test_undo_of_a_new_one_deletes(self):
        shop = Shop()
        worker = self.bridge(shop)
        change = self.propose("price/8", {"price": 5})
        worker.tick()
        self.bot.call("change.undo", change=change["change"], key="u1", reason="Not needed")
        worker.tick()
        self.assertEqual((self.get(change)["state"], shop.read("price/8")), ("undone", (2, None)))

    def test_undo_without_the_old_content_is_refused(self):
        shop = Shop()
        worker = self.bridge(shop)
        change = self.propose("price/slow1", {"price": 5})  # Policy has no hostChecks, so before-state was not captured
        worker.tick()
        undo = self.bot.call("change.undo", change=change["change"], key="u1", reason="Not needed")["change"]
        worker.tick()
        self.assertEqual((self.get(undo)["state"], self.get(change)["state"], len(shop.writes)), ("voided", "done", 1))
        self.assertIn("cannot undo automatically", self.get(undo)["issues"][0]["message"])

    def test_refused_goes_back_with_the_reason(self):
        shop = Shop()
        shop.mood = [Refused("Accounting period is closed")]
        change = self.propose("price/7", {"price": 130}, "3")
        self.bridge(shop).tick()
        now = self.get(change)
        self.assertEqual((now["state"], now["issues"][0]["message"], shop.writes), ("draft", "Accounting period is closed", []))

    def test_long_reasons_and_receipts_are_cut(self):
        shop = Shop()
        worker = self.bridge(shop)
        for n, (reason, seen) in enumerate((("🧾" * 5000, "🧾" * 3997 + "..."), ("broken char \ud83e", "broken char ?"), (" \n ", "External system gave no reason"), ("\u0085", "External system gave no reason"))):
            shop.mood = [Refused(reason)]
            change = self.propose(f"price/r{n}", {"price": 130})
            worker.tick()
            now = self.get(change)
            self.assertEqual((now["state"], [i["message"] for i in now["issues"]]), ("draft", [seen]))
        worker.system("price/long", read=shop.read, write=lambda change, content: ("R" * 600, 1))
        change = self.propose("price/long", {"price": 130})
        worker.tick()
        self.assertEqual((self.get(change)["state"], self.get(change)["receipt"]), ("done", "R" * 509 + "..."))

    def test_too_many_or_long_issues_are_cut(self):
        worker, small, big = self.bridge(Shop()), {"severity": "warning", "message": "careful"}, {"severity": "error", "message": "é" * 5000, "path": "p" * 2000}
        for n, (issues, state, count, last) in enumerate((
            ([small] * 1000, "done", 1000, small),
            ([small] * 1200 + ["real error"], "draft", 1000, {"severity": "error", "message": "202 more issues omitted"}),
            ([small] * 2000, "done", 1000, {"severity": "warning", "message": "1001 more issues omitted"}),
            ([{**small, "path": None}], "done", 1, small),
            ([big], "draft", 1, {"severity": "error", "message": "é" * 3997 + "...", "path": "p" * 1021 + "..."}),
        )):
            worker.check("positive", lambda change, content: issues)
            change = self.propose(f"price/i{n}", {"price": 1})
            worker.tick()
            now = self.get(change)
            self.assertEqual((now["state"], len(now["issues"]), {k: v for k, v in now["issues"][-1].items() if k != "check" and v is not None}), (state, count, last))
        for n, letter in enumerate("é🧾\u0001"):
            worker.check("positive", lambda change, content: [{**big, "message": letter * 5000}] * 900)
            change = self.propose(f"price/j{n}", {"price": 1})
            worker.tick()
            now = self.get(change)
            self.assertEqual(now["state"], "draft")
            self.assertRegex(now["issues"][-1]["message"], r"^\d+ more issues omitted$")

    def test_not_done_is_tried_again(self):
        shop, worker = Shop(), None
        shop.mood = [NotDone("Unreachable")]
        worker = self.bridge(shop)
        change = self.propose("price/7", {"price": 130}, "3")
        worker.tick()
        self.assertEqual((self.get(change)["state"], shop.writes), ("approved", []))
        self.later(worker)
        self.assertEqual((self.get(change)["state"], len(shop.writes)), ("done", 1))

    def test_changed_while_writing_stops(self):
        shop = Shop()
        def write(change, content):
            shop.rows["price/7"] = (4, {"price": 99})  # Concurrent update right before write (e.g. HTTP 409)
            raise NotDone("Version changed")
        worker = self.bridge(shop)
        worker.system("price/7", read=shop.read, write=write)
        change = self.propose("price/7", {"price": 130}, "3")
        worker.tick()
        worker.tick()
        self.assertEqual(self.get(change)["state"], "approved")  # Backoff not elapsed yet
        self.later(worker)
        self.assertEqual(self.get(change)["state"], "stale")

    def test_unknown_is_looked_up_not_repeated(self):
        for mood in (TimeoutError, ConnectionError("Disconnected before send")):
            with self.subTest(mood=mood):
                shop = Shop()
                shop.mood = [mood]
                worker = self.bridge(shop)
                entity = f"price/{'a' if mood is TimeoutError else 'b'}"
                change = self.propose(entity, {"price": 130})
                worker.tick()
                self.assertEqual(self.get(change)["state"], "uncertain")
                self.later(worker)
                self.assertEqual((self.get(change)["state"], len(shop.writes), shop.read(entity)), ("done", 1, (1, {"price": 130})))

    def test_changed_by_someone_else_is_not_written(self):
        shop = Shop()
        change = self.propose("price/slow7", {"price": 1}, "3")
        shop.rows["price/slow7"] = (4, {"price": 99})
        self.bridge(shop).tick()
        self.assertEqual((self.get(change)["state"], shop.writes), ("stale", []))

    def test_slow_write_keeps_its_lease(self):
        shop = Shop()
        quick = shop.write
        shop.write = lambda change, content: (time.sleep(1.5), quick(change, content))[1]
        change = self.propose("price/slow1", {"price": 1})
        first = threading.Thread(target=self.bridge(shop, lease=.4).tick)
        first.start()
        time.sleep(.9)
        self.assertEqual(self.get(change)["state"], "executing")
        self.bridge(shop, "other").tick()
        first.join()
        self.assertEqual((self.get(change)["state"], len(shop.writes)), ("done", 1))

    def test_two_running_workers_write_once(self):
        shop, stop = Shop(), threading.Event()
        running = [threading.Thread(target=self.bridge(shop, id).run, args=(stop,)) for id in ("one", "two")]
        [t.start() for t in running]
        changes = [self.propose(f"price/n{n}", {"price": n + 1}) for n in range(20)]
        until = time.monotonic() + 20
        while time.monotonic() < until and any(self.get(c)["state"] != "done" for c in changes):
            time.sleep(.1)
        stop.set()
        [t.join(10) for t in running]
        self.assertEqual({self.get(c)["state"] for c in changes}, {"done"})
        self.assertEqual(sorted(shop.writes), sorted(c["change"] for c in changes))
        self.assertFalse(any(t.is_alive() for t in running))

    def test_run_goes_on_after_the_watch_dies(self):
        shop, stop, worker = Shop(), threading.Event(), None
        worker = self.bridge(shop)
        watches, watch = [], worker._me.watch
        worker._me.watch = lambda: watches.append(watch()) or watches[-1]
        running = threading.Thread(target=worker.run, args=(stop,))
        running.start()
        until = time.monotonic() + 10
        while time.monotonic() < until and not watches:
            time.sleep(.1)
        watches[0]._process.popen.kill()
        change = self.propose("price/7", {"price": 130}, "3")
        until = time.monotonic() + 10
        while time.monotonic() < until and (self.get(change)["state"] != "done" or len(watches) < 2):
            time.sleep(.1)
        stop.set()
        running.join(10)
        self.assertEqual((self.get(change)["state"], len(watches), running.is_alive()), ("done", 2, False))

    def test_check_sees_the_content_the_engine_keeps(self):
        seen = []
        worker = self.engine.worker("checker", tenant="t1")
        worker.check("seen", lambda change, content: seen.append((change["before"], content)))
        self.propose("doc/1", {"a": 1})
        worker.tick()
        self.propose("doc/1", {"a": 2}, "1")
        worker.tick()
        self.assertEqual(seen, [({"version": "0", "content": None}, {"a": 1}), ({"version": "1", "content": {"a": 1}}, {"a": 2})])
        self.assertEqual(self.bot.call("state.read", entity="doc/1")["version"], "2")

    def test_content_elsewhere_and_old_content_too_big(self):
        shop, seen = Shop(), []
        shop.rows["price/7"] = (3, {"text": "x" * 70000})
        worker = self.bridge(shop)
        worker.check("positive", lambda change, content: seen.append(content))
        ref = {"ref": "s3://b/k", "sha256": "0" * 64}
        change = self.bot.call("change.propose", entity="price/7", key="r", baseVersion="3", after=ref)["change"]
        worker.tick()
        self.assertEqual((seen, self.get(change)["state"]), ([ref], "done"))
        change = self.propose("price/7", {"price": 1}, "4")
        shop.rows["price/7"] = (4, {"text": "x" * 70000})
        worker.tick()
        self.assertEqual((self.get(change)["state"], self.get(change)["before"]), ("done", None))

    def test_wrong_config_ends_run(self):
        with self.assertRaises(EngineError):
            self.start({"policies": []}, "bad.json").worker("w", tenant="t1").run()


if __name__ == "__main__":
    unittest.main()
