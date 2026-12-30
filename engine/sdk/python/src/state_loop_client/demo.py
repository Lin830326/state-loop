"""End-to-end demo: agent proposes a price change, check blocks it, agent revises, human approves, worker writes, then rolls back.

Also serves as an external-system integration template: replace `Shop` with your own system.
"""
import json, os, shutil, tempfile

from .client import Engine, EngineError

CONFIG = {"policies": [{
    "entity": "price/*",
    "execution": "worker",               # External system; updated by the worker below
    "hostChecks": ["jump"],              # Must pass the worker-registered check
    "approval": {"count": 1},            # Requires one human approval (cannot be the proposer)
    "undo": {"mode": "compensate"},
}]}


class Shop:
    """In-memory mock store; in production this would be a database or API."""

    def __init__(self):
        self.prices = {"price/7": (3, {"price": 120})}
        self.done = {}

    def read(self, entity):
        version, content = self.prices.get(entity, (0, None))
        return str(version), content

    def write(self, change, content):
        version = int(self.read(change["entity"])[0]) + 1
        self.prices[change["entity"]] = (version, content)
        self.done[change["change"]] = (f"SHOP-{version}", str(version))  # Persist change ID so find() can reconcile
        return self.done[change["change"]]

    def find(self, change, content):
        return self.done.get(change["change"])


def jump(change, content):
    old = change["before"]["content"]["price"]
    if not change.get("undoOf") and abs(content["price"] - old) > old * 0.1:
        return [f"max 10% change per step, currently {old}"]


def main():
    folder = tempfile.mkdtemp(prefix="state-loop-demo-")
    config = os.path.join(folder, "config.json")
    with open(config, "w", encoding="utf-8") as file:
        json.dump(CONFIG, file)
    try:
        with Engine(os.path.join(folder, "ledger.db"), config) as engine:
            run(engine, Shop())
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def run(engine, shop):
    bot, amy = engine.agent("price-bot", tenant="t1"), engine.human("amy", tenant="t1")
    worker = engine.worker("shop-bridge", tenant="t1")
    worker.check("jump", jump)
    worker.system("price/*", read=shop.read, write=shop.write, find=shop.find)
    # In production, run worker.run() in its own process instead of stepping with tick().

    change = bot.call("change.propose", entity="price/7", key="raise-1", baseVersion="3", after={"inline": {"price": 500}}, summary="Raise price")["change"]
    worker.tick()
    change = bot.call("change.get", change=change["change"])["change"]
    print(f"1. Agent changes price/7 from 120 to 500. Blocked: {change['issues'][0]['message']}")

    bot.call("change.revise", change=change["change"], baseVersion="3", after={"inline": {"price": 130}})
    worker.tick()
    change = bot.call("change.get", change=change["change"])["change"]
    print(f"2. Agent retries with 130 based on the reason. Check passed, {change['approvalsRequired']} more approval needed")

    try:
        bot.call("change.decide", change=change["change"], decision="approve", digest=change["digest"])
    except EngineError as error:
        print(f"3. Agent tries to approve its own change. Rejected: {error.code}")

    amy.call("change.decide", change=change["change"], decision="approve", digest=change["digest"])
    worker.tick()
    done = bot.call("change.get", change=change["change"])["change"]
    print(f"4. amy approves. Shop is now {shop.read('price/7')[1]['price']}, receipt {done['receipt']}")

    undo = bot.call("change.undo", change=done["change"], key="undo-1", reason="Wrong price")["change"]
    worker.tick()
    amy.call("change.decide", change=undo["change"], decision="approve", digest=undo["digest"])
    worker.tick()
    print(f"5. Agent requests rollback, amy approves. Shop is back to {shop.read('price/7')[1]['price']}")
