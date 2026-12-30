# state-loop-client (Node)

Node client for the State-Loop engine, with TypeScript definitions. Requires Node 22+, with zero third-party dependencies. For installation instructions, see the [Client SDKs](https://github.com/Lin830326/state-loop/tree/main/engine/sdk).

## Proposing and Approving Changes

```js
import { Engine, EngineError } from 'state-loop-client';

const engine = new Engine({ db: 'ledger.db', config: 'config.json' });
const bot = engine.agent('ap-bot', { tenant: 't1' });
const amy = engine.human('amy', { tenant: 't1', roles: ['finance'] });

const now = await bot.call('state.context', { entity: 'order/7' }); // Read current content, version, and rules
const { change } = await bot.call('change.propose', {
  entity: 'order/7', key: 'PO-1001', baseVersion: now.version,
  after: { inline: { total: 5000 } }, summary: 'Restock',
});

if (change.state === 'draft') console.log(change.issues); // Failed rules; empty means waiting for host checks
if (change.state === 'pending') await amy.call('change.decide', { change: change.change, decision: 'approve', digest: change.digest });
```

- **`forward(reqJson)`** forwards a raw JSON request verbatim and returns the engine's raw reply, intended for gateways like the [HTTP gateway](https://github.com/Lin830326/state-loop/blob/main/engine/http/README.md). Does not throw on engine rejections.
- **`call(op, fields)`** uses the exact operation and field names from [SPEC section 6](https://github.com/Lin830326/state-loop/blob/main/engine/SPEC.md) and returns `result`.
- **Your application controls identity.** Derive `human` IDs and `roles` from the authenticated user; never let agents or frontends supply them. Agent tools should only use `engine.agent(...)`.
- **`key` is your business idempotency key.** Resending the same content with the same `key` will not apply twice, so retrying after a timeout is safe.
- **No error thrown only means the engine accepted the request.** Check `state` to see whether it completed.
- **`list(op, fields)`** paginates automatically, e.g. `for await (const change of amy.list('change.list', { state: 'pending' }))`.

Rejected requests throw `EngineError` with `code`, `reason`, `details`, and `retry`:

| `retry` | What to do |
|---|---|
| `no` | Retrying unchanged will fail again |
| `refresh` | Data changed; re-read and revise |
| `wait` | Try again later |
| `human` | Human intervention required |

Concurrent calls are supported. If the engine process crashes mid-flight, it restarts automatically and retries without duplicating work. Call `await engine.close()` before exiting.

## Data in External Systems

Set `"execution": "worker"` in the policy. The engine handles proposals, checks, approvals, and audit records while your worker updates the external system:

```js
import { Engine, NotDone, Refused } from 'state-loop-client';

const engine = new Engine({ db: 'ledger.db', config: 'config.json' });
const worker = engine.worker('erp-bridge', { tenant: 't1' });

// Matches "hostChecks": ["reasonable"] in policy; return an array of issues, or [] if valid
worker.check('reasonable', (change, content) => (content.price > 0 ? [] : ['Price must be greater than 0']));

worker.system('price/*', {
  async read(entity) {
    return (await erp.get(entity)) ?? { version: '0', content: null };
  },
  async write(change, content) {
    try {
      return await erp.save(change.entity, content, { expectedVersion: change.baseVersion, note: change.change });
    } catch (error) {
      if (error.code === 'CLOSED_MONTH') throw new Refused('Accounting period is closed'); // Permanent refusal; returned for revision
      if (error.code === 'ECONNREFUSED') throw new NotDone('Cannot connect to ERP');       // Definitely not applied; retry later
      throw error; // Any other error (e.g. timeout) is treated as unknown outcome
    }
  },
  find: (change) => erp.findByNote(change.change), // Return null if not applied
});

await worker.run(); // Long-running loop; run in its own process
```

The SDK handles watching for notifications, reading before-state for approvers, checking for concurrent version changes, renewing execution leases during slow writes, reconciling unknown outcomes via `find`, and writing back the previous content on undo.

Requirements for your implementation:
- **Persist `change.change` during `write`** so `find` can locate it. Without `find`, uncertain writes stay in `uncertain` for human resolution.
- **Guard `write` with `expectedVersion` or deduplicate by change ID.** Reconciliation runs after `retry` ms (default 10000); if the external system commits later than that, only the external system can prevent a duplicate write.
- **`write` and `find` return `{ receipt, version }`** (external receipt ID and post-write version). After deletion, return the same version as `read` (typically `'0'`).
- **`content` in `write` and checks may be `null`** to represent deletion (when proposing `after: { inline: null }` or undoing a creation).
- **Throw `NotDone` on version conflicts (e.g. HTTP 409).** The worker re-reads the version before retrying and transitions to `stale` without writing if it changed.
- **`change.undoOf` is set on rollbacks.** Some checks (like "max 10% price jump") should not block rollbacks. An undone change cannot be undone again; submit a new proposal instead.
- **Set `"undo": {"mode": "compensate"}` in policy** (`restore` only works for engine-managed state), **and configure at least one `hostChecks` entry.** Before-state is recorded alongside check results; without it, approvers cannot see the previous value and automatic undo is unavailable.

Checks may return strings or `{ severity: 'warning', message, path }` objects; `warning` informs approvers without blocking. `change.before` holds `{ version, content }` or `null` if unknown. Reasons and check messages are capped at 4000 characters, receipts at 512 characters, and 1000 issues per report; excess items are truncated with `...` or a summary count.

- **For slow writes**, split checking and writing into separate processes (with distinct worker IDs) so agents receive check feedback immediately.
- **For scheduled jobs**, call `worker.tick()` to process all ready work and return.
- **Stopping:** `worker.run({ signal })`. If a worker crashes mid-write, recovery waits for its lease to expire (up to ~2 minutes).
- **Logging:** `engine.worker(id, { tenant, log: (level, ...what) => ... })`. By default only errors/warnings go to stderr.
- One worker handles one tenant.

## Notifications

```js
for await (const news of amy.watch({ after: lastProcessedSeq })) {
  await sendToChat(news.text); // Ready-to-forward summary message
  await save(news.event.seq);  // Resume from here next time
}
```

Streams continuously, yielding items that require amy's approval or report outcomes of her proposals. Throws `EngineError` if the engine stops rather than ending silently. See [SPEC section 13](https://github.com/Lin830326/state-loop/blob/main/engine/SPEC.md) for delivery rules.

## Approval Web UI and HTTP Gateway

Both are bundled in this package and must run on the same host as the ledger (do not store the ledger on a network drive).

**[Approval Web UI](https://github.com/Lin830326/state-loop/blob/main/engine/web/README.md)** lets humans inspect diffs in a browser and approve, send back, or reject changes. Try it with dev auth:

```sh
npx state-loop-client web --db ledger.db --config config.json --dev-auth
```

Open the printed URL and pick a test account. Dev accounts require no password, so they only work on localhost and are scoped to tenant `t1`. For production, replace `--dev-auth` with `--auth` and integrate your [corporate identity provider](https://github.com/Lin830326/state-loop/blob/main/engine/auth/README.md).

**[HTTP Gateway](https://github.com/Lin830326/state-loop/blob/main/engine/http/README.md)** lets systems and AI agents on other machines connect. Issue one API key per agent, then start the gateway:

```sh
npx state-loop-client keys new --keys keys.json --name ap-bot-2026 --kind agent --id ap-bot --tenant t1
npx state-loop-client http --db ledger.db --config config.json --keys keys.json
```

By default it only listens on localhost and serves plain HTTP. Place it behind an HTTPS reverse proxy before exposing it to other hosts.

**Do not use `npx` for long-running services.** Run `node node_modules/state-loop-client/cli.mjs web ...` (same for `http` and `alang` below); stopping `npx` can leave child processes running.

## Checking with A-Lang Rules

If your business rules are already written in [A-Lang](https://github.com/Lin830326/alang), you do not need to rewrite them into engine JSON rules. Keep this checker running and every proposed change will be validated against your A-Lang rules, returning failure reasons directly to the agent.

Requires `alang` >= 2.5.0 and [Z3](https://github.com/Z3Prover/z3) for rule verification. [Storing rules in the ledger](#storing-rules-in-the-ledger-for-governed-changes) requires `alang` >= 2.6.0.

1. Declare the host checks in `config.json`:

   ```json
   {"policies": [{"entity": "order/*", "execution": "engine", "hostChecks": ["discount", "lines"]}]}
   ```

2. Map each check to an A-Lang rule and input paths in `alang.json`:

   ```json
   {
     "checks": {
       "discount": {
         "file": "order.alang",
         "rule": "discount_limit",
         "input": { "discount_pct": "discount", "vip": "customer.vip" },
         "default": { "vip": false }
       },
       "lines": {
         "file": "order.alang",
         "rule": "line_price",
         "input": { "qty": "lines.*.qty", "price": "lines.*.price" }
       }
     }
   }
   ```

3. Run the checker continuously:

   ```sh
   npx state-loop-client alang --db ledger.db --config config.json --tenant t1 --rules alang.json
   ```

Agents receive each rule's `note`, e.g. `Standard customer discount cannot exceed 25% (E_NON_VIP_CAP)`. See [`examples/alang`](https://github.com/Lin830326/state-loop/tree/main/engine/sdk/examples/alang) for a complete example.

| Field | Meaning |
|---|---|
| `file`, `rule` | Rule file path (relative to `alang.json`) and `rule` or `memory` name inside it |
| `input` | Rule input -> JSON path (`.` separates fields, `*` iterates array elements, `$` is the root value). If omitted, uses the field with the same name as the input |
| `before` | Same as `input`, but read from the **previous** content to compare deltas. Every entry must have a `default` because creations have no previous content |
| `default` | Fallback value when a field is missing; if absent, a missing field fails the check |

- With `*`, each array element is checked individually; an empty array passes. For long arrays, use A-Lang `vec` to check the whole list in one call.
- Use `decimal` for currency; JSON numbers or strings like `"12.50"` are both accepted. Dates use `"YYYY-MM-DD"` strings.
- `decimal` literals must include a decimal point (`0.00`); use `scale_mul` for percentages. Example limiting price changes to +/-20% (`old` from `before`, `default` 0):

  ```lisp
  (rule price_step
    (inputs
      (price (decimal 0 1000000 2))
      (old (decimal 0 1000000 2)))
    (require (implies (> old 0.00) (<= price (scale_mul old 120 100 round_half_even))) "E_TOO_HIGH"
      (note "Cannot increase by more than 20% at once"))
    (require (>= price (scale_mul old 80 100 round_half_even)) "E_TOO_LOW"
      (note "Cannot decrease by more than 20% at once")))
  ```

  Run `alang guide rule` for more syntax details.
- On startup, rules are verified for consistency and input bindings; startup aborts on error. **Restart after editing rule files.** Pass `--no-proof` to skip Z3 proof checks when Z3 is unavailable.
- Engine rule-change governance does not cover local `.alang` files — editing and restarting can loosen rules. To enforce approval on rule changes, [store rules in the ledger](#storing-rules-in-the-ledger-for-governed-changes).
- If the checker is offline or `alang` fails, changes remain in `draft` (fail-closed).
- Rollbacks are never blocked by rules (matching engine-native rules); violations are attached as warnings for approvers.
- External `ref` payloads cannot be read and fail validation.
- **Deletions** (`content` is `null`) treat every field as missing (ignoring `default`) and fail by default. Set `"allowDelete": true` on checks that should allow deletion; checks that only inspect `before` still run.
- **For external systems using `before`:** the A-Lang checker cannot read the external system directly, so your worker must report `before` or changes stay in `draft`. Register a no-op check on your worker and list it in `hostChecks`, e.g. `"hostChecks": ["price_step", "erp"]`:

  ```js
  worker.check('erp', () => []); // No extra validation; reports before-state alongside check result
  ```

You can also embed checks in your own worker:

```js
import { loadAlang } from 'state-loop-client/alang';

const { checks, close } = await loadAlang('alang.json');
for (const [name, check] of Object.entries(checks)) worker.check(name, check);
```

### Storing Rules in the Ledger for Governed Changes

Submit rules into the ledger so the checker only evaluates the approved version. Editing local files has no effect; relaxations require human approval, tightenings take effect immediately, and no restart is needed.

1. Add this policy to `config.json` with your approvers in `people`. If the ledger already exists, run `state-loop-engine rules apply` and wait for it to take effect first:

   ```json
   {
     "entity": "alang/rules",
     "execution": "engine",
     "hostChecks": ["alang-diff"],
     "approval": { "people": ["amy"], "unless": { "path": "needsApproval", "op": "eq", "value": false } }
   }
   ```

2. Submit the rules (re-run whenever `.alang` or `alang.json` changes):

   ```sh
   npx state-loop-client alang apply --db ledger.db --config config.json --tenant t1 --rules alang.json --as human:dev
   ```

   When rules are loosened, the counterexample is printed (and shown to approvers):

   ```text
   Pending approval (chg-...); currently using version 1.
     Loosened: discount_limit, "Standard customer discount cannot exceed 25%", now accepts {"discount_pct":26,"vip":false}
   ```

3. Start the checker without `--rules`:

   ```sh
   npx state-loop-client alang --db ledger.db --config config.json --tenant t1
   ```

- **Counts as loosening:** accepting previously rejected inputs, removing a check, changing `input`/`before`/`default`/`allowDelete` mappings, or unprovable diffs. Adding a new check or editing notes only does not loosen. The first version in an empty ledger has nothing to compare against and applies immediately.
- **Submissions from AI agents always require approval**, even for tightenings or the first version. Agents may read rules from the ledger.
- Omit `unless` to require approval on every change. Add `"excludeRequester": false` under `approval` to let approvers approve their own submissions.
- CI/CD pipelines can use `--as service:ci`. Resubmitting identical content is idempotent; after a rejection, pass `--note` to resubmit. Services cannot cancel pending changes; an approver must reject them.
- Each tenant has its own independent rule set. Total size of rule files and imports is capped at 64 KB.
- Once approved rules exist in the ledger, starting with `--rules` is refused. Stop any old `--rules` checker process manually.
- Updating rules does not re-check changes that already passed checks and are waiting for approval.
- To roll back to an older rule set, resubmit the old files.
- If an AI agent shares the same OS user and can run arbitrary commands, local governance cannot stop it.

Embed governed A-Lang checks in your own worker:

```js
import { approvedAlang } from 'state-loop-client/alang-ledger';

const approved = await approvedAlang(engine.service('alang', { tenant: 't1' }));
worker.checks(approved.find); // Other checks can still be registered via worker.check
worker.check('alang-diff', approved.diff);
```
