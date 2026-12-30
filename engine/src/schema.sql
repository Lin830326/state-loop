CREATE TABLE meta (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL
) STRICT, WITHOUT ROWID;

-- Engine-managed state data
CREATE TABLE states (
  tenant  TEXT NOT NULL,
  entity  TEXT NOT NULL,
  version INTEGER NOT NULL CHECK (version > 0),
  content TEXT NOT NULL,
  PRIMARY KEY (tenant, entity)
) STRICT;

-- policy is the verbatim policy entity pattern from config (e.g. order/*)
-- terms is the fingerprint of the policy terms used for checking and approval
CREATE TABLE changes (
  n                    INTEGER PRIMARY KEY AUTOINCREMENT,
  id                   TEXT NOT NULL UNIQUE,
  tenant               TEXT NOT NULL,
  policy               TEXT NOT NULL,
  entity               TEXT NOT NULL,
  key                  TEXT NOT NULL,
  state                TEXT NOT NULL,
  digest               TEXT NOT NULL,
  base_version         TEXT NOT NULL,
  after                TEXT NOT NULL,
  summary              TEXT NOT NULL,
  summary_by           TEXT,
  requester            TEXT NOT NULL,
  editor               TEXT,
  revisions            INTEGER NOT NULL,
  checks               TEXT NOT NULL,
  returned             INTEGER NOT NULL,
  failure              TEXT,
  approvals            TEXT NOT NULL,
  approvals_required   INTEGER NOT NULL,
  needs_other_approver INTEGER NOT NULL,
  expires_at           INTEGER,
  fence                INTEGER,
  lease_until          INTEGER,
  receipt              TEXT,
  before               TEXT,
  new_version          TEXT,
  undo_of              TEXT REFERENCES changes (id),
  imported             INTEGER NOT NULL,
  superseded_by        TEXT REFERENCES changes (id),
  cancel_requested     INTEGER NOT NULL,
  run                  TEXT,
  created_at           INTEGER NOT NULL,
  first_submission     TEXT,
  last_submission      TEXT,
  code                 TEXT,
  param_keys           TEXT,
  recipe               TEXT,
  params               TEXT,
  reuse                TEXT,
  repairs              TEXT,
  formed_reuse         TEXT,
  terms                TEXT NOT NULL,
  UNIQUE (tenant, policy, key)
) STRICT;

CREATE INDEX changes_in_order ON changes (tenant, n);
CREATE INDEX changes_of_key ON changes (tenant, key);
CREATE INDEX changes_of_entity ON changes (tenant, entity, n);
CREATE INDEX changes_of_run ON changes (tenant, run) WHERE run IS NOT NULL;
CREATE INDEX changes_of_recipe ON changes (tenant, policy, recipe, state) WHERE recipe IS NOT NULL;
CREATE INDEX changes_of_reuse ON changes (reuse, state) WHERE reuse IS NOT NULL;
-- History grows over time; only a few changes remain open per entity.
CREATE INDEX open_changes ON changes (tenant, entity, n)
  WHERE state NOT IN ('done', 'undone', 'rejected', 'failed', 'voided');
-- Completed changes pending evaluation to supersede an older reuse; normally empty.
CREATE INDEX changes_to_try ON changes (n) WHERE repairs IS NOT NULL AND state = 'done';
-- Enforced in code as well; these unique indexes backstop the same invariants in SQLite.
CREATE UNIQUE INDEX one_execution_per_entity ON changes (tenant, entity) WHERE state IN ('executing', 'uncertain');
CREATE UNIQUE INDEX one_open_undo ON changes (undo_of)
  WHERE undo_of IS NOT NULL AND state NOT IN ('done', 'undone', 'rejected', 'failed', 'voided');

-- Issued execution fences and the content digest authorized for each fence
CREATE TABLE fences (
  tenant TEXT NOT NULL,
  entity TEXT NOT NULL,
  fence  INTEGER NOT NULL,
  change TEXT NOT NULL REFERENCES changes (id),
  digest TEXT NOT NULL,
  PRIMARY KEY (tenant, entity, fence)
) STRICT, WITHOUT ROWID;

CREATE TABLE events (
  seq    INTEGER PRIMARY KEY AUTOINCREMENT,
  change TEXT NOT NULL REFERENCES changes (id),
  at     INTEGER NOT NULL,
  type   TEXT NOT NULL,
  actor  TEXT NOT NULL,
  data   TEXT NOT NULL
) STRICT;

CREATE INDEX events_of_change ON events (change, seq);
CREATE TRIGGER events_no_update BEFORE UPDATE ON events BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
CREATE TRIGGER events_no_delete BEFORE DELETE ON events BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;
-- INSERT OR REPLACE bypasses DELETE triggers, so block duplicate seq inserts explicitly.
CREATE TRIGGER events_no_replace BEFORE INSERT ON events WHEN EXISTS (SELECT 1 FROM events WHERE seq = NEW.seq)
  BEGIN SELECT RAISE(ABORT, 'events are append-only'); END;

-- Idempotency log for successful write requests
CREATE TABLE requests (
  tenant TEXT NOT NULL,
  actor  TEXT NOT NULL,
  id     TEXT NOT NULL,
  op     TEXT NOT NULL,
  input  TEXT NOT NULL,
  result TEXT NOT NULL,
  PRIMARY KEY (tenant, actor, id)
) STRICT;

-- References to untrusted text; path is the configured pattern, not a concrete index
CREATE TABLE refs (
  tenant TEXT NOT NULL,
  ref    TEXT NOT NULL,
  entity TEXT NOT NULL,
  path   TEXT NOT NULL,
  value  TEXT NOT NULL,
  PRIMARY KEY (tenant, ref)
) STRICT;

CREATE INDEX refs_of_entity ON refs (tenant, entity);

CREATE TABLE runs (
  tenant    TEXT NOT NULL,
  id        TEXT NOT NULL,
  state     TEXT NOT NULL,
  owner     TEXT NOT NULL,
  budget    INTEGER,
  spent     INTEGER NOT NULL,
  questions TEXT NOT NULL,
  PRIMARY KEY (tenant, id)
) STRICT;

-- Reusable transforms crystallized from repeated changes. rules is the rule fingerprint at
-- creation/confirmation; quotes are untrusted literals masked from agents.
CREATE TABLE reuses (
  n             INTEGER PRIMARY KEY AUTOINCREMENT,
  id            TEXT NOT NULL UNIQUE,
  tenant        TEXT NOT NULL,
  policy        TEXT NOT NULL,
  recipe        TEXT NOT NULL,
  code          TEXT NOT NULL,
  param_keys    TEXT NOT NULL,
  quotes        TEXT NOT NULL,
  active        INTEGER NOT NULL,
  rules         TEXT NOT NULL,
  superseded_by TEXT REFERENCES reuses (id),
  UNIQUE (tenant, policy, recipe)
) STRICT;

CREATE INDEX reuses_superseded ON reuses (superseded_by) WHERE superseded_by IS NOT NULL;

CREATE TABLE lessons (
  n      INTEGER PRIMARY KEY AUTOINCREMENT,
  id     TEXT NOT NULL UNIQUE,
  tenant TEXT NOT NULL,
  policy TEXT NOT NULL,
  entity TEXT NOT NULL,
  kind   TEXT NOT NULL,
  checks TEXT NOT NULL,
  paths  TEXT NOT NULL,
  text   TEXT NOT NULL,
  hits   INTEGER NOT NULL,
  status TEXT NOT NULL,
  author TEXT NOT NULL,
  quotes TEXT NOT NULL
) STRICT;

CREATE INDEX lessons_of_policy ON lessons (tenant, policy, n);
-- Keep only one active auto-generated lesson per failure signature.
CREATE UNIQUE INDEX one_lesson_per_failure ON lessons (tenant, policy, checks)
  WHERE kind = 'self_heal' AND status <> 'archived';
