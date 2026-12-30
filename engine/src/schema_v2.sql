-- Ledger schema v2: speeds up cross-entity queries for open changes (e.g. change.list waitingForMe and non-terminal filters).
CREATE INDEX IF NOT EXISTS open_changes_in_order ON changes (tenant, n)
  WHERE state NOT IN ('done', 'undone', 'rejected', 'failed', 'voided');
