-- Database written by state-loop 0.9.1 (schema and rows). Loaded by upgrade regression tests.
CREATE TABLE kernel_actions (
        action_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        name TEXT NOT NULL,
        status TEXT NOT NULL,
        code_digest TEXT NOT NULL,
        promoted_at TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        UNIQUE (domain, tenant_id, name)
      );
CREATE TABLE kernel_candidates (
        candidate_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        status TEXT NOT NULL,
        detected_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
CREATE TABLE kernel_effect_handlers (
        domain TEXT NOT NULL,
        effect_name TEXT NOT NULL,
        handler_id TEXT NOT NULL,
        version TEXT NOT NULL,
        lifecycle_state TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        PRIMARY KEY (domain, effect_name, handler_id)
      );
CREATE TABLE kernel_execution_traces (
        trace_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        session_id TEXT NOT NULL,
        success INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
CREATE TABLE kernel_fencing_watermarks (
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        current_version INTEGER NOT NULL,
        last_fencing_token INTEGER NOT NULL,
        active_spec_hash TEXT NOT NULL,
        cas_merkle_root TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (domain, tenant_id)
      );
CREATE TABLE kernel_holdout_epochs (
        epoch_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        status TEXT NOT NULL,
        rho_remaining REAL NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
CREATE TABLE kernel_lessons (
        lesson_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        fingerprint TEXT NOT NULL,
        kind TEXT NOT NULL,
        status TEXT NOT NULL,
        hits INTEGER NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        UNIQUE (domain, tenant_id, fingerprint)
      );
CREATE TABLE kernel_observations (
        observation_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        diff_signature TEXT NOT NULL,
        committed_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
CREATE TABLE kernel_outbox (
        effect_id TEXT PRIMARY KEY,
        idempotency_key TEXT NOT NULL UNIQUE,
        tx_id TEXT NOT NULL,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        version INTEGER NOT NULL,
        effect_name TEXT NOT NULL,
        is_compensation INTEGER NOT NULL,
        status TEXT NOT NULL,
        attempts INTEGER NOT NULL,
        max_attempts INTEGER NOT NULL,
        last_error TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
CREATE TABLE kernel_revocations (
        domain TEXT NOT NULL,
        kind TEXT NOT NULL,
        value TEXT NOT NULL,
        revoked_at TEXT NOT NULL,
        reason TEXT NOT NULL,
        PRIMARY KEY (domain, kind, value)
      );
CREATE TABLE kernel_skills (
        skill_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        name TEXT NOT NULL,
        state TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
CREATE TABLE kernel_tools (
        tool_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        name TEXT NOT NULL,
        state TEXT NOT NULL,
        code_digest TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
CREATE TABLE kernel_transactions (
        tx_id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        tenant_id TEXT NOT NULL,
        status TEXT NOT NULL,
        mode TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        payload_json TEXT NOT NULL
      );
CREATE TABLE kernel_versions (
        domain TEXT NOT NULL,
        version INTEGER NOT NULL,
        state_json TEXT NOT NULL,
        saved_at TEXT NOT NULL,
        PRIMARY KEY (domain, version)
      );
CREATE INDEX idx_kernel_lessons_domain_status
        ON kernel_lessons (domain, tenant_id, status);
CREATE INDEX idx_kernel_outbox_domain_status
        ON kernel_outbox (domain, tenant_id, status);
CREATE INDEX idx_kernel_tx_domain_created
        ON kernel_transactions (domain, tenant_id, created_at DESC);
CREATE INDEX idx_kernel_versions_domain_ver
        ON kernel_versions (domain, version DESC);
INSERT INTO kernel_execution_traces (trace_id, domain, tenant_id, session_id, success, created_at, payload_json) VALUES ('trace-1-2a26be549c', 'shop', 'local', 'fulfill-1-31b52d1c', 1, '2026-12-24T20:09:36.437Z', '{"traceId":"trace-1-2a26be549c","domain":"shop","tenantId":"local","sessionId":"fulfill-1-31b52d1c","goalDigest":"0678c7aca5d14345","intentKeywords":["set","price","150"],"paramKeys":["price"],"success":true,"usedActionIds":[],"usedToolIds":[],"usedLessonFingerprints":[],"stepsUsed":1,"latencyMs":39,"rulePackDigest":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","recordedAt":"2026-12-24T20:09:36.437Z","modelEpoch":"epoch-default"}');
INSERT INTO kernel_execution_traces (trace_id, domain, tenant_id, session_id, success, created_at, payload_json) VALUES ('trace-2-a996ee3f37', 'shop', 'local', 'fulfill-2-3767342e', 1, '2026-12-24T20:09:36.443Z', '{"traceId":"trace-2-a996ee3f37","domain":"shop","tenantId":"local","sessionId":"fulfill-2-3767342e","goalDigest":"c55e07dbc034928b","intentKeywords":["set","price","175"],"paramKeys":["price"],"success":true,"usedActionIds":[],"usedToolIds":[],"usedLessonFingerprints":[],"stepsUsed":1,"latencyMs":4,"rulePackDigest":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","recordedAt":"2026-12-24T20:09:36.443Z","modelEpoch":"epoch-default"}');
INSERT INTO kernel_execution_traces (trace_id, domain, tenant_id, session_id, success, created_at, payload_json) VALUES ('trace-3-ed79f61aaa', 'shop', 'local', 'fulfill-3-c0be3017', 1, '2026-12-24T20:09:36.448Z', '{"traceId":"trace-3-ed79f61aaa","domain":"shop","tenantId":"local","sessionId":"fulfill-3-c0be3017","goalDigest":"d38d73059cec2741","intentKeywords":["set","price","200"],"paramKeys":["price"],"success":true,"usedActionIds":[],"usedToolIds":[],"usedLessonFingerprints":[],"stepsUsed":1,"latencyMs":4,"rulePackDigest":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","recordedAt":"2026-12-24T20:09:36.448Z","modelEpoch":"epoch-default"}');
INSERT INTO kernel_fencing_watermarks (domain, tenant_id, current_version, last_fencing_token, active_spec_hash, cas_merkle_root, updated_at) VALUES ('shop', 'local', 1, 3, 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', '', '2026-12-24T20:09:36.449Z');
INSERT INTO kernel_lessons (lesson_id, domain, tenant_id, fingerprint, kind, status, hits, created_at, updated_at, payload_json) VALUES ('lesson-fc370b5ef918', 'app-state', 'default-tenant', 'fc370b5ef9189d85d9c4ec73', 'manual_note', 'active', 1, '2026-12-24T20:09:36.458Z', '2026-12-24T20:09:36.458Z', '{"domain":"app-state","tenantId":"default-tenant","fingerprint":"fc370b5ef9189d85d9c4ec73","kind":"manual_note","triggerCodes":["MANUAL_NOTE"],"goalPattern":"add item","paramKeys":[],"guidance":"Always check the unit before adding an item","resolvedDiffPaths":[],"status":"active","rulePackDigest":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","lessonId":"lesson-fc370b5ef918","hits":1,"createdAt":"2026-12-24T20:09:36.458Z","updatedAt":"2026-12-24T20:09:36.458Z"}');
INSERT INTO kernel_observations (observation_id, domain, tenant_id, diff_signature, committed_at, payload_json) VALUES ('obs-1798142976439-1', 'shop', 'local', 'price', '2026-12-24T20:09:36.439Z', '{"observationId":"obs-1798142976439-1","domain":"shop","tenantId":"local","actorUserId":"u1","goal":"set price 150","sourceCode":"(s,p)=>({ ...s, price: p.price })","normalizedHash":"97967bd4da4e72b61d07f6c9df30025e4e364b4a1f2e0236190e1dedc67ad57a","diffSignature":"price","paramKeys":["price"],"beforeState":{"price":100},"params":{"price":150},"afterState":{"price":150},"committedAt":"2026-12-24T20:09:36.439Z"}');
INSERT INTO kernel_observations (observation_id, domain, tenant_id, diff_signature, committed_at, payload_json) VALUES ('obs-1798142976449-2', 'shop', 'local', 'price', '2026-12-24T20:09:36.449Z', '{"observationId":"obs-1798142976449-2","domain":"shop","tenantId":"local","actorUserId":"u1","goal":"set price 200","sourceCode":"(s,p)=>({ ...s, price: p.price })","normalizedHash":"97967bd4da4e72b61d07f6c9df30025e4e364b4a1f2e0236190e1dedc67ad57a","diffSignature":"price","paramKeys":["price"],"beforeState":{"price":100},"params":{"price":200},"afterState":{"price":200},"committedAt":"2026-12-24T20:09:36.449Z"}');
INSERT INTO kernel_transactions (tx_id, domain, tenant_id, status, mode, created_at, updated_at, payload_json) VALUES ('tx-1798142976400-1', 'shop', 'local', 'rolled_back', 'agent_code', '2026-12-24T20:09:36.400Z', '2026-12-24T20:09:36.444Z', '{"txId":"tx-1798142976400-1","domain":"shop","tenantId":"local","actorUserId":"u1","mode":"agent_code","goal":"set price 150","sourceCode":"(s,p)=>({ ...s, price: p.price })","params":{"price":150},"baseVersion":0,"baseRevisionTag":"sqlite-v0","nextVersion":1,"status":"rolled_back","requiresApproval":true,"epistemicLevel":"verified","validation":{"ok":true,"issues":[],"requiresHumanApproval":true},"beforeState":{"price":100},"diffPaths":["price"],"tokensUsed":0,"createdAt":"2026-12-24T20:09:36.400Z","updatedAt":"2026-12-24T20:09:36.444Z","afterState":{"price":150},"approval":{"approvedBy":"u1","approvedAt":"2026-12-24T20:09:36.437Z"},"fencingToken":1}');
INSERT INTO kernel_transactions (tx_id, domain, tenant_id, status, mode, created_at, updated_at, payload_json) VALUES ('tx-1798142976440-2', 'shop', 'local', 'staged', 'agent_code', '2026-12-24T20:09:36.440Z', '2026-12-24T20:09:36.443Z', '{"txId":"tx-1798142976440-2","domain":"shop","tenantId":"local","actorUserId":"u1","mode":"agent_code","goal":"set price 175","sourceCode":"(s,p)=>({ ...s, price: p.price })","params":{"price":175},"baseVersion":1,"baseRevisionTag":"sqlite-v1","nextVersion":2,"status":"staged","requiresApproval":true,"epistemicLevel":"verified","validation":{"ok":true,"issues":[],"requiresHumanApproval":true},"beforeState":{"price":150},"diffPaths":["price"],"tokensUsed":0,"createdAt":"2026-12-24T20:09:36.440Z","updatedAt":"2026-12-24T20:09:36.443Z","afterState":{"price":175}}');
INSERT INTO kernel_transactions (tx_id, domain, tenant_id, status, mode, created_at, updated_at, payload_json) VALUES ('tx-1798142976444-3', 'shop', 'local', 'committed', 'agent_code', '2026-12-24T20:09:36.444Z', '2026-12-24T20:09:36.449Z', '{"txId":"tx-1798142976444-3","domain":"shop","tenantId":"local","actorUserId":"u1","mode":"agent_code","goal":"set price 200","sourceCode":"(s,p)=>({ ...s, price: p.price })","params":{"price":200},"baseVersion":0,"baseRevisionTag":"sqlite-v0","nextVersion":1,"status":"committed","requiresApproval":true,"epistemicLevel":"verified","validation":{"ok":true,"issues":[],"requiresHumanApproval":true},"beforeState":{"price":100},"diffPaths":["price"],"tokensUsed":0,"createdAt":"2026-12-24T20:09:36.444Z","updatedAt":"2026-12-24T20:09:36.449Z","afterState":{"price":200},"approval":{"approvedBy":"u1","approvedAt":"2026-12-24T20:09:36.448Z"},"fencingToken":3}');
INSERT INTO kernel_versions (domain, version, state_json, saved_at) VALUES ('shop', 0, '{"price":100}', '2026-12-24T20:09:36.397Z');
INSERT INTO kernel_versions (domain, version, state_json, saved_at) VALUES ('shop', 1, '{"price":200}', '2026-12-24T20:09:36.449Z');
INSERT INTO kernel_versions (domain, version, state_json, saved_at) VALUES ('app-state', 0, '{"items":[]}', '2026-12-24T20:09:36.456Z');
