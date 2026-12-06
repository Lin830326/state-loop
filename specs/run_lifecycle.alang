; State-Loop 通用治理生命週期規格
; 核心不變量：
;   1. 所有寫入永遠先進 Draft（staged_draft），無法繞過確定性驗證（deterministic_validate）
;   2. Commit 必經 verify_gate_rule、draft_staged 閘門、approval_gate 閘門與 commit_policy_rule（RBAC + 條件式人工核准 + 單調版本號）
;   3. 驗證重試（retry_verify）與草稿修訂（revise_draft）皆有嚴格上限，杜絕無窮迴圈
;   4. Commit 後支援經 rollback_policy_rule 驗證的一鍵回滾（rolled_back）
(module "state_loop_lifecycle")

(type AttemptCount (int 1 10))
(type ErrorCount (int 0 1000))
(type VersionNo (int 0 1000000))

; 確定性驗證閘門規則：必須通過驗證、零錯誤、且在重試預算內
(rule verify_gate_rule
  (inputs
    (verify_passed bool)
    (error_count ErrorCount)
    (attempt AttemptCount)
    (max_attempts AttemptCount))
  (require (= verify_passed true) "verify_not_passed")
  (require (= error_count 0) "validation_errors_present")
  (require (<= attempt max_attempts) "verify_retry_budget_exceeded"))

; Commit 治理規則：RBAC 寫入權限 + 若需人工核准則必已核准 + 樂觀版本鎖（避免覆蓋較新版本）
(rule commit_policy_rule
  (inputs
    (has_write_permission bool)
    (requires_human_approval bool)
    (human_approved bool)
    (base_version VersionNo)
    (draft_version VersionNo))
  (require (= has_write_permission true) "rbac_write_denied")
  (require (implies requires_human_approval human_approved) "human_approval_required")
  (require (> draft_version base_version) "stale_draft_version"))

; Rollback 治理規則：RBAC 回滾權限 + 目標版本必須嚴格小於目前版本
(rule rollback_policy_rule
  (inputs
    (has_write_permission bool)
    (current_version VersionNo)
    (target_version VersionNo))
  (require (= has_write_permission true) "rbac_rollback_denied")
  (require (< target_version current_version) "rollback_target_not_older"))

(flow run_lifecycle
  (states queued running validated staged_draft committed rolled_back failed rejected)
  (start queued)
  (ends committed rolled_back failed rejected)
  (effects stage_draft commit_state rollback_state)
  (gates deterministic_validate draft_staged approval_gate)

  ; 副作用強制前置條件（alang 會靜態證明無任何繞過路徑）
  (require_gate stage_draft deterministic_validate)
  (require_rule stage_draft verify_gate_rule)

  (require_gate commit_state deterministic_validate)
  (require_gate commit_state draft_staged)
  (require_gate commit_state approval_gate)
  (require_rule commit_state verify_gate_rule)
  (require_rule commit_state commit_policy_rule)

  (require_gate rollback_state draft_staged)
  (require_rule rollback_state rollback_policy_rule)

  ; 狀態轉移邊
  (edge queued       running      (action "start"))
  (edge running      running      (action "retry_verify") (max_loops 5))
  (edge running      validated    (action "verify_pass")  (passes deterministic_validate) (requires_rule verify_gate_rule))
  (edge running      failed       (action "fail_run"))
  (edge validated    staged_draft (action "stage_draft")  (passes draft_staged) (effects stage_draft))
  (edge staged_draft running      (action "revise_draft") (max_loops 3))
  (edge staged_draft rejected     (action "reject_draft"))
  (edge staged_draft committed    (action "commit")       (passes approval_gate) (requires_rule commit_policy_rule) (effects commit_state))
  (edge committed    rolled_back  (action "rollback")     (requires_rule rollback_policy_rule) (effects rollback_state)))
