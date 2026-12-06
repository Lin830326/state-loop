; 軟體 B 進階版：三關卡聯合審批狀態機（工地主任 -> 專案經理 -> 財務放行）
; Z3 靜態保證：
;   1. 任何情況下都無法繞過 site_ok / pm_ok / finance_ok 三道閘門觸發 commit_state 或 notify_erp
;   2. 退回重審皆有 max_loops 2 上限，不存在無窮迴圈或死胡同
(module "multistage_approval")

(flow three_stage_approval
  (states draft site_pending pm_pending finance_pending committed rejected)
  (start draft)
  (ends committed rejected)
  (effects commit_state notify_erp)
  (gates site_ok pm_ok finance_ok)

  (require_gate commit_state site_ok)
  (require_gate commit_state pm_ok)
  (require_gate commit_state finance_ok)
  (require_gate notify_erp finance_ok)

  (edge draft           site_pending    (action "submit"))
  (edge site_pending    pm_pending      (action "site_approve")    (passes site_ok))
  (edge site_pending    draft           (action "site_back")       (max_loops 2))
  (edge site_pending    rejected        (action "site_reject"))
  (edge pm_pending      finance_pending (action "pm_approve")      (passes pm_ok))
  (edge pm_pending      site_pending    (action "pm_back")         (max_loops 2))
  (edge pm_pending      rejected        (action "pm_reject"))
  (edge finance_pending committed       (action "finance_release") (passes finance_ok) (effects commit_state notify_erp))
  (edge finance_pending rejected        (action "finance_reject")))
