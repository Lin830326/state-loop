; 軟體 A（非線性時間軸剪輯器）專屬規則規格
(module "timeline_editor_rules")

; 單一片段必須在時間軸總長上限內，且音量不得超過 200%
(rule clip_bounds_rule
  (inputs
    (start_sec (int 0 3600))
    (duration_sec (int 1 3600))
    (max_duration (int 1 3600))
    (volume_pct (int 0 500)))
  (require (<= (+ start_sec duration_sec) max_duration) "clip_exceeds_timeline")
  (require (<= volume_pct 200) "volume_over_limit"))

; 整體時間軸總時長不得超過專案預算，且有片段時總時長必大於 0
(rule timeline_budget_rule
  (inputs
    (clip_count (int 0 1000))
    (total_duration (int 0 7200))
    (max_duration (int 1 3600)))
  (require (<= total_duration max_duration) "timeline_over_budget")
  (require (implies (> clip_count 0) (> total_duration 0)) "nonempty_must_have_duration"))
