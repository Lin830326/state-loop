; Potao Deck 簡報結構與字數硬邊界規格
(module "potao_deck_rules")

; 簡報總頁數必須至少 1 頁且不超過 MAX_PAGES（預設 100）
(rule deck_budget_rule
  (inputs
    (page_count (int 0 500))
    (max_pages (int 1 500)))
  (require (>= page_count 1) "deck_empty")
  (require (<= page_count max_pages) "deck_over_max_pages"))

; 單頁字數上限：Cover 標題 1-24 字、內頁標題 1-12 字、副標 1-42 字、若有 takeaway 則 1-40 字
(rule slide_text_budget_rule
  (inputs
    (is_cover bool)
    (title_len (int 0 200))
    (subtitle_len (int 0 200))
    (has_takeaway bool)
    (takeaway_len (int 0 200)))
  (require (>= title_len 1) "title_empty")
  (require (<= title_len (if is_cover 24 12)) "title_too_long")
  (require (>= subtitle_len 1) "subtitle_empty")
  (require (<= subtitle_len 42) "subtitle_too_long")
  (require (implies has_takeaway (>= takeaway_len 1)) "takeaway_empty")
  (require (implies has_takeaway (<= takeaway_len 40)) "takeaway_too_long"))
