; 軟體 B（工程估驗請款核銷）專屬規則規格
(module "ledger_approval_rules")

; 請款總額不得超過合約上限，且保留款比例不可高於 20%
(rule claim_bounds_rule
  (inputs
    (contract_limit (int 1 100000000))
    (claimed_amount (int 0 200000000))
    (retention_pct (int 0 50)))
  (require (<= claimed_amount contract_limit) "claim_exceeds_contract")
  (require (<= retention_pct 20) "retention_pct_too_high"))

; 實付金額計算不變量：保留款不可大於核定額，輸出永遠非負且不溢位
(transform compute_net_payable
  (inputs
    (approved_amount (int 0 100000000))
    (retention_amount (int 0 100000000)))
  (outputs
    (net_payable (int 0 100000000)))
  (require (<= retention_amount approved_amount) "retention_gt_approved")
  (emit net_payable (- approved_amount retention_amount)))
