# Plan: add a "resend receipt" button to the orders page

BL1: grep -rn "receipt" src/ flows/ -> 3 hits, all in orders/receipt.py; no other flow reads it
BL2: phone-width screenshot of orders page after change -> button shows under total; "other" payment type shows it too
BL3: n/a: no stored values change, the button only re-sends an existing receipt
BL4: daily_check.sh receipts line -> GREEN 4/4 receipt checks
BL5: git revert dry run on staging -> clean revert, nothing else touches orders/receipt.py
BL6: n/a: no outside site steps
BL7: owner's goal "customers stop calling to ask for receipts" -> self-serve resend removes that call
BL8: n/a: no rows, templates or users to maintain
BL9: cannot: the resend is customer-triggered, so no consent record applies; limit: one resend per order per hour
BL10: n/a: no new endpoint; the button posts to the existing authenticated orders route
BL11: receipts sender config -> sends from the shop's receipts@ account only
BL12: n/a: no AI step
