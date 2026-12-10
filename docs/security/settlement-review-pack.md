# Settlement custody review pack (#145) — for independent reviewer sign-off

Scope: compensation payouts (`AwardFulfill`, bridge in/out) and operator
authorization around settlement. **Real-value settlement stays gated
OFF until this review and a separate go/no-go decision (#146) pass.**
Test-asset rehearsal only until then.

## Trust boundaries to verify

| Boundary | Verify |
|---|---|
| Operator authorization | Who may advance settlement; role checks in STF handlers; no single-key unilateral payout |
| Escrow accounting | Award amounts conserved across fulfill/retry; balances reconcile to receipts |
| Finality | Payout only after verified acceptance (`accept.finalized` + verifier tip) |
| Replay | Duplicate fulfill/retry resolves idempotently; nullifier/seen-set enforcement |
| Pause/recovery | Pause authority, recovery path that cannot rewrite history |
| Payout reconciliation | Every payout ↔ verified acceptance receipt; interrupted payout resumes without double-pay |

## Rehearsal script (test assets)

1. Complete a work order end-to-end (sponsor→worker→reviewer accept).
2. Fulfill award; interrupt after DA acceptance (crash drill pattern
   from #127); resume; assert exactly one payout.
3. Retry fulfill with identical bytes; assert idempotent receipt.
4. Attempt fulfill by non-sponsor and by reviewer; assert rejection.
5. Reconcile: payout totals == award ledger == receipts.

## Decision record

- Custody model, exposure limits, incident owner: ____ (reviewer fills)
- Findings + remediation evidence: ____
- Go/no-go for real value (separate from test-asset rehearsal): ____
