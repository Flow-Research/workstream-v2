# Scheduled fork rehearsal (#140)

Evidence: `crates/workstream-tests/tests/fork_rehearsal.rs`
(`fork_activation_rehearsal_verifies_across_boundary_and_rejects_wrong_guest`).

The rehearsal runs a two-fork schedule (genesis at 0, fork 2 activating
at height 3 with a different guest hash) through the real
sequencer→prover→verifier path:

- Heights 1–2 stamp fork 1 + genesis guest and verify.
- Height 3+ stamps fork 2 + upgraded guest; the lagging verifier
  (started at genesis) catches up across the boundary in one sync and
  converges on the sequencer root.
- A post-fork block carrying the genesis guest — or a zero guest — is
  rejected fail-closed; verified tip does not advance.

## Runbook: software rollback vs protocol forward recovery

- **Software rollback** (bad binary, wrong config): revert the binary/
  config and restart from the last verified checkpoint. Canonical
  state is untouched because blocks are only applied after proof
  verification against the *scheduled* guest for their height.
- **Protocol forward recovery** (bad fork activation / wrong guest in
  schedule): do **not** roll back verified heights. Publish a
  corrective fork (new activation height, correct guest) via
  governance (`GovUpgrade`/`GovExecuteUpgrade`) and let verifiers
  catch up; blocks stamped with the wrong guest for their height stay
  rejected, so no canonical rewrite is needed or possible.
- Wrong-guest/missing-image failures are fail-closed by design
  (`is_approved_guest` + header validation in `Node::apply_block`):
  verified state never advances on an unapproved guest.
