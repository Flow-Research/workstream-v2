//! Human-readable decoding of indexed event payloads (issue #189).
//!
//! Every handler encodes its event `data` as a postcard tuple (see
//! `handlers.rs`). [`decode_event`] mirrors those encoders exactly: each
//! known `event_type` decodes to a JSON object with named fields, hashes
//! rendered `0x`-prefixed hex. Unknown types and undecodable payloads
//! return `None` — callers keep the raw hex `data` and never guess.

use serde_json::{json, Value};
use workstream_core::types::Event;
use workstream_core::H256;

use crate::handlers::{ActorRole, Capability, ReviewDecision};

fn hex(value: &H256) -> String {
    format!("0x{}", value.to_hex())
}

/// Decode `data` only when the postcard decode consumes every byte, so a
/// truncated or extended payload is never presented as a valid decode.
fn exact<'a, T: serde::de::Deserialize<'a>>(data: &'a [u8]) -> Option<T> {
    let (value, rest) = postcard::take_from_bytes::<T>(data).ok()?;
    rest.is_empty().then_some(value)
}

fn fields(pairs: Vec<(&'static str, Value)>) -> Value {
    let mut object = serde_json::Map::new();
    for (key, value) in pairs {
        object.insert(key.to_string(), value);
    }
    Value::Object(object)
}

/// Decode one event's opaque `data` by `event_type`.
///
/// Returns `None` for unknown event types or payloads that do not decode
/// exactly; the raw `data` hex remains authoritative in that case.
pub fn decode_event(event_type: &str, data: &[u8]) -> Option<Value> {
    match event_type {
        "actor.registered" => {
            let (role, account): (ActorRole, H256) = exact(data)?;
            Some(fields(vec![
                (
                    "role",
                    json!(match role {
                        ActorRole::Sponsor => "sponsor",
                        ActorRole::Worker => "worker",
                    }),
                ),
                ("account", json!(hex(&account))),
            ]))
        }
        "actor.granted" => {
            let (grantee, capability): (H256, Capability) = exact(data)?;
            Some(fields(vec![
                ("grantee", json!(hex(&grantee))),
                ("capability", json!(capability_name(capability))),
            ]))
        }
        "actor.linked" => {
            let (task, grantee): (H256, H256) = exact(data)?;
            Some(fields(vec![
                ("task", json!(hex(&task))),
                ("grantee", json!(hex(&grantee))),
            ]))
        }
        "actor.revoked" => {
            let (grantee, capability): (H256, Capability) = exact(data)?;
            Some(fields(vec![
                ("grantee", json!(hex(&grantee))),
                ("capability", json!(capability_name(capability))),
            ]))
        }
        "actor.suspended" | "actor.reactivated" | "actor.deactivated" => {
            let account: H256 = exact(data)?;
            Some(fields(vec![("account", json!(hex(&account)))]))
        }
        "project.created" => {
            let (project, owner): (H256, H256) = exact(data)?;
            Some(fields(vec![
                ("project", json!(hex(&project))),
                ("owner", json!(hex(&owner))),
            ]))
        }
        "guide.ingested" => {
            let (guide, project, version): (H256, H256, u32) = exact(data)?;
            Some(fields(vec![
                ("guide", json!(hex(&guide))),
                ("project", json!(hex(&project))),
                ("version", json!(version)),
            ]))
        }
        "guide.activated" => {
            let (project, guide, version): (H256, H256, u32) = exact(data)?;
            Some(fields(vec![
                ("project", json!(hex(&project))),
                ("guide", json!(hex(&guide))),
                ("version", json!(version)),
            ]))
        }
        "task.created" => {
            let (task, project): (H256, H256) = exact(data)?;
            Some(fields(vec![
                ("task", json!(hex(&task))),
                ("project", json!(hex(&project))),
            ]))
        }
        "task.screened" => {
            let (task, guide): (H256, H256) = exact(data)?;
            Some(fields(vec![
                ("task", json!(hex(&task))),
                ("guide", json!(hex(&guide))),
            ]))
        }
        "task.released" => {
            let (task, reason): (H256, String) = exact(data)?;
            Some(fields(vec![
                ("task", json!(hex(&task))),
                ("reason", json!(reason)),
            ]))
        }
        "task.claimed" | "task.started" => {
            let (task, account): (H256, H256) = exact(data)?;
            Some(fields(vec![
                ("task", json!(hex(&task))),
                ("account", json!(hex(&account))),
            ]))
        }
        "bundle.prepared" | "bundle.admitted" => {
            let (bundle, task): (H256, H256) = exact(data)?;
            Some(fields(vec![
                ("bundle", json!(hex(&bundle))),
                ("task", json!(hex(&task))),
            ]))
        }
        "submission.created" | "revision.prepared" => {
            let (submission, task, bundle): (H256, H256, H256) = exact(data)?;
            Some(fields(vec![
                ("submission", json!(hex(&submission))),
                ("task", json!(hex(&task))),
                ("bundle", json!(hex(&bundle))),
            ]))
        }
        "submission.routed" => {
            let (lease, submission, reviewer): (H256, H256, H256) = exact(data)?;
            Some(fields(vec![
                ("lease", json!(hex(&lease))),
                ("submission", json!(hex(&submission))),
                ("reviewer", json!(hex(&reviewer))),
            ]))
        }
        "review.leased" => {
            let (lease, submission, reviewer): (H256, H256, H256) = exact(data)?;
            Some(fields(vec![
                ("lease", json!(hex(&lease))),
                ("submission", json!(hex(&submission))),
                ("reviewer", json!(hex(&reviewer))),
            ]))
        }
        "review.decided" => {
            let (submission, record_index, decision): (H256, u64, ReviewDecision) = exact(data)?;
            Some(fields(vec![
                ("submission", json!(hex(&submission))),
                ("record_index", json!(record_index)),
                (
                    "decision",
                    json!(match decision {
                        ReviewDecision::Accept => "accept",
                        ReviewDecision::NeedsRevision => "needs_revision",
                        ReviewDecision::Reject => "reject",
                    }),
                ),
            ]))
        }
        "accept.finalized" => {
            let (submission, task, record_index): (H256, H256, u64) = exact(data)?;
            Some(fields(vec![
                ("submission", json!(hex(&submission))),
                ("task", json!(hex(&task))),
                ("record_index", json!(record_index)),
            ]))
        }
        "award.fulfilled" => {
            let (task, worker, award): (H256, H256, u128) = exact(data)?;
            Some(fields(vec![
                ("task", json!(hex(&task))),
                ("worker", json!(hex(&worker))),
                ("award", json!(award.to_string())),
            ]))
        }
        "reputation.updated" => {
            let (project, owner): (H256, H256) = exact(data)?;
            Some(fields(vec![
                ("project", json!(hex(&project))),
                ("owner", json!(hex(&owner))),
            ]))
        }
        "policy.compiled" | "policy.approved" => {
            let policy: H256 = exact(data)?;
            Some(fields(vec![("policy", json!(hex(&policy)))]))
        }
        "check.run" => {
            let (task, passed): (H256, bool) = exact(data)?;
            Some(fields(vec![
                ("task", json!(hex(&task))),
                ("passed", json!(passed)),
            ]))
        }
        _ => None,
    }
}

fn capability_name(capability: Capability) -> &'static str {
    match capability {
        Capability::ClaimWork => "ClaimWork",
        Capability::SubmitWork => "SubmitWork",
    }
}

/// Attach the decoded form of one event, if any, as a JSON value. Shared by
/// the standalone indexer RPC and the projection page decoration so both
/// surfaces decode identically.
pub fn decoded_event(event: &Event) -> Option<Value> {
    decode_event(&event.event_type, &event.data)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc<T: serde::Serialize>(value: &T) -> Vec<u8> {
        postcard::to_allocvec(value).unwrap()
    }

    #[test]
    fn known_event_payloads_decode_to_named_fields() {
        let account = H256::from_bytes([7u8; 32]);
        let task = H256::from_bytes([3u8; 32]);

        let decoded =
            decode_event("actor.registered", &enc(&(ActorRole::Sponsor, account))).unwrap();
        assert_eq!(decoded["role"], "sponsor");
        assert_eq!(decoded["account"], format!("0x{}", account.to_hex()));

        let decoded =
            decode_event("actor.granted", &enc(&(account, Capability::ClaimWork))).unwrap();
        assert_eq!(decoded["capability"], "ClaimWork");

        let decoded = decode_event("task.released", &enc(&(task, "ready".to_string()))).unwrap();
        assert_eq!(decoded["reason"], "ready");

        let decoded = decode_event(
            "review.decided",
            &enc(&(task, 5u64, ReviewDecision::Accept)),
        )
        .unwrap();
        assert_eq!(decoded["decision"], "accept");
        assert_eq!(decoded["record_index"], 5);

        let decoded = decode_event("award.fulfilled", &enc(&(task, account, 42u128))).unwrap();
        assert_eq!(decoded["award"], "42");
    }

    #[test]
    fn unknown_and_malformed_payloads_do_not_decode() {
        assert!(decode_event("nope.unknown", &[1, 2, 3]).is_none());
        // Truncated payload.
        assert!(decode_event("actor.suspended", &[1, 2]).is_none());
        // Trailing garbage: decode must consume every byte.
        let mut extended = enc(&H256::from_bytes([9u8; 32]));
        extended.push(0xff);
        assert!(decode_event("actor.suspended", &extended).is_none());
    }
}
