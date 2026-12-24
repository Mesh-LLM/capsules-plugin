//! The two encodings of an evidence request (agent-action-capsule
//! `spec/interop-profile-v2.md` §11.4.1): deterministic CBOR, and the JSON
//! that deployed plugin nodes send. A reply is written in the encoding of its
//! request (rule 3), and the request digest is over the octets as received,
//! whichever they are.
//!
//! **Telling them apart** takes the first byte: a CBOR map (major type 5)
//! starts 0xA0 to 0xBF, which no JSON text does (a JSON object starts `{` or
//! white space). Anything else is read as JSON, as before.
//!
//! Every codec here is the `evidence-request` crate's. The node builds and
//! signs a reply in the JSON data model and [`reply_octets`] reads it back
//! with the crate and writes it in CBOR: the signatures cover the RFC 8785
//! form of the signed members, the same under both. `witness_receipts`, which
//! this node carries beside a JSON envelope, has no place in the crate's CBOR
//! reply and is left out of one.
//!
//! This node's own asks are JSON: the crate has no request encoder.

use evidence_request::envelope::{self, Binding, Reply};
use evidence_request::refusal::Refusal;
use evidence_request::registry::Reason;
use evidence_request::request::{self, Request, RequestError};
use serde_json::Value;

use crate::evidence_answer::MAX_REQUEST_BYTES;

/// The encoding `request` is in.
pub(crate) fn binding_of(request: &[u8]) -> Binding {
    match request.first() {
        Some(0xa0..=0xbf) => Binding::Cbor,
        _ => Binding::Json,
    }
}

/// The request parsed and checked in its own encoding.
pub(crate) fn parse(request: &[u8]) -> Result<Request, RequestError> {
    match binding_of(request) {
        Binding::Cbor => request::parse_cbor(request),
        Binding::Json => request::parse_json(request),
    }
}

/// The request's members in the JSON data model, for the members the crate's
/// [`Request`] does not carry (`profile`, `requester_auth`, `requester_id`).
/// Read as leniently in either encoding: whether the request is well formed is
/// [`parse`]'s to say, and the received log names the asker of one that is
/// not. A CBOR request over [`MAX_REQUEST_BYTES`] is never read; a JSON one is,
/// as before, since an `adjudicate` request (JSON only) is larger.
pub(crate) fn members(request: &[u8]) -> Option<Value> {
    match binding_of(request) {
        Binding::Json => serde_json::from_slice(request).ok(),
        Binding::Cbor if request.len() > MAX_REQUEST_BYTES => None,
        Binding::Cbor => {
            let mut rest = request;
            let value = ciborium::from_reader(&mut rest).ok()?;
            rest.is_empty().then_some(value)
        }
    }
}

/// `envelope`, the CBOR envelope of the JSON `reply`, with the unsigned
/// producer envelope a plain `record` answer carries beside it, in core
/// deterministic key order.
fn with_producer(reply: &[u8], envelope: Vec<u8>) -> Option<Vec<u8>> {
    use ciborium::Value as Cbor;
    let name = crate::evidence_artifact::PRODUCER_ENVELOPE;
    let json: Value = serde_json::from_slice(reply).ok()?;
    let Some(producer) = json.get(name) else {
        return Some(envelope);
    };
    let Cbor::Map(mut members) = ciborium::from_reader(envelope.as_slice()).ok()? else {
        return None;
    };
    // Text keys sort by their length first, then their bytes.
    let order = |key: &str| (key.len(), key.to_string());
    let at = members
        .iter()
        .position(|(k, _)| k.as_text().is_some_and(|k| order(k) > order(name)))
        .unwrap_or(members.len());
    let mut inner: Vec<(&String, &Value)> = producer.as_object()?.iter().collect();
    inner.sort_by_key(|(k, _)| order(k));
    let inner = inner
        .into_iter()
        .map(|(k, v)| Some((Cbor::Text(k.clone()), Cbor::Text(v.as_str()?.into()))))
        .collect::<Option<Vec<_>>>()?;
    members.insert(at, (Cbor::Text(name.into()), Cbor::Map(inner)));
    let mut out = Vec::new();
    ciborium::into_writer(&Cbor::Map(members), &mut out).ok()?;
    Some(out)
}

/// `reply`, the JSON reply to `request`, in the request's encoding. `None`
/// when it cannot be written so: nothing is sent, never the other encoding.
pub(crate) fn reply_octets(request: &[u8], reply: Vec<u8>) -> Option<Vec<u8>> {
    if binding_of(request) == Binding::Json {
        return Some(reply);
    }
    match envelope::parse_reply(&reply, Binding::Json).ok()? {
        Reply::Envelope(envelope) => with_producer(&reply, envelope.encode(Binding::Cbor)),
        Reply::Refusal(refusal) => {
            let text = |name: &str| refusal.get(name)?.as_str().map(str::to_string);
            Some(
                Refusal {
                    request_digest: text("request_digest")?,
                    reason: Reason::from_token(&text("reason")?)?,
                    issued_at: text("issued_at")?,
                    key_id: text("key_id")?,
                    sig: text("sig")?,
                    detail: text("detail"),
                    policy_digest: text("policy_digest"),
                }
                .to_cbor(),
            )
        }
    }
}
