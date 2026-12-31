//! x-deal-v1 records for one paid mesh exchange, both roles
//! (Mesh-LLM/capsules-plugin#450, PR 2): builders only. Nothing in the running
//! plugin calls them yet; the two-sided fixture (`tests`) is the one caller.
//! Every fact is the caller's: a record is built from what this node observed
//! or decided, never filled in here.
//!
//! A `settle` built here carries no amount. Settlement-records puts it in the
//! record's Capsule (`settlement` member), and the Rust shelf book cannot add
//! one (action-state-group/actionstate#857), so no live leg may be sealed
//! from this until it can.

use evidencebook_deal::v1::{self, Body, Null, Record};
use evidencebook_deal::{Error, RelRef, Terms};

/// The model's answer: the offer's one row, owed by the seller. It is not a
/// payment row (rates fix no total), so the offer carries no terms leg.
pub const RESPONSE_ROW: &str = "response";
/// The check's currency; its amounts count millisatoshi.
pub const CURRENCY: &str = "BTC";
/// The most one request authorizes before the payer changes it: the wallet's
/// own limit, or the daily budget when that is lower.
const WALLET_LIMIT_MSAT: u64 = 15_000 * 1_000;
/// Begins a deal book's log id.
pub const BOOK_LOG_PREFIX: &str = "x-deal-v1/";

/// The one maximum of a request: both its invoices together. Never above the
/// wallet limit, 15,000 sat or the daily budget, whichever is lower; the
/// payer may choose less.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestMax(u64);

impl RequestMax {
    pub fn new(daily_budget_msat: Option<u64>, chosen_msat: Option<u64>) -> Self {
        let limit = daily_budget_msat.map_or(WALLET_LIMIT_MSAT, |b| b.min(WALLET_LIMIT_MSAT));
        Self(chosen_msat.map_or(limit, |c| c.min(limit)))
    }

    pub fn msat(self) -> u64 {
        self.0
    }
}

fn record(record_type: &str, deal_id: &str, at: &str, body: Body) -> Record {
    Record {
        block: v1::Block {
            profile: v1::PROFILE.into(),
            canonicalization: v1::CANONICALIZATION.into(),
            deal_id: deal_id.into(),
            record_type: record_type.into(),
            at: at.into(),
            ..Default::default()
        },
        body,
        counterparty_class: None,
    }
}

/// The provider's offer: its configured rates, sent before dispatch.
pub struct Offer<'a> {
    pub deal_id: &'a str,
    pub at: &'a str,
    pub agree_by: &'a str,
    /// When the answer is due, and until when the requester may state whether
    /// it arrived: the caller's decisions, apart from `agree_by`.
    pub deliver_by: &'a str,
    pub statement_window_end: &'a str,
    /// The requester's record key.
    pub to: &'a str,
    pub model: &'a str,
    pub input_msat_per_million: u64,
    pub output_msat_per_million: u64,
    pub pack_digest: &'a str,
}

impl Offer<'_> {
    pub fn terms(&self) -> Terms {
        Terms {
            item: Some(self.model.into()),
            conditions: Some(
                [
                    ("input_msat_per_million_tokens", self.input_msat_per_million),
                    (
                        "output_msat_per_million_tokens",
                        self.output_msat_per_million,
                    ),
                ]
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .into(),
            ),
            ..Default::default()
        }
    }

    pub fn record(&self) -> Record {
        let on = |at: &str| v1::Date {
            at: at.into(),
            ..Default::default()
        };
        record(
            v1::TYPE_PROPOSE,
            self.deal_id,
            self.at,
            Body::Propose(v1::ProposeBody {
                role: v1::ROLE_SELLER.into(),
                to: Null::Some(self.to.into()),
                terms: self.terms(),
                pack_digest: self.pack_digest.into(),
                stated_at: self.at.into(),
                agree_by: self.agree_by.into(),
                terms_rows: v1::TermsRows {
                    rows: vec![v1::Row {
                        id: RESPONSE_ROW.into(),
                        owed_by: v1::ROLE_SELLER.into(),
                        owed: serde_json::json!({"model": self.model}),
                        due: on(self.deliver_by),
                        window_end: on(self.statement_window_end),
                        kind: "delivery".into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                adjudicator: Null::Null,
                ..Default::default()
            }),
        )
    }
}

/// This node's own GO for the exchange.
pub fn admit(at: &str, tier: &str, rows: Vec<String>, pack_digest: &str) -> Record {
    record(
        v1::TYPE_ADMIT,
        "",
        at,
        Body::Admit(v1::AdmitBody {
            outcome: "GO".into(),
            tier: tier.into(),
            rows,
            pack_digest: pack_digest.into(),
            card_digest: Null::Null,
            nonce: v1::new_nonce(),
            ..Default::default()
        }),
    )
}

/// The facts of one side's own agreement to an offer. The requester accepts
/// first; the provider's agreement then names it in `seen`.
pub struct Agreement<'a> {
    pub at: &'a str,
    pub offer: &'a Record,
    pub admit: &'a Record,
    pub intent: Option<&'a Record>,
    pub counterparty_key: &'a str,
    /// The key and log id of this node's own shelf checkpoints.
    pub checkpoint_key: &'a str,
    pub shelf_log_id: &'a str,
    /// The record id of the requester's agreement: the provider's only.
    pub seen: Option<&'a str>,
}

impl Agreement<'_> {
    pub fn record(&self) -> Result<Record, Error> {
        let offer = self
            .offer
            .propose()
            .ok_or_else(|| Error::Invalid("an agreement cites an offer".into()))?;
        let (side, role, seen) = match self.seen {
            None => (v1::SIDE_ACCEPTOR, v1::ROLE_BUYER, Null::Null),
            Some(id) => (v1::SIDE_OFFERER, v1::ROLE_SELLER, Null::Some(id.into())),
        };
        let cite = |r: &Record| v1::record_digest(r).map(|d| v1::ref_to(&d));
        let mut out = record(
            v1::TYPE_AGREE,
            &self.offer.block.deal_id,
            self.at,
            Body::Agree(v1::AgreeBody {
                kind: v1::KIND_AGREEMENT.into(),
                offer: cite(self.offer)?,
                rows_digest: v1::rows_digest(&offer.terms_rows)?,
                side: side.into(),
                role: role.into(),
                admit: Some(cite(self.admit)?),
                intent: self.intent.map(cite).transpose()?,
                witnesses: Some(Vec::new()),
                adjudicator: Null::Null,
                forums: Some(Vec::new()),
                counterparty_layer: Some(true),
                counterparty_key: Null::Some(self.counterparty_key.into()),
                checkpoint_key: self.checkpoint_key.into(),
                shelf_log_id: self.shelf_log_id.into(),
                ..Default::default()
            }),
        );
        out.block.seq = 1;
        out.block.seen = seen;
        Ok(out)
    }
}

/// The operator's words that let this node pay without asking each time. The
/// operator's signature over this record's digest travels beside it and is
/// not made or checked here.
pub fn standing_intent(at: &str, verbatim_commitment: String) -> Record {
    record(
        v1::TYPE_INTENT,
        "",
        at,
        Body::Intent(v1::IntentBody {
            v0: evidencebook_deal::IntentBody {
                verbatim_commitment,
                allowed: Some(vec!["pay".into()]),
                ..Default::default()
            },
            seller: None,
        }),
    )
}

/// One invoice's authorization, in journal order.
pub struct Authorization {
    pub check: Record,
    pub verdict: Record,
    pub approval: Record,
}

/// The authorizations of one request's invoices, once the price rule allowed
/// the advertised rates. With a deposit: one for the deposit at its actual
/// amount, then one for the final invoice at most the request's maximum less
/// the deposit. Without one: one at the maximum. `pack_id` names the price
/// rule's pack.
pub fn authorize(
    deal_id: &str,
    at: &str,
    terms: &Terms,
    max: RequestMax,
    deposit_msat: Option<u64>,
    pack_id: &str,
) -> Result<Vec<Authorization>, Error> {
    let invoice_max_msat = match deposit_msat {
        None => vec![max.msat()],
        Some(deposit) => {
            let rest = max.msat().checked_sub(deposit).ok_or_else(|| {
                Error::Invalid(format!(
                    "a deposit of {deposit} msat is above the request's maximum of {} msat",
                    max.msat()
                ))
            })?;
            vec![deposit, rest]
        }
    };
    let rel = |rel: &str, to: &Record| -> Result<Option<Vec<RelRef>>, Error> {
        Ok(Some(vec![RelRef {
            rel: rel.into(),
            r#type: v1::RECORD_REF.into(),
            digest_alg: v1::DIGEST_ALG.into(),
            digest: v1::record_digest(to)?,
        }]))
    };
    invoice_max_msat
        .into_iter()
        .map(|max| {
            let max =
                i64::try_from(max).map_err(|_| Error::Invalid("an amount past i64".into()))?;
            let check = record(
                v1::TYPE_CHECK,
                deal_id,
                at,
                Body::Check(v1::CheckBody {
                    v0: evidencebook_deal::CheckBody {
                        action: "pay".into(),
                        authorized_max_minor: Some(max),
                        currency: Some(CURRENCY.into()),
                        terms: Some(terms.clone()),
                        ..Default::default()
                    },
                    payment_ref: String::new(),
                    nonce: v1::new_nonce(),
                }),
            );
            let mut verdict = record(
                v1::TYPE_VERDICT,
                deal_id,
                at,
                Body::Verdict(v1::VerdictBody {
                    v0: evidencebook_deal::VerdictBody {
                        result: "pass".into(),
                        // No external rules checker is pinned. This says
                        // that nothing was checked by one: it must never be
                        // shown or read as a passed check.
                        rules: Some(evidencebook_deal::VerdictBodyRules {
                            status: "not_configured".into(),
                            ..Default::default()
                        }),
                        pack_id: Some(pack_id.into()),
                        ..Default::default()
                    },
                    nonce: v1::new_nonce(),
                    ..Default::default()
                }),
            );
            verdict.block.refs = rel("checks", &check)?;
            let mut approval = record(
                v1::TYPE_APPROVAL,
                deal_id,
                at,
                Body::Approval(v1::ApprovalBody {
                    v0: evidencebook_deal::ApprovalBody {
                        choice: "proceed".into(),
                        proceed: true,
                        approver: "standing_intent".into(),
                        ..Default::default()
                    },
                    nonce: v1::new_nonce(),
                }),
            );
            approval.block.refs = rel("approves", &verdict)?;
            Ok(Authorization {
                check,
                verdict,
                approval,
            })
        })
        .collect()
}

/// What a deal-book act or statement records.
pub enum Act<'a> {
    /// The provider served the answer.
    Perform,
    /// The provider's wallet saw the payment.
    PayeeSettle,
    /// The payer's wallet paid, on the authorization's check.
    PayerSettle { check: &'a Record },
    /// The payer got the answer.
    ResponseReceived,
}

impl Act<'_> {
    /// The record after `prev` in the book `agreement` opens. `seen` is the
    /// last counted record id of the other side's book, when one is held.
    pub fn record(
        &self,
        agreement: &Record,
        prev: &Record,
        at: &str,
        seen: Option<&str>,
    ) -> Result<Record, Error> {
        let met = || {
            vec![v1::StatementItem {
                row: RESPONSE_ROW.into(),
                value: v1::VALUE_MET.into(),
                ..Default::default()
            }]
        };
        let settle = |leg: &str, check| {
            Body::Settle(v1::SettleBody {
                leg: leg.into(),
                check,
                ..Default::default()
            })
        };
        let (record_type, body) = match self {
            Act::Perform => (
                v1::TYPE_PERFORM,
                Body::Perform(v1::PerformBody {
                    act: "respond".into(),
                    observed: "served".into(),
                    statements: met(),
                    ..Default::default()
                }),
            ),
            Act::PayeeSettle => (v1::TYPE_SETTLE, settle(v1::LEG_PAYEE, None)),
            Act::PayerSettle { check } => (
                v1::TYPE_SETTLE,
                settle(v1::LEG_PAYER, Some(v1::ref_to(&v1::record_digest(check)?))),
            ),
            Act::ResponseReceived => (
                v1::TYPE_STATEMENT,
                Body::Statement(v1::StatementBody {
                    statements: met(),
                    names: None,
                    ..Default::default()
                }),
            ),
        };
        let mut out = record(record_type, &agreement.block.deal_id, at, body);
        out.block.seq = prev.block.seq + 1;
        out.block.prev = Some(v1::ref_to(&v1::record_digest(prev)?));
        out.block.agreement_ref = Some(v1::ref_to(&v1::record_digest(agreement)?));
        out.block.seen = seen.map_or(Null::Null, |id| Null::Some(id.into()));
        Ok(out)
    }
}

#[cfg(test)]
mod tests;
