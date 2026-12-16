//! The stake threshold (#565): above a price the operator sets, a peer is
//! admitted only with a settled exchange with this node, or with its
//! corroboration (this node holds the peer's pushed half). The ruled design:
//! free inference is admitted on the lists, paid inference reads the peer's
//! history card, and above a price it takes history of the peer's own.
//!
//! The threshold ships unset, and nothing here applies until the operator
//! sets it. It is a rate in msat per million tokens, like the price rule's
//! caps: a price is above it when either rate is.
//!
//! **Which price.** The one the host sent with the attempt; on a host that
//! sends none, the rates this node last accepted from that peer for that
//! model, from its own `terms_accepted` records; else unknown. An unknown
//! price is not above the threshold: a peer this node never paid could
//! otherwise never get its first exchange on a host that sends no price.

use serde_json::{json, Value};

use super::base::{RowResult, ROWS};
use super::price;

pub const INPUT_SETTING: &str = "CAPSULES_ADMISSION_SETTLED_ABOVE_INPUT_MSAT_PER_MILLION";
pub const OUTPUT_SETTING: &str = "CAPSULES_ADMISSION_SETTLED_ABOVE_OUTPUT_MSAT_PER_MILLION";

/// The largest whole number the policy's JCS digest takes.
const MAX_RATE: u64 = (1 << 53) - 1;

/// The operator's threshold; a rate not set is not compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Threshold {
    pub input: Option<u64>,
    pub output: Option<u64>,
}

impl Threshold {
    /// The threshold the two settings give; `None` when neither is set. A
    /// value that is not a whole number is an error, never "unset".
    pub fn parse(input: Option<&str>, output: Option<&str>) -> anyhow::Result<Option<Self>> {
        let rate = |name: &str, raw: Option<&str>| match raw.map(str::trim) {
            None | Some("") => Ok(None),
            Some(v) => v
                .parse::<u64>()
                .ok()
                .filter(|rate| *rate <= MAX_RATE)
                .map(Some)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "{name} must be a whole number of msat per million tokens up to \
                         {MAX_RATE}, not {v:?}"
                    )
                }),
        };
        let (input, output) = (rate(INPUT_SETTING, input)?, rate(OUTPUT_SETTING, output)?);
        Ok((input.is_some() || output.is_some()).then_some(Self { input, output }))
    }

    /// Whether either rate of `price` is above the threshold's.
    pub fn exceeded_by(&self, price: Price) -> bool {
        let (Price::Event(input, output) | Price::AcceptedTerms(input, output)) = price else {
            return false;
        };
        self.input.is_some_and(|t| input > t) || self.output.is_some_and(|t| output > t)
    }

    pub fn value(&self) -> Value {
        json!({
            "input_msat_per_million": self.input,
            "output_msat_per_million": self.output,
        })
    }
}

/// What a peer above the threshold needs: the `performed_and_settled` row or
/// the `corroboration` row passing. A book that cannot be read passes
/// neither.
pub fn history_of_its_own(rows: [RowResult; 8]) -> bool {
    ROWS.iter().zip(rows).any(|(row, result)| {
        matches!(*row, "performed_and_settled" | "corroboration") && result == RowResult::Pass
    })
}

/// What an attempt would cost, and where that was read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Price {
    /// The rates the host sent with the attempt (0 for a free route).
    Event(u64, u64),
    /// The rates this node last accepted from the peer for the model.
    AcceptedTerms(u64, u64),
    Unknown,
}

impl Price {
    /// The price of an attempt as the price rule `read` it; `accepted` is
    /// asked only on a host that sends no price.
    pub fn of(read: &price::Read, accepted: impl FnOnce() -> Option<(u64, u64)>) -> Self {
        match read {
            price::Read::Checked {
                input: Some(input),
                output: Some(output),
                ..
            } => Self::Event(*input, *output),
            price::Read::NotChecked(reason) if *reason == price::HOST_SENDS_NO_PRICE => accepted()
                .map_or(Self::Unknown, |(input, output)| {
                    Self::AcceptedTerms(input, output)
                }),
            _ => Self::Unknown,
        }
    }

    /// The price as a decision record states it.
    pub fn value(self) -> Value {
        match self {
            Self::Event(input, output) => json!({
                "from": "event",
                "input_msat_per_million": input,
                "output_msat_per_million": output,
            }),
            Self::AcceptedTerms(input, output) => json!({
                "from": "accepted_terms",
                "input_msat_per_million": input,
                "output_msat_per_million": output,
            }),
            Self::Unknown => json!({"from": "unknown"}),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_threshold_is_unset_until_a_rate_is_set_and_refuses_a_bad_one() {
        assert_eq!(Threshold::parse(None, Some(" ")).unwrap(), None);
        assert_eq!(
            Threshold::parse(Some("5"), None).unwrap(),
            Some(Threshold {
                input: Some(5),
                output: None
            })
        );
        assert!(Threshold::parse(Some("5 sat"), None).is_err());
        assert!(Threshold::parse(None, Some("-1")).is_err());
        assert!(Threshold::parse(Some("9007199254740991"), None).is_ok());
        assert!(Threshold::parse(Some("9007199254740992"), None).is_err());
    }

    #[test]
    fn a_price_is_above_when_either_rate_is_and_an_unknown_one_never_is() {
        let t = Threshold {
            input: Some(10),
            output: Some(20),
        };
        assert!(!t.exceeded_by(Price::Event(10, 20)));
        assert!(t.exceeded_by(Price::Event(11, 0)));
        assert!(t.exceeded_by(Price::AcceptedTerms(0, 21)));
        assert!(!t.exceeded_by(Price::Unknown));
        assert!(!t.exceeded_by(Price::Event(0, 0)));
    }

    #[test]
    fn a_settled_exchange_or_its_corroboration_is_history_and_no_other_row_is() {
        let only = |id: &str| {
            let mut rows = [RowResult::NotRead; 8];
            rows[ROWS.iter().position(|r| *r == id).expect("a row")] = RowResult::Pass;
            history_of_its_own(rows)
        };
        for row in ROWS {
            assert_eq!(
                only(row),
                matches!(row, "performed_and_settled" | "corroboration"),
                "{row}"
            );
        }
        assert!(!history_of_its_own([RowResult::NotRead; 8]));
        assert!(!history_of_its_own([RowResult::Fail; 8]));
    }

    #[test]
    fn past_terms_are_read_only_when_the_host_sends_no_price() {
        let past = || Some((7, 8));
        assert_eq!(
            Price::of(&price::Read::NotChecked(price::HOST_SENDS_NO_PRICE), past),
            Price::AcceptedTerms(7, 8)
        );
        assert_eq!(
            Price::of(&price::Read::NotChecked("no_price_without_model"), past),
            Price::Unknown
        );
        let free = price::Read::Checked {
            outcome: capsule_engine::guard::Outcome::Allow,
            constraints: Vec::new(),
            refused_by: None,
            input: Some(0),
            output: Some(0),
        };
        assert_eq!(Price::of(&free, past), Price::Event(0, 0));
    }
}
