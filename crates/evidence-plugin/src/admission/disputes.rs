//! The disputes rule (#272, proposal B): off unless the node owner turns it
//! on. With it on, a peer this node holds contradicted referee verdicts about
//! on at least `number` separate occasions, inside
//! [`super::base::DISPUTE_PERIOD_DAYS`], is a NO, and the decision cites them.
//!
//! An occasion is one pair of answers, however many referees judged it. A pair
//! counts when a verdict on it says `contradicted` of the peer and none says
//! `corroborated`; an `inconclusive` beside it does not cancel it. The
//! verdicts are the ones [`crate::verdict_counts::rulings`] reads (signature
//! checked, asked for or issued by this node). Unlike the disputes row, the
//! rule blocks, so a contradicted verdict counts only when its sealed time
//! reads and lies inside the period.
//!
//! While the book does not read whole there are no rulings and the rule
//! refuses no one: a line that does not read may be the `corroborated` that
//! cancels a pair. The disputes row reads `not_read` in that decision.

use std::collections::BTreeMap;

use chrono::{DateTime, Duration, Utc};

use super::base::{Ruling, DISPUTE_PERIOD_DAYS};
use crate::verdict_counts::{CONTRADICTED, CORROBORATED};

pub const ON_SETTING: &str = "CAPSULES_ADMISSION_DISPUTES_NO";
pub const NUMBER_SETTING: &str = "CAPSULES_ADMISSION_DISPUTES_AT";

/// The default, and the lowest number that can be set.
pub const MIN_NUMBER: usize = 5;

/// The rule as the node owner turned it on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Threshold {
    pub number: usize,
}

impl Threshold {
    /// Whether the switch reads `on`; anything but `on`, `off` or unset is an
    /// error.
    pub fn switched_on(on: Option<&str>) -> anyhow::Result<bool> {
        match on.map(str::trim).filter(|v| !v.is_empty()) {
            None => Ok(false),
            Some(v) if v.eq_ignore_ascii_case("off") => Ok(false),
            Some(v) if v.eq_ignore_ascii_case("on") => Ok(true),
            Some(v) => anyhow::bail!("{ON_SETTING} must be `on` or `off`, not {v:?}"),
        }
    }

    /// The rule the two settings give; `None` while it is off, the default,
    /// and the number is then not looked at. With it on, a number that is not
    /// a whole number of at least [`MIN_NUMBER`] is an error.
    pub fn parse(on: Option<&str>, number: Option<&str>) -> anyhow::Result<Option<Self>> {
        if !Self::switched_on(on)? {
            return Ok(None);
        }
        let number = match number.map(str::trim).filter(|v| !v.is_empty()) {
            None => MIN_NUMBER,
            Some(v) => v
                .parse::<usize>()
                .ok()
                .filter(|n| *n >= MIN_NUMBER)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "{NUMBER_SETTING} must be a whole number, {MIN_NUMBER} or more, not {v:?}"
                    )
                })?,
        };
        Ok(Some(Self { number }))
    }

    /// The counted pairs, each as the capsule ids of every verdict held on it;
    /// `None` below the number.
    pub fn met<'a>(&self, held: &'a [Ruling], now: DateTime<Utc>) -> Option<Vec<Vec<&'a str>>> {
        let oldest = now - Duration::days(DISPUTE_PERIOD_DAYS);
        let mut pairs: BTreeMap<&[String; 2], Vec<&Ruling>> = BTreeMap::new();
        for ruling in held {
            pairs.entry(&ruling.pair).or_default().push(ruling);
        }
        let counted: Vec<Vec<&str>> = pairs
            .values()
            .filter(|on_pair| {
                on_pair.iter().any(|r| {
                    r.bucket == CONTRADICTED && r.at.is_some_and(|at| at >= oldest && at <= now)
                }) && !on_pair.iter().any(|r| r.bucket == CORROBORATED)
            })
            .map(|on_pair| on_pair.iter().map(|r| r.id.as_str()).collect())
            .collect();
        (counted.len() >= self.number).then_some(counted)
    }
}
