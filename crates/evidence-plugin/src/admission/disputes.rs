//! The disputes rule (#272, proposal B): off unless the node owner turns it
//! on. With it on, a peer this node holds at least `number` contradicted
//! referee verdicts about, inside [`super::base::DISPUTE_PERIOD_DAYS`], is a
//! NO, and the decision cites them.
//!
//! The verdicts are the ones [`crate::verdict_counts::fold`] counts (signature
//! checked, asked for or issued by this node). Unlike the disputes row, the
//! rule blocks, so a verdict counts here only when its sealed time reads and
//! lies inside the period.

use std::collections::BTreeSet;

use chrono::{DateTime, Duration, Utc};

use super::base::{HeldVerdict, DISPUTE_PERIOD_DAYS};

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
    /// The rule the two settings give; `None` while it is off, the default. A
    /// switch that is not `on` or `off`, or with it on a number that is not a
    /// whole number of at least [`MIN_NUMBER`], is an error.
    pub fn parse(on: Option<&str>, number: Option<&str>) -> anyhow::Result<Option<Self>> {
        match on.map(str::trim).filter(|v| !v.is_empty()) {
            None => return Ok(None),
            Some(v) if v.eq_ignore_ascii_case("off") => return Ok(None),
            Some(v) if v.eq_ignore_ascii_case("on") => {}
            Some(v) => anyhow::bail!("{ON_SETTING} must be `on` or `off`, not {v:?}"),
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

    /// The capsule ids of the verdicts that make a NO; `None` below the number.
    pub fn met<'a>(&self, held: &'a [HeldVerdict], now: DateTime<Utc>) -> Option<Vec<&'a str>> {
        let oldest = now - Duration::days(DISPUTE_PERIOD_DAYS);
        let mut counted = BTreeSet::new();
        let ids: Vec<&str> = held
            .iter()
            .filter(|v| v.adverse && v.at.is_some_and(|at| at >= oldest && at <= now))
            // What counts once. For once per pair of answers, whichever
            // referee judged it: `v.pair.clone()`.
            .filter(|v| counted.insert((v.referee.clone(), v.pair.clone())))
            .map(|v| v.id.as_str())
            .collect();
        (ids.len() >= self.number).then_some(ids)
    }
}
