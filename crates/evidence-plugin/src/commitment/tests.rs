use super::*;
use crate::evidence_request_parity::{corpus_ledger_dir, NODE_KEY_SEED};
use crate::requester_auth::{Keys, ReplayCache};
use std::collections::BTreeMap;
use std::collections::BTreeSet;

const NOW: &str = "2026-10-28T00:00:00Z";
pub(crate) const NODE: &str = "16a607c33006dd4243cb2347c4bdbaa5129a590b5257eea62ac5047abcf87864";

fn key() -> SigningKey {
    SigningKey::from_bytes(&NODE_KEY_SEED)
}

pub(crate) fn defaults() -> Policy {
    Policy::from_settings(|_| None)
}

/// A commitment over the parity corpus, signed by its node, under `policy`.
pub(crate) fn built(policy: &Policy) -> Signed {
    let dir = tempfile::tempdir().unwrap();
    corpus_ledger_dir(dir.path(), &key());
    built_over(dir.path(), policy)
}

/// A commitment over the ledger in `dir`, signed by the node, under `policy`.
fn built_over(dir: &std::path::Path, policy: &Policy) -> Signed {
    over(dir, policy, |r| {
        build(r, NODE, policy, None, None, ANSWERS_WITHIN).unwrap()
    })
}

/// `f` with the node's responder over the ledger in `dir` under `policy`.
fn over<T>(dir: &std::path::Path, policy: &Policy, f: impl FnOnce(&Responder<'_>) -> T) -> T {
    let key = key();
    let digest = policy.digest(&key);
    let announced = BTreeMap::new();
    let replay = ReplayCache::default();
    let responder = Responder {
        ledger_dir: dir,
        signing_key: &key,
        now: NOW,
        history_segments: policy.history_segments,
        share_standard_history: policy.share_standard_history,
        share_exchange_corroboration: policy.share_exchange_corroboration,
        share_settlement_count: true,
        keys: Keys {
            announced: &announced,
            configured: None,
            own_key: None,
        },
        replay: &replay,
        node_id: Some(NODE),
        policy_digest: Some(&digest),
    };
    f(&responder)
}

/// `signed` with `edit` applied to its commitment, signed again.
fn resigned(signed: &Signed, edit: impl FnOnce(&mut Value)) -> Signed {
    let mut doc = signed.commitment.clone();
    edit(&mut doc);
    Signed {
        commitment: sign(doc, &key()),
        policy: signed.policy.clone(),
    }
}

/// `signed` with `edit` applied to its stapled card, carried and signed
/// again: only the staple's own checks can refuse it.
fn restapled(signed: &Signed, edit: impl FnOnce(&mut Value)) -> Signed {
    resigned(signed, |d| {
        let mut card: Value = serde_json::from_slice(
            &base64::engine::general_purpose::STANDARD
                .decode(d["history_cards"][0]["bytes"].as_str().unwrap())
                .unwrap(),
        )
        .unwrap();
        edit(&mut card);
        let raw = serde_json::to_vec(&card).unwrap();
        d["history_cards"][0]["bytes"] =
            json!(base64::engine::general_purpose::STANDARD.encode(&raw));
        d["history_cards"][0]["sha256"] = json!(hex::encode(Sha256::digest(&raw)));
    })
}

#[test]
fn the_default_settings_give_exactly_the_pinned_policy_file() {
    let pinned: Value = serde_json::from_str(DEFAULT_POLICY).unwrap();
    assert_eq!(defaults().body(), pinned);
    // The file is the body as the plugin would print it, so it can be read
    // as the documentation of the default.
    assert_eq!(
        DEFAULT_POLICY,
        format!("{}\n", serde_json::to_string_pretty(&pinned).unwrap())
    );
}

#[test]
fn every_switch_changes_the_policy_and_its_digest() {
    let key = key();
    // Under a key that serves Service History: with none, the member has
    // nothing `share_standard_history` could add.
    let serving = |p: Policy| Policy {
        service_history: true,
        service_history_revision: crate::service_history::Revision::One,
        ..p
    };
    let default_digest = serving(defaults()).digest(&key);
    for (env, value) in [
        (share_policy::ENV_RECORD_AT_COMPLETION, "off"),
        (share_policy::ENV_HISTORY_SEGMENTS, "off"),
        (share_policy::ENV_STANDARD_HISTORY, "on"),
        (share_policy::ENV_EXCHANGE_CORROBORATION, "off"),
        (share_policy::ENV_ADVERTISE_EVIDENCE_REQUESTS, "on"),
        (share_policy::ENV_ADJUDICATIONS, "off"),
        (share_policy::ENV_SETTLEMENT_COUNT, "off"),
    ] {
        let policy = Policy::from_settings(|e| (e == env).then(|| value.to_string()));
        assert_ne!(policy, defaults(), "{env}={value}");
        assert_ne!(
            serving(policy).digest(&key),
            default_digest,
            "{env}={value}"
        );
    }
}

#[test]
fn a_value_the_plugin_does_not_know_is_stated_as_it_is_read() {
    // An unknown `share_history_segments` is read as off, and the policy
    // says off, never the value the operator typed.
    let policy = Policy::from_settings(|e| {
        (e == share_policy::ENV_HISTORY_SEGMENTS).then(|| "everyone".to_string())
    });
    assert_eq!(
        policy.pack().tiers.counterparty.answers,
        [
            "deal_half",
            "adjudication",
            crate::exchange_corroboration::DEFINITION_DIGEST
        ]
    );
}

#[test]
fn peers_is_signed_and_answered_as_counterparties() {
    let peers = Policy::from_settings(|e| {
        (e == share_policy::ENV_HISTORY_SEGMENTS).then(|| " Peers ".to_string())
    });
    assert_eq!(peers.history_segments, "counterparties");
    assert!(peers.history_segments_narrowed);
    assert!(!defaults().history_segments_narrowed);
    assert_eq!(peers.body(), defaults().body());
}

/// The profile's migration table, as its shared vectors read this plugin's
/// earlier member (evidencebook `testdata/disclosure-pack/shapes.json`): the
/// same settings give a member whose tiers list exactly that.
#[test]
fn the_pack_lists_what_the_profile_reads_from_the_earlier_member() {
    let shapes: Value = serde_json::from_str(include_str!(
        "../../../../vectors/disclosure-pack/shapes.json"
    ))
    .unwrap();
    let mut read = 0;
    for shape in shapes.as_array().unwrap() {
        let name = shape["name"].as_str().unwrap();
        if !name.starts_with("mesh plugin") {
            continue;
        }
        read += 1;
        let earlier = &shape["policy"];
        let policy = Policy::from_settings(|env| {
            let key = match env {
                share_policy::ENV_RECORD_AT_COMPLETION => share_policy::RECORD_AT_COMPLETION_KEY,
                share_policy::ENV_HISTORY_SEGMENTS => share_policy::HISTORY_SEGMENTS_KEY,
                share_policy::ENV_STANDARD_HISTORY => share_policy::STANDARD_HISTORY_KEY,
                share_policy::ENV_EXCHANGE_CORROBORATION => {
                    share_policy::EXCHANGE_CORROBORATION_KEY
                }
                share_policy::ENV_ADVERTISE_EVIDENCE_REQUESTS => {
                    share_policy::ADVERTISE_EVIDENCE_REQUESTS_KEY
                }
                share_policy::ENV_ADJUDICATIONS => share_policy::ADJUDICATIONS_KEY,
                // The earlier member predates the settlement count, which
                // the profile's migration table does not read.
                share_policy::ENV_SETTLEMENT_COUNT => return Some("off".to_string()),
                _ => return None,
            };
            earlier[key].as_str().map(str::to_string)
        });
        // A shape that shares Service History says which definitions its
        // book's key serves (`/3` and `/4` is `Revision::One`, `/5` and `/6`
        // is `Revision::Three`); any other pair, or a missing one, fails.
        let sharing = name.contains("Service History");
        let revision = if sharing {
            let served: [String; 2] =
                serde_json::from_value(shape["service_history_served"].clone())
                    .unwrap_or_else(|_| panic!("{name}: no service_history_served pair"));
            [
                crate::service_history::Revision::One,
                crate::service_history::Revision::Three,
            ]
            .into_iter()
            // The shape names the pair every revision serves; `/7` is a third
            // `/3` definition beyond it.
            .find(|r| {
                crate::service_history::definition_digests(*r)
                    .into_iter()
                    .take(2)
                    .map(str::to_string)
                    .eq(served.iter().cloned())
            })
            .unwrap_or_else(|| panic!("{name}: served digests are neither revision's"))
        } else {
            assert!(shape.get("service_history_served").is_none(), "{name}");
            crate::service_history::Revision::One
        };
        let policy = Policy {
            service_history: sharing,
            service_history_revision: revision,
            ..policy
        };
        let tiers = policy.pack().tiers;
        let set = |listed: &[String]| listed.iter().cloned().collect::<BTreeSet<_>>();
        for (tier, listed) in [
            ("stranger", &tiers.stranger.answers),
            ("identified", &tiers.identified.answers),
            ("counterparty", &tiers.counterparty.answers),
        ] {
            let mut expected: Vec<String> =
                serde_json::from_value(shape["reads"][tier].clone()).unwrap();
            // This plugin answers a counterparty both Service History
            // definitions its key serves under every setting, which the
            // shape's counterparty tier does not read (profile s3).
            if tier == "counterparty" && policy.service_history {
                expected.extend(
                    crate::service_history::definition_digests(policy.service_history_revision)
                        .into_iter()
                        .map(str::to_string),
                );
            }
            assert_eq!(set(listed), set(&expected), "{name}: {tier}");
        }
        for kept in shape["reads"]["kept_as_settings"].as_array().unwrap() {
            let kept = kept.as_str().unwrap();
            assert_eq!(policy.body()["settings"][kept], earlier[kept], "{name}");
        }
    }
    assert_eq!(read, 4, "the plugin's four shapes");
}

/// The settlement count (`settlement-disclosure/mesh-v1`) is listed in the
/// identified tier while the plugin's own `share_settlement_count` is on, a
/// default node included, and never when it is off (#586). The profile's
/// default column gives a node only `exchange_corroboration/1`.
#[test]
fn the_settlement_count_is_listed_in_identified_while_the_switch_is_on() {
    let digest = crate::evidence_artifact::settlement_count::DEFINITION_DIGEST;
    let lists = |p: &Policy| {
        let tiers = p.pack().tiers;
        let has = |a: &[String]| a.iter().any(|a| a == digest);
        (
            has(&tiers.identified.answers),
            has(&tiers.stranger.answers),
            has(&tiers.counterparty.answers),
        )
    };
    assert!(defaults().share_settlement_count, "on by default");
    assert_eq!(lists(&defaults()), (true, false, false));
    for raw in ["on", "off"] {
        let policy = Policy::from_settings(|env| {
            (env == share_policy::ENV_SETTLEMENT_COUNT).then(|| raw.to_string())
        });
        assert_eq!(lists(&policy).0, raw == "on", "{raw}");
        assert_eq!(policy.derivations().contains(&digest), raw == "on", "{raw}");
        // The signed member and the body a peer reads change together.
        assert_eq!(
            policy.body()["tiers"]["identified"]["answers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|a| a == digest),
            raw == "on"
        );
    }
    // Service History's switches do not move it.
    let no_history = Policy {
        share_standard_history: false,
        ..defaults()
    };
    assert!(lists(&no_history).0);
}

/// Service History is listed only under a key that serves it: for a
/// counterparty always, for the identified tier only when shared.
#[test]
fn service_history_is_listed_by_the_key_and_the_switch() {
    use crate::service_history::Revision;
    let ish = [
        (
            Revision::One,
            [
                crate::service_history::DEFINITION_DIGEST,
                crate::service_history::DEFINITION_DIGEST_VERDICTS,
            ],
        ),
        (
            Revision::Three,
            [
                crate::service_history::DEFINITION_DIGEST_REV3,
                crate::service_history::DEFINITION_DIGEST_VERDICTS_REV3,
            ],
        ),
    ];
    for serves in [false, true] {
        for shared in [false, true] {
            for (key_revision, _) in ish {
                let tiers = Policy {
                    service_history: serves,
                    service_history_revision: key_revision,
                    share_standard_history: shared,
                    ..defaults()
                }
                .pack()
                .tiers;
                // A key lists its own revision's definitions, never the
                // other's (ISH §6.1 item 10).
                for (revision, digests) in ish {
                    let own = revision == key_revision;
                    for digest in digests {
                        let lists = |a: &[String]| a.iter().any(|a| a == digest);
                        assert_eq!(lists(&tiers.counterparty.answers), serves && own);
                        assert_eq!(lists(&tiers.identified.answers), serves && shared && own);
                        assert!(!lists(&tiers.stranger.answers));
                    }
                }
            }
        }
    }
}

/// Every combination of the switches signs a member the profile's reader
/// takes.
#[test]
fn every_policy_gives_a_member_the_profile_reads() {
    for bits in 0..512u32 {
        let on = |i: u32| bits & (1 << i) != 0;
        let policy = Policy {
            history_card_1: on(0),
            checkpoints: on(1),
            service_history: on(2),
            service_history_revision: crate::service_history::Revision::One,
            record_at_completion: on(3),
            history_segments: if on(4) { "counterparties" } else { "off" },
            share_standard_history: on(5),
            share_exchange_corroboration: on(6),
            share_settlement_count: on(8),
            adjudications_delivered: on(7),
            ..defaults()
        };
        let member = serde_json::to_vec(&policy.body()).unwrap();
        let read = evidencebook::policy_check::DisclosurePack::parse(&member)
            .unwrap_or_else(|e| panic!("{bits:09b}: {e}"));
        assert_eq!(read, policy.pack(), "{bits:09b}");
    }
}

#[test]
fn the_digest_is_of_the_signed_policy_file_and_does_not_change_between_signings() {
    let key = key();
    let policy = defaults();
    let bytes = policy.signed_bytes(&key);
    assert_eq!(bytes, policy.signed_bytes(&key));
    assert_eq!(policy.digest(&key), hex::encode(Sha256::digest(&bytes)));
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(doc["profile"], POLICY_PROFILE);
    assert_eq!(doc["key_id"], key_id(&key));
    assert_eq!(doc["policy"], policy.body());
    assert!(signature_verifies(&doc, &key.verifying_key()));
}

#[test]
fn the_answers_lists_are_pinned_and_follow_the_settings() {
    assert_eq!(
        *DERIVATIONS,
        [
            "checkpoints",
            "history_card/1",
            "history_card/2",
            crate::exchange_corroboration::DEFINITION_DIGEST,
            crate::service_history::DEFINITION_DIGEST,
            crate::service_history::DEFINITION_DIGEST_VERDICTS,
            crate::verdict_held::DEFINITION_DIGEST,
            crate::verdict_held::AUDIT_DEFINITION_DIGEST,
            "checkpoint_range",
            crate::evidence_artifact::settlement_count::DEFINITION_DIGEST,
            crate::service_history::DEFINITION_DIGEST_REV3,
            crate::service_history::DEFINITION_DIGEST_VERDICTS_REV3,
            crate::service_history::DEFINITION_DIGEST_AUDITS,
        ]
    );
    assert_eq!(
        defaults().subjects(),
        [
            "checkpoints",
            "checkpoint_range",
            "full_history",
            "record",
            "exchange",
            "correlation"
        ]
    );
    let off = Policy::from_settings(|e| {
        (e == share_policy::ENV_HISTORY_SEGMENTS).then(|| "off".to_string())
    });
    assert_eq!(
        off.subjects(),
        ["checkpoints", "checkpoint_range", "full_history"]
    );
    let signed = built(&off);
    assert_eq!(
        signed.commitment["answers"]["subjects"],
        json!(["checkpoints", "checkpoint_range", "full_history"])
    );
    // A key that serves no Service History (ISH §6.1 item 9) lists neither
    // of its definitions; one that does lists every derivation.
    let ish = [
        crate::service_history::DEFINITION_DIGEST,
        crate::service_history::DEFINITION_DIGEST_VERDICTS,
        crate::service_history::DEFINITION_DIGEST_REV3,
        crate::service_history::DEFINITION_DIGEST_VERDICTS_REV3,
        crate::service_history::DEFINITION_DIGEST_AUDITS,
    ];
    let without: Vec<&str> = DERIVATIONS
        .iter()
        .copied()
        .filter(|d| !ish.contains(d))
        .collect();
    assert_eq!(signed.commitment["answers"]["derivations"], json!(without));
    let serving = Policy {
        service_history: true,
        service_history_revision: crate::service_history::Revision::One,
        ..off
    };
    // A key serves one revision: the `/1` key lists `service_history/3` and
    // `/4`, never `/5` and `/6`, and the `/3` key the reverse (ISH §6.1
    // item 10).
    let without_rev3: Vec<&str> = DERIVATIONS
        .iter()
        .copied()
        .filter(|d| !ish[2..].contains(d))
        .collect();
    assert_eq!(
        built(&serving).commitment["answers"]["derivations"],
        json!(without_rev3)
    );
    let serving_3 = Policy {
        service_history_revision: crate::service_history::Revision::Three,
        ..serving
    };
    let without_rev1: Vec<&str> = DERIVATIONS
        .iter()
        .copied()
        .filter(|d| !ish[..2].contains(d))
        .collect();
    assert_eq!(
        built(&serving_3).commitment["answers"]["derivations"],
        json!(without_rev1)
    );
}

/// The ledger sizes either side of the answer cap (loop lab-1 at 315
/// checkpoints still served `history_card/1`, lab-3 at 375 was refused).
fn fits_over(long: usize) -> bool {
    fit_over(long).history_card_1
}

/// What fits over a ledger of `long` checkpoints.
fn fit_over(long: usize) -> Fit {
    let dir = tempfile::tempdir().unwrap();
    crate::evidence_request_parity::long_ledger_dir(dir.path(), &key(), long);
    answers_fit(dir.path(), &key(), NOW)
}

/// A node stops naming `history_card/1` exactly when its full answer would
/// be refused for size, so its policy never promises what it refuses
/// (capsules-plugin#70); `/2` stays named, and the digest moves with it.
#[test]
fn history_card_1_is_named_until_its_full_answer_would_not_fit() {
    assert!(fits_over(50));
    assert!(!fits_over(500));
    let long = Policy {
        history_card_1: false,
        ..defaults()
    };
    assert_ne!(long.digest(&key()), defaults().digest(&key()));
    assert_eq!(
        long.body()["tiers"]["stranger"]["answers"],
        json!(["checkpoints", "history_card/2", "checkpoint_range"])
    );
    assert!(!long.derivations().contains(&"history_card/1"));
    assert!(long.derivations().contains(&"history_card/2"));
    let dir = tempfile::tempdir().unwrap();
    crate::evidence_request_parity::long_ledger_dir(dir.path(), &key(), 500);
    let signed = built_over(dir.path(), &long);
    assert_eq!(
        signed.commitment["answers"]["derivations"],
        json!(long.derivations())
    );
    assert_eq!(verify(&signed), Vec::<String>::new());
}

/// The wiring: `with_responder` over a real node's state hands out the
/// policy that drops `history_card/1` once the log is past the cap, and the
/// measurement follows the log (a short log keeps it; a cached "does not
/// fit" stays).
#[test]
fn the_responder_policy_follows_the_log() {
    let dir = tempfile::tempdir().unwrap();
    let capsules =
        crate::capsule_evidence::CapsuleState::open(dir.path(), "node-under-test").unwrap();
    let named = |capsules: &crate::capsule_evidence::CapsuleState| {
        with_responder(capsules, NOW, None, |_, policy| {
            (
                policy.history_card_1,
                policy.body()["tiers"]["stranger"]["answers"].clone(),
            )
        })
    };
    crate::evidence_request_parity::long_ledger_dir(
        capsules.ledger_dir(),
        capsules.signing_key(),
        50,
    );
    let (named_1, safe) = named(&capsules);
    assert!(named_1);
    assert_eq!(
        safe,
        json!([
            "checkpoints",
            "history_card/1",
            "history_card/2",
            "checkpoint_range"
        ])
    );
    crate::evidence_request_parity::long_ledger_dir(
        capsules.ledger_dir(),
        capsules.signing_key(),
        500,
    );
    let (named_1, safe) = named(&capsules);
    assert!(!named_1);
    assert_eq!(safe, json!(["history_card/2", "checkpoint_range"]));
    assert!(!named(&capsules).0, "a log that does not fit stays so");
    crate::evidence_request_parity::long_ledger_dir(
        capsules.ledger_dir(),
        capsules.signing_key(),
        501,
    );
    assert!(!named(&capsules).0, "and stays so as the log grows");
}

/// A measurement is stamped with the witness receipts as well as the
/// checkpoint count, since receipts ride in the answer: one more receipt on
/// the same checkpoints measures again. (A receipt is simulated by a cache
/// entry whose stamp differs from the log's only in its receipt count.)
#[test]
fn a_measurement_at_another_receipt_count_is_measured_again() {
    let dir = tempfile::tempdir().unwrap();
    let capsules =
        crate::capsule_evidence::CapsuleState::open(dir.path(), "node-under-test").unwrap();
    crate::evidence_request_parity::long_ledger_dir(
        capsules.ledger_dir(),
        capsules.signing_key(),
        500,
    );
    let stale = ((500, 1), Fit::ALL);
    CACHE
        .lock()
        .unwrap()
        .get_or_insert_with(Default::default)
        .insert(capsules.ledger_dir().to_path_buf(), stale);
    assert!(
        !answers_fit(capsules.ledger_dir(), capsules.signing_key(), NOW).history_card_1,
        "a count-only cache would have kept the stale fit"
    );
}

/// A request declined for being busy is answered before the ledger is read:
/// naming the policy for it reads no index, and names what was last measured.
#[test]
fn a_busy_request_reads_no_ledger_for_the_policy() {
    let dir = tempfile::tempdir().unwrap();
    let capsules =
        crate::capsule_evidence::CapsuleState::open(dir.path(), "node-under-test").unwrap();
    crate::evidence_request_parity::long_ledger_dir(
        capsules.ledger_dir(),
        capsules.signing_key(),
        500,
    );
    let busy_names_1 = |capsules: &crate::capsule_evidence::CapsuleState| {
        let before = crate::evidence_log::index_reads();
        let named = with_responder_for(capsules, NOW, None, false, true, |_, policy| {
            policy.history_card_1
        });
        assert_eq!(
            crate::evidence_log::index_reads(),
            before,
            "a busy request read the ledger"
        );
        named
    };
    assert!(busy_names_1(&capsules), "nothing measured yet names /1");
    assert!(!with_responder(&capsules, NOW, None, |_, p| p.history_card_1));
    assert!(!busy_names_1(&capsules), "then it names what was measured");
}

/// A checkpoint key is taken only from a commitment that verifies and is the
/// responder's; with none named, there is none to take.
#[test]
fn a_checkpoint_key_is_taken_only_from_a_verified_commitment_of_the_responder() {
    let signed = built(&defaults());
    let responder = key_id(&key());
    // This node's cards name its own key.
    assert_eq!(
        checkpoint_key_of(&signed, &responder).unwrap(),
        Some(key().verifying_key())
    );
    // A card that names another key is the key the checkpoints are checked under.
    let other = SigningKey::from_bytes(&[7u8; 32]).verifying_key();
    let split = resigned(&signed, |c| {
        c["history_cards"][0]["checkpoint_key"] =
            json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(spki(&other)));
    });
    assert_eq!(checkpoint_key_of(&split, &responder).unwrap(), Some(other));
    // Another node's commitment, and a commitment that does not verify, name
    // no key.
    assert!(checkpoint_key_of(&split, &"00".repeat(32)).is_err());
    let mut tampered = split.clone();
    tampered.commitment["human_gated"] = json!(true);
    assert!(checkpoint_key_of(&tampered, &responder)
        .unwrap_err()
        .contains("does not verify"));
    // Cards that disagree (two keys, or only some naming one) are ambiguous.
    let b64 =
        |k: &VerifyingKey| json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(spki(k)));
    let third = SigningKey::from_bytes(&[8u8; 32]).verifying_key();
    let card = |k: Option<&VerifyingKey>| match k {
        Some(k) => json!({"checkpoint_key": b64(k)}),
        None => json!({}),
    };
    assert_eq!(
        checkpoint_key_of_cards(&[card(Some(&other)), card(Some(&other))]).unwrap(),
        Some(other)
    );
    assert!(
        checkpoint_key_of_cards(&[card(Some(&other)), card(Some(&third))])
            .unwrap_err()
            .contains("different checkpoint keys")
    );
    assert!(checkpoint_key_of_cards(&[card(Some(&other)), card(None)])
        .unwrap_err()
        .contains("only some"));
    // No card names one: checkpoints are signed by the evidence key.
    let none = resigned(&signed, |c| {
        c["history_cards"][0]
            .as_object_mut()
            .unwrap()
            .remove("checkpoint_key");
    });
    assert_eq!(checkpoint_key_of(&none, &responder).unwrap(), None);
}

#[test]
fn a_built_commitment_has_exactly_the_members_and_verifies() {
    let signed = built(&defaults());
    let doc = &signed.commitment;
    assert_eq!(verify(&signed), Vec::<String>::new());
    let mut members: Vec<&str> = doc
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    let mut schema: Vec<&str> = super::schema(&doc["profile"])
        .iter()
        .map(|(n, _)| *n)
        .collect();
    schema.sort_unstable();
    assert_eq!(members, schema);
    assert_eq!(doc["profile"], "evidence-commitment/1");
    assert_eq!(doc["node_id"], NODE);
    assert_eq!(doc["key_id"], key_id(&key()));
    assert_eq!(doc["issued_at"], NOW);
    assert_eq!(doc["ask"]["endpoint"], format!("mesh:{NODE}"));
    assert_eq!(doc["lcap"]["policy_uri"], format!("policies/{NODE}.json"));
    assert_eq!(doc["lcap"]["policy_digest"], defaults().digest(&key()));
    assert_eq!(doc["human_gated"], false);
    assert_eq!(doc["answers_within"], ANSWERS_WITHIN);
}

/// The controller binding is named by its digest alone, only when given,
/// and any other shape of the member is refused (loop's `OPTIONAL`).
#[test]
fn a_controller_binding_is_named_by_its_digest_alone() {
    let digest = "ab".repeat(32);
    let signed = resigned(&built(&defaults()), |d| {
        d[CONTROLLER_BINDING] = json!({ "digest": digest })
    });
    assert_eq!(verify(&signed), Vec::<String>::new());
    assert!(built(&defaults())
        .commitment
        .get(CONTROLLER_BINDING)
        .is_none());
    for (value, says) in [
        (
            json!({"digest": "AB".repeat(32)}),
            "controller_binding.digest is not a sha256",
        ),
        (json!({}), "missing controller_binding.digest"),
        (
            json!({"digest": digest, "keys": [digest]}),
            "unknown field controller_binding.keys",
        ),
        (json!(digest), "controller_binding has the wrong type"),
    ] {
        let bad = resigned(&built(&defaults()), |d| {
            d[CONTROLLER_BINDING] = value.clone()
        });
        let problems = verify(&bad);
        assert!(
            problems.iter().any(|p| p.contains(says)),
            "{says}: {problems:?}"
        );
    }
}

#[test]
fn the_checkpoint_is_the_latest_and_the_staple_is_what_a_stranger_gets() {
    let dir = tempfile::tempdir().unwrap();
    let cps = corpus_ledger_dir(dir.path(), &key());
    let signed = built(&defaults());
    let raw = |member: &str| {
        let entry = match member {
            "history_card" => &signed.commitment["history_cards"][0],
            m => &signed.commitment[m],
        };
        base64::engine::general_purpose::STANDARD
            .decode(entry["bytes"].as_str().unwrap())
            .unwrap()
    };
    // A checkpoint's anchor digest is the SHA-256 of its statement.
    let latest = cps.last().unwrap().anchor();
    assert_eq!(hex::encode(Sha256::digest(raw("checkpoint"))), latest);
    let staple: Value = serde_json::from_slice(&raw("history_card")).unwrap();
    assert_eq!(staple["profile"], STAPLE_PROFILE);
    assert_eq!(staple["derivation"], "history_card/2");
    assert_eq!(staple["responder"], key_id(&key()));
    assert_eq!(staple["anchor"]["digest"], latest);
}

/// The staple is L0 (`history_card/2`) on every setting (Steven, 2026-11-01:
/// a node staples L0 in its commitment; plugin#241). No switch widens it:
/// with standard history and advertising both on, the stapled card is
/// byte for byte the one the default settings give, and so carries no
/// Service History.
#[test]
fn no_setting_changes_the_staple() {
    let on = Policy::from_settings(|env| {
        [
            share_policy::ENV_STANDARD_HISTORY,
            share_policy::ENV_ADVERTISE_EVIDENCE_REQUESTS,
        ]
        .contains(&env)
        .then(|| "on".to_string())
    });
    assert!(on.share_standard_history && on.advertise_evidence_requests);
    let (plain, wide) = (built(&defaults()), built(&on));
    assert_ne!(
        plain.commitment["lcap"]["policy_digest"], wide.commitment["lcap"]["policy_digest"],
        "the settings are in the signed policy"
    );
    assert_eq!(
        plain.commitment["history_cards"],
        wide.commitment["history_cards"]
    );
    assert_eq!(
        plain.commitment["history_cards"][0]["derivation"],
        "history_card/2"
    );
    for signed in [&plain, &wide] {
        // verify() enforces the exact SCHEMA member set, so a wider policy
        // adds no member above L0.
        assert_eq!(verify(signed), Vec::<String>::new());
        let raw = base64::engine::general_purpose::STANDARD
            .decode(
                signed.commitment["history_cards"][0]["bytes"]
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
        let text = String::from_utf8(raw).unwrap();
        assert!(!text.contains("service_history") && !text.contains("standard_history"));
    }
}

#[test]
fn no_checkpoint_means_no_commitment() {
    let dir = tempfile::tempdir().unwrap();
    let key = key();
    let announced = BTreeMap::new();
    let replay = ReplayCache::default();
    let policy = defaults();
    let responder = Responder {
        ledger_dir: dir.path(),
        signing_key: &key,
        now: NOW,
        history_segments: policy.history_segments,
        share_standard_history: false,
        share_exchange_corroboration: false,
        share_settlement_count: true,
        keys: Keys {
            announced: &announced,
            configured: None,
            own_key: None,
        },
        replay: &replay,
        node_id: Some(NODE),
        policy_digest: None,
    };
    let err = build(&responder, NODE, &policy, None, None, ANSWERS_WITHIN).unwrap_err();
    assert!(err.why.contains("no checkpoint"), "{err:?}");
    assert!(!err.lasting);
}

#[test]
fn the_wire_form_round_trips_the_policy_bytes_exactly() {
    let signed = built(&defaults());
    assert_eq!(Signed::from_wire(&signed.to_wire()).unwrap(), signed);
}

#[test]
fn each_tampering_is_refused() {
    let signed = built(&defaults());
    let cases: Vec<(&str, Signed)> = vec![
        ("a member changed after signing", {
            let mut s = signed.clone();
            s.commitment["human_gated"] = json!(true);
            s
        }),
        (
            "an unknown member",
            resigned(&signed, |d| d["extra"] = json!("x")),
        ),
        (
            "a missing member",
            resigned(&signed, |d| {
                d.as_object_mut().unwrap().remove("answers_within");
            }),
        ),
        (
            "a count",
            resigned(&signed, |d| d["ask"]["bindings"] = json!(["12"])),
        ),
        (
            "a key named as a count",
            resigned(&signed, |d| {
                d["lcap"]["predicate_classes"] = json!({"answerCount": "x"})
            }),
        ),
        (
            "another node's policy",
            Signed {
                commitment: signed.commitment.clone(),
                policy: Policy::from_settings(|e| {
                    (e == share_policy::ENV_EXCHANGE_CORROBORATION).then(|| "off".to_string())
                })
                .signed_bytes(&key()),
            },
        ),
        ("a policy signed by another key", {
            let other = SigningKey::from_bytes(&[9; 32]);
            let mut doc: Value = serde_json::from_slice(&signed.policy).unwrap();
            doc = sign(doc, &other);
            let policy = jcs(&doc).into_bytes();
            resigned(
                &Signed {
                    commitment: signed.commitment.clone(),
                    policy: policy.clone(),
                },
                |d| d["lcap"]["policy_digest"] = json!(hex::encode(Sha256::digest(&policy))),
            )
        }),
        (
            "checkpoint bytes not their digest",
            resigned(&signed, |d| {
                d["checkpoint"]["sha256"] = json!("0".repeat(63) + "a")
            }),
        ),
        (
            "a staple presented by another",
            restapled(&signed, |card| card["responder"] = json!("ab".repeat(32))),
        ),
        (
            "a staple with no artifact and no artifact_digest",
            restapled(&signed, |card| {
                let card = card.as_object_mut().unwrap();
                card.remove("artifact");
                card.remove("artifact_digest");
            }),
        ),
        (
            "a staple whose artifact is not base64url",
            restapled(&signed, |card| card["artifact"] = json!("!!")),
        ),
        (
            "a staple whose artifact_digest is not a string",
            restapled(&signed, |card| card["artifact_digest"] = json!(null)),
        ),
        (
            "a key_id that is not spki",
            resigned(&signed, |d| d["key_id"] = json!("ab".repeat(32))),
        ),
        (
            "a duration that is not one",
            resigned(&signed, |d| d["answers_within"] = json!("PT")),
        ),
        (
            "a predicate class with no source",
            resigned(&signed, |d| {
                d["lcap"]["predicate_classes"] = json!(["performed"])
            }),
        ),
    ];
    for (name, case) in cases {
        assert!(!verify(&case).is_empty(), "{name} must be refused");
    }
}

#[test]
fn the_count_rule_splits_names_as_loop_does() {
    assert_eq!(tokens("answerCount"), ["answer", "count"]);
    assert_eq!(
        tokens("history_card.size-n"),
        ["history", "card", "size", "n"]
    );
    assert!(count_problems(&json!({"a": 3}), &mut Vec::new()).len() == 1);
    assert!(count_problems(&json!({"a": "3a"}), &mut Vec::new()).is_empty());
    // The opaque bytes are not scanned.
    assert!(count_problems(&json!({"checkpoint": {"bytes": "123"}}), &mut Vec::new()).is_empty());
}

#[test]
fn durations_and_classes_read_as_loop_reads_them() {
    for ok in ["PT1M", "P1D", "PT24H", "P1DT2H", "PT1H30M5S"] {
        assert!(is_duration(ok), "{ok}");
    }
    for bad in ["", "P", "PT", "P1DT", "1M", "PT1M1H", "PTM", "P1H"] {
        assert!(!is_duration(bad), "{bad}");
    }
    assert!(is_predicate_class("performed:counterparty_half"));
    assert!(is_predicate_class("recorded:self_attested"));
    assert!(!is_predicate_class("Performed:x"));
    assert!(!is_predicate_class("performed:"));
}

#[test]
fn a_refusal_names_the_digest_of_the_policy_it_was_refused_under() {
    let dir = tempfile::tempdir().unwrap();
    let key = key();
    corpus_ledger_dir(dir.path(), &key);
    let policy = defaults();
    let digest = policy.digest(&key);
    let announced = BTreeMap::new();
    let replay = ReplayCache::default();
    let responder = Responder {
        ledger_dir: dir.path(),
        signing_key: &key,
        now: NOW,
        history_segments: policy.history_segments,
        share_standard_history: policy.share_standard_history,
        share_exchange_corroboration: policy.share_exchange_corroboration,
        share_settlement_count: true,
        keys: Keys {
            announced: &announced,
            configured: None,
            own_key: None,
        },
        replay: &replay,
        node_id: Some(NODE),
        policy_digest: Some(&digest),
    };
    let service_history = json!({
        "subject": {"full_history": null},
        "coverage": {"min_freshness": 1},
        "derivation": crate::service_history::definition_digest(),
    });
    let bytes = serde_json::to_vec(&service_history).unwrap();
    for outcome in [
        evidence_answer::answer(&bytes, &responder),
        evidence_answer::decline_busy(&bytes, &responder),
    ] {
        let Outcome::Refused { wire, .. } = outcome else {
            panic!("a stranger is refused service_history/3 by default");
        };
        assert_eq!(wire["policy_digest"], digest);
        // The member is beside the signed ones: the refusal still checks.
        let check = evidence_request::refusal::check(&wire);
        assert!(check.conformant, "{wire}");
    }
    let signed = built(&policy);
    assert_eq!(signed.commitment["lcap"]["policy_digest"], digest);
}

/// A commitment over a ledger with a checkpoint after every line, `long`
/// lines of it.
fn long_ledger_commitment(long: usize) -> Signed {
    let dir = tempfile::tempdir().unwrap();
    crate::evidence_request_parity::long_ledger_dir(dir.path(), &key(), long);
    built_over(dir.path(), &defaults())
}

/// A node with a long ledger (loop lab-3's `history_card/1` staple made its
/// commitment 1,135,361 bytes at 375 checkpoints): the `/2` staple is a
/// sample, so the frame stays far below the 1 MiB an ordinary side-stream
/// reply may be, and verifies as a peer verifies it.
#[test]
fn a_commitment_over_a_long_ledger_is_small_and_verifies() {
    let signed = long_ledger_commitment(400);
    let size = serde_json::to_vec(&signed.to_wire()).unwrap().len();
    let ordinary = crate::mesh_evidence_bridge::MAX_SIDE_STREAM_BYTES as usize;
    assert!(
        size < ordinary / 4,
        "{size} bytes is not far below {ordinary}"
    );
    assert!(fits(&signed).is_ok());
    assert_eq!(verify(&signed), Vec::<String>::new());
}

/// Past `MAX_ANSWER_CHECKPOINTS` the `/1` card is refused whoever asks; the
/// `/2` staple is not bounded by the count (capsules-plugin#76).
#[test]
fn a_commitment_past_the_checkpoint_cap_is_still_offered() {
    let signed = long_ledger_commitment(1100);
    assert!(fits(&signed).is_ok());
    assert_eq!(verify(&signed), Vec::<String>::new());
}

#[test]
fn a_commitment_larger_than_a_peer_reads_is_not_offered() {
    let mut signed = built(&defaults());
    assert!(fits(&signed).is_ok());
    signed.policy = vec![b' '; crate::mesh_evidence_bridge::MAX_COMMITMENT_BYTES as usize];
    let err = fits(&signed).unwrap_err();
    assert!(err.contains("larger than a peer reads"), "{err}");
}

/// The staple is filed as loop's and capsule-cli's `evidence-commitment/1`
/// reads it: one card under the stream the card itself names, in the
/// `mesh-llm` community, with the key that signed the checkpoint, so a third
/// party can verify the staple offline (Mesh-LLM/capsules-plugin#266).
#[test]
fn the_staple_is_one_card_filed_under_its_own_stream_with_the_checkpoint_key() {
    let signed = built(&defaults());
    let doc = &signed.commitment;
    assert!(doc.get("history_card").is_none());
    let cards = doc["history_cards"].as_array().unwrap();
    assert_eq!(cards.len(), 1);
    let card = &cards[0];
    let raw = base64::engine::general_purpose::STANDARD
        .decode(card["bytes"].as_str().unwrap())
        .unwrap();
    assert_eq!(card["stream"], staple_stream(&raw).unwrap());
    assert_eq!(card["community"], "mesh-llm");
    assert_eq!(card["derivation"], "history_card/2");
    assert_eq!(card["sha256"], hex::encode(Sha256::digest(&raw)));
    let spki = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(card["checkpoint_key"].as_str().unwrap())
        .unwrap();
    assert_eq!(spki, super::spki(&key().verifying_key()));
}

/// loop's closed list (`COMMUNITIES`): a card in any of its three
/// communities is read, one test per name (Mesh-LLM/capsules-plugin#320).
#[test]
fn a_card_in_each_of_loops_communities_is_accepted() {
    for community in ["mesh-llm", "muse", "goose"] {
        let signed = resigned(&built(&defaults()), |d| {
            d["history_cards"][0]["community"] = json!(community)
        });
        let problems = verify(&signed);
        assert!(
            !problems.iter().any(|p| p.contains("community")),
            "{community}: {problems:?}"
        );
    }
}

#[test]
fn a_card_that_is_not_filed_as_loop_files_it_is_refused() {
    for (edit, says) in [
        (
            (|c: &mut Value| c["stream"] = json!("other/stream")) as fn(&mut Value),
            "stream is not the card's own evidence_stream",
        ),
        (
            |c| c["stream"] = json!("../x"),
            "stream must be a plain log id",
        ),
        (
            |c| c["stream"] = json!(null),
            "stream must be a plain log id",
        ),
        (
            |c| c["community"] = json!("nowhere"),
            "not a known community",
        ),
        (|c| c["community"] = json!("Goose"), "not a known community"),
        (|c| c["community"] = json!(""), "not a known community"),
        (|c| c["community"] = json!(5), "not a known community"),
        (|c| c["community"] = json!(null), "not a known community"),
        (|c| c["checkpoint_key"] = json!("AAAA"), "checkpoint_key"),
        (
            |c| c["extra"] = json!("x"),
            "unknown field history_cards[0].extra",
        ),
        (
            |c| {
                c.as_object_mut().unwrap().remove("community");
            },
            "missing history_cards[0].community",
        ),
    ] {
        let bad = resigned(&built(&defaults()), |d| edit(&mut d["history_cards"][0]));
        let problems = verify(&bad);
        assert!(
            problems.iter().any(|p| p.contains(says)),
            "{says}: {problems:?}"
        );
    }
    let empty = resigned(&built(&defaults()), |d| d["history_cards"] = json!([]));
    assert!(verify(&empty)
        .iter()
        .any(|p| p.contains("at least one card")));
}

/// A node's own `history_card/1` answer to a stranger at its latest
/// checkpoint, as a peer that still staples `/1` carries it.
fn real_history_card_1(dir: &std::path::Path) -> Vec<u8> {
    let key = key();
    let policy = defaults();
    let digest = policy.digest(&key);
    let announced = BTreeMap::new();
    let replay = ReplayCache::default();
    let responder = Responder {
        ledger_dir: dir,
        signing_key: &key,
        now: NOW,
        history_segments: policy.history_segments,
        share_standard_history: policy.share_standard_history,
        share_exchange_corroboration: policy.share_exchange_corroboration,
        share_settlement_count: true,
        keys: Keys {
            announced: &announced,
            configured: None,
            own_key: None,
        },
        replay: &replay,
        node_id: Some(NODE),
        policy_digest: Some(&digest),
    };
    let (_, anchor) = latest_checkpoint(&responder).unwrap();
    let request = json!({
        "subject": {"full_history": null},
        "coverage": {"expected_pin": anchor},
        "derivation": "history_card/1",
    });
    match evidence_answer::answer(&serde_json::to_vec(&request).unwrap(), &responder) {
        Outcome::Answered { wire, .. } => serde_json::to_vec(&wire).unwrap(),
        other => panic!("{other:?}"),
    }
}

/// A peer that still signs `/0` is read as before: one `history_card`, a
/// genuine `history_card/1` answer; a `/2` answer under the `/0` label is
/// refused.
#[test]
fn a_legacy_zero_commitment_still_verifies() {
    let dir = tempfile::tempdir().unwrap();
    corpus_ledger_dir(dir.path(), &key());
    let one = real_history_card_1(dir.path());
    let legacy = |staple: &[u8]| {
        resigned(&built_over(dir.path(), &defaults()), |d| {
            d.as_object_mut().unwrap().remove("history_cards");
            d["profile"] = json!("evidence-commitment/0");
            d["history_card"] = json!({
                "derivation": "history_card/1",
                "sha256": hex::encode(Sha256::digest(staple)),
                "bytes": base64::engine::general_purpose::STANDARD.encode(staple),
            });
        })
    };
    assert_eq!(verify(&legacy(&one)), Vec::<String>::new());
    let two = base64::engine::general_purpose::STANDARD
        .decode(
            built_over(dir.path(), &defaults()).commitment["history_cards"][0]["bytes"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
    assert!(verify(&legacy(&two)).iter().any(|p| p.contains("declares")));
}

/// The derivation a card entry declares is the one its answer names.
#[test]
fn a_staple_declaring_one_card_and_carrying_the_other_is_refused() {
    let signed = resigned(&built(&defaults()), |d| {
        d["history_cards"][0]["derivation"] = json!("history_card/1")
    });
    assert!(verify(&signed).iter().any(|p| p.contains("declares")));
}

/// A staple whose result names no `evidence_stream` cannot be filed under
/// any stream: `null` for both sides is not a match.
#[test]
fn a_staple_that_names_no_stream_is_refused_even_under_a_null_stream() {
    let signed = restapled(&built(&defaults()), |card| {
        card["artifact"] = json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"{}"));
        card["artifact_digest"] = json!(hex::encode(Sha256::digest(b"{}")));
    });
    // As filed under a stream, the staple is refused for naming none.
    let named = resigned(&signed, |d| d["history_cards"][0]["stream"] = json!("a"));
    assert!(verify(&named)
        .iter()
        .any(|p| p.contains("stream is not the card's own evidence_stream")));
    // Filed under `null`, it is refused for the shape.
    let null = resigned(&signed, |d| d["history_cards"][0]["stream"] = json!(null));
    assert!(verify(&null)
        .iter()
        .any(|p| p.contains("stream must be a plain log id")));
}

fn route() -> crate::nostr_announce::Route {
    crate::nostr_announce::Route {
        mailbox_key: hex::encode(
            k256::schnorr::SigningKey::from_bytes(&[9; 32])
                .unwrap()
                .verifying_key()
                .to_bytes(),
        ),
        relays: vec!["wss://relay.damus.io".into(), "wss://nos.lol".into()],
    }
}

/// `ask.nostr` is signed into the commitment when a route is given
/// (carriers spec section 3), and a commitment without one is as before.
#[test]
fn the_nostr_route_is_signed_into_ask_and_checked() {
    let plain = built(&defaults());
    assert!(plain.commitment["ask"].get("nostr").is_none());
    let with = resigned(&plain, |d| d["ask"]["nostr"] = route().to_json());
    assert_eq!(verify(&with), Vec::<String>::new());
    assert_eq!(
        with.commitment["ask"]["nostr"]["relays"][1],
        "wss://nos.lol"
    );
    // A key that is not a point, a repeated relay and a stray member are refused.
    let bad_key = resigned(&plain, |d| {
        d["ask"]["nostr"] = route().to_json();
        d["ask"]["nostr"]["mailbox_key"] = json!("ff".repeat(32));
    });
    assert!(verify(&bad_key).iter().any(|p| p.contains("mailbox_key")));
    let twice = resigned(&plain, |d| {
        d["ask"]["nostr"] = route().to_json();
        d["ask"]["nostr"]["relays"] = json!(["wss://nos.lol", "wss://nos.lol"]);
    });
    assert!(verify(&twice).iter().any(|p| p.contains("repeats")));
    let stray = resigned(&plain, |d| d["ask"]["extra"] = json!(1));
    assert!(verify(&stray)
        .iter()
        .any(|p| p.contains("unknown field ask.extra")));
}

/// A `/0` commitment has no Nostr route: the member is `/1`'s.
#[test]
fn a_legacy_zero_commitment_with_a_route_is_refused() {
    let signed = resigned(&built(&defaults()), |d| {
        let card = d["history_cards"][0].clone();
        d.as_object_mut().unwrap().remove("history_cards");
        d["profile"] = json!("evidence-commitment/0");
        d["history_card"] = json!({"derivation": card["derivation"], "sha256": card["sha256"], "bytes": card["bytes"]});
        d["ask"]["nostr"] = route().to_json();
    });
    assert!(verify(&signed).iter().any(|p| p.contains("ask.nostr")));
}

/// The two full answers cross the cap at their own sizes (here, about 300 to
/// 340 for `history_card/1` and 360 to 370 for `checkpoints`, which carries
/// less), so a node drops each name when its own answer stops fitting and
/// `checkpoint_range` and `history_card/2` are named throughout (ER -03
/// §8.1.3; capsules-plugin#317).
#[test]
fn checkpoints_is_named_until_its_own_full_answer_would_not_fit() {
    let short = fit_over(50);
    assert_eq!((short.history_card_1, short.checkpoints), (true, true));
    let middle = fit_over(350);
    assert_eq!((middle.history_card_1, middle.checkpoints), (false, true));
    let long = fit_over(400);
    assert_eq!((long.history_card_1, long.checkpoints), (false, false));

    let policy = |fit: Fit| Policy {
        history_card_1: fit.history_card_1,
        checkpoints: fit.checkpoints,
        ..defaults()
    };
    let digests = [short, middle, long].map(|f| policy(f).digest(&key()));
    assert_eq!(
        digests
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        3
    );
    let after = policy(long);
    assert_eq!(
        after.body()["tiers"]["stranger"]["answers"],
        json!(["history_card/2", "checkpoint_range"])
    );
    assert!(!after.derivations().contains(&"checkpoints"));
    assert!(after.derivations().contains(&"checkpoint_range"));
    assert!(after.derivations().contains(&"history_card/2"));
    assert!(!after.subjects().contains(&"checkpoints"));
    assert!(after.subjects().contains(&"checkpoint_range"));
    // The subjects, stranger_safe and derivations lists agree: none names
    // what the others dropped.
    let dir = tempfile::tempdir().unwrap();
    crate::evidence_request_parity::long_ledger_dir(dir.path(), &key(), 400);
    let signed = built_over(dir.path(), &after);
    for list in [
        &signed.commitment["answers"]["subjects"],
        &signed.commitment["answers"]["derivations"],
    ] {
        assert!(!list.as_array().unwrap().contains(&json!("checkpoints")));
    }
    assert_eq!(verify(&signed), Vec::<String>::new());
}

/// What a node past the cap still serves: the range and `/2`, to a stranger,
/// each verified as a requester verifies it.
#[test]
fn past_the_cap_the_range_and_the_second_card_are_still_answered() {
    let dir = tempfile::tempdir().unwrap();
    crate::evidence_request_parity::long_ledger_dir(dir.path(), &key(), 400);
    let announced = Default::default();
    let responder = Responder {
        ledger_dir: dir.path(),
        signing_key: &key(),
        now: NOW,
        history_segments: "off",
        share_standard_history: false,
        share_exchange_corroboration: false,
        share_settlement_count: true,
        keys: crate::requester_auth::Keys {
            announced: &announced,
            configured: None,
            own_key: None,
        },
        replay: crate::requester_auth::replay_cache(),
        node_id: None,
        policy_digest: None,
    };
    let ask = |subject: Value, derivation: Option<&str>| {
        let mut request = json!({
            "coverage": {"min_freshness": 1},
            "profile": evidence_request::envelope::PROFILE,
            "subject": subject,
        });
        if let Some(d) = derivation {
            request["derivation"] = json!(d);
        }
        crate::evidence_answer::answer(&serde_json::to_vec(&request).unwrap(), &responder)
    };
    use crate::evidence_answer::Outcome;
    assert!(matches!(
        ask(json!({"checkpoint_range": [0, 2]}), None),
        Outcome::Answered { .. }
    ));
    assert!(matches!(
        ask(json!({"full_history": null}), Some("history_card/2")),
        Outcome::Answered { .. }
    ));
    // The refusal that makes the listing true: the full answer does not fit.
    assert!(matches!(
        ask(json!({"checkpoints": null}), None),
        Outcome::Refused { .. }
    ));
    // The old reading of a range is a malformed request now.
    assert!(matches!(
        ask(json!({"checkpoints": [0, 2]}), None),
        Outcome::Refused {
            reason: evidence_request::registry::Reason::RequestMalformed,
            ..
        }
    ));
}

/// Run `f` and return what it logged at info or above.
pub(crate) fn logged(f: impl FnOnce()) -> String {
    use std::sync::{Arc, Mutex};
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Buf {
        type Writer = Buf;
        fn make_writer(&'a self) -> Buf {
            self.clone()
        }
    }
    // `tracing` caches, per callsite, whether anyone listens. While only one
    // dispatcher is alive it asks just the registering thread's, so a thread
    // with no subscriber that reaches a callsite first caches "nobody" and the
    // capture comes out empty (#496). With two kept alive it asks every live
    // one, under a lock, and each later capture asks them all again. Neither is
    // any thread's default, so neither takes an event.
    static KEPT: std::sync::OnceLock<[tracing::Dispatch; 2]> = std::sync::OnceLock::new();
    KEPT.get_or_init(|| {
        let quiet = || tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
        [quiet(), quiet()]
    });
    let buf = Buf::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buf.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    let out = buf.0.lock().unwrap().clone();
    String::from_utf8(out).unwrap()
}

/// A fit that turns false is logged once, with the new `stranger_safe`, the
/// counts, the reason and the sizes; asking again repeats nothing (#442).
#[test]
fn a_fit_that_turns_false_logs_why_once() {
    let dir = tempfile::tempdir().unwrap();
    crate::evidence_request_parity::long_ledger_dir(dir.path(), &key(), 500);
    let out = logged(|| {
        answers_fit(dir.path(), &key(), NOW);
        answers_fit(dir.path(), &key(), NOW);
    });
    assert_eq!(
        out.matches("the measured answer fit changed").count(),
        1,
        "{out}"
    );
    assert!(out.contains("500 checkpoints, "), "{out}");
    assert!(
        out.contains("history_card/1: declined (refused as policy_declined"),
        "{out}"
    );
    assert!(out.contains("history_card/2"), "{out}");
    assert!(
        !out.contains("\"history_card/1\""),
        "dropped from the list: {out}"
    );
}

/// A fit that stays true logs its first measurement with the answers' sizes
/// against the cap, and a re-measure at a new stamp that changes nothing
/// logs no second line.
#[test]
fn a_fit_that_stays_true_logs_no_repeat() {
    let dir = tempfile::tempdir().unwrap();
    crate::evidence_request_parity::long_ledger_dir(dir.path(), &key(), 50);
    let first = logged(|| {
        assert_eq!(answers_fit(dir.path(), &key(), NOW), Fit::ALL);
    });
    assert_eq!(
        first.matches("the measured answer fit changed").count(),
        1,
        "{first}"
    );
    assert!(first.contains("50 checkpoints"), "{first}");
    assert!(
        first.contains(&format!("of {MAX_ANSWER_BYTES} bytes")),
        "{first}"
    );
    assert!(first.contains("history_card/1: fits ("), "{first}");
    assert!(first.contains("checkpoints: fits ("), "{first}");
    // A stale stamp makes the next call measure again, as a new checkpoint would.
    CACHE
        .lock()
        .unwrap()
        .get_or_insert_with(Default::default)
        .insert(dir.path().to_path_buf(), ((49, 0), Fit::ALL));
    let again = logged(|| {
        assert_eq!(answers_fit(dir.path(), &key(), NOW), Fit::ALL);
    });
    assert!(
        again.is_empty(),
        "a measurement that changed nothing logged: {again}"
    );
}

/// A ledger that cannot be read is logged once, and on recovery the log
/// states the last measurement, not the broad list the unread call returned,
/// even though the cached early return answers the recovery call.
#[cfg(unix)]
#[test]
fn an_unreadable_ledger_is_logged_once_and_recovery_restates_the_measurement() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    crate::evidence_request_parity::long_ledger_dir(dir.path(), &key(), 500);
    let narrow = logged(|| {
        let fit = answers_fit(dir.path(), &key(), NOW);
        assert!(!fit.history_card_1 && !fit.checkpoints);
    });
    assert!(narrow.contains("history_card/1: declined"), "{narrow}");
    let set = |mode| std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode));
    set(0o000).unwrap();
    let out = logged(|| {
        for _ in 0..2 {
            assert_eq!(answers_fit(dir.path(), &key(), NOW), Fit::ALL);
        }
    });
    set(0o755).unwrap();
    assert_eq!(
        out.matches("the ledger could not be read").count(),
        1,
        "{out}"
    );
    let recovered = logged(|| {
        for _ in 0..2 {
            let fit = answers_fit(dir.path(), &key(), NOW);
            assert!(!fit.history_card_1 && !fit.checkpoints);
        }
    });
    assert_eq!(
        recovered.matches("the ledger can be read again").count(),
        1,
        "{recovered}"
    );
    assert!(
        recovered.contains("history_card/1: declined"),
        "{recovered}"
    );
    assert!(
        recovered.contains(r#"stranger_safe=["history_card/2", "checkpoint_range"]"#),
        "{recovered}"
    );
}

/// A fit that was true and turns false logs exactly one further line, with
/// the narrowed list and the refusal reason.
#[test]
fn a_fit_that_was_true_and_turns_false_logs_one_more_line() {
    let dir = tempfile::tempdir().unwrap();
    crate::evidence_request_parity::long_ledger_dir(dir.path(), &key(), 50);
    let first = logged(|| {
        assert_eq!(answers_fit(dir.path(), &key(), NOW), Fit::ALL);
    });
    assert_eq!(
        first.matches("the measured answer fit changed").count(),
        1,
        "{first}"
    );
    crate::evidence_request_parity::long_ledger_dir(dir.path(), &key(), 500);
    let grown = logged(|| {
        assert!(!answers_fit(dir.path(), &key(), NOW).history_card_1);
    });
    assert_eq!(
        grown.matches("the measured answer fit changed").count(),
        1,
        "{grown}"
    );
    assert!(grown.contains("500 checkpoints, "), "{grown}");
    assert!(grown.contains("history_card/1: declined"), "{grown}");
    assert!(!grown.contains(r#""history_card/1""#), "{grown}");
}

/// A caller's `now` may carry fractional seconds (capsule-evidence's
/// `utc_now_iso8601` does); the answers it probes carry `issued_at`, which
/// is whole seconds, so the measurement must not depend on the format
/// (issue 445: a millisecond `now` read as "does not fit" and latched).
#[test]
fn answers_fit_is_the_same_for_a_whole_second_and_a_millisecond_now() {
    let whole = NOW.to_string();
    let millis = format!("{}.123Z", NOW.trim_end_matches('Z'));
    for now in [&whole, &millis] {
        let dir = tempfile::tempdir().unwrap();
        crate::evidence_request_parity::long_ledger_dir(dir.path(), &key(), 5);
        assert_eq!(answers_fit(dir.path(), &key(), now), Fit::ALL, "now={now}");
    }
}

/// A `now` the node cannot sign under is a fault of its own, not a size:
/// nothing is measured, nothing is cached, and the next valid `now` measures.
#[test]
fn answers_fit_does_not_latch_on_a_now_it_cannot_sign_under() {
    let dir = tempfile::tempdir().unwrap();
    crate::evidence_request_parity::long_ledger_dir(dir.path(), &key(), 5);
    assert_eq!(answers_fit(dir.path(), &key(), "not a time"), Fit::ALL);
    assert_eq!(answers_fit(dir.path(), &key(), NOW), Fit::ALL);
    // Over the cap the real measurement still says so, after the bad call.
    let over = tempfile::tempdir().unwrap();
    crate::evidence_request_parity::long_ledger_dir(over.path(), &key(), 500);
    assert_eq!(answers_fit(over.path(), &key(), "not a time"), Fit::ALL);
    assert!(!answers_fit(over.path(), &key(), NOW).history_card_1);
}

#[test]
fn the_answers_within_setting_is_read_as_a_duration_from_one_to_five_minutes() {
    for unset in [None, Some(""), Some("  ")] {
        assert_eq!(answers_within_for(unset).unwrap(), "PT1M", "{unset:?}");
    }
    for (raw, want) in [
        ("PT2M", "PT2M"),
        (" pt90s ", "PT90S"),
        ("PT60S", "PT60S"),
        ("PT5M", "PT5M"),
    ] {
        assert_eq!(answers_within_for(Some(raw)).unwrap(), want, "{raw}");
    }
    for raw in [
        "PT59S",
        "PT5M1S",
        "PT1H",
        "P1D",
        "PT0M",
        "120",
        "2m",
        "PT",
        "unreadable",
        "PT99999999999999999999S",
    ] {
        let problem = answers_within_for(Some(raw)).unwrap_err();
        assert!(problem.contains(ENV_ANSWERS_WITHIN), "{raw}: {problem}");
    }
}

#[test]
fn a_set_window_is_signed_into_the_commitment_and_verifies() {
    let dir = tempfile::tempdir().unwrap();
    corpus_ledger_dir(dir.path(), &key());
    let policy = defaults();
    let signed = over(dir.path(), &policy, |r| {
        build(r, NODE, &policy, None, None, "PT2M").unwrap()
    });
    assert_eq!(signed.commitment["answers_within"], "PT2M");
    assert!(verify(&signed).is_empty(), "{:?}", verify(&signed));
}

/// The wiring: the commitment this node publishes promises the window its
/// environment sets, and a changed window is not served from the old build.
/// The variable is set only on a child process, never in this one (`set_var`
/// races the other tests' reads).
#[test]
fn the_published_commitment_follows_the_answers_within_setting() {
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "commitment::tests::answers_within_child",
            "--ignored",
            "--test-threads=1",
        ])
        .env(ENV_ANSWERS_WITHIN, "PT2M")
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&child.stdout);
    assert!(child.status.success(), "{out}");
    assert!(
        out.contains("1 passed"),
        "the child test did not run: {out}"
    );
}

#[test]
#[ignore = "run by the_published_commitment_follows_the_answers_within_setting"]
fn answers_within_child() {
    let dir = tempfile::tempdir().unwrap();
    let capsules =
        crate::capsule_evidence::CapsuleState::open(dir.path(), "node-under-test").unwrap();
    crate::evidence_request_parity::long_ledger_dir(
        capsules.ledger_dir(),
        capsules.signing_key(),
        50,
    );
    let promised = || {
        crate::commitment_bridge::own(&capsules, Some(NODE))
            .unwrap()
            .commitment["answers_within"]
            .clone()
    };
    assert_eq!(promised(), "PT2M");
    std::env::set_var(ENV_ANSWERS_WITHIN, "PT3M");
    assert_eq!(promised(), "PT3M");
}

/// A capture keeps its own thread's line, and no other thread's, when another
/// thread reaches the same callsite first (#496). Run in a child process, where
/// no other test's capture is alive to hide a regression.
#[test]
fn a_capture_keeps_its_line_while_another_thread_logs_it() {
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "commitment::tests::captured_line_child",
            "--ignored",
            "--test-threads=1",
        ])
        .output()
        .unwrap();
    let out = String::from_utf8_lossy(&child.stdout);
    assert!(child.status.success(), "{out}");
    assert!(
        out.contains("1 passed"),
        "the child test did not run: {out}"
    );
}

#[test]
#[ignore = "run by a_capture_keeps_its_line_while_another_thread_logs_it"]
fn captured_line_child() {
    fn line(who: &str) {
        tracing::info!(who, "a captured line");
    }
    let out = logged(|| {
        std::thread::spawn(|| line("other")).join().unwrap();
        line("own");
    });
    assert_eq!(out.matches("a captured line").count(), 1, "{out}");
    assert!(out.contains("who=\"own\""), "{out}");
}

/// The signed member's bytes under every combination of switches, captured
/// before it started from the pack home's copy (actionstate#1272): the move
/// changes none of them.
#[test]
fn the_member_is_byte_identical_under_every_switch() {
    let mut all = Sha256::new();
    for bits in 0u32..1 << 11 {
        let on = |n: u32| bits & (1 << n) != 0;
        let policy = Policy {
            history_card_1: on(0),
            checkpoints: on(1),
            service_history: on(2),
            service_history_revision: if on(3) {
                crate::service_history::Revision::Three
            } else {
                crate::service_history::Revision::One
            },
            record_at_completion: on(4),
            history_segments: if on(5) { "counterparties" } else { "off" },
            history_segments_narrowed: false,
            share_standard_history: on(6),
            share_exchange_corroboration: on(7),
            share_settlement_count: on(8),
            advertise_evidence_requests: on(9),
            adjudications_delivered: on(10),
        };
        all.update(jcs(&policy.body()).as_bytes());
        all.update(b"\n");
    }
    assert_eq!(
        hex::encode(all.finalize()),
        "6362a336c1c36af9f8baafdbaffc176374e249408619558c6929b3521e6b324f"
    );
}

/// The parts of the pinned pack the plugin states elsewhere too.
#[test]
fn the_pinned_pack_agrees_with_the_answer_gate() {
    let pinned: Value = serde_json::from_str(PINNED_PACK).unwrap();
    // The node enforces no ask limit, so it must sign none: each tier's pinned
    // budget is a window only.
    for tier in ["stranger", "identified", "counterparty"] {
        let budget = &pinned["tiers"][tier]["budget"];
        assert_eq!(budget["asks"], Value::Null, "{tier}");
        assert_eq!(budget["placeholder"], json!(true), "{tier}");
        assert!(budget.get("shared").is_none(), "{tier}");
    }
    assert_eq!(pinned["tiers"]["stranger"]["answers"], json!(STRANGER_SAFE));
    assert_eq!(
        pinned["max_request_bytes"],
        json!(evidence_answer::MAX_REQUEST_BYTES)
    );
    assert_eq!(
        pinned["profile"],
        json!(evidencebook::policy_check::PACK_PROFILE)
    );
    assert_eq!(
        pinned["baseline"],
        json!(evidencebook::policy_check::PACK_BASELINE)
    );
    let mut private: Vec<String> = serde_json::from_value(pinned["private"].clone()).unwrap();
    private.sort();
    assert_eq!(private, PRIVATE_CLASSES);
}
