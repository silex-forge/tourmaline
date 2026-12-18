//! Essais de la machine à états de connexion, pure : entrées, sorties,
//! échéances, reprises et retours en arrière.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "essais : un échec doit paniquer, les données sont maîtrisées"
)]

use tourmaline_link::Instant;
use tourmaline_manager::machine::{Action, Failure, Input, Machine, Phase, PromptReason, Timeouts};

fn at(millis: u64) -> Instant {
    Instant::from_millis(millis)
}

fn connected() -> Machine {
    let mut m = Machine::new(Timeouts::default());
    m.handle(Input::Connect, at(0));
    m.handle(Input::Associated, at(10));
    m.handle(Input::Authenticated, at(20));
    m.handle(Input::AddressAcquired, at(30));
    assert_eq!(m.phase(), Phase::Connected);
    m
}

#[test]
fn starts_disconnected() {
    assert_eq!(
        Machine::new(Timeouts::default()).phase(),
        Phase::Disconnected
    );
}

#[test]
fn goes_through_every_phase_up_to_connected() {
    let mut m = Machine::new(Timeouts::default());
    assert_eq!(m.handle(Input::Connect, at(0)), vec![Action::Associate]);
    assert_eq!(m.phase(), Phase::Associating);
    assert_eq!(
        m.handle(Input::Associated, at(10)),
        vec![Action::Authenticate]
    );
    assert_eq!(m.phase(), Phase::Authenticating);
    assert_eq!(
        m.handle(Input::Authenticated, at(20)),
        vec![Action::StartAddressing]
    );
    assert_eq!(m.phase(), Phase::Addressing);
    assert_eq!(m.handle(Input::AddressAcquired, at(30)), vec![]);
    assert_eq!(m.phase(), Phase::Connected);
}

#[test]
fn inputs_that_do_not_fit_the_phase_are_ignored() {
    let mut m = Machine::new(Timeouts::default());
    assert_eq!(m.handle(Input::Authenticated, at(0)), vec![]);
    assert_eq!(m.handle(Input::AddressAcquired, at(0)), vec![]);
    assert_eq!(m.phase(), Phase::Disconnected);
    let mut m = connected();
    assert_eq!(m.handle(Input::Associated, at(40)), vec![]);
    assert_eq!(m.phase(), Phase::Connected);
}

#[test]
fn association_is_retried_then_given_up() {
    let mut m = Machine::new(Timeouts::default());
    m.handle(Input::Connect, at(0));
    assert_eq!(
        m.handle(Input::AssociationFailed, at(1)),
        vec![Action::Disassociate, Action::Associate]
    );
    assert_eq!(m.attempt(), 2);
    m.handle(Input::AssociationFailed, at(2));
    assert_eq!(m.attempt(), 3);
    assert_eq!(
        m.handle(Input::AssociationFailed, at(3)),
        vec![Action::Disassociate, Action::GiveUp(Failure::Association)]
    );
    assert_eq!(m.phase(), Phase::Disconnected);
}

#[test]
fn a_silent_phase_times_out_like_a_failure() {
    let timeouts = Timeouts::default();
    let mut m = Machine::new(timeouts);
    m.handle(Input::Connect, at(0));
    assert_eq!(m.tick(at(timeouts.associate_ms - 1)), vec![]);
    assert_eq!(
        m.tick(at(timeouts.associate_ms)),
        vec![Action::Disassociate, Action::Associate]
    );
    assert_eq!(m.attempt(), 2);
}

#[test]
fn missing_passphrase_waits_for_the_user_without_deadline() {
    let mut m = Machine::new(Timeouts::default());
    m.handle(Input::Connect, at(0));
    m.handle(Input::Associated, at(1));
    assert_eq!(
        m.handle(Input::PassphraseMissing, at(2)),
        vec![
            Action::Disassociate,
            Action::AskPassphrase(PromptReason::Missing)
        ]
    );
    assert_eq!(m.phase(), Phase::AwaitingPassphrase);
    assert_eq!(m.tick(at(10_000_000)), vec![]);
    assert_eq!(
        m.handle(Input::PassphraseProvided, at(10_000_001)),
        vec![Action::Associate]
    );
    assert_eq!(m.phase(), Phase::Associating);
    assert_eq!(m.attempt(), 1);
}

#[test]
fn rejected_passphrase_goes_back_to_asking() {
    let mut m = Machine::new(Timeouts::default());
    m.handle(Input::Connect, at(0));
    m.handle(Input::Associated, at(1));
    assert_eq!(
        m.handle(Input::AuthenticationRejected, at(2)),
        vec![
            Action::Disassociate,
            Action::AskPassphrase(PromptReason::Rejected)
        ]
    );
    assert_eq!(m.phase(), Phase::AwaitingPassphrase);
}

#[test]
fn authentication_failure_restarts_from_association_then_gives_up() {
    let mut m = Machine::new(Timeouts::default());
    m.handle(Input::Connect, at(0));
    for attempt in 1..=2 {
        m.handle(Input::Associated, at(1));
        assert_eq!(m.attempt(), attempt);
        assert_eq!(
            m.handle(Input::AuthenticationFailed, at(2)),
            vec![Action::Disassociate, Action::Associate]
        );
        assert_eq!(m.phase(), Phase::Associating);
    }
    m.handle(Input::Associated, at(3));
    assert_eq!(
        m.handle(Input::AuthenticationFailed, at(4)),
        vec![
            Action::Disassociate,
            Action::GiveUp(Failure::Authentication)
        ]
    );
}

#[test]
fn addressing_is_restarted_then_given_up() {
    let timeouts = Timeouts::default();
    let mut m = Machine::new(timeouts);
    m.handle(Input::Connect, at(0));
    m.handle(Input::Associated, at(0));
    m.handle(Input::Authenticated, at(0));
    let mut now = 0;
    for _ in 0..2 {
        now += timeouts.address_ms;
        assert_eq!(
            m.tick(at(now)),
            vec![Action::StopAddressing, Action::StartAddressing]
        );
    }
    now += timeouts.address_ms;
    assert_eq!(
        m.tick(at(now)),
        vec![
            Action::StopAddressing,
            Action::Disassociate,
            Action::GiveUp(Failure::Addressing)
        ]
    );
    assert_eq!(m.phase(), Phase::Disconnected);
}

#[test]
fn lost_address_goes_back_to_addressing_with_fresh_attempts() {
    let mut m = connected();
    assert_eq!(
        m.handle(Input::AddressLost, at(100)),
        vec![Action::StopAddressing, Action::StartAddressing]
    );
    assert_eq!(m.phase(), Phase::Addressing);
    assert_eq!(m.attempt(), 1);
}

#[test]
fn lost_link_goes_back_to_association() {
    let mut m = connected();
    assert_eq!(
        m.handle(Input::LinkLost, at(100)),
        vec![
            Action::StopAddressing,
            Action::Disassociate,
            Action::Associate
        ]
    );
    assert_eq!(m.phase(), Phase::Associating);
    assert_eq!(m.attempt(), 1);
}

#[test]
fn disconnect_works_from_any_phase() {
    let mut m = connected();
    assert_eq!(
        m.handle(Input::Disconnect, at(100)),
        vec![Action::StopAddressing, Action::Disassociate]
    );
    assert_eq!(m.phase(), Phase::Disconnected);
    let mut m = Machine::new(Timeouts::default());
    m.handle(Input::Connect, at(0));
    assert_eq!(
        m.handle(Input::Disconnect, at(1)),
        vec![Action::Disassociate]
    );
    assert_eq!(m.handle(Input::Disconnect, at(2)), vec![]);
}
