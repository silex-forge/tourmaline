//! Machine à états d'une connexion, pure : elle reçoit des [`Input`] datés
//! et rend les [`Action`] à mener ; elle ne touche à aucun pilote.
//!
//! ```text
//! Disconnected ─Connect─▶ Associating ─Associated─▶ Authenticating
//!       ▲                    ▲  │ échec : réessai          │ │ phrase absente
//!       │ GiveUp             │  ▼ ou GiveUp              │ ▼ ou refusée
//!       │                    └──────────────── AwaitingPassphrase
//!       │                                                │ Authenticated
//!       └───────────────── Addressing ◀──────────────────┘
//!                            │  ▲ AddressLost
//!              AddressAcquired  │
//!                            ▼  │
//!                          Connected ─LinkLost─▶ Associating
//! ```
//!
//! Chaque phase active a une échéance ([`Timeouts`]) : passée, elle compte
//! comme un échec. Un échec est réessayé jusqu'à [`MAX_ATTEMPTS`] tentatives,
//! puis la machine abandonne ([`Action::GiveUp`]) et revient à
//! `Disconnected`. Attendre la phrase secrète n'a pas d'échéance :
//! l'utilisateur prend son temps.

use alloc::vec;
use alloc::vec::Vec;

use tourmaline_link::Instant;

/// Tentatives d'une même phase avant d'abandonner.
pub const MAX_ATTEMPTS: u8 = 3;

/// Phase de la connexion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Aucune connexion.
    Disconnected,
    /// Association au point d'accès (ou attente du câble).
    Associating,
    /// Authentification (poignée de main WPA2).
    Authenticating,
    /// En attente de la phrase secrète de l'utilisateur.
    AwaitingPassphrase,
    /// Obtention d'une adresse (DHCP).
    Addressing,
    /// Connecté, adresse obtenue.
    Connected,
}

/// Pourquoi demander la phrase secrète.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PromptReason {
    /// Aucune n'est connue pour ce réseau.
    Missing,
    /// Celle qui est connue a été refusée par le point d'accès.
    Rejected,
}

/// Phase abandonnée.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Le point d'accès n'a pas accepté l'association.
    Association,
    /// L'authentification n'a pas abouti.
    Authentication,
    /// Aucune adresse obtenue.
    Addressing,
}

/// Ce qui arrive à la connexion.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Input {
    /// L'utilisateur ou le gestionnaire demande la connexion.
    Connect,
    /// L'utilisateur demande la déconnexion.
    Disconnect,
    /// Association conclue (ou câble branché).
    Associated,
    /// Association refusée.
    AssociationFailed,
    /// Aucune phrase secrète connue.
    PassphraseMissing,
    /// L'utilisateur a donné une phrase secrète.
    PassphraseProvided,
    /// Authentification réussie.
    Authenticated,
    /// La phrase secrète est fausse.
    AuthenticationRejected,
    /// L'authentification a échoué pour une autre raison.
    AuthenticationFailed,
    /// Adresse obtenue.
    AddressAcquired,
    /// Adresse perdue (bail expiré).
    AddressLost,
    /// Lien perdu (désassociation, câble débranché).
    LinkLost,
}

/// Ce que le gestionnaire doit faire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Demander l'association.
    Associate,
    /// Quitter le point d'accès.
    Disassociate,
    /// Commencer l'authentification.
    Authenticate,
    /// Demander la phrase secrète à l'utilisateur.
    AskPassphrase(PromptReason),
    /// Lancer l'obtention d'une adresse.
    StartAddressing,
    /// Arrêter l'obtention d'une adresse et oublier celle qu'on avait.
    StopAddressing,
    /// Abandon : la connexion n'a pas pu se faire.
    GiveUp(Failure),
}

/// Échéances de chaque phase, en millisecondes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// Association.
    pub associate_ms: u64,
    /// Authentification.
    pub authenticate_ms: u64,
    /// Obtention d'une adresse.
    pub address_ms: u64,
}

impl Default for Timeouts {
    fn default() -> Self {
        Self {
            associate_ms: 5_000,
            authenticate_ms: 10_000,
            address_ms: 30_000,
        }
    }
}

/// La machine à états d'une connexion.
#[derive(Debug, Clone)]
pub struct Machine {
    phase: Phase,
    attempt: u8,
    deadline: Option<Instant>,
    timeouts: Timeouts,
}

impl Machine {
    /// Une machine déconnectée.
    #[must_use]
    pub fn new(timeouts: Timeouts) -> Self {
        Self {
            phase: Phase::Disconnected,
            attempt: 0,
            deadline: None,
            timeouts,
        }
    }

    /// Phase courante.
    #[must_use]
    pub fn phase(&self) -> Phase {
        self.phase
    }

    /// Numéro de la tentative courante (1 pour la première).
    #[must_use]
    pub fn attempt(&self) -> u8 {
        self.attempt
    }

    /// L'échéance de la phase courante, s'il y en a une.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Mène `input` arrivé à `now` ; rend les actions, dans l'ordre.
    pub fn handle(&mut self, input: Input, now: Instant) -> Vec<Action> {
        use Input as I;
        use Phase as P;
        match (self.phase, input) {
            (P::Disconnected, I::Connect) => {
                self.enter(P::Associating, 1, now);
                vec![Action::Associate]
            }
            (P::Disconnected, _) => vec![],
            (phase, I::Disconnect) => {
                self.enter(P::Disconnected, 0, now);
                if matches!(phase, P::Addressing | P::Connected) {
                    vec![Action::StopAddressing, Action::Disassociate]
                } else {
                    vec![Action::Disassociate]
                }
            }
            (P::Associating, I::Associated) => {
                self.enter(P::Authenticating, self.attempt, now);
                vec![Action::Authenticate]
            }
            (P::Associating, I::AssociationFailed) => self.retry_association(now, vec![]),
            (P::Authenticating, I::Authenticated) => {
                self.enter(P::Addressing, 1, now);
                vec![Action::StartAddressing]
            }
            (P::Authenticating, I::PassphraseMissing) => self.ask(PromptReason::Missing, now),
            (P::Authenticating, I::AuthenticationRejected) => self.ask(PromptReason::Rejected, now),
            (P::Authenticating, I::AuthenticationFailed | I::LinkLost) => {
                self.retry_association_after(Failure::Authentication, now, vec![])
            }
            (P::AwaitingPassphrase, I::PassphraseProvided) => {
                self.enter(P::Associating, 1, now);
                vec![Action::Associate]
            }
            (P::Addressing, I::AddressAcquired) => {
                self.enter(P::Connected, 1, now);
                vec![]
            }
            (P::Addressing, I::LinkLost) => {
                self.retry_association_after(Failure::Addressing, now, vec![Action::StopAddressing])
            }
            (P::Connected, I::AddressLost) => {
                self.enter(P::Addressing, 1, now);
                vec![Action::StopAddressing, Action::StartAddressing]
            }
            (P::Connected, I::LinkLost) => {
                self.enter(P::Associating, 1, now);
                vec![
                    Action::StopAddressing,
                    Action::Disassociate,
                    Action::Associate,
                ]
            }
            _ => vec![],
        }
    }

    /// Fait passer le temps : une échéance dépassée compte comme un échec
    /// de la phase.
    pub fn tick(&mut self, now: Instant) -> Vec<Action> {
        match self.deadline {
            Some(deadline) if now >= deadline => match self.phase {
                Phase::Associating => self.retry_association(now, vec![]),
                Phase::Authenticating => {
                    self.retry_association_after(Failure::Authentication, now, vec![])
                }
                Phase::Addressing => self.retry_addressing(now),
                _ => vec![],
            },
            _ => vec![],
        }
    }

    fn enter(&mut self, phase: Phase, attempt: u8, now: Instant) {
        self.phase = phase;
        self.attempt = attempt;
        self.deadline = match phase {
            Phase::Associating => Some(now.plus_millis(self.timeouts.associate_ms)),
            Phase::Authenticating => Some(now.plus_millis(self.timeouts.authenticate_ms)),
            Phase::Addressing => Some(now.plus_millis(self.timeouts.address_ms)),
            _ => None,
        };
    }

    fn ask(&mut self, reason: PromptReason, now: Instant) -> Vec<Action> {
        self.enter(Phase::AwaitingPassphrase, 0, now);
        vec![Action::Disassociate, Action::AskPassphrase(reason)]
    }

    fn retry_association(&mut self, now: Instant, before: Vec<Action>) -> Vec<Action> {
        self.retry_association_after(Failure::Association, now, before)
    }

    /// Reprend à l'association, ou abandonne sur `failure` si les tentatives
    /// sont épuisées.
    fn retry_association_after(
        &mut self,
        failure: Failure,
        now: Instant,
        mut actions: Vec<Action>,
    ) -> Vec<Action> {
        actions.push(Action::Disassociate);
        match self.next_attempt() {
            Some(attempt) => {
                self.enter(Phase::Associating, attempt, now);
                actions.push(Action::Associate);
            }
            None => {
                self.enter(Phase::Disconnected, 0, now);
                actions.push(Action::GiveUp(failure));
            }
        }
        actions
    }

    fn retry_addressing(&mut self, now: Instant) -> Vec<Action> {
        match self.next_attempt() {
            Some(attempt) => {
                self.enter(Phase::Addressing, attempt, now);
                vec![Action::StopAddressing, Action::StartAddressing]
            }
            None => {
                self.enter(Phase::Disconnected, 0, now);
                vec![
                    Action::StopAddressing,
                    Action::Disassociate,
                    Action::GiveUp(Failure::Addressing),
                ]
            }
        }
    }

    fn next_attempt(&self) -> Option<u8> {
        self.attempt
            .checked_add(1)
            .filter(|attempt| *attempt <= MAX_ATTEMPTS)
    }
}
