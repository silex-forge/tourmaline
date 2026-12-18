//! Le gestionnaire : il mène un pilote de lien, un authentificateur et une
//! couche IP au rythme de [`Manager::poll`], d'après la machine à états.
//!
//! Il ne lit aucune horloge et n'attend jamais : l'appelant lui donne
//! l'instant à chaque appel. Ce qu'il a à dire à l'interface (phase,
//! phrase secrète demandée, adresse obtenue, abandon) sort par
//! [`Manager::next_event`] ; l'interface répond par
//! [`Manager::provide_passphrase`].

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;
use core::net::Ipv4Addr;

use tourmaline_link::{
    Association, Bss, Instant, Link, LinkKind, MAX_FRAME, MacAddress, Security, Ssid,
};

use crate::machine::{Action, Failure, Input, Machine, Phase, PromptReason, Timeouts};
use crate::profile::{Profile, Profiles, choose_network};
use crate::secret::{Passphrase, SecretId, SecretStore};

/// Type Ethernet des trames EAPOL (802.1X).
pub const ETHERTYPE_EAPOL: u16 = 0x888e;

/// Trames lues au plus par appel de [`Manager::poll`].
const FRAMES_PER_POLL: usize = 32;
/// Événements gardés au plus ; au-delà, les plus anciens sont perdus.
const MAX_EVENTS: usize = 64;
/// Âge maximal d'un balayage avant d'en relancer un, hors connexion.
const RESCAN_MS: u64 = 30_000;
/// Durée pendant laquelle un point d'accès qui a échoué est évité.
const AVOID_MS: u64 = 60_000;
/// Délai avant de reprendre une connexion Ethernet abandonnée.
const ETHERNET_RETRY_MS: u64 = 10_000;

/// Configuration IPv4 obtenue (par DHCP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv4Config {
    /// Adresse de l'interface.
    pub address: Ipv4Addr,
    /// Longueur du préfixe du réseau.
    pub prefix_len: u8,
    /// Passerelle par défaut.
    pub gateway: Option<Ipv4Addr>,
    /// Serveurs DNS.
    pub dns_servers: Vec<Ipv4Addr>,
}

/// Ce que la couche IP signale au gestionnaire.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AddressEvent {
    /// Adresse obtenue (ou changée).
    Acquired(Ipv4Config),
    /// Adresse perdue.
    Lost,
}

/// La couche IP (pile TCP/IP et client DHCP) vue du gestionnaire.
pub trait IpLayer {
    /// Commence à chercher une adresse, en repartant de zéro.
    fn start(&mut self, now: Instant);

    /// Oublie l'adresse et ferme tout.
    fn stop(&mut self);

    /// Une trame reçue du lien, en-tête Ethernet compris.
    fn deliver(&mut self, frame: &[u8]);

    /// Avance : traite les trames reçues, envoie par `link`, et dit si
    /// l'adresse a changé.
    fn poll(&mut self, now: Instant, link: &mut dyn Link) -> Option<AddressEvent>;
}

/// Où en est une authentification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthStatus {
    /// En cours.
    Pending,
    /// Réussie : le lien porte maintenant des données.
    Authenticated,
    /// La phrase secrète est fausse.
    Rejected,
    /// Échec pour une autre raison (trame invalide, refus).
    Failed,
}

/// Un authentificateur (supplicant) : il prouve au point d'accès la
/// connaissance de la phrase secrète, par des trames EAPOL.
pub trait Authenticator {
    /// Commence l'authentification auprès de `bss`, la carte ayant l'adresse
    /// `own`.
    fn begin(&mut self, now: Instant, own: MacAddress, bss: &Bss, passphrase: &Passphrase);

    /// Avance, avec la trame EAPOL reçue s'il y en a une (en-tête Ethernet
    /// compris) ; envoie ses réponses par `link`.
    fn step(&mut self, now: Instant, eapol: Option<&[u8]>, link: &mut dyn Link) -> AuthStatus;

    /// Abandonne et efface ce qui a été dérivé.
    fn abort(&mut self);
}

/// Authentificateur qui ne sait rien : toute authentification échoue. Pour un
/// gestionnaire réduit aux réseaux ouverts et à l'Ethernet.
#[derive(Debug, Default)]
pub struct OpenOnly;

impl Authenticator for OpenOnly {
    fn begin(&mut self, _: Instant, _: MacAddress, _: &Bss, _: &Passphrase) {}

    fn step(&mut self, _: Instant, _: Option<&[u8]>, _: &mut dyn Link) -> AuthStatus {
        AuthStatus::Failed
    }

    fn abort(&mut self) {}
}

/// Demande de phrase secrète faite à l'utilisateur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassphraseRequest {
    /// Le réseau.
    pub ssid: Ssid,
    /// Absente, ou refusée.
    pub reason: PromptReason,
}

/// Ce que le gestionnaire dit à l'interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// La connexion change de phase.
    PhaseChanged(Phase),
    /// Un balayage est fini ([`Manager::networks`] est à jour).
    ScanCompleted,
    /// Il faut une phrase secrète ([`Manager::provide_passphrase`]).
    PassphraseRequired(PassphraseRequest),
    /// Connecté, avec cette configuration.
    Connected(Ipv4Config),
    /// La connexion a été abandonnée.
    GaveUp {
        /// Le réseau Wi-Fi, s'il y en avait un.
        ssid: Option<Ssid>,
        /// La phase qui a échoué.
        failure: Failure,
    },
}

/// État résumé, pour l'interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// Phase de la connexion.
    pub phase: Phase,
    /// Réseau Wi-Fi visé.
    pub ssid: Option<Ssid>,
    /// Configuration IPv4, une fois connecté.
    pub address: Option<Ipv4Config>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scan {
    Idle,
    Running,
    Done(Instant),
}

/// Phrase donnée par l'utilisateur pour la connexion en cours.
struct Given {
    passphrase: Passphrase,
    remember: bool,
}

/// Le gestionnaire de réseau d'une interface.
pub struct Manager<L, A, I, S> {
    link: L,
    auth: A,
    ip: I,
    secrets: S,
    profiles: Profiles,
    machine: Machine,
    target: Option<Bss>,
    given: Option<Given>,
    scan: Scan,
    networks: Vec<Bss>,
    avoid: Vec<(MacAddress, Instant)>,
    paused: bool,
    retry_at: Option<Instant>,
    address: Option<Ipv4Config>,
    inputs: VecDeque<Input>,
    events: VecDeque<Event>,
    frame: Box<[u8; MAX_FRAME]>,
}

impl<L: Link, A: Authenticator, I: IpLayer, S: SecretStore> Manager<L, A, I, S> {
    /// Un gestionnaire pour `link`, déconnecté ; il se connectera seul au
    /// premier [`poll`](Self::poll) (câble branché, réseau connu en vue).
    pub fn new(link: L, auth: A, ip: I, secrets: S, timeouts: Timeouts) -> Self {
        Self {
            link,
            auth,
            ip,
            secrets,
            profiles: Profiles::default(),
            machine: Machine::new(timeouts),
            target: None,
            given: None,
            scan: Scan::Idle,
            networks: Vec::new(),
            avoid: Vec::new(),
            paused: false,
            retry_at: None,
            address: None,
            inputs: VecDeque::new(),
            events: VecDeque::new(),
            frame: Box::new([0; MAX_FRAME]),
        }
    }

    /// Le pilote de lien.
    pub fn link(&self) -> &L {
        &self.link
    }

    /// Le pilote de lien, modifiable.
    pub fn link_mut(&mut self) -> &mut L {
        &mut self.link
    }

    /// La couche IP (résolution de noms, prises).
    pub fn ip_mut(&mut self) -> &mut I {
        &mut self.ip
    }

    /// Le magasin de secrets.
    pub fn secrets_mut(&mut self) -> &mut S {
        &mut self.secrets
    }

    /// Les profils connus.
    pub fn profiles(&self) -> &Profiles {
        &self.profiles
    }

    /// Ajoute (ou remplace) un profil.
    pub fn add_profile(&mut self, profile: Profile) {
        self.profiles.add(profile);
    }

    /// Oublie le réseau `ssid` : son profil et sa phrase secrète ; s'y
    /// connecter, s'y déconnecte.
    pub fn forget(&mut self, ssid: &Ssid, now: Instant) {
        self.profiles.remove(ssid);
        self.secrets.forget(&SecretId::wifi(ssid));
        if self.target.as_ref().is_some_and(|bss| bss.ssid == *ssid) {
            self.push_input(Input::Disconnect);
            self.run(now);
            self.target = None;
        }
    }

    /// Les réseaux du dernier balayage, du plus fort au plus faible.
    pub fn networks(&self) -> &[Bss] {
        &self.networks
    }

    /// État résumé.
    pub fn status(&self) -> Status {
        Status {
            phase: self.machine.phase(),
            ssid: self.target.as_ref().map(|bss| bss.ssid),
            address: self.address.clone(),
        }
    }

    /// Le prochain événement pour l'interface.
    pub fn next_event(&mut self) -> Option<Event> {
        self.events.pop_front()
    }

    /// Demande un balayage (Wi-Fi seulement).
    pub fn scan(&mut self) {
        if let Some(wifi) = self.link.wifi()
            && wifi.start_scan().is_ok()
        {
            self.scan = Scan::Running;
        }
    }

    /// Se connecte au réseau `ssid` du dernier balayage (le point d'accès le
    /// plus fort de ce nom) ; un réseau inconnu reçoit un profil.
    ///
    /// Rend `false` si aucun point d'accès de ce nom n'a été vu, ou si sa
    /// sécurité n'est pas prise en charge.
    pub fn connect(&mut self, ssid: &Ssid, now: Instant) -> bool {
        let Some(bss) = self
            .networks
            .iter()
            .find(|bss| bss.ssid == *ssid && bss.security.is_supported())
            .cloned()
        else {
            return false;
        };
        if self
            .profiles
            .find(ssid)
            .is_none_or(|p| p.security != bss.security)
        {
            self.profiles.add(Profile::wifi(*ssid, bss.security));
        }
        self.paused = false;
        self.avoid.clear();
        self.push_input(Input::Disconnect);
        self.run(now);
        self.start(bss, now);
        true
    }

    /// Se déconnecte, et ne se reconnecte plus seul jusqu'au prochain
    /// [`connect`](Self::connect) ou [`resume`](Self::resume).
    pub fn disconnect(&mut self, now: Instant) {
        self.paused = true;
        self.push_input(Input::Disconnect);
        self.run(now);
    }

    /// Permet de nouveau la connexion automatique.
    pub fn resume(&mut self) {
        self.paused = false;
    }

    /// Réponse de l'utilisateur à [`Event::PassphraseRequired`] : la phrase
    /// du réseau `ssid`, gardée dans le magasin si `remember` (une fois
    /// acceptée par le point d'accès seulement). Rend `false` si aucune
    /// phrase n'est attendue pour ce réseau.
    pub fn provide_passphrase(
        &mut self,
        ssid: &Ssid,
        passphrase: Passphrase,
        remember: bool,
        now: Instant,
    ) -> bool {
        let awaited = self.machine.phase() == Phase::AwaitingPassphrase
            && self.target.as_ref().is_some_and(|bss| bss.ssid == *ssid);
        if awaited {
            self.given = Some(Given {
                passphrase,
                remember,
            });
            self.push_input(Input::PassphraseProvided);
            self.run(now);
        }
        awaited
    }

    /// Avance tout ce qui peut avancer à l'instant `now`.
    pub fn poll(&mut self, now: Instant) {
        // Le pilote d'abord : un point d'accès envoie le premier message de
        // la poignée de main dès l'association, il doit trouver
        // l'authentificateur prêt.
        self.observe(now);
        self.run(now);
        self.receive_frames(now);
        for action in self.machine.tick(now) {
            self.perform(action, now);
        }
        self.run(now);
        if matches!(self.machine.phase(), Phase::Addressing | Phase::Connected) {
            let event = self.ip.poll(now, &mut self.link);
            match event {
                Some(AddressEvent::Acquired(config)) => {
                    self.address = Some(config.clone());
                    self.push_event(Event::Connected(config));
                    self.push_input(Input::AddressAcquired);
                }
                Some(AddressEvent::Lost) => {
                    self.address = None;
                    self.push_input(Input::AddressLost);
                }
                None => {}
            }
            self.run(now);
        }
        if self.machine.phase() == Phase::Disconnected && !self.paused {
            self.autoconnect(now);
        }
    }

    fn receive_frames(&mut self, now: Instant) {
        for _ in 0..FRAMES_PER_POLL {
            let Some(len) = self.link.receive(&mut self.frame[..]) else {
                break;
            };
            let Some(frame) = self.frame.get(..len) else {
                continue;
            };
            let ethertype = frame
                .get(12..14)
                .and_then(|t| <[u8; 2]>::try_from(t).ok())
                .map(u16::from_be_bytes);
            match self.machine.phase() {
                Phase::Authenticating if ethertype == Some(ETHERTYPE_EAPOL) => {
                    let status = self.auth.step(now, Some(frame), &mut self.link);
                    self.authentication(status);
                }
                Phase::Addressing | Phase::Connected if ethertype != Some(ETHERTYPE_EAPOL) => {
                    self.ip.deliver(frame);
                }
                _ => {}
            }
        }
    }

    /// Ce que le pilote dit de lui-même, selon la phase.
    fn observe(&mut self, now: Instant) {
        match self.machine.phase() {
            Phase::Associating => match self.association() {
                Association::Associated => self.push_input(Input::Associated),
                Association::Failed => self.push_input(Input::AssociationFailed),
                Association::Idle | Association::Pending => {}
            },
            Phase::Authenticating => {
                if self.association() != Association::Associated {
                    self.push_input(Input::LinkLost);
                } else if self.needs_authentication() {
                    let status = self.auth.step(now, None, &mut self.link);
                    self.authentication(status);
                }
            }
            Phase::Addressing | Phase::Connected => {
                if self.association() != Association::Associated {
                    self.push_input(Input::LinkLost);
                }
            }
            Phase::Disconnected | Phase::AwaitingPassphrase => {}
        }
    }

    /// L'association, telle que la machine l'entend : pour l'Ethernet, le
    /// câble branché.
    fn association(&mut self) -> Association {
        match self.link.kind() {
            LinkKind::Ethernet => {
                if self.link.is_up() {
                    Association::Associated
                } else {
                    Association::Pending
                }
            }
            LinkKind::Wifi => self
                .link
                .wifi()
                .map_or(Association::Failed, |wifi| wifi.association()),
        }
    }

    fn needs_authentication(&self) -> bool {
        self.target
            .as_ref()
            .is_some_and(|bss| bss.security.needs_passphrase())
    }

    fn authentication(&mut self, status: AuthStatus) {
        match status {
            AuthStatus::Pending => {}
            AuthStatus::Authenticated => {
                self.remember_given();
                self.push_input(Input::Authenticated);
            }
            AuthStatus::Rejected => self.push_input(Input::AuthenticationRejected),
            AuthStatus::Failed => self.push_input(Input::AuthenticationFailed),
        }
    }

    /// Garde la phrase donnée par l'utilisateur, maintenant qu'elle est
    /// acceptée, s'il l'a demandé.
    fn remember_given(&mut self) {
        if let (Some(given), Some(bss)) = (self.given.take(), self.target.as_ref())
            && given.remember
        {
            // Un magasin qui refuse (coffre verrouillé) n'empêche pas la
            // connexion : la phrase sera redemandée la prochaine fois.
            let _ = self
                .secrets
                .store(&SecretId::wifi(&bss.ssid), &given.passphrase);
        }
    }

    fn autoconnect(&mut self, now: Instant) {
        match self.link.kind() {
            LinkKind::Ethernet => {
                if self.retry_at.is_none_or(|at| now >= at) {
                    self.retry_at = None;
                    self.push_input(Input::Connect);
                    self.run(now);
                }
            }
            LinkKind::Wifi => self.autoconnect_wifi(now),
        }
    }

    fn autoconnect_wifi(&mut self, now: Instant) {
        if self.scan == Scan::Running {
            let results = self.link.wifi().and_then(|wifi| wifi.scan_results());
            if let Some(mut found) = results {
                found.sort_by(|a, b| {
                    b.signal_dbm
                        .cmp(&a.signal_dbm)
                        .then_with(|| a.bssid.cmp(&b.bssid))
                });
                self.networks = found;
                self.scan = Scan::Done(now);
                self.push_event(Event::ScanCompleted);
            }
        }
        let stale = match self.scan {
            Scan::Idle => true,
            Scan::Running => false,
            Scan::Done(at) => now.millis_since(at) >= RESCAN_MS,
        };
        if stale {
            self.scan();
            return;
        }
        if self.scan == Scan::Running {
            return;
        }
        self.avoid.retain(|(_, until)| now < *until);
        let avoided: Vec<MacAddress> = self.avoid.iter().map(|(mac, _)| *mac).collect();
        if let Some(bss) = choose_network(&self.networks, &self.profiles, &avoided).cloned() {
            self.start(bss, now);
        }
    }

    fn start(&mut self, bss: Bss, now: Instant) {
        self.target = Some(bss);
        self.given = None;
        self.push_input(Input::Connect);
        self.run(now);
    }

    fn push_input(&mut self, input: Input) {
        self.inputs.push_back(input);
    }

    fn push_event(&mut self, event: Event) {
        if self.events.len() >= MAX_EVENTS {
            self.events.pop_front();
        }
        self.events.push_back(event);
    }

    /// Mène les entrées en attente jusqu'à épuisement.
    fn run(&mut self, now: Instant) {
        while let Some(input) = self.inputs.pop_front() {
            let before = self.machine.phase();
            for action in self.machine.handle(input, now) {
                self.perform(action, now);
            }
            let after = self.machine.phase();
            if before != after {
                self.push_event(Event::PhaseChanged(after));
            }
        }
    }

    fn perform(&mut self, action: Action, now: Instant) {
        match action {
            Action::Associate => {
                let target = self.target.clone();
                if let (Some(wifi), Some(bss)) = (self.link.wifi(), target.as_ref())
                    && wifi.associate(bss).is_err()
                {
                    self.push_input(Input::AssociationFailed);
                }
            }
            Action::Disassociate => {
                self.auth.abort();
                if let Some(wifi) = self.link.wifi() {
                    wifi.disassociate();
                }
            }
            Action::Authenticate => self.authenticate(now),
            Action::AskPassphrase(reason) => {
                if let Some(bss) = self.target.as_ref() {
                    let ssid = bss.ssid;
                    if reason == PromptReason::Rejected {
                        self.secrets.forget(&SecretId::wifi(&ssid));
                    }
                    self.given = None;
                    self.push_event(Event::PassphraseRequired(PassphraseRequest {
                        ssid,
                        reason,
                    }));
                }
            }
            Action::StartAddressing => self.ip.start(now),
            Action::StopAddressing => {
                self.ip.stop();
                self.address = None;
            }
            Action::GiveUp(failure) => self.give_up(failure, now),
        }
    }

    fn authenticate(&mut self, now: Instant) {
        let Some(bss) = self.target.clone() else {
            // Ethernet : rien à prouver.
            self.push_input(Input::Authenticated);
            return;
        };
        match bss.security {
            Security::Open => self.push_input(Input::Authenticated),
            _ => {
                let passphrase = match self.given.as_ref() {
                    Some(given) => Some(given.passphrase.duplicate()),
                    None => self.secrets.load(&SecretId::wifi(&bss.ssid)),
                };
                match passphrase {
                    Some(passphrase) => {
                        let own = self.link.mac();
                        self.auth.begin(now, own, &bss, &passphrase);
                    }
                    None => self.push_input(Input::PassphraseMissing),
                }
            }
        }
    }

    fn give_up(&mut self, failure: Failure, now: Instant) {
        self.given = None;
        let target = self.target.take();
        if let Some(bss) = target.as_ref() {
            self.avoid.push((bss.bssid, now.plus_millis(AVOID_MS)));
        } else {
            self.retry_at = Some(now.plus_millis(ETHERNET_RETRY_MS));
        }
        self.push_event(Event::GaveUp {
            ssid: target.map(|bss| bss.ssid),
            failure,
        });
    }
}
