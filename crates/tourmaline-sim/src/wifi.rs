//! Un faux pilote Wi-Fi et ses points d'accès imaginaires.
//!
//! Chaque point d'accès a son réseau local simulé ([`Lan`]) ; le pilote
//! balaie (les points d'accès à portée), s'associe (en un appel de
//! [`Wifi::association`] de délai), perd l'association quand le point
//! d'accès sort de portée.
//!
//! Un point d'accès WPA2 mène la vraie poignée de main à 4 messages
//! ([`ApHandshake`]) par trames EAPOL : message 1 dès l'association,
//! répété toutes les [`RETRANSMIT_POLLS`] lectures sans réponse valable,
//! désassociation une fois les répétitions épuisées. Il ne porte les
//! données qu'une fois le message 4 vérifié **et** les mêmes clés posées
//! dans la carte (à défaut d'un vrai chiffrement CCMP).

use alloc::collections::VecDeque;
use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use tourmaline_link::{
    Association, Bss, Link, LinkError, LinkKind, MAX_FRAME, MacAddress, Security, Wifi,
};
use tourmaline_wpa::frame::eapol_payload;

use crate::ap::{ApHandshake, ApOptions};
use crate::lan::Lan;

/// Lectures sans réponse valable avant que le point d'accès répète le
/// message 1.
pub const RETRANSMIT_POLLS: u8 = 5;

/// Un point d'accès imaginaire.
pub struct AccessPoint {
    /// Ce que le balayage en montre.
    pub bss: Bss,
    /// À portée de la carte.
    pub in_range: bool,
    /// Accepte les associations.
    pub accepts: bool,
    /// Fautes de la poignée de main (essais d'attaques).
    pub options: ApOptions,
    passphrase: Option<Vec<u8>>,
    lan: Lan,
}

impl core::fmt::Debug for AccessPoint {
    /// Sans la phrase (même d'essai : la règle vaut partout), ni le réseau
    /// derrière.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("AccessPoint")
            .field("bss", &self.bss)
            .field("in_range", &self.in_range)
            .field("accepts", &self.accepts)
            .field("protected", &self.passphrase.is_some())
            .finish_non_exhaustive()
    }
}

impl AccessPoint {
    /// Le point d'accès `bss`, protégé par `passphrase` s'il y en a une,
    /// qui relie à `lan`.
    #[must_use]
    pub fn new(bss: Bss, passphrase: Option<&[u8]>, lan: Lan) -> Self {
        Self {
            bss,
            in_range: true,
            accepts: true,
            options: ApOptions::default(),
            passphrase: passphrase.map(<[u8]>::to_vec),
            lan,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scan {
    Idle,
    Running(u8),
}

struct Air {
    mac: MacAddress,
    aps: Vec<AccessPoint>,
    scan: Scan,
    association: Association,
    target: Option<usize>,
    wait: u8,
    handshake: Option<ApHandshake>,
    eapol: VecDeque<Vec<u8>>,
    silent_polls: u8,
    installed: Option<([u8; 16], [u8; 16])>,
    /// Poses de clés depuis le début.
    installs: u32,
    /// Le compteur de réception de la clé de groupe donné à la dernière pose.
    group_rsc: Option<u64>,
    handshakes: u32,
}

impl core::fmt::Debug for Air {
    /// Ni clés posées ni trames EAPOL en attente.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Air")
            .field("mac", &self.mac)
            .field("aps", &self.aps)
            .field("association", &self.association)
            .field("target", &self.target)
            .field("keys_installed", &self.installed.is_some())
            .field("installs", &self.installs)
            .field("handshakes", &self.handshakes)
            .finish_non_exhaustive()
    }
}

impl Air {
    fn current(&mut self) -> Option<&mut AccessPoint> {
        if self.association != Association::Associated {
            return None;
        }
        self.aps.get_mut(self.target?)
    }

    fn carries_data(&mut self) -> bool {
        let keys_agree = match (&self.handshake, self.installed) {
            (Some(hs), Some((tk, gtk))) => {
                hs.is_complete() && hs.tk() == Some(tk) && hs.gtk() == gtk
            }
            _ => false,
        };
        self.current()
            .is_some_and(|ap| ap.in_range && (ap.bss.security == Security::Open || keys_agree))
    }

    fn refresh(&mut self) -> Association {
        let target = self.target.and_then(|index| self.aps.get(index));
        let reachable = target.is_some_and(|ap| ap.in_range);
        let accepts = target.is_some_and(|ap| ap.accepts);
        match self.association {
            Association::Pending if self.wait > 0 => {
                self.wait = self.wait.saturating_sub(1);
            }
            Association::Pending if reachable && accepts => {
                self.association = Association::Associated;
                self.begin_handshake();
            }
            Association::Pending => self.association = Association::Failed,
            Association::Associated if !reachable => self.drop_association(),
            _ => {}
        }
        self.association
    }

    fn begin_handshake(&mut self) {
        let mac = self.mac;
        let Some(ap) = self.current() else {
            return;
        };
        let Some(passphrase) = ap.passphrase.clone() else {
            return;
        };
        let mut handshake = ApHandshake::new(
            &passphrase,
            &ap.bss.ssid,
            ap.bss.bssid,
            mac,
            ap.options.clone(),
        );
        self.eapol.push_back(handshake.start());
        self.handshake = Some(handshake);
        self.silent_polls = 0;
        self.handshakes = self.handshakes.saturating_add(1);
    }

    fn drop_association(&mut self) {
        self.association = Association::Failed;
        self.handshake = None;
        self.installed = None;
        self.eapol.clear();
    }

    /// Le point d'accès répète le message 1 (ou le message 3 s'il attend
    /// le message 4), ou abandonne.
    fn tick_handshake(&mut self) {
        let Some(handshake) = self.handshake.as_mut() else {
            return;
        };
        if handshake.is_complete() || !self.eapol.is_empty() {
            return;
        }
        self.silent_polls = self.silent_polls.saturating_add(1);
        if self.silent_polls < RETRANSMIT_POLLS {
            return;
        }
        self.silent_polls = 0;
        match handshake.resend() {
            Some(again) => self.eapol.push_back(again),
            None => self.drop_association(),
        }
    }
}

/// Le faux pilote Wi-Fi, que possède le gestionnaire.
#[derive(Debug)]
pub struct SimWifi {
    air: Rc<RefCell<Air>>,
}

/// La poignée de l'essai sur les mêmes ondes.
#[derive(Debug, Clone)]
pub struct WifiHandle {
    air: Rc<RefCell<Air>>,
}

impl SimWifi {
    /// Une carte d'adresse `mac` au milieu des points d'accès `aps`.
    #[must_use]
    pub fn new(mac: MacAddress, aps: Vec<AccessPoint>) -> (Self, WifiHandle) {
        let air = Rc::new(RefCell::new(Air {
            mac,
            aps,
            scan: Scan::Idle,
            association: Association::Idle,
            target: None,
            wait: 0,
            handshake: None,
            eapol: VecDeque::new(),
            silent_polls: 0,
            installed: None,
            installs: 0,
            group_rsc: None,
            handshakes: 0,
        }));
        (
            Self {
                air: Rc::clone(&air),
            },
            WifiHandle { air },
        )
    }
}

impl WifiHandle {
    /// Le point d'accès auquel la carte est associée.
    #[must_use]
    pub fn associated(&self) -> Option<MacAddress> {
        let air = self.air.borrow();
        if air.association != Association::Associated {
            return None;
        }
        air.aps.get(air.target?).map(|ap| ap.bss.bssid)
    }

    /// Vrai si le point d'accès courant a vérifié le message 4.
    #[must_use]
    pub fn handshake_complete(&self) -> bool {
        self.air
            .borrow()
            .handshake
            .as_ref()
            .is_some_and(ApHandshake::is_complete)
    }

    /// Poignées de main commencées par les points d'accès.
    #[must_use]
    pub fn handshakes(&self) -> u32 {
        self.air.borrow().handshakes
    }

    /// Nombre de poses de clés depuis le début.
    #[must_use]
    pub fn installs(&self) -> u32 {
        self.air.borrow().installs
    }

    /// Le compteur de réception de la clé de groupe reçu à la dernière
    /// pose de clés, s'il y en a eu une.
    #[must_use]
    pub fn group_rsc(&self) -> Option<u64> {
        self.air.borrow().group_rsc
    }

    /// Clés posées dans la carte (TK, GTK).
    #[must_use]
    pub fn installed_keys(&self) -> Option<([u8; 16], [u8; 16])> {
        self.air.borrow().installed
    }

    /// Met le point d'accès `bssid` à portée ou hors de portée.
    pub fn set_in_range(&self, bssid: MacAddress, in_range: bool) {
        let mut air = self.air.borrow_mut();
        if let Some(ap) = air.aps.iter_mut().find(|ap| ap.bss.bssid == bssid) {
            ap.in_range = in_range;
        }
    }

    /// Lit le réseau du point d'accès `bssid`.
    pub fn lan<R>(&self, bssid: MacAddress, f: impl FnOnce(&Lan) -> R) -> Option<R> {
        let air = self.air.borrow();
        air.aps
            .iter()
            .find(|ap| ap.bss.bssid == bssid)
            .map(|ap| f(&ap.lan))
    }
}

impl Link for SimWifi {
    fn kind(&self) -> LinkKind {
        LinkKind::Wifi
    }

    fn mac(&self) -> MacAddress {
        self.air.borrow().mac
    }

    fn is_up(&self) -> bool {
        self.air.borrow_mut().carries_data()
    }

    fn transmit(&mut self, frame: &[u8]) -> Result<(), LinkError> {
        if frame.len() > MAX_FRAME || frame.len() < 14 {
            return Err(LinkError::BadFrame);
        }
        let mut air = self.air.borrow_mut();
        if eapol_payload(frame).is_some() && air.current().is_some() {
            // Port non contrôlé : l'EAPOL passe avant les clés.
            let reply = air.handshake.as_mut().and_then(|hs| hs.on_frame(frame));
            if let Some(reply) = reply {
                air.silent_polls = 0;
                air.eapol.push_back(reply);
            }
            return Ok(());
        }
        if !air.carries_data() {
            return Err(LinkError::Down);
        }
        let ap = air.current().ok_or(LinkError::Down)?;
        ap.lan.handle(frame);
        Ok(())
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Option<usize> {
        let mut air = self.air.borrow_mut();
        air.current()?;
        air.tick_handshake();
        let frame = match air.eapol.pop_front() {
            Some(frame) => frame,
            None if air.carries_data() => air.current()?.lan.pop()?,
            None => return None,
        };
        buffer.get_mut(..frame.len())?.copy_from_slice(&frame);
        Some(frame.len())
    }

    fn wifi(&mut self) -> Option<&mut dyn Wifi> {
        Some(self)
    }
}

impl Wifi for SimWifi {
    fn start_scan(&mut self) -> Result<(), LinkError> {
        let mut air = self.air.borrow_mut();
        if let Scan::Running(_) = air.scan {
            return Err(LinkError::Busy);
        }
        air.scan = Scan::Running(1);
        Ok(())
    }

    fn scan_results(&mut self) -> Option<Vec<Bss>> {
        let mut air = self.air.borrow_mut();
        match air.scan {
            Scan::Idle => None,
            Scan::Running(left) if left > 0 => {
                air.scan = Scan::Running(left.saturating_sub(1));
                None
            }
            Scan::Running(_) => {
                air.scan = Scan::Idle;
                Some(
                    air.aps
                        .iter()
                        .filter(|ap| ap.in_range)
                        .map(|ap| ap.bss.clone())
                        .collect(),
                )
            }
        }
    }

    fn associate(&mut self, bss: &Bss) -> Result<(), LinkError> {
        let mut air = self.air.borrow_mut();
        let index = air
            .aps
            .iter()
            .position(|ap| ap.bss.bssid == bss.bssid)
            .ok_or(LinkError::Rejected)?;
        air.drop_association();
        air.target = Some(index);
        air.association = Association::Pending;
        air.wait = 1;
        Ok(())
    }

    fn association(&self) -> Association {
        self.air.borrow_mut().refresh()
    }

    fn disassociate(&mut self) {
        let mut air = self.air.borrow_mut();
        air.drop_association();
        air.association = Association::Idle;
        air.target = None;
    }

    fn install_keys(
        &mut self,
        pairwise: &[u8],
        group: &[u8],
        _group_index: u8,
        group_rsc: u64,
    ) -> Result<(), LinkError> {
        let tk = pairwise.try_into().map_err(|_| LinkError::Rejected)?;
        let gtk = group.try_into().map_err(|_| LinkError::Rejected)?;
        let mut air = self.air.borrow_mut();
        air.current().ok_or(LinkError::Down)?;
        air.installed = Some((tk, gtk));
        air.installs = air.installs.saturating_add(1);
        air.group_rsc = Some(group_rsc);
        Ok(())
    }
}
