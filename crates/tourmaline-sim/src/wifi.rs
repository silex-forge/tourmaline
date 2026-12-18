//! Un faux pilote Wi-Fi et ses points d'accès imaginaires.
//!
//! Chaque point d'accès a son réseau local simulé ([`Lan`]) ; le pilote
//! balaie (les points d'accès à portée), s'associe (en un appel de
//! [`Wifi::association`] de délai), perd l'association quand le point
//! d'accès sort de portée, et ne porte les données d'un réseau protégé
//! qu'une fois l'authentification réussie.
//!
//! [`SimAuthenticator`] est un authentificateur de pure simulation : il
//! compare la phrase donnée à celle du point d'accès, sans aucune trame. Il
//! tient la place de l'authentificateur WPA2 réel pour les essais du
//! gestionnaire seul.

use alloc::rc::Rc;
use alloc::vec::Vec;
use core::cell::RefCell;

use tourmaline_link::{
    Association, Bss, Instant, Link, LinkError, LinkKind, MAX_FRAME, MacAddress, Security, Wifi,
};
use tourmaline_manager::{AuthStatus, Authenticator, Passphrase};

use crate::lan::Lan;

/// Un point d'accès imaginaire.
#[derive(Debug)]
pub struct AccessPoint {
    /// Ce que le balayage en montre.
    pub bss: Bss,
    /// À portée de la carte.
    pub in_range: bool,
    /// Accepte les associations.
    pub accepts: bool,
    passphrase: Option<Vec<u8>>,
    lan: Lan,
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
            passphrase: passphrase.map(<[u8]>::to_vec),
            lan,
        }
    }

    /// La phrase secrète du point d'accès (pour l'authentificateur WPA2 du
    /// faux point d'accès).
    #[must_use]
    pub fn passphrase(&self) -> Option<&[u8]> {
        self.passphrase.as_deref()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Scan {
    Idle,
    Running(u8),
}

#[derive(Debug)]
struct Air {
    mac: MacAddress,
    aps: Vec<AccessPoint>,
    scan: Scan,
    association: Association,
    target: Option<usize>,
    wait: u8,
    authorized: bool,
}

impl Air {
    fn current(&mut self) -> Option<&mut AccessPoint> {
        if self.association != Association::Associated {
            return None;
        }
        self.aps.get_mut(self.target?)
    }

    fn carries_data(&mut self) -> bool {
        let authorized = self.authorized;
        self.current()
            .is_some_and(|ap| ap.in_range && (ap.bss.security == Security::Open || authorized))
    }

    fn refresh(&mut self) -> Association {
        let target = self.target.and_then(|index| self.aps.get(index));
        let reachable = target.is_some_and(|ap| ap.in_range);
        let accepts = target.is_some_and(|ap| ap.accepts);
        match self.association {
            Association::Pending if self.wait > 0 => {
                self.wait = self.wait.saturating_sub(1);
            }
            Association::Pending => {
                self.association = if reachable && accepts {
                    Association::Associated
                } else {
                    Association::Failed
                };
            }
            Association::Associated if !reachable => {
                self.association = Association::Failed;
                self.authorized = false;
            }
            _ => {}
        }
        self.association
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
            authorized: false,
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
    /// L'authentificateur de simulation pour ces ondes.
    #[must_use]
    pub fn authenticator(&self) -> SimAuthenticator {
        SimAuthenticator {
            air: Rc::clone(&self.air),
            verdict: None,
        }
    }

    /// Le point d'accès auquel la carte est associée.
    #[must_use]
    pub fn associated(&self) -> Option<MacAddress> {
        let air = self.air.borrow();
        if air.association != Association::Associated {
            return None;
        }
        air.aps.get(air.target?).map(|ap| ap.bss.bssid)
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
        if !air.carries_data() {
            return Err(LinkError::Down);
        }
        let ap = air.current().ok_or(LinkError::Down)?;
        ap.lan.handle(frame);
        Ok(())
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Option<usize> {
        let mut air = self.air.borrow_mut();
        if !air.carries_data() {
            return None;
        }
        let frame = air.current()?.lan.pop()?;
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
        air.target = Some(index);
        air.association = Association::Pending;
        air.wait = 1;
        air.authorized = false;
        Ok(())
    }

    fn association(&self) -> Association {
        self.air.borrow_mut().refresh()
    }

    fn disassociate(&mut self) {
        let mut air = self.air.borrow_mut();
        air.association = Association::Idle;
        air.target = None;
        air.authorized = false;
    }
}

/// Authentificateur de simulation : compare la phrase à celle du point
/// d'accès, sans trame.
#[derive(Debug)]
pub struct SimAuthenticator {
    air: Rc<RefCell<Air>>,
    verdict: Option<bool>,
}

impl Authenticator for SimAuthenticator {
    fn begin(&mut self, _: Instant, _: MacAddress, bss: &Bss, passphrase: &Passphrase) {
        let air = self.air.borrow();
        self.verdict = air
            .aps
            .iter()
            .find(|ap| ap.bss.bssid == bss.bssid)
            .map(|ap| ap.passphrase() == Some(passphrase.expose()));
    }

    fn step(&mut self, _: Instant, _: Option<&[u8]>, _: &mut dyn Link) -> AuthStatus {
        match self.verdict {
            Some(true) => {
                self.air.borrow_mut().authorized = true;
                AuthStatus::Authenticated
            }
            Some(false) => AuthStatus::Rejected,
            None => AuthStatus::Failed,
        }
    }

    fn abort(&mut self) {
        self.verdict = None;
    }
}
