//! Un faux câble Ethernet branché sur un réseau simulé.

use alloc::rc::Rc;
use core::cell::RefCell;

use tourmaline_link::{Link, LinkError, LinkKind, MAX_FRAME, MacAddress};

use crate::lan::Lan;

#[derive(Debug)]
struct Cable {
    mac: MacAddress,
    plugged: bool,
    lan: Lan,
}

/// Le faux pilote Ethernet, que possède le gestionnaire.
#[derive(Debug)]
pub struct SimEthernet {
    cable: Rc<RefCell<Cable>>,
}

/// La poignée de l'essai sur le même câble.
#[derive(Debug, Clone)]
pub struct EthernetHandle {
    cable: Rc<RefCell<Cable>>,
}

impl SimEthernet {
    /// Une carte d'adresse `mac`, câble branché sur `lan`.
    #[must_use]
    pub fn new(mac: MacAddress, lan: Lan) -> (Self, EthernetHandle) {
        let cable = Rc::new(RefCell::new(Cable {
            mac,
            plugged: true,
            lan,
        }));
        (
            Self {
                cable: Rc::clone(&cable),
            },
            EthernetHandle { cable },
        )
    }
}

impl EthernetHandle {
    /// Débranche le câble.
    pub fn unplug(&self) {
        self.cable.borrow_mut().plugged = false;
    }

    /// Branche le câble.
    pub fn plug(&self) {
        self.cable.borrow_mut().plugged = true;
    }

    /// Lit le réseau.
    pub fn lan<R>(&self, f: impl FnOnce(&Lan) -> R) -> R {
        f(&self.cable.borrow().lan)
    }

    /// Modifie le réseau.
    pub fn lan_mut<R>(&self, f: impl FnOnce(&mut Lan) -> R) -> R {
        f(&mut self.cable.borrow_mut().lan)
    }
}

impl Link for SimEthernet {
    fn kind(&self) -> LinkKind {
        LinkKind::Ethernet
    }

    fn mac(&self) -> MacAddress {
        self.cable.borrow().mac
    }

    fn is_up(&self) -> bool {
        self.cable.borrow().plugged
    }

    fn transmit(&mut self, frame: &[u8]) -> Result<(), LinkError> {
        let mut cable = self.cable.borrow_mut();
        if !cable.plugged {
            return Err(LinkError::Down);
        }
        if frame.len() > MAX_FRAME || frame.len() < 14 {
            return Err(LinkError::BadFrame);
        }
        cable.lan.handle(frame);
        Ok(())
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Option<usize> {
        let mut cable = self.cable.borrow_mut();
        if !cable.plugged {
            return None;
        }
        let frame = cable.lan.pop()?;
        let slot = buffer.get_mut(..frame.len())?;
        slot.copy_from_slice(&frame);
        Some(frame.len())
    }
}
