//! Le côté du service : les prises ouvertes, à qui elles sont, où elles
//! en sont.

use alloc::vec::Vec;

use tourmaline_policy::Protocol;

use crate::flow::Admitted;
use crate::wire::{Failure, Reason, Request, SocketId, Status};

/// Où en est une prise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketState {
    /// Ouverte, rien de plus.
    Fresh,
    /// TCP : connexion demandée, pas encore établie.
    Connecting,
    /// TCP : connectée (par `Connect` ou par `Accept`).
    Connected,
    /// TCP : en écoute.
    Listening,
    /// TCP : la connexion demandée n'a pas pu s'établir.
    Failed(Reason),
    /// TCP : la connexion, établie, a fini.
    Closed,
}

#[derive(Debug, Clone, Copy)]
struct Slot {
    owner: u32,
    protocol: Protocol,
    state: SocketState,
}

/// Places de la table, au plus : la place tient dans l'octet bas du
/// numéro de prise, la génération dans le reste.
const CAPACITY_MAX: u32 = 256;

/// La table des prises du service. Un numéro de prise porte sa place et
/// la **génération** de cette place : un numéro périmé (prise fermée, place
/// redonnée) ne désigne plus rien. Chaque prise a un propriétaire
/// (l'étiquette de la poignée du client) ; le numéro d'un autre ne
/// désigne rien non plus, et la réponse est la même ([`Failure::BadSocket`]) :
/// un client n'apprend rien des prises des autres.
///
/// Le propriétaire est l'étiquette de l'**application**, pas celle d'un
/// processus : deux processus d'une même application partagent leurs
/// prises, et [`Table::close_all`] à la mort de l'un coupe l'autre. Qui
/// veut les distinguer donne une étiquette par processus.
#[derive(Debug)]
pub struct Table {
    slots: Vec<Option<Slot>>,
    generations: Vec<u32>,
}

impl Table {
    /// Une table de `capacity` prises (256 au plus).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        let capacity = capacity.min(usize::try_from(CAPACITY_MAX).unwrap_or(usize::MAX));
        Self {
            slots: alloc::vec![None; capacity],
            generations: alloc::vec![0; capacity],
        }
    }

    /// Le numéro de la prise de la place `index` à sa génération
    /// `generation` (qui repart de zéro après 16 millions de prises).
    fn id(index: usize, generation: u32) -> Option<SocketId> {
        let index = u32::try_from(index).ok()?;
        Some(SocketId(
            generation.wrapping_mul(CAPACITY_MAX).wrapping_add(index),
        ))
    }

    /// La place que désigne `socket` pour `owner`, si elle est à lui et
    /// de la génération en cours.
    fn index(&self, owner: u32, socket: SocketId) -> Option<usize> {
        let index = usize::try_from(socket.0.checked_rem(CAPACITY_MAX)?).ok()?;
        let slot = self.slots.get(index)?.as_ref()?;
        let current = Self::id(index, *self.generations.get(index)?);
        (slot.owner == owner && current == Some(socket)).then_some(index)
    }

    /// Pose une prise dans la première place libre.
    fn place(&mut self, slot: Slot) -> Option<SocketId> {
        let index = self.slots.iter().position(Option::is_none)?;
        let id = Self::id(index, *self.generations.get(index)?)?;
        *self.slots.get_mut(index)? = Some(slot);
        Some(id)
    }

    /// Ouvre une prise pour `owner` ; `None` si la table est pleine.
    pub fn open(&mut self, owner: u32, protocol: Protocol) -> Option<SocketId> {
        self.place(Slot {
            owner,
            protocol,
            state: SocketState::Fresh,
        })
    }

    /// Une connexion arrivée sur la prise `listening` de `owner` devient
    /// une prise neuve, **connectée** : c'est la seule façon d'en créer
    /// une dans cet état. `Ok(None)` si la table est pleine.
    ///
    /// # Errors
    /// `BadSocket` : `listening` n'est pas une prise de ce client ;
    /// `BadState` : elle n'écoute pas.
    pub fn accept(&mut self, owner: u32, listening: SocketId) -> Result<Option<SocketId>, Failure> {
        match self.state(owner, listening).ok_or(Failure::BadSocket)? {
            (Protocol::Tcp, SocketState::Listening) => Ok(self.place(Slot {
                owner,
                protocol: Protocol::Tcp,
                state: SocketState::Connected,
            })),
            _ => Err(Failure::BadState),
        }
    }

    /// Le protocole et l'état d'une prise de `owner`.
    #[must_use]
    pub fn state(&self, owner: u32, socket: SocketId) -> Option<(Protocol, SocketState)> {
        let slot = self.slots.get(self.index(owner, socket)?)?.as_ref()?;
        Some((slot.protocol, slot.state))
    }

    /// Ce que [`Request::Status`] rend pour une prise de `owner`.
    ///
    /// # Errors
    /// `BadSocket` : le numéro ne désigne aucune prise de ce client ;
    /// `BadState` : la prise n'a pas de connexion (neuve, en écoute, UDP).
    pub fn status(&self, owner: u32, socket: SocketId) -> Result<Status, Failure> {
        match self.state(owner, socket).ok_or(Failure::BadSocket)? {
            (Protocol::Tcp, SocketState::Connecting) => Ok(Status::Connecting),
            (Protocol::Tcp, SocketState::Connected) => Ok(Status::Connected),
            (Protocol::Tcp, SocketState::Failed(reason)) => Ok(Status::Failed(reason)),
            (Protocol::Tcp, SocketState::Closed) => Ok(Status::Closed),
            _ => Err(Failure::BadState),
        }
    }

    /// Prises ouvertes par `owner`.
    #[must_use]
    pub fn count(&self, owner: u32) -> usize {
        self.slots
            .iter()
            .flatten()
            .filter(|slot| slot.owner == owner)
            .count()
    }

    /// Admet `request`, venue de `owner`, si elle désigne une prise à lui
    /// dans l'état qu'elle suppose. Ne juge pas la politique : le jeton
    /// rendu est ce que [`Admitted::judge`] demande pour le faire, et rien
    /// d'autre ne mène à la pile.
    ///
    /// Une prise dont la connexion a échoué ou fini n'admet plus que
    /// `Status` et `Close`.
    ///
    /// # Errors
    /// `BadSocket` : le numéro ne désigne aucune prise de ce client.
    /// `BadState` : la prise n'est pas du bon protocole ou du bon état.
    pub fn admit<'a>(&self, owner: u32, request: &Request<'a>) -> Result<Admitted<'a>, Failure> {
        use Protocol::{Tcp, Udp};
        use SocketState::{Closed, Connected, Connecting, Failed, Fresh, Listening};
        let socket = match *request {
            Request::Resolve { .. } | Request::Open { .. } | Request::Info => None,
            Request::Connect { socket, .. }
            | Request::Listen { socket, .. }
            | Request::Accept { socket }
            | Request::SendTo { socket, .. }
            | Request::Shutdown { socket, .. }
            | Request::Status { socket }
            | Request::Close { socket } => Some(socket),
        };
        if let Some(socket) = socket {
            let found = self.state(owner, socket).ok_or(Failure::BadSocket)?;
            let sound = match *request {
                Request::Connect { .. } | Request::Listen { .. } => found == (Tcp, Fresh),
                Request::Accept { .. } => found == (Tcp, Listening),
                Request::SendTo { .. } => found == (Udp, Fresh),
                Request::Shutdown { .. } => found == (Tcp, Connected),
                Request::Status { .. } => {
                    matches!(found, (Tcp, Connecting | Connected | Failed(_) | Closed))
                }
                _ => true,
            };
            if !sound {
                return Err(Failure::BadState);
            }
        }
        Ok(Admitted::new(owner, *request))
    }

    /// Fait passer une prise de `owner` à l'état `state`. Seuls les
    /// passages qui ont un sens sont permis, tous pour TCP : neuve → en
    /// connexion ou en écoute ; en connexion → connectée ou échouée ;
    /// connectée → finie. Une prise connectée ne naît autrement que par
    /// [`Table::accept`].
    ///
    /// # Errors
    /// `BadSocket` : le numéro ne désigne aucune prise de ce client ;
    /// `BadState` : ce passage n'existe pas (une prise UDP n'en a aucun).
    pub fn set(&mut self, owner: u32, socket: SocketId, state: SocketState) -> Result<(), Failure> {
        use SocketState::{Closed, Connected, Connecting, Failed, Fresh, Listening};
        let slot = self
            .index(owner, socket)
            .and_then(|index| self.slots.get_mut(index))
            .and_then(Option::as_mut)
            .ok_or(Failure::BadSocket)?;
        let allowed = slot.protocol == Protocol::Tcp
            && matches!(
                (slot.state, state),
                (Fresh, Connecting | Listening)
                    | (Connecting, Connected | Failed(_))
                    | (Connected, Closed)
            );
        if !allowed {
            return Err(Failure::BadState);
        }
        slot.state = state;
        Ok(())
    }

    fn free(&mut self, index: usize) {
        if let Some(slot) = self.slots.get_mut(index) {
            *slot = None;
        }
        if let Some(generation) = self.generations.get_mut(index) {
            *generation = generation.wrapping_add(1);
        }
    }

    /// Rend une prise de `owner` ; faux si elle n'existe pas. Son numéro
    /// ne désigne plus rien.
    pub fn close(&mut self, owner: u32, socket: SocketId) -> bool {
        match self.index(owner, socket) {
            Some(index) => {
                self.free(index);
                true
            }
            None => false,
        }
    }

    /// Rend toutes les prises de `owner` (il est mort, ou coupé du
    /// réseau) ; rend leurs numéros, pour que l'appelant les ferme dans la
    /// pile.
    pub fn close_all(&mut self, owner: u32) -> Vec<SocketId> {
        let mut closed = Vec::new();
        for index in 0..self.slots.len() {
            let mine = matches!(self.slots.get(index), Some(Some(slot)) if slot.owner == owner);
            let generation = self.generations.get(index).copied().unwrap_or(0);
            if mine && let Some(id) = Self::id(index, generation) {
                closed.push(id);
                self.free(index);
            }
        }
        closed
    }
}
