//! Le côté de l'application : une demande à la fois, et rien n'est cru
//! d'une réponse qui ne lui répond pas.

use crate::wire::{FRAME_MAX, Reply, Request, WireError};

/// Pourquoi le client refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientError {
    /// Une demande attend déjà sa réponse.
    Busy,
    /// Aucune demande n'attend de réponse.
    Idle,
    /// La demande ou la réponse est mal formée.
    Wire(WireError),
    /// La réponse est bien formée, mais ne répond pas à la demande en
    /// cours (une liste d'adresses pour un `Close`, par exemple).
    Unrelated,
}

/// L'échange vu par l'application : [`Client::send`] écrit une demande,
/// [`Client::receive`] lit **sa** réponse. Le service n'est pas tenu pour
/// sûr : ses réponses sont lues comme des données hostiles.
#[derive(Debug, Default)]
pub struct Client {
    /// Le code de la demande qui attend sa réponse.
    pending: Option<u8>,
}

impl Client {
    /// Un client sans demande en cours.
    #[must_use]
    pub const fn new() -> Self {
        Self { pending: None }
    }

    /// Vrai si une demande attend sa réponse.
    #[must_use]
    pub const fn is_waiting(&self) -> bool {
        self.pending.is_some()
    }

    /// Écrit `request` dans `out` et attend sa réponse ; rend la longueur
    /// de la trame.
    ///
    /// # Errors
    /// `Busy` si une demande attend déjà ; `Wire` si celle-ci ne peut pas
    /// être écrite (rien n'attend alors).
    pub fn send(
        &mut self,
        request: &Request<'_>,
        out: &mut [u8; FRAME_MAX],
    ) -> Result<usize, ClientError> {
        if self.pending.is_some() {
            return Err(ClientError::Busy);
        }
        let length = request.encode(out).map_err(ClientError::Wire)?;
        self.pending = Some(request.code());
        Ok(length)
    }

    /// Lit la réponse à la demande en cours. Dans tous les cas l'échange
    /// est fini : une réponse refusée n'est pas attendue une seconde fois.
    ///
    /// # Errors
    /// `Idle` sans demande en cours ; `Wire` pour une trame mal formée ;
    /// `Unrelated` pour une réponse à autre chose.
    pub fn receive(&mut self, frame: &[u8]) -> Result<Reply, ClientError> {
        let request = self.pending.take().ok_or(ClientError::Idle)?;
        let reply = Reply::decode(frame).map_err(ClientError::Wire)?;
        if reply.answers_code(request) {
            Ok(reply)
        } else {
            Err(ClientError::Unrelated)
        }
    }

    /// L'échange est abandonné (le service a disparu) : plus rien n'attend.
    ///
    /// Une réponse n'est reconnue que par son genre : après un abandon,
    /// une réponse **tardive** à la demande abandonnée serait prise pour
    /// celle de la demande suivante, si elle est du même genre. Ce client
    /// suppose donc ce que fait l'appel du noyau — chaque réponse arrive
    /// par le canal de **sa** demande, et un appel abandonné n'en reçoit
    /// plus. Sur un canal qui ne le garantirait pas, il faut en changer
    /// après un abandon.
    pub const fn abandon(&mut self) {
        self.pending = None;
    }
}
