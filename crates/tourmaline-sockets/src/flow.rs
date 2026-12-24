//! L'ordre des étapes d'une demande, tenu par les types : **décodage →
//! table → politique → pile**. Chaque étape rend le jeton que la suivante
//! exige, et aucun ne se fabrique autrement.

use tourmaline_policy::{AppId, Code, Engine, Entry, HostName, Protocol, Scope};

use crate::wire::{NAME_MAX, Request};

/// Une demande que la table a admise ([`crate::Table::admit`]) : la prise
/// est à ce client, dans l'état que la demande suppose. Ce jeton ne se
/// construit pas autrement ; il n'ouvre que [`Admitted::judge`].
#[derive(Debug)]
#[must_use = "une demande admise n'a rien fait : la juger"]
pub struct Admitted<'a> {
    owner: u32,
    request: Request<'a>,
}

/// Une demande que la politique a accordée ([`Admitted::judge`]). C'est
/// ce que le service exige avant de toucher à la pile : il n'existe aucun
/// autre moyen d'en obtenir un.
///
/// **À prendre par valeur, et à consommer aussitôt.** Le jeton dit ce que
/// la politique accordait à l'instant du jugement, pour un geste : il ne
/// se copie pas, mais gardé il survivrait à une coupure de l'application
/// ([`Engine::restrict`]) ou à l'expiration d'un nom. Une fonction du
/// service qui prend un `Judged` (et non un `&Judged`) ne peut pas servir
/// deux fois le même jugement.
///
/// **Ce que le type ne tient pas** : la pile ne connaît pas ce jeton
/// (`Stack::tcp_connect` prend une adresse et un port). N'appeler la pile
/// qu'avec un `Judged` en main est la discipline du service, que rien ne
/// vérifie à sa place.
#[derive(Debug)]
#[must_use = "une demande accordée a déjà coûté son quota : la servir"]
pub struct Judged<'a> {
    owner: u32,
    request: Request<'a>,
    name: Option<HostName>,
}

impl<'a> Admitted<'a> {
    pub(crate) const fn new(owner: u32, request: Request<'a>) -> Self {
        Self { owner, request }
    }

    /// Le client.
    #[must_use]
    pub const fn owner(&self) -> u32 {
        self.owner
    }

    /// La demande admise.
    #[must_use]
    pub const fn request(&self) -> &Request<'a> {
        &self.request
    }

    /// Juge la demande par la politique de l'application `owner` : le
    /// geste du moteur qui lui correspond, et lui seul.
    ///
    /// | Demande | Jugé par |
    /// |---|---|
    /// | `Resolve` | [`Engine::resolve`] |
    /// | `Open` | [`Engine::open`] |
    /// | `Connect` | [`Engine::connect`] (TCP) |
    /// | `Listen` | [`Engine::listen`] (TCP) |
    /// | `SendTo` | [`Engine::send_to`], à chaque datagramme |
    /// | `Accept`, `Shutdown`, `Close`, `Status`, `Info` | rien : ils n'atteignent aucun pair nouveau |
    ///
    /// Ce qui reste au service, que ce jeton ne peut pas faire à sa place :
    ///
    /// - `Accept` : la connexion a été jugée à son arrivée
    ///   ([`Engine::inbound`]) ; quand il y en a une à rendre, la prise
    ///   neuve est une prise de plus, donc [`Engine::open`] d'abord, puis
    ///   [`crate::Table::accept`] — et [`Engine::release`] si la table est
    ///   pleine ;
    /// - `Open` accordé puis [`crate::Table::open`] qui rend `None`
    ///   (table pleine) : [`Engine::release`] ;
    /// - `Close` : [`Engine::release`] seulement si
    ///   [`crate::Table::close`] a rendu vrai (sinon le quota serait rendu
    ///   deux fois), et quand la pile a rendu la place ;
    /// - **`Close` d'une prise à l'écoute** : [`Engine::unlisten`] du port
    ///   de cette prise **avant** [`Engine::release`]. Le moteur ne sait
    ///   pas quelle prise écoute quel port, et la table non plus : c'est
    ///   au service de retenir le port de chaque écoute. Sans `unlisten`,
    ///   `release` fait cesser l'écoute la plus **récente** de
    ///   l'application — avec 22 puis 80, fermer 22 tue 80 ;
    /// - `Listen` accordé puis refusé par la pile (plus de place, port
    ///   pris) : [`Engine::unlisten`] aussi, sinon le port reste pris
    ///   (`InUse`) sans que rien n'écoute ;
    /// - `Resolve` accordé : dire la fin de la question
    ///   ([`Engine::resolved`] ou [`Engine::unresolved`]).
    ///
    /// # Errors
    /// Le [`Code`] du refus, déjà journalisé par le moteur : à rendre au
    /// client par `Reply::Refused`.
    pub fn judge(self, engine: &mut Engine, now_ms: u64) -> Result<Judged<'a>, Code> {
        let id = AppId(self.owner);
        let mut name = None;
        match self.request {
            Request::Resolve { name: asked } => {
                name = Some(engine.resolve(now_ms, id, asked)?);
            }
            Request::Open { protocol } => engine.open(now_ms, id, protocol)?,
            Request::Connect { address, port, .. } => {
                engine.connect(now_ms, id, Protocol::Tcp, address, port)?;
            }
            Request::Listen { port, .. } => engine.listen(now_ms, id, Protocol::Tcp, port)?,
            Request::SendTo { address, port, .. } => engine.send_to(now_ms, id, address, port)?,
            Request::Accept { .. }
            | Request::Shutdown { .. }
            | Request::Close { .. }
            | Request::Status { .. }
            | Request::Info => {}
        }
        Ok(Judged {
            owner: self.owner,
            request: self.request,
            name,
        })
    }
}

impl<'a> Judged<'a> {
    /// Le client.
    #[must_use]
    pub const fn owner(&self) -> u32 {
        self.owner
    }

    /// La demande accordée.
    #[must_use]
    pub const fn request(&self) -> &Request<'a> {
        &self.request
    }

    /// Pour `Resolve` : le nom normalisé, celui qu'attendent
    /// [`Engine::resolved`] et [`Engine::unresolved`].
    #[must_use]
    pub const fn name(&self) -> Option<&HostName> {
        self.name.as_ref()
    }
}

/// Ce qu'une entrée de manifeste demande et que ce protocole ne sait pas
/// faire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsupported {
    /// `listen udp` : il n'y a ni écoute ni réception UDP sur le fil.
    ListenUdp,
    /// Un nom de `hosts(…)` de plus de [`NAME_MAX`] octets : il ne tient
    /// pas dans une demande `Resolve`.
    NameTooLong,
}

/// Une entrée de manifeste que ce protocole ne peut pas honorer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ManifestError {
    /// Rang de l'entrée (à partir de 0).
    pub index: usize,
    /// Ce qui manque.
    pub reason: Unsupported,
}

/// Vérifie qu'un manifeste ne promet rien que ce protocole ne sait
/// faire : un droit accordé par la politique mais sans effet sur le fil
/// tromperait l'utilisateur à qui on le montre. À appeler à la lecture du
/// manifeste, avant `Engine::add`.
///
/// # Errors
/// [`ManifestError`] : la première entrée que rien ne peut honorer.
pub fn check_manifest(entries: &[Entry]) -> Result<(), ManifestError> {
    for (index, entry) in entries.iter().enumerate() {
        let listens_udp = entry.direction() == tourmaline_policy::Direction::Listen
            && entry.protocol() == Protocol::Udp;
        let long_name = matches!(
            entry.scope(),
            Scope::Hosts(names) if names.iter().any(|name| name.as_str().len() > NAME_MAX)
        );
        let reason = if listens_udp {
            Unsupported::ListenUdp
        } else if long_name {
            Unsupported::NameTooLong
        } else {
            continue;
        };
        return Err(ManifestError { index, reason });
    }
    Ok(())
}
