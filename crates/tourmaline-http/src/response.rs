//! La lecture d'une réponse, incrémentale et bornée.

use alloc::string::String;
use alloc::vec::Vec;

use crate::request::{Hidden, Request, is_token_byte, is_value_byte};

/// Les bornes de ce que l'analyseur accepte d'un serveur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// Octets de la ligne d'état et des en-têtes, lignes vides comprises.
    pub head: usize,
    /// Nombre d'en-têtes.
    pub headers: usize,
    /// Octets d'une ligne de taille de morceau (taille, extensions, fin
    /// de ligne).
    pub chunk_line: usize,
    /// Taille d'un morceau.
    pub chunk: u64,
    /// Octets de remplissage des lignes de taille de morceau, sur toute la
    /// réponse : zéros de tête et extensions, que rien n'oblige un serveur
    /// à envoyer et qui ne portent aucun octet de corps. Les
    /// [`CHUNK_FREE_PADDING`] premiers de chaque ligne ne comptent pas (un
    /// serveur qui écrit ses tailles à largeur fixe n'est jamais coupé) ;
    /// le reste s'additionne. Sans cette borne, un serveur ferait lire
    /// 259 octets par octet de corps ; avec elle, vingt et un au plus.
    pub chunk_padding: usize,
    /// Octets des en-têtes de fin (après le dernier morceau), lus et
    /// jetés.
    pub trailers: usize,
    /// Réponses provisoires (`1xx`) sautées avant la vraie.
    pub interim: usize,
    /// Taille du corps entier. Un `Content-Length` plus grand est refusé
    /// dès l'en-tête ; un corps par morceaux ou jusqu'à la fermeture, dès
    /// l'octet de trop.
    pub body: u64,
}

impl Limits {
    /// Les bornes par défaut : 16 Kio et 64 champs d'en-tête, des lignes
    /// de morceau de 256 octets, des morceaux de 16 Mio, 1 Kio de
    /// remplissage des lignes de morceau, 4 Kio d'en-têtes de fin, 4
    /// réponses provisoires, un corps sans plafond (flux).
    pub const DEFAULT: Self = Self {
        head: 16 << 10,
        headers: 64,
        chunk_line: 256,
        chunk: 16 << 20,
        chunk_padding: 1 << 10,
        trailers: 4 << 10,
        interim: 4,
        body: u64::MAX,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Pourquoi une réponse est refusée. Une erreur est définitive :
/// [`Response::feed`] la rend de nouveau à chaque appel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpError {
    /// La ligne d'état et les en-têtes dépassent [`Limits::head`].
    HeadTooLarge,
    /// Plus de [`Limits::headers`] en-têtes.
    TooManyHeaders,
    /// La ligne d'état n'est pas `HTTP/1.x` suivi d'un code de trois
    /// chiffres entre 100 et 599.
    BadStatusLine,
    /// Un en-tête est mal formé : nom qui n'est pas un jeton, deux-points
    /// absents, caractère de contrôle, ligne repliée.
    BadHeader,
    /// `Content-Length` n'est pas un nombre, ou porte des valeurs
    /// contradictoires.
    BadLength,
    /// `Content-Length` et `Transfer-Encoding` ensemble : la longueur du
    /// corps est ambiguë.
    AmbiguousLength,
    /// `Transfer-Encoding` autre que `chunked`, ou dans une réponse
    /// HTTP/1.0.
    UnsupportedEncoding,
    /// Le serveur change de protocole (`101`) : jamais demandé.
    UnsupportedStatus,
    /// Plus de [`Limits::interim`] réponses provisoires.
    TooManyInterim,
    /// Une ligne de taille de morceau est mal formée, ou un morceau n'est
    /// pas suivi de sa fin de ligne.
    BadChunk,
    /// Une ligne de taille de morceau dépasse [`Limits::chunk_line`].
    ChunkLineTooLong,
    /// Un morceau dépasse [`Limits::chunk`].
    ChunkTooLarge,
    /// Les lignes de taille de morceau portent plus de
    /// [`Limits::chunk_padding`] octets de zéros de tête et d'extensions,
    /// au-delà des [`CHUNK_FREE_PADDING`] de chaque ligne.
    ChunkPadding,
    /// Les en-têtes de fin dépassent [`Limits::trailers`].
    TrailersTooLarge,
    /// Le corps dépasse [`Limits::body`].
    BodyTooLarge,
    /// La connexion a fini avant la réponse, ou, pour un corps sans
    /// cadrage ([`BodyKind::UntilClose`]), sans fermeture propre : rien ne
    /// dit alors que le corps est entier.
    Truncated,
}

/// Un en-tête de réponse.
#[derive(Clone, PartialEq, Eq)]
pub struct Header {
    /// Le nom, en minuscules.
    pub name: String,
    /// La valeur, sans les blancs qui l'entourent ; des octets (le serveur
    /// n'est pas tenu à l'UTF-8), sans caractère de contrôle autre que la
    /// tabulation.
    pub value: Vec<u8>,
}

impl core::fmt::Debug for Header {
    /// Le nom et la longueur de la valeur : `Debug` est ce qui part dans
    /// un journal, et une valeur peut être un témoin de session
    /// (`Set-Cookie`) ou un jeton.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Header")
            .field("name", &self.name)
            .field("value", &Hidden(self.value.len()))
            .finish()
    }
}

/// Comment finit le corps de la réponse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    /// Aucun corps (réponse à `HEAD`, `204`, `205`, `304`).
    None,
    /// Une longueur annoncée (`Content-Length`).
    Length(u64),
    /// Par morceaux (`Transfer-Encoding: chunked`).
    Chunked,
    /// Jusqu'à la fermeture de la connexion : l'appelant la signale par
    /// [`Response::end_of_stream`], en disant si elle était propre. Seule
    /// la fermeture propre de la session TLS (`close_notify` du serveur)
    /// dit que le corps est entier : sans elle, la réponse est
    /// [`HttpError::Truncated`].
    UntilClose,
}

/// La ligne d'état et les en-têtes d'une réponse.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Head {
    /// Le code d'état (200 à 599 ; les `1xx` sont sautés).
    pub status: u16,
    /// Vrai pour une réponse HTTP/1.0.
    pub http_1_0: bool,
    /// Les en-têtes, dans l'ordre reçu.
    pub headers: Vec<Header>,
    /// Comment finit le corps.
    pub body: BodyKind,
}

impl Head {
    /// La valeur du premier en-tête `name` (casse indifférente).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&[u8]> {
        self.headers
            .iter()
            .find(|header| header.name.eq_ignore_ascii_case(name))
            .map(|header| header.value.as_slice())
    }

    /// Comme [`Self::header`], si la valeur est de l'UTF-8.
    #[must_use]
    pub fn header_str(&self, name: &str) -> Option<&str> {
        self.header(name)
            .and_then(|value| core::str::from_utf8(value).ok())
    }
}

/// Ce que [`Response::feed`] rend.
#[derive(Clone, PartialEq, Eq)]
pub enum Event<'a> {
    /// La ligne d'état et les en-têtes : une fois, en premier.
    Head(Head),
    /// Des octets du corps, dans l'ordre : une tranche de l'entrée.
    Data(&'a [u8]),
    /// La réponse est entière : une fois, en dernier.
    End,
}

impl core::fmt::Debug for Event<'_> {
    /// Le corps ne se montre pas : sa longueur seulement.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Event::Head(head) => f.debug_tuple("Head").field(head).finish(),
            Event::Data(data) => f.debug_tuple("Data").field(&Hidden(data.len())).finish(),
            Event::End => f.write_str("End"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    /// Ligne d'état et en-têtes, accumulés dans `line`.
    Head,
    /// Corps de longueur annoncée : octets restants.
    Length(u64),
    /// Ligne de taille de morceau, accumulée dans `line`.
    ChunkSize,
    /// Dans un morceau : octets restants.
    ChunkData(u64),
    /// Après un morceau : `CR` attendu, puis `LF`.
    ChunkCr,
    ChunkLf,
    /// En-têtes de fin : `line` porte la ligne en cours, `trailers` le
    /// total lu.
    Trailers,
    /// Corps jusqu'à la fermeture.
    UntilClose,
    /// La fin est à dire.
    Ending,
    Done,
    Failed(HttpError),
}

/// L'analyseur d'une réponse. Voir la documentation de la crate.
pub struct Response {
    limits: Limits,
    /// La demande était `HEAD` : la réponse n'a pas de corps.
    head_request: bool,
    state: State,
    /// Octets de la ligne ou de l'en-tête en cours : jamais plus que la
    /// borne de l'état.
    line: Vec<u8>,
    /// Octets des lignes d'en-têtes de fin déjà lues en entier.
    trailers: usize,
    /// Réponses provisoires déjà sautées.
    interim: usize,
    /// Octets de corps déjà rendus.
    body: u64,
    /// Octets de remplissage des lignes de morceau déjà lus.
    padding: usize,
}

impl core::fmt::Debug for Response {
    /// L'état seulement : `line` porte des en-têtes en cours de lecture.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Response")
            .field("state", &self.state)
            .field("held", &self.line.len())
            .field("body", &self.body)
            .finish_non_exhaustive()
    }
}

impl Response {
    /// L'analyseur de la réponse à une demande ; `head_request` dit si la
    /// demande était `HEAD` (sa réponse n'a jamais de corps).
    #[must_use]
    pub fn new(limits: Limits, head_request: bool) -> Self {
        Self {
            limits,
            head_request,
            state: State::Head,
            line: Vec::new(),
            trailers: 0,
            interim: 0,
            body: 0,
            padding: 0,
        }
    }

    /// L'analyseur de la réponse à `request` : c'est sa méthode qui dit si
    /// la réponse a un corps (jamais pour `HEAD`). À préférer à
    /// [`Self::new`], où l'appelant le redit à la main et peut se tromper,
    /// ce qui fausserait le cadrage.
    #[must_use]
    pub fn answering(request: &Request<'_>, limits: Limits) -> Self {
        Self::new(limits, request.is_head())
    }

    /// Vrai une fois [`Event::End`] rendu.
    #[must_use]
    pub fn is_done(&self) -> bool {
        self.state == State::Done
    }

    /// Octets gardés en mémoire par l'analyseur en ce moment (capacité
    /// réservée) : jamais plus que la plus grande des bornes de
    /// [`Limits`] pour une ligne ou un en-tête, à un doublement près.
    #[must_use]
    pub fn held(&self) -> usize {
        self.line.capacity()
    }

    /// Donne `input`, les octets suivants de la connexion. Rend le nombre
    /// d'octets consommés et, s'il y en a un, l'événement atteint — au
    /// plus un par appel : **redonner le reste** de `input` tant qu'un
    /// événement est rendu. Sans événement, tout `input` est consommé (ou
    /// la réponse est finie : les octets qui la suivent ne sont jamais
    /// consommés).
    ///
    /// # Errors
    /// [`HttpError`], définitive.
    pub fn feed<'a>(&mut self, input: &'a [u8]) -> Result<(usize, Option<Event<'a>>), HttpError> {
        let mut used = 0_usize;
        loop {
            let rest = input.get(used..).unwrap_or(&[]);
            match self.step(rest) {
                Ok((taken, event)) => {
                    used = used.saturating_add(taken);
                    if event.is_some() || self.state == State::Done || used >= input.len() {
                        // Un état qui n'attend aucun octet (fin à dire)
                        // avance encore, même l'entrée épuisée.
                        if event.is_none() && self.state == State::Ending {
                            continue;
                        }
                        return Ok((used, event));
                    }
                }
                Err(error) => {
                    self.state = State::Failed(error);
                    self.line = Vec::new();
                    return Err(error);
                }
            }
        }
    }

    /// La connexion a fini ; `clean` dit si elle a fini **proprement** :
    /// le serveur a envoyé le `close_notify` de TLS
    /// (`TlsStream::peer_closed` de `tourmaline-tls`). Une coupure TCP
    /// (RST, ou FIN sans `close_notify`) n'est pas propre : quiconque est
    /// sur le chemin peut la provoquer.
    ///
    /// À appeler une fois **tout** le texte clair reçu donné à
    /// [`Self::feed`] (la session vidée : `pending()` nul), sinon la fin
    /// du corps serait prise pour une troncature.
    ///
    /// Rend [`Event::End`] si c'est ainsi que le corps devait finir
    /// ([`BodyKind::UntilClose`]) et que la fermeture était propre, `None`
    /// si la réponse était déjà entière (peu importe alors comment la
    /// connexion finit).
    ///
    /// # Errors
    /// [`HttpError::Truncated`] si la réponse n'était pas finie, ou si un
    /// corps sans cadrage finit sans fermeture propre ; ou l'erreur déjà
    /// rendue.
    pub fn end_of_stream(&mut self, clean: bool) -> Result<Option<Event<'static>>, HttpError> {
        match self.state {
            State::Done => Ok(None),
            State::Ending => {
                self.state = State::Done;
                Ok(Some(Event::End))
            }
            State::UntilClose if clean => {
                self.state = State::Done;
                Ok(Some(Event::End))
            }
            State::Failed(error) => Err(error),
            _ => {
                self.state = State::Failed(HttpError::Truncated);
                self.line = Vec::new();
                Err(HttpError::Truncated)
            }
        }
    }

    /// Un pas : consomme des octets de `input`, rend peut-être un
    /// événement. Chaque appel consomme au moins un octet, change d'état,
    /// ou n'a plus d'entrée.
    fn step<'a>(&mut self, input: &'a [u8]) -> Result<(usize, Option<Event<'a>>), HttpError> {
        match self.state {
            State::Failed(error) => Err(error),
            State::Done => Ok((0, None)),
            State::Ending => {
                self.state = State::Done;
                Ok((0, Some(Event::End)))
            }
            State::Head => self.step_head(input),
            State::Length(left) => {
                let (taken, data, left) = split(input, left);
                self.state = if left == 0 {
                    State::Ending
                } else {
                    State::Length(left)
                };
                Ok((taken, data.map(Event::Data)))
            }
            State::UntilClose => {
                // Les octets permis d'abord, l'erreur ensuite : ce qui est
                // rendu avant le refus ne dépend pas de la découpe.
                let room = self.limits.body.saturating_sub(self.body);
                if room == 0 && !input.is_empty() {
                    return Err(HttpError::BodyTooLarge);
                }
                let (taken, data, _) = split(input, room);
                self.count_body(taken)?;
                Ok((taken, data.map(Event::Data)))
            }
            State::ChunkSize => {
                let (taken, complete) =
                    self.take_line(input, self.limits.chunk_line, HttpError::ChunkLineTooLong)?;
                if complete {
                    let (size, padding) =
                        parse_chunk_size(&self.line).ok_or(HttpError::BadChunk)?;
                    self.line.clear();
                    self.padding = self
                        .padding
                        .saturating_add(padding.saturating_sub(CHUNK_FREE_PADDING));
                    if self.padding > self.limits.chunk_padding {
                        return Err(HttpError::ChunkPadding);
                    }
                    if size > self.limits.chunk {
                        return Err(HttpError::ChunkTooLarge);
                    }
                    // Un morceau qui ferait déborder le corps est refusé
                    // dès sa taille lue : aucun de ses octets n'est rendu,
                    // quelle que soit la découpe.
                    if size > self.limits.body.saturating_sub(self.body) {
                        return Err(HttpError::BodyTooLarge);
                    }
                    self.state = if size == 0 {
                        self.trailers = 0;
                        State::Trailers
                    } else {
                        State::ChunkData(size)
                    };
                }
                Ok((taken, None))
            }
            State::ChunkData(left) => {
                let (taken, data, left) = split(input, left);
                self.count_body(taken)?;
                self.state = if left == 0 {
                    State::ChunkCr
                } else {
                    State::ChunkData(left)
                };
                Ok((taken, data.map(Event::Data)))
            }
            State::ChunkCr | State::ChunkLf => {
                let Some(byte) = input.first() else {
                    return Ok((0, None));
                };
                let (wanted, next) = if self.state == State::ChunkCr {
                    (b'\r', State::ChunkLf)
                } else {
                    (b'\n', State::ChunkSize)
                };
                if *byte != wanted {
                    return Err(HttpError::BadChunk);
                }
                self.state = next;
                Ok((1, None))
            }
            State::Trailers => {
                // `trailers` ne compte que les lignes finies : la ligne en
                // cours est dans `line`, bornée par ce qu'il reste. Le
                // verdict ne dépend donc pas de la découpe de l'entrée.
                let room = self.limits.trailers.saturating_sub(self.trailers);
                let (taken, complete) = self.take_line(input, room, HttpError::TrailersTooLarge)?;
                if complete {
                    self.trailers = self.trailers.saturating_add(self.line.len());
                    let empty = self.line == b"\r\n";
                    let sound = empty
                        || self
                            .line
                            .strip_suffix(b"\r\n")
                            .and_then(header_of)
                            .is_some();
                    self.line.clear();
                    if !sound {
                        return Err(HttpError::BadHeader);
                    }
                    if empty {
                        self.line = Vec::new();
                        self.state = State::Ending;
                    }
                }
                Ok((taken, None))
            }
        }
    }

    /// Compte `taken` octets de corps ; refuse le corps trop grand.
    fn count_body(&mut self, taken: usize) -> Result<(), HttpError> {
        let taken = u64::try_from(taken).unwrap_or(u64::MAX);
        self.body = self.body.saturating_add(taken);
        if self.body > self.limits.body {
            return Err(HttpError::BodyTooLarge);
        }
        Ok(())
    }

    /// Ajoute à `line` les octets de `input` jusqu'à un `LF` compris ; rend
    /// les octets pris et si la ligne est entière. Jamais plus de `limit`
    /// octets dans `line`. C'est à qui lit la ligne d'exiger qu'elle
    /// finisse par `CR LF` (un `LF` nu n'est jamais une fin de ligne) : la
    /// taille d'un morceau et un en-tête de fin le font tous deux.
    fn take_line(
        &mut self,
        input: &[u8],
        limit: usize,
        too_long: HttpError,
    ) -> Result<(usize, bool), HttpError> {
        let mut taken = 0_usize;
        for byte in input {
            if self.line.len() >= limit {
                return Err(too_long);
            }
            self.line.push(*byte);
            taken = taken.saturating_add(1);
            if *byte == b'\n' {
                return Ok((taken, true));
            }
        }
        if self.line.len() >= limit && !input.is_empty() {
            // Pleine sans fin de ligne : le prochain octet serait de trop.
            return Err(too_long);
        }
        Ok((taken, false))
    }

    /// Accumule l'en-tête jusqu'à sa ligne vide, puis le lit.
    fn step_head<'a>(&mut self, input: &'a [u8]) -> Result<(usize, Option<Event<'a>>), HttpError> {
        let mut taken = 0_usize;
        let mut complete = false;
        for byte in input {
            if self.line.len() >= self.limits.head {
                return Err(HttpError::HeadTooLarge);
            }
            self.line.push(*byte);
            taken = taken.saturating_add(1);
            if *byte == b'\n' {
                if !self.line.ends_with(b"\r\n") {
                    // Un saut de ligne nu : refusé tout de suite, sans
                    // attendre une ligne vide qui ne viendra pas.
                    return Err(if self.line.contains(&b'\r') {
                        HttpError::BadHeader
                    } else {
                        HttpError::BadStatusLine
                    });
                }
                if self.line.ends_with(b"\r\n\r\n") {
                    complete = true;
                    break;
                }
            }
        }
        if !complete {
            if self.line.len() >= self.limits.head && !input.is_empty() {
                return Err(HttpError::HeadTooLarge);
            }
            return Ok((taken, None));
        }
        let line = core::mem::take(&mut self.line);
        let head = self.read_head(&line)?;
        let Some(head) = head else {
            // Réponse provisoire : la vraie suit.
            self.interim = self.interim.saturating_add(1);
            if self.interim > self.limits.interim {
                return Err(HttpError::TooManyInterim);
            }
            return Ok((taken, None));
        };
        self.state = match head.body {
            BodyKind::None | BodyKind::Length(0) => State::Ending,
            BodyKind::Length(length) => State::Length(length),
            BodyKind::Chunked => State::ChunkSize,
            BodyKind::UntilClose => State::UntilClose,
        };
        Ok((taken, Some(Event::Head(head))))
    }

    /// Lit l'en-tête entier `raw` (ligne vide finale comprise). `None`
    /// pour une réponse provisoire.
    fn read_head(&self, raw: &[u8]) -> Result<Option<Head>, HttpError> {
        let mut lines = raw.split(|byte| *byte == b'\n');
        let status_line = lines
            .next()
            .and_then(|line| line.strip_suffix(b"\r"))
            .ok_or(HttpError::BadStatusLine)?;
        let (status, http_1_0) = status_of(status_line).ok_or(HttpError::BadStatusLine)?;
        let mut headers = Vec::new();
        for line in lines {
            // Après le dernier LF : rien ; avant lui : la ligne vide.
            let Some(line) = line.strip_suffix(b"\r") else {
                if line.is_empty() {
                    continue;
                }
                return Err(HttpError::BadHeader);
            };
            if line.is_empty() {
                continue;
            }
            if headers.len() >= self.limits.headers {
                return Err(HttpError::TooManyHeaders);
            }
            headers.push(header_of(line).ok_or(HttpError::BadHeader)?);
        }
        if status == 101 {
            return Err(HttpError::UnsupportedStatus);
        }
        if status < 200 {
            return Ok(None);
        }
        let body = self.framing(status, http_1_0, &headers)?;
        Ok(Some(Head {
            status,
            http_1_0,
            headers,
            body,
        }))
    }

    /// Comment finit le corps (RFC 9112, § 6.3).
    fn framing(
        &self,
        status: u16,
        http_1_0: bool,
        headers: &[Header],
    ) -> Result<BodyKind, HttpError> {
        let named = |name: &'static str| headers.iter().filter(move |h| h.name == name);
        let mut length = None;
        for header in named("content-length") {
            for part in header.value.split(|byte| *byte == b',') {
                let value = parse_decimal(part.trim_ascii()).ok_or(HttpError::BadLength)?;
                if length.is_some_and(|known| known != value) {
                    return Err(HttpError::BadLength);
                }
                length = Some(value);
            }
        }
        let mut encodings = named("transfer-encoding");
        let chunked = match (encodings.next(), encodings.next()) {
            (None, _) => false,
            (Some(only), None) if only.value.eq_ignore_ascii_case(b"chunked") && !http_1_0 => true,
            _ => return Err(HttpError::UnsupportedEncoding),
        };
        if chunked && length.is_some() {
            return Err(HttpError::AmbiguousLength);
        }
        // Jugé après les contrôles : une réponse sans corps aux en-têtes
        // contradictoires reste refusée.
        if self.head_request || matches!(status, 204 | 205 | 304) {
            return Ok(BodyKind::None);
        }
        if chunked {
            return Ok(BodyKind::Chunked);
        }
        match length {
            Some(length) if length > self.limits.body => Err(HttpError::BodyTooLarge),
            Some(length) => Ok(BodyKind::Length(length)),
            None => Ok(BodyKind::UntilClose),
        }
    }
}

/// Coupe `input` à `left` octets au plus : octets pris, tranche rendue
/// (si elle n'est pas vide), octets encore attendus.
fn split(input: &[u8], left: u64) -> (usize, Option<&[u8]>, u64) {
    let wanted = usize::try_from(left).unwrap_or(usize::MAX);
    let taken = input.len().min(wanted);
    let data = input.get(..taken).filter(|data| !data.is_empty());
    let left = left.saturating_sub(u64::try_from(taken).unwrap_or(u64::MAX));
    (taken, data, left)
}

/// Le code d'état d'une ligne `HTTP/1.x SSS[ raison]`, et si la version
/// est 1.0.
fn status_of(line: &[u8]) -> Option<(u16, bool)> {
    let rest = line.strip_prefix(b"HTTP/1.")?;
    let (minor, rest) = rest.split_first()?;
    let http_1_0 = match minor {
        b'0' => true,
        b'1' => false,
        _ => return None,
    };
    let rest = rest.strip_prefix(b" ")?;
    let (code, reason) = rest.split_at_checked(3)?;
    if !code.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let status = u16::try_from(parse_decimal(code)?).ok()?;
    if !(100..=599).contains(&status) {
        return None;
    }
    let sound = match reason.split_first() {
        None => true,
        Some((b' ', text)) => text.iter().all(|byte| is_value_byte(*byte)),
        Some(_) => false,
    };
    sound.then_some((status, http_1_0))
}

/// Un en-tête `nom: valeur` (sans sa fin de ligne).
fn header_of(line: &[u8]) -> Option<Header> {
    let colon = line.iter().position(|byte| *byte == b':')?;
    let (name, rest) = line.split_at_checked(colon)?;
    let value = rest.get(1..)?;
    if name.is_empty() || !name.iter().all(|byte| is_token_byte(*byte)) {
        return None;
    }
    if !value.iter().all(|byte| is_value_byte(*byte)) {
        return None;
    }
    let trimmed = trim_blanks(value);
    Some(Header {
        name: name
            .iter()
            .map(|byte| char::from(byte.to_ascii_lowercase()))
            .collect(),
        value: trimmed.to_vec(),
    })
}

/// `value` sans les espaces et tabulations qui l'entourent.
fn trim_blanks(value: &[u8]) -> &[u8] {
    let blank = |byte: &u8| *byte == b' ' || *byte == b'\t';
    let start = value
        .iter()
        .position(|byte| !blank(byte))
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| !blank(byte))
        .map_or(start, |last| last.saturating_add(1));
    value.get(start..end).unwrap_or(&[])
}

/// Un nombre décimal : des chiffres seulement, au moins un, sans
/// débordement.
fn parse_decimal(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() {
        return None;
    }
    let mut value = 0_u64;
    for digit in digits {
        if !digit.is_ascii_digit() {
            return None;
        }
        value = value
            .checked_mul(10)?
            .checked_add(u64::from(digit.wrapping_sub(b'0')))?;
    }
    Some(value)
}

/// La taille d'une ligne de morceau `HEX[;extension]CRLF` : des chiffres
/// hexadécimaux seulement, au moins un, sans débordement ; l'extension est
/// ignorée, sans caractère de contrôle. Rend aussi le remplissage de la
/// ligne : ses zéros de tête et son extension, en octets.
/// Chiffres hexadécimaux d'une taille de morceau, au plus : ce que tient
/// un `u64`.
const CHUNK_DIGITS: usize = 16;

/// Octets de remplissage d'une ligne de taille de morceau qui ne comptent
/// pas dans [`Limits::chunk_padding`] : les zéros de tête d'une taille
/// écrite sur seize chiffres.
pub const CHUNK_FREE_PADDING: usize = CHUNK_DIGITS - 1;

fn parse_chunk_size(line: &[u8]) -> Option<(u64, usize)> {
    let line = line.strip_suffix(b"\r\n")?;
    let (digits, extension) = match line.iter().position(|byte| *byte == b';') {
        Some(at) => line.split_at_checked(at)?,
        None => (line, &[][..]),
    };
    if digits.is_empty()
        || digits.len() > CHUNK_DIGITS
        || !extension.iter().all(|byte| is_value_byte(*byte))
    {
        return None;
    }
    let mut value = 0_u64;
    for digit in digits {
        let digit = char::from(*digit).to_digit(16)?;
        value = value.checked_mul(16)?.checked_add(u64::from(digit))?;
    }
    // Zéros de tête : tout zéro avant le dernier chiffre (« 0 » seul n'en
    // a pas).
    let zeros = digits
        .iter()
        .take(digits.len().saturating_sub(1))
        .take_while(|digit| **digit == b'0')
        .count();
    Some((value, zeros.saturating_add(extension.len())))
}
