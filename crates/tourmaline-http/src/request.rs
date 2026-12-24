//! L'en-tête d'une demande, et l'origine à qui elle part.

use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::net::Ipv4Addr;

use zeroize::Zeroize;

/// Le port par défaut de HTTPS : il ne s'écrit pas dans `Host`.
const HTTPS_PORT: u16 = 443;
/// Longueur d'un nom d'hôte, et d'une de ses étiquettes (RFC 1035).
const NAME_MAX: usize = 253;
const LABEL_MAX: usize = 63;

/// L'origine d'une demande : le serveur à qui l'on parle, par son nom et
/// son port. **Une seule valeur pour deux usages** : `TlsStream::https`
/// en tire le nom que la session TLS vérifie dans le certificat, et
/// [`Request::encode_head`] l'en-tête `Host`. `TlsStream::send_head`
/// tient le lien : il refuse d'écrire une demande dont l'origine n'est
/// pas celle de la session. Qui écrit lui-même les octets de
/// [`Request::encode_head`] dans une session ouverte autrement n'a que la
/// convention.
///
/// Le nom est un nom DNS (étiquettes de lettres, chiffres et tirets,
/// séparées par des points) ou une adresse IPv4 valable (quatre nombres
/// de 0 à 255, sans zéro de tête) : ce qui finit par un nombre et n'en
/// est pas une est refusé. Pas d'adresse IPv6 (la pile n'en a pas), pas
/// d'identifiants, pas de point final.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Origin<'a> {
    host: &'a str,
    port: u16,
}

impl<'a> Origin<'a> {
    /// L'origine `host`:`port`.
    ///
    /// # Errors
    /// [`RequestError::Host`] si le nom n'a pas la forme d'un nom d'hôte,
    /// ou si le port est nul.
    pub fn https(host: &'a str, port: u16) -> Result<Self, RequestError> {
        let label = |label: &str| {
            !label.is_empty()
                && label.len() <= LABEL_MAX
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        };
        if port == 0 || host.len() > NAME_MAX || !host.split('.').all(label) {
            return Err(RequestError::Host);
        }
        // Ce qui finit par un nombre (décimal, ou `0x…`) se lit comme une
        // adresse : entière et valable, ou refusée. Sinon `1.2.3.999`,
        // `999` ou `0x7f.1` passeraient pour des noms, que d'autres
        // lecteurs prennent pour des adresses.
        let last = host.rsplit('.').next().unwrap_or(host);
        let hexadecimal = last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|rest| rest.bytes().all(|c| c.is_ascii_hexdigit()));
        let numeric = last.bytes().all(|c| c.is_ascii_digit()) || hexadecimal;
        if numeric && host.parse::<Ipv4Addr>().is_err() {
            return Err(RequestError::Host);
        }
        Ok(Self { host, port })
    }

    /// Le nom à faire vérifier par TLS (sans le port).
    #[must_use]
    pub fn server_name(&self) -> &'a str {
        self.host
    }

    /// Le port.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }
}

impl fmt::Debug for Origin<'_> {
    /// La longueur du nom et le port : `Debug` est ce qui part dans un
    /// journal, et le nom dit à qui la machine parle.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Origin(<{} octets>:{})", self.host.len(), self.port)
    }
}

/// Une demande HTTP/1.1, sans son corps.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request<'a> {
    /// La méthode (`GET`, `POST`…) : des lettres majuscules. `CONNECT` est
    /// refusée (ce client n'ouvre pas de tunnel).
    pub method: &'a str,
    /// La cible : un chemin absolu, avec sa requête (`/v1/messages?x=1`),
    /// sans fragment (`#…` ne doit jamais partir au serveur) ; ou `*`,
    /// pour `OPTIONS` seulement.
    pub target: &'a str,
    /// Le serveur : d'où sort l'en-tête `Host`.
    pub origin: Origin<'a>,
    /// Les autres en-têtes, dans l'ordre. `Host`, `Content-Length` et
    /// `Transfer-Encoding` sont écrits par [`Self::encode_head`] et
    /// refusés ici.
    pub headers: &'a [(&'a str, &'a str)],
    /// La longueur du corps que l'appelant enverra à la suite, s'il y en a
    /// un (`Some(0)` annonce un corps vide). `None` pour `POST`, `PUT` et
    /// `PATCH` écrit quand même `Content-Length: 0` (RFC 9110, § 8.6).
    pub body: Option<u64>,
}

impl fmt::Debug for Request<'_> {
    /// Jamais une valeur d'en-tête (clé d'API, jeton, témoin), ni la cible
    /// (sa requête peut porter un jeton), ni le nom du serveur : la
    /// méthode, les noms des en-têtes et des longueurs.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        struct Names<'a>(&'a [(&'a str, &'a str)]);
        impl fmt::Debug for Names<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_list()
                    .entries(
                        self.0
                            .iter()
                            .map(|(name, value)| (name, Hidden(value.len()))),
                    )
                    .finish()
            }
        }
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("target", &Hidden(self.target.len()))
            .field("origin", &self.origin)
            .field("headers", &Names(self.headers))
            .field("body", &self.body)
            .finish()
    }
}

/// Une valeur qui ne se montre pas : sa longueur seulement.
pub(crate) struct Hidden(pub(crate) usize);

impl fmt::Debug for Hidden {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "<{} octets>", self.0)
    }
}

/// Pourquoi une demande n'est pas écrite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestError {
    /// La méthode n'est pas faite de lettres majuscules, ou c'est
    /// `CONNECT`.
    Method,
    /// La cible n'est pas un chemin absolu de caractères ASCII visibles
    /// sans fragment, ni `*` pour `OPTIONS`.
    Target,
    /// Le nom du serveur n'est ni un nom DNS ni une adresse IPv4, ou le
    /// port est nul.
    Host,
    /// Le nom de l'en-tête de ce rang n'est pas un jeton HTTP.
    HeaderName(usize),
    /// La valeur de l'en-tête de ce rang porte un caractère de contrôle
    /// (une fin de ligne y injecterait un en-tête), ou commence ou finit
    /// par un blanc.
    HeaderValue(usize),
    /// L'en-tête de ce rang est `Host`, `Content-Length` ou
    /// `Transfer-Encoding` : ils sont écrits d'après [`Request::origin`] et
    /// [`Request::body`].
    ReservedHeader(usize),
    /// La demande nomme une autre origine que celle de la session où
    /// l'écrire (rendu par `TlsStream::send_head`).
    OtherOrigin,
}

/// Vrai pour un caractère de jeton HTTP (RFC 9110, § 5.6.2).
pub(crate) fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

/// Vrai pour un octet permis dans la valeur d'un en-tête : ni caractère de
/// contrôle (tabulation exceptée), ni DEL.
pub(crate) fn is_value_byte(byte: u8) -> bool {
    byte == b'\t' || (byte >= 0x20 && byte != 0x7f)
}

const RESERVED: [&str; 3] = ["host", "content-length", "transfer-encoding"];
/// Les méthodes dont la demande porte d'ordinaire un corps : sans corps,
/// elles l'annoncent vide.
const WITH_BODY: [&str; 3] = ["POST", "PUT", "PATCH"];

/// L'en-tête écrit d'une demande : la ligne de demande et les en-têtes,
/// ligne vide finale comprise. Il porte ce que les en-têtes portent (une
/// clé d'API) : ses octets sont dans **un seul bloc, de la taille exacte,
/// jamais recopié**, effacé à la libération ; il ne se copie pas et ne se
/// montre pas.
pub struct EncodedHead(Vec<u8>);

impl EncodedHead {
    /// Les octets à envoyer.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl core::ops::Deref for EncodedHead {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for EncodedHead {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

impl fmt::Debug for EncodedHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "EncodedHead(<{} octets>)", self.0.len())
    }
}

/// Où écrire : un bloc de taille fixe, rempli de gauche à droite. Rien n'y
/// grandit, donc rien n'est recopié ailleurs dans le tas.
struct Cursor {
    out: Vec<u8>,
    at: usize,
}

impl Cursor {
    fn put(&mut self, bytes: &[u8]) {
        let end = self.at.saturating_add(bytes.len());
        if let Some(room) = self.out.get_mut(self.at..end) {
            room.copy_from_slice(bytes);
        }
        self.at = end;
    }
}

impl Request<'_> {
    /// Vrai pour une demande `HEAD` : sa réponse n'a jamais de corps.
    #[must_use]
    pub fn is_head(&self) -> bool {
        self.method == "HEAD"
    }

    /// La longueur annoncée du corps, s'il y en a une à écrire.
    fn announced(&self) -> Option<u64> {
        self.body
            .or_else(|| WITH_BODY.contains(&self.method).then_some(0))
    }

    /// Juge la demande entière, sans rien écrire.
    fn check(&self) -> Result<(), RequestError> {
        if self.method.is_empty()
            || !self.method.bytes().all(|c| c.is_ascii_uppercase())
            || self.method == "CONNECT"
        {
            return Err(RequestError::Method);
        }
        let sound = if self.target == "*" {
            self.method == "OPTIONS"
        } else {
            self.target.starts_with('/')
                && self
                    .target
                    .bytes()
                    .all(|c| c.is_ascii_graphic() && c != b'#')
        };
        if !sound {
            return Err(RequestError::Target);
        }
        for (index, (name, value)) in self.headers.iter().enumerate() {
            if name.is_empty() || !name.bytes().all(is_token_byte) {
                return Err(RequestError::HeaderName(index));
            }
            if RESERVED.iter().any(|kept| name.eq_ignore_ascii_case(kept)) {
                return Err(RequestError::ReservedHeader(index));
            }
            let padded = |edge: Option<u8>| matches!(edge, Some(b' ' | b'\t'));
            if !value.bytes().all(is_value_byte)
                || padded(value.bytes().next())
                || padded(value.bytes().next_back())
            {
                return Err(RequestError::HeaderValue(index));
            }
        }
        Ok(())
    }

    /// Écrit la demande par `put`, morceau par morceau : la même suite sert
    /// à compter puis à écrire, les deux ne peuvent pas diverger.
    fn write(&self, mut put: impl FnMut(&[u8])) {
        put(self.method.as_bytes());
        put(b" ");
        put(self.target.as_bytes());
        put(b" HTTP/1.1\r\nHost: ");
        put(self.origin.host.as_bytes());
        if self.origin.port != HTTPS_PORT {
            put(b":");
            put_decimal(&mut put, u64::from(self.origin.port));
        }
        put(b"\r\n");
        for (name, value) in self.headers {
            put(name.as_bytes());
            put(b": ");
            put(value.as_bytes());
            put(b"\r\n");
        }
        if let Some(length) = self.announced() {
            put(b"Content-Length: ");
            put_decimal(&mut put, length);
            put(b"\r\n");
        }
        put(b"\r\n");
    }

    /// La ligne de demande et les en-têtes, ligne vide finale comprise :
    /// ce qu'il faut envoyer avant le corps.
    ///
    /// Tout est jugé d'abord, puis la taille exacte est comptée, puis
    /// l'en-tête est écrit dans un bloc de cette taille : aucune copie
    /// partielle d'un en-tête secret ne reste dans le tas, ni en cas de
    /// refus (rien n'est alloué), ni en cas de succès (un seul bloc,
    /// effacé quand l'[`EncodedHead`] est lâché).
    ///
    /// # Errors
    /// [`RequestError`] si un champ ne peut pas être écrit sans changer le
    /// sens de la demande ; rien n'est alors rendu.
    pub fn encode_head(&self) -> Result<EncodedHead, RequestError> {
        self.check()?;
        let mut len = 0_usize;
        self.write(|bytes| len = len.saturating_add(bytes.len()));
        let mut cursor = Cursor {
            out: vec![0; len],
            at: 0,
        };
        self.write(|bytes| cursor.put(bytes));
        Ok(EncodedHead(cursor.out))
    }
}

/// Écrit `value` en chiffres décimaux.
fn put_decimal(put: &mut impl FnMut(&[u8]), value: u64) {
    let mut digits = [0_u8; 20];
    let mut rest = value;
    let mut used = 0_usize;
    for slot in digits.iter_mut().rev() {
        // `rest % 10` est inférieur à 10 : la conversion ne peut échouer.
        *slot = b'0'.saturating_add(u8::try_from(rest % 10).unwrap_or(0));
        used = used.saturating_add(1);
        rest /= 10;
        if rest == 0 {
            break;
        }
    }
    let start = digits.len().saturating_sub(used);
    put(digits.get(start..).unwrap_or(&[]));
}
