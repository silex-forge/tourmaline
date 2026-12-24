//! Client HTTP/1.1 de Tourmaline (RFC 9110 et 9112), **sans
//! entrée-sortie** : des octets entrent, des octets sortent, l'appelant
//! les porte (par une session TLS de `tourmaline-tls`, le plus souvent).
//!
//! - [`Request::encode_head`] écrit la ligne de demande et les en-têtes ;
//!   le corps, de longueur annoncée, est envoyé à la suite par l'appelant,
//!   à son rythme et sans copie (un corps de 1 Mo ne passe pas par ici) ;
//! - [`Response`] lit la réponse **par morceaux de taille quelconque** :
//!   [`Response::feed`] rend au plus un [`Event`] par appel — l'en-tête
//!   ([`Head`]), des octets de corps (une tranche de l'entrée, sans copie),
//!   la fin. Le corps n'est jamais accumulé : un flux d'événements (SSE) de
//!   longue durée passe sans que la mémoire grandisse.
//!
//! # L'ordre des appels
//!
//! 1. Une [`Origin`] : le nom du serveur et son port, jugés une fois. Le
//!    **même** nom sert à TLS ([`Origin::server_name`], ce que le
//!    certificat doit porter) et à l'en-tête `Host` : une demande ne peut
//!    pas nommer un autre hôte que celui dont le certificat est vérifié.
//! 2. [`Request::encode_head`], écrit dans la session, puis le corps.
//! 3. [`Response::answering`] (qui lit dans la demande si elle était
//!    `HEAD`), puis [`Response::feed`] pour tout le texte clair reçu.
//! 4. Quand la connexion finit, **une fois la session vidée** (plus rien à
//!    lire), [`Response::end_of_stream`], en disant si le serveur a fermé
//!    proprement (`TlsStream::peer_closed` de `tourmaline-tls`). Un corps
//!    sans cadrage n'est entier qu'à cette condition : sans `close_notify`,
//!    la réponse est [`HttpError::Truncated`], car quiconque sur le chemin
//!    peut couper une connexion TCP.
//!
//! L'appelant fixe une **échéance** : l'analyseur n'a pas d'horloge, et un
//! serveur qui se tait au milieu d'une ligne n'est une erreur pour
//! personne d'autre.
//!
//! # Rien de secret dans `Debug`
//!
//! `Debug` de [`Request`], d'[`Origin`], d'[`EncodedHead`], de [`Header`],
//! d'[`Event`] et de [`Response`] ne montre ni valeur d'en-tête (une clé,
//! un jeton, un témoin de session), ni cible, ni nom d'hôte, ni corps :
//! des noms d'en-têtes et des longueurs. L'en-tête écrit
//! ([`EncodedHead`]) tient dans un seul bloc de la taille exacte, effacé
//! quand il est lâché ; il n'en existe aucune copie partielle.
//!
//! # Tout ce qui vient du serveur est hostile
//!
//! Ce que l'analyseur garde en mémoire est borné par [`Limits`], quoi que
//! le serveur envoie : la ligne d'état et les en-têtes ([`Limits::head`]
//! octets, [`Limits::headers`] champs), une ligne de taille de morceau
//! ([`Limits::chunk_line`]), les en-têtes de fin ([`Limits::trailers`]),
//! les réponses provisoires `1xx` ([`Limits::interim`]). La taille d'un
//! morceau ([`Limits::chunk`]) et du corps entier ([`Limits::body`]) est
//! plafonnée aussi, bien qu'ils ne soient pas gardés, ainsi que ce que les
//! lignes de taille de morceau portent en plus des tailles
//! ([`Limits::chunk_padding`] : zéros de tête et extensions, sur toute la
//! réponse, au-delà des quinze premiers octets de chaque ligne — une
//! taille écrite sur seize chiffres n'est jamais coupée). Le cadrage par
//! morceaux coûte donc de cinq à vingt octets par morceau : un serveur
//! peut envoyer des morceaux d'un octet, c'est le rythme légitime d'un
//! flux.
//!
//! Quand le corps dépasse [`Limits::body`], les octets rendus avant
//! l'erreur ne dépendent pas de la façon dont l'entrée est coupée : par
//! morceaux, le morceau qui déborderait est refusé dès sa taille lue ;
//! sans cadrage, les octets permis sont rendus, puis l'erreur.
//!
//! La lecture est stricte : fins de ligne `CR LF` seulement (un `LF` nu
//! est refusé dès qu'il est lu, sans attendre la fin de l'en-tête), aucun
//! caractère de contrôle dans un en-tête, pas de ligne repliée, pas
//! d'espace avant les deux-points, `Content-Length` en chiffres seulement
//! et sans valeurs contradictoires, jamais avec `Transfer-Encoding`, lequel
//! ne peut être que `chunked`. Ce qui s'en écarte est une erreur
//! ([`HttpError`]), définitive : l'analyseur ne devine pas.
//!
//! # Ce que cette crate ne fait pas
//!
//! Ni connexion, ni TLS, ni redirection, ni compression
//! (`Content-Encoding` est rendu tel quel : ne pas envoyer
//! `Accept-Encoding`), ni connexion réutilisée (une [`Response`] lit une
//! réponse ; les octets qui la suivent ne sont pas consommés), ni échéance
//! (c'est l'appelant qui a l'horloge), ni changement de protocole (`101`
//! est refusé).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod request;
mod response;

pub use request::{EncodedHead, Origin, Request, RequestError};
pub use response::{
    BodyKind, CHUNK_FREE_PADDING, Event, Head, Header, HttpError, Limits, Response,
};
