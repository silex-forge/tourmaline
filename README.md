# Tourmaline

La pierre réseau de Silex : le
gestionnaire de réseau (interfaces Ethernet et Wi-Fi, profils de connexion,
machine à états de connexion), l'authentification WPA2-Personnel, la pile
TCP/IP et un client TLS 1.3. Le service du système, `reseau`, vit dans l'assemblage de Silex
(dépôt `os`) ; la carte réseau, dans Quartz.

État : 0.14.0 — gestionnaire de réseau, WPA2-Personnel côté client (MIC du
message 3 vérifié sur les octets reçus depuis la 0.4.0 ; primitives prises
dans la famille `legacy` d'Onyx depuis la 0.5.0), client TCP et, depuis la
0.6.0, client TLS 1.3 (`tourmaline-tls`, rustls sur le fournisseur
d'Onyx 0.18.0 ; alerte TLS envoyée à chaque refus depuis la 0.7.0 ;
révocation par des CRL fournies par l'appelant depuis la 0.8.0, durcie en
0.9.0 : liste refusée = configuration refusée, politique `Strict` ou
`Lenient` choisie par l'appelant), testés
sur l'hôte ; revue de sécurité de TLS et WPA2 dans
`docs/audit/2026-12-19-tls-wpa.md`, suites de l'audit indépendant de la 0.9.1
(connexions qui ne tiennent plus sans fin, DNS et TCP imprévisibles, phrase
Wi-Fi jamais effacée par un refus) dans
`docs/audit/2026-12-24-audit-independant.md` ; sous Silex, sous QEMU, adresse par
DHCP, nom résolu et écho TCP vers l'hôte par la carte virtio-net de Quartz
(TLS n'est pas encore branché dans l'assemblage).

**Ce qui n'a pas encore tourné sous Silex** : l'assemblage publié emploie
Tourmaline 0.9.1. Rien des versions 0.10.0 à 0.14.0 n'a tourné sous Silex,
ni sous QEMU ni sur matériel : tout y est essayé sur l'hôte, dans le
réseau simulé. `tourmaline-policy` et `tourmaline-sockets` ne sont encore
branchées à aucun service : aucun geste d'aucune application n'est jugé
par la première, aucune trame n'est portée par la seconde aujourd'hui.

## Ce que fait Tourmaline

- **Interfaces** : un trait de pilote de lien (`Link`) qui déplace des trames
  Ethernet, et ce qu'une carte Wi-Fi offre en plus (`Wifi` : balayage,
  association). Le vrai pilote vivra dans Quartz.
- **Profils** : les réseaux Wi-Fi connus (nom, sécurité attendue, connexion
  automatique), sans aucun secret. Un câble Ethernet se configure seul.
- **Machine à états** : déconnecté → association → authentification →
  adresse → connecté ; chaque phase a son échéance, un échec est réessayé
  trois fois puis abandonné ; adresse perdue → nouvelle demande ; lien perdu
  → nouvelle association ; phrase absente ou refusée → demande à
  l'utilisateur. Une phrase **enregistrée** n'est jamais effacée par un
  refus (0.10.0) : le refus se déduit de trames sans MIC qu'un jumeau du
  point d'accès peut émettre ; elle n'est remplacée que par une phrase qui
  authentifie, ou oubliée à la demande (`Manager::forget`).
- **Journal** (0.10.0) : la sortie `Debug` d'un SSID ne dit que sa
  longueur, celle d'une adresse matérielle que sa moitié « fabricant »,
  celle du nom d'un secret que sa longueur ; `Display` reste entier, pour
  l'interface. Une trame EAPOL-Key ne montre ni nonce ni MIC ni données,
  les données de clé jamais la clé de groupe, une résolution que le nombre
  d'adresses trouvées. Un essai passe toutes ces structures en revue.
  L'adresse locale, la passerelle et les serveurs DNS d'un bail ne sont
  pas masqués.
- **Wi-Fi** : modèle du balayage (réseaux visibles, signal, sécurité), choix
  du réseau connu le plus fort (jamais un point d'accès qui annonce une
  sécurité plus faible que celle du profil ; `Manager::connect` non plus :
  devant un jumeau ouvert d'un réseau connu protégé il rend
  `ConnectError::Downgrade` et ne change rien), point d'accès en échec
  évité une minute, demande de la phrase secrète par événement
  (`Event::PassphraseRequired`, réponse par `provide_passphrase`).
- **Secrets** : une phrase secrète vit dans des octets effacés à la
  libération (`SecretBytes` d'Onyx), ne s'affiche jamais, et se garde dans
  un magasin de secrets (`SecretStore`) — seulement une fois acceptée par le
  point d'accès. Le magasin d'aujourd'hui est volatil (mémoire seulement) ;
  Obsidienne le remplacera derrière le même trait.
- **WPA2-Personnel** (0.2.0) : clé maîtresse par PBKDF2-HMAC-SHA1 (4 096
  tours ; ou clé brute de 64 chiffres hexadécimaux), PTK par PRF-SHA1,
  poignée de main à 4 messages EAPOL-Key : MIC vérifié à temps constant,
  sur les octets tels qu'ils arrivent (version EAPOL et RSC compris),
  ANonce et compteur de rejeu contrôlés, données de clé désenveloppées par
  AES key wrap, élément RSN du point d'accès exigé CCMP + PSK (jamais de
  repli), GTK posée avec la TK ; un message 3 répété reçoit le message 4 de
  nouveau sans que les clés soient reposées (KRACK) ; le compteur de rejeu
  n'est retenu qu'après un MIC vérifié (0.7.0 : un faux message 1 au
  compteur énorme ne bloque plus le vrai message 3). Phrase fausse : le
  point d'accès répète le message 1, le quatrième la fait déclarer refusée.
  Depuis la 0.10.0 : si le pilote rapporte l'élément RSN de la balise
  (`Bss::rsne`), celui du message 3 doit lui être identique octet pour
  octet ; un message 3 répété est reçu même une fois la connexion faite
  (message 4 perdu : il est renvoyé, la connexion tient) ; une clé qui ne
  se dérive pas est une erreur, jamais une clé nulle. Sans élément RSN
  rapporté par le pilote, la connexion se fait quand même (une seule suite
  est offerte : rien vers quoi déclasser) mais l'état le dit :
  `Status::announcement == Unverifiable`, « sécurité annoncée non
  vérifiable » ; l'élément sera exigé dès WPA3 (`Security::requires_rsne`).
  Le compteur de réception de la clé de groupe (RSC du message 3) est remis
  au pilote avec les clés (`Wifi::install_keys`) : c'est à lui de jeter les
  trames de diffusion rejouées.
  Vecteurs officiels de l'IEEE 802.11 (annexe J.4 pour la clé, J.3 pour la
  PRF). WPA3, TKIP et le renouvellement de la clé de groupe ne sont pas
  pris en charge.
- **DHCP** : la pile `smoltcp` (version figée) derrière le trait
  `IpLayer` : bail obtenu, renouvelé, retiré à l'expiration.
- **DNS** (résolveur propre depuis la 0.10.0, `tourmaline-stack/src/dns.rs`) :
  enregistrements A vers les serveurs du bail, trois envois par serveur
  (1 s, 2 s, 4 s) puis le suivant. Identifiant et port source de chaque
  question tirés de l'entropie de l'appelant ; une réponse n'est prise que
  si elle vient d'un serveur DNS du bail (n'importe lequel, par son
  adresse **et** son port 53) et porte l'identifiant et la question — un « ce nom n'existe pas » forgé sans
  connaître le nom ne fait rien échouer. Lecture bornée : noms de 255
  octets, 16 renvois de compression vers l'arrière, 32 enregistrements, 8
  alias, 8 adresses. Huit questions au plus à la fois ; aucune ne tient
  sa place sans fin : `Stack::forget_query` l'annule, et une réponse que
  personne ne lit est oubliée après 30 s (`DNS_UNREAD_MS`).
- **Ce qui entre sans avoir été demandé est jeté sans réponse** (0.14.0),
  avant `smoltcp`. Une trame n'atteint la pile que si elle nous est
  adressée (notre adresse matérielle ; la diffusion pour l'ARP et le DHCP
  seulement) et si elle est :
  - un segment d'une connexion TCP connue (adresse et port du pair, port
    local), vers notre adresse ;
  - la réponse du DHCP : du port 67 vers le port 68, **dans les dix
    secondes qui suivent un message DHCP de la pile**, de n'importe qui
    s'il partait en diffusion, du serveur du bail seulement s'il lui
    était adressé (renouvellement) ;
  - la réponse à une question DNS en cours : du port 53 d'un serveur du
    bail, vers le port de la question ;
  - une question ARP sur notre adresse, ou la réponse ARP à une question
    que la pile vient de poser (une réponse par question, dans les trois
    secondes).

  Un `SYN` vers une porte fermée ne reçoit plus de `RST`, un datagramme
  sans destinataire plus d'ICMP « port inatteignable » — le port 68
  compris —, un protocole inconnu plus d'ICMP « protocole inatteignable » ;
  ICMP n'entre pas du tout (ni écho, ni erreurs : `smoltcp` n'en fait
  rien). Fragments IPv4 jetés (leurs ports ne se lisent pas).
  `Stack::refused_frames` compte ce qui est jeté : un balayage est muet
  sur le fil, pas pour l'utilisateur. Ce total compte aussi la diffusion
  ordinaire d'un réseau (questions ARP pour d'autres, annonces) ;
  `Stack::refused_frames_for_us` ne compte que les trames envoyées à
  l'adresse matérielle de la carte — celles qui visaient la machine.

  **Pas de découverte du MTU de chemin.** `smoltcp` émet tout paquet avec
  l'interdiction de fragmenter et ne lit pas l'erreur ICMP « trop grand »
  (que ce filtre jette de toute façon) ; le MSS annoncé est celui d'un
  lien à 1 500 octets (1 460). Sur un chemin au MTU plus petit (PPPoE,
  tunnel) qui ne réduit pas lui-même le MSS des `SYN`, une connexion
  s'établit puis **pend** dès qu'un segment plein part ou arrive, jusqu'à
  l'échéance de l'appelant. Le MSS n'est pas abaissé ici : il se déduit
  du MTU de la carte, que les datagrammes de 1 472 octets des prises
  supposent à 1 500 — c'est un réglage à faire avec l'assemblage.

  **Ce que cela ne cache pas.** Un balayage de ports par IP n'apprend plus
  rien, mais la machine **répond à l'ARP** sur son adresse : tout voisin
  du lien local sait qu'elle existe. **L'ARP reste falsifiable** : une
  réponse jamais demandée ne déplace plus la passerelle, mais une
  *question* forgée au nom de la passerelle le fait encore (`smoltcp`
  apprend l'adresse de qui l'interroge), et qui répond le premier à une
  vraie question est cru. **Le DHCP** : un serveur menteur du lien local
  est cru chaque fois que la pile demande en diffusion (au début, et si
  le serveur du bail ne répond plus) ; dans les dix secondes qui suivent
  l'échange du début, un voisin qui l'a vu peut encore forger un ACK (un
  autre serveur DNS) ou un NAK (l'adresse retirée, TCP coupé). Hors de
  ces fenêtres, pendant le bail, plus rien du port 67 n'entre ; pendant
  un renouvellement, il faudrait deviner en dix secondes un identifiant
  de 32 bits envoyé au seul serveur. La défense contre un voisin hostile est au-dessus : TLS et SSH
  refusent un pair qui n'est pas le bon. Pas encore d'écoute TCP : rien
  n'a donc de raison d'entrer sans avoir été demandé.
- **TCP** : client TCP (`tcp_connect`, `tcp_send`, `tcp_recv`,
  `tcp_close`, `tcp_abort`) ; quatre connexions au plus, tampons de 16 Kio
  chacune ; port local et numéro de séquence initial tirés de l'entropie de
  l'appelant (0.10.0). **Aucune connexion ne tient sa place sans fin**
  (0.10.0) : refusée, ou perdue (30 s sans un paquet du pair, sondes toutes
  les 10 s), elle se dit `Closed` et sa place se rend d'elle-même une fois
  lue (de même si c'est le pair qui a fermé : tout lu, la pile ferme notre
  côté et rend la place) ; fermée par `tcp_close`, elle est coupée par RST si le pair n'a pas
  fini après 5 s ; `tcp_abort` coupe tout de suite. À travers `TlsStream` :
  poignée de main bornée à 30 s (`TlsError::TimedOut`), `abort`, et la
  place est rendue même si le serveur refuse la connexion (jusqu'à la
  0.9.2, quatre refus suffisaient à rendre tout TCP `Busy` pour toujours).
  Ce qui reste à l'appelant : l'échéance d'une session **ouverte** dont le
  serveur répond sans rien dire d'utile. Toutes oubliées quand l'adresse se
  perd.
- **Sous Silex** (0.3.0) : le service `reseau` de l'assemblage relie le
  gestionnaire au pilote virtio-net de Quartz (protocole des trames de
  `quartz-wire`, une fenêtre d'une page) ; scénario QEMU `reseau` : bail du
  DHCP de l'émulateur, `localhost` résolu par son DNS, écho TCP de 4 096
  octets vérifié par un serveur de l'hôte, avec et sans KVM.
- **TLS 1.3** (0.6.0) : `tourmaline-tls`, client `rustls` 0.23.49 sans
  entrée-sortie (`UnbufferedClientConnection`) sur le fournisseur
  cryptographique d'Onyx (`onyx-rustls`) : TLS 1.3 seulement, sans
  certificat client ; entropie (`SharedEntropy`) et heure (`SecondsClock`)
  données par l'appelant ; racines publiques de `webpki-roots` ou magasin
  choisi. `TlsSession` mène la session sur des tampons, `TlsStream` la
  porte sur une connexion TCP de `tourmaline-stack`. Un refus se lit :
  certificat expiré, autorité inconnue, mauvais nom, autre certificat
  invalide, alerte, faute de protocole. Depuis la 0.7.0, un refus envoie au
  serveur l'alerte fatale de la RFC 8446 (`certificate_expired`,
  `unknown_ca`, `bad_certificate`, `decrypt_error`…) avant la fermeture, et
  `TlsStream` cesse de lire la connexion TCP au-delà de `PLAIN_BACKLOG`
  (64 Kio) de texte clair non lu : un serveur qui inonde un lecteur lent
  est retenu par la fenêtre TCP.

## Crates

| Crate | Rôle |
|---|---|
| `tourmaline-link` | trait du pilote de lien (Ethernet, Wi-Fi), modèle du balayage, SSID, adresses, instants |
| `tourmaline-manager` | profils, choix du réseau, machine à états, secrets, gestionnaire (`Manager`) |
| `tourmaline-stack` | couche IP : `smoltcp` enveloppée (DHCPv4, client TCP à délais bornés) et résolveur DNS propre |
| `tourmaline-wpa` | WPA2-Personnel côté client : clés, trames EAPOL-Key, élément RSN, supplicant (`Wpa2Supplicant`) |
| `tourmaline-tls` | client TLS 1.3 : `rustls` sans entrée-sortie sur le fournisseur d'Onyx, porté par le TCP de `tourmaline-stack` ; racines publiques ; révocation par des CRL fournies (`RevocationLists`) |
| `tourmaline-http` | client HTTP/1.1 sans entrée-sortie : en-tête d'une demande, réponse hostile lue de façon incrémentale et bornée (longueur, morceaux, jusqu'à la fermeture), corps rendu en flux |
| `tourmaline-policy` | politique réseau par application (le moteur du pare-feu) : entrées du manifeste, inclusion exacte, décision pure à refus par défaut, quotas, taux, journal borné à codes stables |
| `tourmaline-sockets` | protocole des prises réseau par capacité, sans entrée-sortie : trames de 256 octets au plus, hostiles dans les deux sens ; client à une demande à la fois ; table des prises du service ; ordre décodage → table → politique → pile tenu par des jetons ; contrôle du manifeste |
| `tourmaline-sim` | monde simulé des essais : réseau local (ARP, DHCP, DNS, serveur TCP de la passerelle — écho ou service branché, HTTPS dans les essais de TLS), faux câble, faux pilote Wi-Fi à points d'accès imaginaires qui mènent la vraie poignée de main (et les fautes d'un attaquant) ; jamais livré |

Toutes sont `no_std` + `alloc`, sans `unsafe` (`#![forbid(unsafe_code)]`),
sans entrée-sortie : l'appelant donne l'instant à chaque `poll`.

## Utilisation

```rust,ignore
let auth = Wpa2Supplicant::new(nonces); // nonces : entropie du noyau
// entropie : impl tourmaline_stack::Entropy (entropie du noyau) ; ports,
// identifiants DNS et numéros de séquence TCP en sortent.
let mut manager = Manager::new(link, auth, Stack::new(mac, Box::new(entropie)),
                               VolatileSecrets::default(), Timeouts::default());
manager.add_profile(Profile::wifi(ssid, Security::Wpa2Personal));
loop {
    manager.poll(now());
    while let Some(event) = manager.next_event() {
        // PhaseChanged, ScanCompleted, PassphraseRequired, Connected, GaveUp
    }
}

// TLS 1.3, une fois connecté :
static ENTROPIE: Systeme = Systeme; // impl SharedEntropy (service entropy)
let crypto = Crypto::new(&ENTROPIE); // UNE fois par processus, puis partagé
let config = client_config(&crypto, Arc::new(SecondsClock(heure)), public_roots())?;
let mut tls = TlsStream::connect(manager.ip_mut(), adresse, 443, config, "site.test")?;
tls.write(b"GET / HTTP/1.1\r\nHost: site.test\r\n\r\n");
// à chaque tour : manager.poll(..) ; tls.poll(manager.ip_mut()) ; tls.read(..)
// jusqu'à tls.is_released() ; échéance de l'appelant : tls.abort(manager.ip_mut())

// Avec la révocation : des CRL (DER) obtenues par l'appelant.
let mut listes = RevocationLists::new(RevocationPolicy::Lenient); // ou Strict
for crl in &crls {
    if let Err(refus) = listes.add(crl) { journal(refus) } // rang et raison
}
// Une seule liste refusée : Err(TlsError::RevocationListRefused(premier refus)).
let config = client_config_with_revocation(&crypto, horloge, public_roots(), listes)?;
```

## HTTP/1.1 (`tourmaline-http`, 0.11.0)

Sans entrée-sortie, une seule dépendance (`zeroize`, pour effacer
l'en-tête écrit) : des octets entrent, des octets
sortent, l'appelant les porte (par `TlsStream` ou `TlsSession`).

```rust,ignore
// Une seule origine : la session en tire le nom que TLS vérifie, et
// `send_head` refuse (`OtherOrigin`) une demande qui en nomme une autre.
let origine = Origin::https("api.exemple.test", 443)?;
let demande = Request {
    method: "POST", target: "/v1/messages", origin: origine,
    headers: &[("content-type", "application/json")],
    body: Some(corps.len() as u64),      // le corps part ensuite, à son rythme
};
let mut tls = TlsStream::https(pile, adresse, origine, config)?;
tls.send_head(&demande)?;                // refuse toute injection ; bloc effacé une fois écrit
/* puis tls.write(morceau du corps) à chaque tour */

let mut reponse = Response::answering(&demande, Limits::DEFAULT);
let mut reste = &lus[..];                // ce que tls.read a rendu
loop {
    let (pris, evenement) = reponse.feed(reste)?;   // HttpError : définitive
    reste = &reste[pris..];
    match evenement {
        Some(Event::Head(entete)) => { /* entete.status, entete.header("…") */ }
        Some(Event::Data(octets)) => { /* une tranche de `lus`, sans copie */ }
        Some(Event::End) => break,
        None => break,                   // tout est pris : attendre la suite
    }
}
// Connexion finie ET session vidée (tls.pending() == 0) :
//   reponse.end_of_stream(tls.peer_closed())?
// `Truncated` si la réponse n'était pas finie, ou si un corps sans cadrage
// finit sans le `close_notify` du serveur.
```

**Un corps sans cadrage n'est entier qu'après une fermeture propre.** Sans
`Content-Length` ni morceaux, la fin du corps est la fin de la connexion,
et quiconque sur le chemin peut couper une connexion TCP : seul le
`close_notify` de TLS, authentifié, dit que tout est arrivé.
`end_of_stream(clean)` prend donc ce que dit `TlsStream::peer_closed()`
(ou `TlsSession::peer_closed()`), vrai seulement si le `close_notify` du
serveur a été reçu — `TlsState::Closed` ne suffit pas, il vaut aussi pour
notre propre fermeture. L'appel se fait une fois tout le texte clair lu.

**Rien de secret dans `Debug`** : ni valeur d'en-tête (clé, jeton, témoin
de session), ni cible, ni nom d'hôte, ni corps ; des noms d'en-têtes et
des longueurs. L'en-tête écrit (`EncodedHead`) tient dans un seul bloc de
la taille exacte, effacé quand il est lâché.

**Demande** : hôte = nom DNS ou adresse IPv4, port de 1 à 65 535 (écrit
dans `Host` s'il n'est pas 443) ; cible sans fragment (`#` refusé), `*`
pour `OPTIONS` seulement ; `CONNECT` refusé ; `POST`, `PUT` et `PATCH`
sans corps écrivent `Content-Length: 0`.

Tout ce qui vient du serveur est tenu pour hostile. Ce que l'analyseur
garde est borné par `Limits`, quoi que le serveur envoie :

| Borne | Défaut | Refus |
|---|---|---|
| ligne d'état et en-têtes | 16 Kio, 64 champs | `HeadTooLarge`, `TooManyHeaders` |
| ligne de taille d'un morceau | 256 octets | `ChunkLineTooLong` |
| taille d'un morceau | 16 Mio | `ChunkTooLarge` |
| remplissage des lignes de morceau (zéros de tête, extensions) au-delà de 15 octets par ligne, sur toute la réponse | 1 Kio | `ChunkPadding` |
| en-têtes de fin (lus et jetés) | 4 Kio | `TrailersTooLarge` |
| réponses provisoires `1xx` sautées | 4 | `TooManyInterim` |
| corps entier | sans plafond (flux) | `BodyTooLarge` |

Le corps n'est jamais accumulé : chaque appel rend une tranche de
l'entrée. Un flux d'événements (SSE) de longue durée passe sans que la
mémoire grandisse (essai : 64 Mio en morceaux, jamais plus de 512 octets
gardés). Au-delà de `Limits::body`, ce qui est rendu avant `BodyTooLarge`
ne dépend pas de la découpe de l'entrée (le morceau qui déborderait est
refusé dès sa taille ; sans cadrage, les octets permis puis l'erreur).
Lecture stricte : fins de ligne `CR LF` seulement (un `LF` nu est refusé
dès qu'il est lu), aucun
caractère de contrôle dans un en-tête, ni ligne repliée ni espace avant
les deux-points, `Content-Length` en chiffres et sans valeurs
contradictoires, jamais avec `Transfer-Encoding`, qui ne peut être que
`chunked`. Propriétés à graine fixe : toute découpe d'une réponse valable
se lit de même ; 60 000 réponses abîmées et 40 000 suites d'octets au
hasard ne font ni panique, ni boucle, ni mémoire au-delà de la borne, et
rendent le même verdict en un bloc ou coupées.

Non couvert : connexion réutilisée (une `Response` lit une réponse),
redirections, compression (`Content-Encoding` est rendu tel quel : ne pas
envoyer `Accept-Encoding`), `101`, `CONNECT`, adresses IPv6, échéances
(**l'appelant doit en fixer une** : l'analyseur n'a pas d'horloge, et un
serveur qui se tait au milieu d'une ligne ne produit aucune erreur ;
`TlsStream::abort`), et le format SSE lui-même, qui se lit au-dessus. Le
cadrage par morceaux coûte cinq octets au moins par morceau, que rien ne
borne : des morceaux d'un octet sont le rythme légitime d'un flux.

## Politique réseau par application (`tourmaline-policy`, 0.12.0)

Le moteur du pare-feu de Silex : pur, sans entrée-sortie, sans horloge
(l'instant est donné), sans dépendance. **Tout est refusé par défaut** ;
un geste n'est accordé que si **une même entrée** du manifeste de
l'application en couvre le sens, le protocole, le port et le pair.

```text
network = [connect tcp 22 internet, connect tcp 443 hosts(api.exemple.org),
           listen tcp 8000-8010 9000 local, connect udp 53 ranges(192.168.1.1/32)]
```

Une entrée : `connect|listen` · `tcp|udp` · une à huit plages de ports
séparées par des espaces · une portée. Rien n'est deviné : pas de port 0,
pas de « tous les ports » autrement qu'écrit `1-65535`, pas d'écoute par
noms. Les seuls blancs sont l'espace et la tabulation (un saut de ligne
ou une espace insécable rend l'entrée fausse) ; seize entrées au plus,
jugé dès la lecture.

`is_wide(&entrées)` dit si la **liste**, prise ensemble, donne tous les
ports de tout l'internet ou plus (`ranges(0.0.0.0/0)`, deux entrées qui
se partagent les ports ou les adresses). C'est le cas extrême, qu'un port
de moins suffit à manquer (`1-65534 internet`) : pour l'avertissement à
montrer à l'utilisateur, `internet_ports(&entrées)` compte les ports
ouverts vers tout l'internet (pour le sens et le protocole qui en donnent
le plus), à comparer à `WIDE_PORTS` (1 024).

| Portée | Pairs couverts |
|---|---|
| `loopback` | `127.0.0.0/8` |
| `local` | `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16` |
| `internet` | le reste, sauf `0.0.0.0/8`, `100.64.0.0/10`, les blocs réservés `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `198.18.0.0/15`, `198.51.100.0/24`, `203.0.113.0/24`, et tout à partir de `224.0.0.0` |
| `ranges(a.b.c.d/n, …)` | exactement ces blocs (huit au plus) |
| `hosts(nom, …)` | les adresses **de l'internet** qu'une résolution passée par le moteur a rendues pour ces noms (huit au plus), tant qu'elle vit (une minute au moins, une heure au plus) |

Les trois portées fixes sont disjointes et ne dépendent pas du bail :
`internet` ne donne pas le réseau local. C'est ce qui rend
`Entry::includes` — une demande est-elle incluse dans une déclaration ? —
exacte.

**Un nom n'ouvre que l'internet.** Qui tient le nom, ou qui répond au
DNS, choisit ce qu'il rend. Une adresse rendue pour un nom de `hosts(…)`
n'est suivie que si elle est de l'internet. Le réseau local, la boucle,
`0/8`, `100.64/10`, les blocs réservés, la multidiffusion et la diffusion
ne passent jamais par un nom, quoi que donnent les autres entrées : avec
`connect tcp 22 local` et `connect tcp 443 hosts(x)`, un DNS menteur ne
peut pas ouvrir `192.168.1.1:443`. Une machine du réseau local ne se
joint que par une entrée qui donne son adresse elle-même (`local`,
`ranges(…)`), à ses propres ports — son nom se résout, mais n'ouvre rien
de plus. C'est jugé à chaque connexion.

**Une résolution sort de la machine**, et n'est permise que dans la
mesure de ce que l'application peut atteindre : un nom que l'une de ses
entrées nomme ; tout nom si elle a tout l'internet ; les seuls noms
`….local` et `….home.arpa` si elle n'a que `local` (le suffixe du bail
n'en est pas : un serveur DHCP hostile le choisirait). **Ces noms-là
partent quand même au serveur DNS du bail**, comme les autres : la pile
n'a pas de mDNS, et un nom `….local` ou `….home.arpa` est donc lu par ce
serveur, et par qui écoute le lien. Pour qui a
l'internet le canal demeure par nature ; il est borné (huit résolutions
d'affilée puis deux par seconde, deux en cours à la fois), compté
(`Engine::resolutions`), et chaque refus est au journal avec le nom.

```rust,ignore
let mut moteur = Engine::new(Limits::DEFAULT);
moteur.add(maintenant, AppId(7), AppPolicy::new(parse_list(ligne_network)?))?;
moteur.open(maintenant, AppId(7), Protocol::Tcp)?;                  // quota de prises
moteur.connect(maintenant, AppId(7), Protocol::Tcp, adresse, 22)?;  // Err(Code::Port)…
let nom = moteur.resolve(maintenant, AppId(7), "api.exemple.org")?; // puis la question au DNS
moteur.resolved(maintenant, AppId(7), &nom, &adresses, None);       // ou moteur.unresolved(…)
moteur.release(AppId(7));                         // quand la PILE a rendu la place
for refus in moteur.journal() { /* refus.code.as_str() == "net.refused.port" */ }
```

Gestes jugés : `open` (protocole, quota : 2 prises par application par
défaut, 4 en tout — les quatre places TCP de la pile ; **tant que la
pile n'en a que quatre, deux applications au quota par défaut les
prennent toutes et la troisième reçoit `Quota`** ; la ligne `sockets` d'un
manifeste n'a pas de plafond propre, seul le total de quatre la borne),
`resolve` puis
`resolved` ou `unresolved` (noms), `connect` (10 nouvelles connexions par
seconde), `send_to` (chaque datagramme), `listen` (une écoute tient une
prise ouverte ; un port n'a qu'une écoute par protocole dans toute la
machine, sinon `InUse`), `inbound` (ce qui entre : port et portée du
pair ; 3 arrivées par seconde et par pair, 10 par écoute, 50 en tout),
`bytes` (débit, seau à jetons). `release` rend une prise : à appeler quand
la pile a rendu la place, pas quand l'application ferme.

L'utilisateur ne peut que restreindre (`Restriction` : entrées retirées,
débit baissé, application coupée). Une entrée retirée est désignée par
**elle-même**, pas par son rang, et comparée par son sens, pas par son
écriture (`Entry::same_as` : `443 80` et `80 443`, `1-10 11-20` et
`1-20` sont la même entrée) : un manifeste réordonné ou réécrit par une
mise à jour ne rend pas ce qui avait été ôté. Une entrée **changée** (une
plage de plus) est une autre entrée, que l'utilisateur n'a pas vue : le
réglage ne la retire pas, et `Engine::unmatched` rend les réglages
devenus sans effet, à montrer.

Tout refus rend un `Code` à nom et numéro stables — `net.refused.port`,
`.scope`, `.direction`, `.protocol`, `.quota`, `.rate`, `.name`,
`.revoked`, `.in_use` — et entre au journal : 256 entrées, jamais de
contenu. Les refus pareils d'une même minute font une ligne et un compte,
sortants comme entrants. Une application n'y a que 32 lignes : sa part
pleine, ses refus suivants de la minute ne sont pas gardés ; la minute
passée, ses lignes les plus anciennes cèdent la place aux nouvelles. Elle
ne peut pas chasser les refus des autres. **Elle peut effacer les
siens** — trente-deux refus nouveaux, une minute après, remplacent toute
sa part — mais jamais en silence : tout refus qui n'est pas, ou plus, au
journal est compté (`Engine::journal_lost`, un seul compte pour toutes
les applications), ligne chassée d'un anneau plein comprise. Les comptes
du journal et ce nombre font toujours le total des refus.

Ce que le moteur ne sait pas, et que `reseau` doit tenir :
- **la diffusion du sous-réseau** (`192.168.1.255`) : les portées ne
  connaissent pas le bail, `local` la donne ; à refuser à l'envoi ;
- **la boucle** : la pile n'a pas d'interface de boucle, un paquet vers
  `127.0.0.1` suivrait la route par défaut ; `127/8` est à refuser vers
  la carte tant qu'elle n'existe pas, quoi que dise une entrée `loopback` ;
- **un réseau local à adresses publiques** : `internet` y atteint les
  voisins ; en `100.64/10`, `local` ne les atteint pas (`ranges` le peut) ;
- **la durée de vie d'un nom** : la pile ne la donne pas encore
  (`resolved(…, None)` vaut une minute) ;
- **les adresses de source forgées** du réseau local tournent la part par
  pair des arrivées ; les taux par écoute et commun restent.

Propriétés à graine fixe : rien n'est accordé hors d'une entrée (le moteur
comparé à la définition écrite à part, 120 000 gestes), l'inclusion est
exacte (40 000 paires jugées aux bords), un réglage n'accorde jamais plus,
une entrée large le reste dans toute liste.

Non couvert : IPv6 ; les prises elles-mêmes (`tourmaline-sockets`) ; le
filtre de ce qui entre avant la pile (`tourmaline-stack`) — ce moteur dit seulement
si une arrivée est permise.

## Prises par capacité (`tourmaline-sockets`, 0.13.0)

Ce que se disent une application et le service réseau de Silex : une trame
par message du noyau, 256 octets au plus. Sans entrée-sortie ; les octets
des connexions ne passent pas par ces trames (anneaux de mémoire partagée).

| Demande | Réponse |
|---|---|
| `Resolve { name }` | `Resolved { addresses (1 à 8), ttl_s }` |
| `Open { protocol }` | `Opened { socket }` |
| `Connect { socket, address, port }` | `Done` : c'est parti ; la suite se lit par `Status` |
| `Status { socket }` | `State(Connecting \| Connected \| Failed(raison) \| Closed)` |
| `Listen { socket, port, backlog (1 à 8) }` | `Done` |
| `Accept { socket }` | `Accepted { socket, address, port }` ou `WouldBlock` |
| `SendTo { socket, address, port, length (1 472 au plus) }` | `Done` |
| `Shutdown { socket, half }`, `Close { socket }` | `Done` |
| `Info` | `Info { address, link_up }` |
| toute demande | `Refused(Code)` (politique, codes de `tourmaline-policy`) ou `Failed(Failure)` |

Trame : code, version (1), deux octets nuls, argument `u32` petit-boutiste,
corps. **Hostile dans les deux sens** : `Request::decode` (le service lit
des clients quelconques) et `Reply::decode` (le client ne tient pas le
service pour sûr) refusent tout écart — code inconnu, version autre, octet
réservé, corps d'une autre taille, port 0, nom mal formé, numéro de refus
inconnu. Une trame acceptée n'a qu'une écriture : la réécrire rend les
mêmes octets.

- `Client` : une demande à la fois ; une réponse bien formée mais sans
  rapport avec la demande en cours (`Reply::answers`) est refusée.
- `Table` : les prises du service — propriétaire, protocole, état
  (`Fresh`, `Connecting`, `Connected`, `Listening`, `Failed(raison)`,
  `Closed`). Un numéro de prise porte sa génération : périmé, ou d'un
  autre client, il ne désigne rien, et la réponse est la même
  (`BadSocket`). Les états ne changent que par les passages qui existent
  (`Table::set` : neuve → en connexion ou en écoute ; en connexion →
  connectée ou échouée ; connectée → finie) ; une connexion arrivée naît
  connectée par `Table::accept`. Le propriétaire est l'étiquette de
  l'**application** : deux processus d'une même application partagent
  leurs prises.

**Savoir si une connexion a réussi.** Le service envoie **une**
notification, qui veut dire « quelque chose a changé » et rien de plus :
des notifications se fondent et se perdent. La vérité est l'état relu par
`Status` : en cours, connectée, échouée (refusée, délai passé,
injoignable) ou finie. Une prise échouée ou finie n'admet plus que
`Status` et `Close`.

**L'ordre décodage → table → politique → pile est tenu par les types.**

```rust,ignore
let demande = Request::decode(trame)?;                  // 1. le fil
let admise = table.admit(etiquette, &demande)?;         // 2. la table  → Admitted
let accordee = admise.judge(&mut moteur, maintenant)?;  // 3. la politique → Judged
servir(accordee, &mut pile);                            // 4. la pile, jeton consommé
```

`Admitted` et `Judged` ne se construisent pas autrement : une fonction du
service qui prend un `Judged` ne peut pas être appelée sans que la table
puis le moteur aient dit oui. **Par valeur, et tout de suite** : le jeton
dit ce que la politique accordait à l'instant du jugement, pour un
geste ; gardé, il survivrait à une coupure de l'application ou à la fin
d'un nom. **Ce que les types ne tiennent pas** : la pile ne connaît pas
ce jeton (`Stack::tcp_connect` prend une adresse et un port) ; ne
l'appeler qu'un `Judged` en main est la discipline du service. `judge` appelle le geste du moteur qui
correspond à la demande (`resolve`, `open`, `connect`, `listen`,
`send_to` à chaque datagramme) ; `Accept`, `Shutdown`, `Close`, `Status`
et `Info` n'atteignent aucun pair nouveau. Restent au service :
`Engine::open` avant `Table::accept` (une connexion prise est une prise de
plus), `Engine::release` si la table est pleine après un `open` accordé,
`Engine::release` seulement si `Table::close` a rendu vrai et quand la
pile a rendu la place, la fin de chaque résolution, et **les écoutes** :
ni le moteur ni la table ne savent quelle prise écoute quel port, le
service le retient. À la fermeture d'une prise à l'écoute,
`Engine::unlisten` de son port **avant** `Engine::release` — sans quoi
`release` fait cesser l'écoute la plus récente de l'application (avec 22
puis 80, fermer 22 tue 80) ; de même si la pile refuse une écoute que la
politique vient d'accorder (sinon le port reste pris, `InUse`).

**Un manifeste ne promet rien que le fil ne sait faire** :
`check_manifest(&entrées)` refuse `listen udp` (ni écoute ni réception UDP
ici) et un nom de `hosts(…)` de plus de 248 octets (il ne tient pas dans
une demande). À appeler à la lecture du manifeste.

Non couvert : la réception UDP ; la notification et les anneaux, qui sont
du noyau et de l'assemblage ; le service lui-même, qui relie cette table,
`tourmaline-policy` et la pile. `Client` reconnaît une réponse par son
genre : il suppose que le noyau lie chaque réponse à sa demande (après un
abandon sur un canal qui ne le garantirait pas, changer de canal).

## Révocation des certificats

Conception et choix : [docs/design/2026-12-22-revocation.md](docs/design/2026-12-22-revocation.md).

`tourmaline-tls` juge la révocation par des **listes de révocation (CRL)
que l'appelant fournit** ; il ne les télécharge pas. Un certificat de la
chaîne (serveur et intermédiaires, pas la racine) est cherché dans la liste
de son émetteur qui « fait autorité » : même nom d'émetteur octet pour
octet et, si la liste a un point de distribution, une adresse commune avec
celui du certificat. La signature de la liste est vérifiée par Onyx avec
la clé de l'émetteur du chemin, à l'heure de `SecondsClock`. Relecture et
durcissement de la 0.9.0 : [docs/audit/2026-12-23-revocation.md](docs/audit/2026-12-23-revocation.md).

| Cas | Résultat | Alerte TLS envoyée |
|---|---|---|
| certificat absent d'une liste fraîche de son émetteur | accepté | — |
| certificat listé (révoqué) | `TlsError::Revoked` | `certificate_revoked` |
| liste de l'émetteur périmée (`nextUpdate` passé) | `TlsError::RevocationListExpired` | `unknown_ca` |
| liste émise plus de 600 s après l'heure (`thisUpdate` futur, `CRL_CLOCK_SKEW`) | `TlsError::RevocationListNotYetValid` | `access_denied` |
| liste au nom de l'émetteur, mal signée, ou intermédiaire émetteur sans `cRLSign` | `TlsError::BadRevocationList` | `handshake_failure` |
| aucune liste ne fait autorité, politique `Lenient` | accepté, maillon non jugé | — |
| aucune liste ne fait autorité, politique `Strict` | `TlsError::RevocationUnknown` | `unknown_ca` |
| une liste refusée à l'entrée | configuration refusée : `TlsError::RevocationListRefused` | — |

**Deux politiques, sans défaut : l'appelant choisit.**

- `RevocationPolicy::Strict` : chaque certificat de la chaîne retenue, sauf
  la racine, doit être jugé par une liste qui fait autorité ; `rustls-webpki`
  essaie tous les chemins, et un chemin dont un maillon n'a pas de liste est
  refusé comme un chemin révoqué. Pour une PKI fermée dont toutes les
  listes sont fournies ; sans aucune liste, c'est une erreur de
  configuration (`TlsError::Config`), car rien ne serait jugé.
- `RevocationPolicy::Lenient` (échec ouvert) : seuls sont jugés les
  certificats dont l'émetteur a une liste installée, au même nom et au même
  point de distribution. **Ne juge pas « toute la chaîne »** : un
  intermédiaire révoqué que le serveur présente aussi sous une signature
  croisée d'une racine sans liste passe par ce second chemin, et une liste
  qui code le nom de l'émetteur autrement que le certificat (PrintableString
  au lieu de UTF8String) ne s'applique pas (deux essais le fixent). Pour le
  web public, tant que Silex n'en tient pas les listes à jour : y refuser
  l'inconnu refuserait tout site.

Les deux politiques refusent une liste périmée qui fait autorité
(`ExpirationPolicy::Enforce`) et cherchent une liste pour les
intermédiaires aussi (`RevocationCheckDepth::Chain`) ; sous `Lenient`, un
intermédiaire n'est jugé que si son émetteur a une liste installée.

**À l'entrée (`RevocationLists::add`)**, chaque liste est analysée comme
le vérificateur l'analysera, et un refus nomme la liste (son rang) et la
raison : `TooLarge` (plus de 1 Mio, `MAX_CRL_LEN`), `Full` (plus de 64 listes
ou de 4 Mio en tout), `Malformed`, `UnsupportedVersion`, `DeltaCrl`,
`UnsupportedCriticalExtension`, `UnsupportedScope` (liste indirecte,
découpée par raisons, point de distribution sans nom complet),
`UnsupportedRevocationReason`, `Duplicate { first }` (une liste du même
émetteur couvre déjà le même champ : toutes deux complètes, ou au même
point de distribution ; l'appelant ne donne que la plus récente),
`Overlapping { first }` (une liste complète et une liste découpée du même
émetteur : `rustls-webpki` jugerait par la première dans l'ordre ;
l'appelant donne l'une ou les autres). Jamais « la première gagne », et la
raison ne dépend pas de l'ordre. Des listes découpées à des points de
distribution différents sont permises. **Un seul refus fait échouer la configuration** : aucune
liste n'est écartée en silence, aucun émetteur ne devient « sans liste ».

**Mémoire : une règle en constantes, prouvée par la mesure** (0.9.2). Le
plus haut du tas de la construction entière (`add` de chaque liste puis
`client_config_with_revocation`) est borné par

    revocation_heap_peak(listes, total, plus_grande)
      = CRL_HEAP_BASE (16 Kio) + CRL_HEAP_PER_LIST (2 Kio) × listes
      + CRL_HEAP_PER_BYTE (7) × total + CRL_HEAP_PER_LARGEST_BYTE (9) × plus_grande

en comptant **toutes les listes données, refusées comprises**. Une liste
seule de 128 Kio : 2 115 584 octets garantis (2,02 Mio). L'essai
`the_heap_rule_holds_for_every_shape` mesure avec un allocateur qui compte
(octets demandés, une recopie comptant l'ancien bloc et le nouveau) 210
formes et rougit si l'une dépasse la règle ; au plus près, la
mesure en atteint 87 %. La règle en prose de la 0.9.1 (« 6 fois le total plus
7 fois la plus grande ») était **fausse** sur trois points, que cette mesure
a montrés : sans terme fixe (7,7 Kio pour une liste vide) ; 13,9 fois et non
13 pour une liste seule juste après un doublement du `Vec` de
`rustls-webpki` (2^k + 1 entrées à numéro d'un octet) ; jusqu'à 8,1 fois
gardées pour 64 petites listes (l'arbre alloue par nœuds de onze entrées).

Mesures de la 0.9.1, toujours tenues (essai
`the_construction_is_measured_whole`), en fois la taille DER des listes :

| Listes données | Gardé (configuration faite) | Plus haut (`add` + `client_config_with_revocation`) |
|---|---|---|
| une de 128 Kio, numéros de 16 octets | 4,33 × | 8,06 × |
| une de 128 Kio, numéros de 3 octets | 5,08 × | 11,67 × |
| quatre d'1 Mio, numéros de 16 octets | 4,27 × | 5,96 × |
| quatre d'1 Mio, numéros de 3 octets | 5,01 × | 7,42 × |

Le gardé est l'arbre de numéros de `rustls-webpki`. Le pic vient de son
analyse (`to_owned`) : un `Vec` de toutes les entrées lues, qui double en
grandissant, tenu en même temps que l'arbre qu'il remplit, une liste à la
fois, pendant que le DER de toutes est encore tenu. Non comptés : la copie
des listes que tient l'appelant, ses racines, la fragmentation et les
en-têtes de bloc de son allocateur.

**Mémoire d'une session**, deux constantes :

- `SESSION_HEAP_TYPICAL` (32 Kio) : serveur honnête à chaîne courte, réponse
  lue à mesure ; mesuré 21 Kio au plus haut, 7 Kio session ouverte, rien
  après, autant avec ou sans listes (`a_strict_session_is_measured`). Ce
  n'est pas une borne.
- `SESSION_HEAP_MAX` (512 Kio) : quoi qu'envoie le serveur, pour un appelant
  qui fait comme `TlsStream` (morceaux de 4 Kio, arrêt au-delà de
  `PLAIN_BACKLOG`). Mesuré : 194 Kio pour un message de poignée de main de
  64 Kio tenu incomplet, 149 Kio pour un client inondé qui ne lit rien ; les
  deux tampons pleins ensemble ne sont pas mesurés, seulement bornés par le
  raisonnement (commentaire de la constante).

Avant la 0.9.2 il n'y avait **pas de borne** pendant la poignée de main :
`rustls` garde dans le tampon de l'appelant tous les enregistrements d'un
message incomplet, et un message de 64 Kio livré octet par octet faisait
tenir 393 Kio en clair (788 Kio de tas mesurés, sans aucune clé : n'importe
qui sur le chemin), 1,5 Mio une fois chiffré. La session échoue désormais
(`TlsError::Protocol`) dès qu'elle garde plus d'`INCOMING_LIMIT` octets
reçus (82 Kio : le plus grand message et un enregistrement) ; un serveur qui
émiette un grand message en enregistrements de moins d'une centaine d'octets
est refusé.

Limites écrites : la racine n'est pas jugée sur `cRLSign` (`rustls-webpki`
ne garde pas l'usage de clé d'une ancre) ; deux listes du même émetteur
codé autrement ne sont pas vues comme doublon ; deux listes découpées du
même émetteur à des points de distribution différents mais qui partagent
une adresse, ou qu'un certificat sans point de distribution voit toutes
deux, sont jugées par la première trouvée ; la date d'émission n'est jugée
que pour les émetteurs des certificats présentés ; les dates de la liste
(`thisUpdate`, `nextUpdate`) sont validées par `rustls-webpki` (jours par
mois, années bissextiles), et Tourmaline relit `thisUpdate` avec la même
validation. Non couvert : OCSP agrafé
et must-staple (ignorés : Onyx n'a pas encore d'analyseur OCSP), listes
indirectes et delta (refusées à l'entrée), téléchargement et
rafraîchissement des listes (à l'assemblage).

## Dépendances

Rust pur, aucun C, aucune crate `-sys`. Tierces : `smoltcp` 0.14.0 et ses
transitives ; `onyx-crypto` (Onyx 0.18.0), avec sa famille `legacy`
pour WPA2 seulement (`sha1`, `hmac`, `pbkdf2`, `aes`, `aes-kw`, épinglées
par Onyx) ; pour TLS, `onyx-rustls` (même révision), `rustls` =0.23.49
sans fonctionnalité par défaut et l'arbre qu'Onyx a relu (dont
`rustls-webpki` =0.103.17, lu directement depuis la 0.8.0 pour juger une
CRL à son entrée), et `webpki-roots` =1.0.12 (des données). Sur la cible nue, les moteurs
logiciels de la cryptographie sont imposés par `.cargo/config.toml`. Tourmaline ne contient aucun code cryptographique : toute la
cryptographie passe par Onyx.
La porte refuse toute autre crate ; raisons et relecture dans
[docs/dependances.md](docs/dependances.md).

## Porte de qualité

```sh
./check.sh
```

Format, dépendances (liste exacte de `porte.toml`), en-têtes, clippy
`-D warnings`, construction de chaque crate pour `x86_64-unknown-none`,
essais, documentation. L'intégration continue lance la même porte.

## Licence

MIT ou Apache-2.0, au choix.
