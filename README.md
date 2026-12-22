# Tourmaline

La pierre réseau de Silex : le
gestionnaire de réseau (interfaces Ethernet et Wi-Fi, profils de connexion,
machine à états de connexion), l'authentification WPA2-Personnel, la pile
TCP/IP et un client TLS 1.3. Le service du système, `reseau`, vit dans l'assemblage de Silex
(dépôt `os`) ; la carte réseau, dans Quartz.

État : 0.8.0 — gestionnaire de réseau, WPA2-Personnel côté client (MIC du
message 3 vérifié sur les octets reçus depuis la 0.4.0 ; primitives prises
dans la famille `legacy` d'Onyx depuis la 0.5.0), client TCP et, depuis la
0.6.0, client TLS 1.3 (`tourmaline-tls`, rustls sur le fournisseur
d'Onyx 0.16.1 ; alerte TLS envoyée à chaque refus depuis la 0.7.0 ;
révocation par des CRL fournies par l'appelant depuis la 0.8.0), testés
sur l'hôte ; revue de sécurité de TLS et WPA2 dans
`docs/audit/2026-12-19-tls-wpa.md` ; sous Silex, sous QEMU, adresse par
DHCP, nom résolu et écho TCP vers l'hôte par la carte virtio-net de Quartz
(TLS n'est pas encore branché dans l'assemblage).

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
  l'utilisateur.
- **Wi-Fi** : modèle du balayage (réseaux visibles, signal, sécurité), choix
  du réseau connu le plus fort (jamais un point d'accès qui annonce une
  sécurité plus faible que celle du profil), point d'accès en échec évité une
  minute, demande de la phrase secrète par événement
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
  Vecteurs officiels de l'IEEE 802.11 (annexe J.4 pour la clé, J.3 pour la
  PRF). WPA3, TKIP et le renouvellement de la clé de groupe ne sont pas
  pris en charge.
- **DHCP et DNS** : la pile `smoltcp` (version figée) derrière le trait
  `IpLayer` : bail obtenu, renouvelé, retiré à l'expiration ; résolution de
  noms (A) vers les serveurs donnés par DHCP.
- **TCP** (0.3.0) : client TCP (`tcp_connect`, `tcp_send`, `tcp_recv`,
  `tcp_close`) ; quatre connexions au plus, tampons de 16 Kio chacune, port
  local tiré de la plage éphémère ; une connexion finie ou refusée se dit
  `Closed`, son emplacement est repris ; toutes oubliées quand l'adresse se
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
| `tourmaline-stack` | couche IP : `smoltcp` enveloppée (DHCPv4, DNS, client TCP) |
| `tourmaline-wpa` | WPA2-Personnel côté client : clés, trames EAPOL-Key, élément RSN, supplicant (`Wpa2Supplicant`) |
| `tourmaline-tls` | client TLS 1.3 : `rustls` sans entrée-sortie sur le fournisseur d'Onyx, porté par le TCP de `tourmaline-stack` ; racines publiques ; révocation par des CRL fournies (`RevocationLists`) |
| `tourmaline-sim` | monde simulé des essais : réseau local (ARP, DHCP, DNS, serveur TCP de la passerelle — écho ou service branché, HTTPS dans les essais de TLS), faux câble, faux pilote Wi-Fi à points d'accès imaginaires qui mènent la vraie poignée de main (et les fautes d'un attaquant) ; jamais livré |

Toutes sont `no_std` + `alloc`, sans `unsafe` (`#![forbid(unsafe_code)]`),
sans entrée-sortie : l'appelant donne l'instant à chaque `poll`.

## Utilisation

```rust,ignore
let auth = Wpa2Supplicant::new(nonces); // nonces : entropie du noyau
let mut manager = Manager::new(link, auth, Stack::new(mac, seed),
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
let config = client_config(&ENTROPIE, Arc::new(SecondsClock(heure)), public_roots())?;
let mut tls = TlsStream::connect(manager.ip_mut(), adresse, 443, config, "site.test")?;
tls.write(b"GET / HTTP/1.1\r\nHost: site.test\r\n\r\n");
// à chaque tour : manager.poll(..) ; tls.poll(manager.ip_mut()) ; tls.read(..)

// Avec la révocation : des CRL (DER) obtenues par l'appelant.
let mut listes = RevocationLists::new(MissingStatus::Accept);
listes.add(&crl_der)?; // TooLarge, Full, Malformed ou Duplicate : refusée seule
let config = client_config_with_revocation(&ENTROPIE, horloge, public_roots(), listes)?;
```

## Révocation des certificats

Conception et choix : [docs/design/2026-12-22-revocation.md](docs/design/2026-12-22-revocation.md).

`tourmaline-tls` juge la révocation par des **listes de révocation (CRL)
que l'appelant fournit** ; il ne les télécharge pas. Chaque certificat de
la chaîne (serveur et intermédiaires) est cherché dans la liste de son
émetteur, dont la signature est vérifiée par Onyx, à l'heure de
`SecondsClock`.

| Cas | Résultat | Alerte TLS envoyée |
|---|---|---|
| certificat absent d'une liste fraîche de son émetteur | accepté | — |
| certificat listé (révoqué) | `TlsError::Revoked` | `certificate_revoked` |
| liste de l'émetteur périmée (`nextUpdate` passé) | `TlsError::RevocationListExpired` | `unknown_ca` |
| liste au nom de l'émetteur, mal signée ou émetteur sans droit de signer des listes | `TlsError::BadRevocationList` | `handshake_failure` |
| aucune liste ne fait autorité, politique `Accept` | accepté | — |
| aucune liste ne fait autorité, politique `Refuse` | `TlsError::RevocationUnknown` | `unknown_ca` |

**Politique par défaut : `MissingStatus::Accept` (échec ouvert).** Silex ne
tient pas encore à jour les listes des autorités publiques ; refuser par
défaut refuserait tout site public, et pousserait à désactiver la
vérification. `Refuse` est pour une PKI fermée dont toutes les listes sont
fournies ; sans aucune liste, `Refuse` est une erreur de configuration
(`TlsError::Config`), car rien ne serait jugé.

Bornes à l'entrée (`RevocationLists::add`) : 1 Mio par liste
(`MAX_CRL_LEN`), 4 Mio en tout (`MAX_CRLS_TOTAL`), 64 listes (`MAX_CRLS`) ;
une liste illisible ou en double (même émetteur, même point de
distribution) est refusée seule, les autres restent.

Non couvert : OCSP agrafé et must-staple (ignorés : Onyx n'a pas encore
d'analyseur OCSP), listes indirectes et delta, téléchargement et
rafraîchissement des listes (à l'assemblage).

## Dépendances

Rust pur, aucun C, aucune crate `-sys`. Tierces : `smoltcp` 0.14.0 et ses
transitives ; `onyx-crypto` (Onyx 0.16.1), avec sa famille `legacy`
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
