# Tourmaline

La pierre réseau de Silex : le
gestionnaire de réseau (interfaces Ethernet et Wi-Fi, profils de connexion,
machine à états de connexion), l'authentification WPA2-Personnel et la pile
TCP/IP. Le service du système, `reseau`, vit dans l'assemblage de Silex
(dépôt `os`) ; la carte réseau, dans Quartz.

État : 0.4.0 — gestionnaire de réseau, WPA2-Personnel côté client (MIC du
message 3 vérifié sur les octets reçus depuis la 0.4.0) et client TCP,
testés sur l'hôte ; sous Silex, sous QEMU, adresse par DHCP, nom résolu
et écho TCP vers l'hôte par la carte virtio-net de Quartz.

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
  nouveau sans que les clés soient reposées (KRACK). Phrase fausse : le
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

## Crates

| Crate | Rôle |
|---|---|
| `tourmaline-link` | trait du pilote de lien (Ethernet, Wi-Fi), modèle du balayage, SSID, adresses, instants |
| `tourmaline-manager` | profils, choix du réseau, machine à états, secrets, gestionnaire (`Manager`) |
| `tourmaline-stack` | couche IP : `smoltcp` enveloppée (DHCPv4, DNS, client TCP) |
| `tourmaline-wpa` | WPA2-Personnel côté client : clés, trames EAPOL-Key, élément RSN, supplicant (`Wpa2Supplicant`) |
| `tourmaline-sim` | monde simulé des essais : réseau local (ARP, DHCP, DNS, serveur d'écho TCP), faux câble, faux pilote Wi-Fi à points d'accès imaginaires qui mènent la vraie poignée de main (et les fautes d'un attaquant) ; jamais livré |
| `onyx-ajouts` | **proposition pour Onyx** : SHA-1, HMAC-SHA1, PBKDF2, AES key wrap, avec vecteurs ([onyx-ajouts/README.md](onyx-ajouts/README.md)) |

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
```

## Dépendances

Rust pur, aucun C, aucune crate `-sys`. Tierces : `smoltcp` 0.14.0 et ses
transitives, `onyx-crypto` (Onyx 0.13.0, sans fonctionnalité), et pour
`onyx-ajouts` la famille RustCrypto d'Onyx (`sha1`, `hmac`, `pbkdf2`, `aes`,
`aes-kw`). Toute la cryptographie passe par Onyx ou par sa proposition.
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
