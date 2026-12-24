# Dépendances de Tourmaline

Règle de Silex : Rust pur, aucun C, aucune crate `-sys`, versions figées
exactement, toute cryptographie par Onyx. La porte (`./check.sh`) compare
l'arbre construit à la liste de `porte.toml` et échoue sur tout écart.

| Crate | Version | Tirée par | Pourquoi | Relecture |
|---|---|---|---|---|
| `smoltcp` | 0.14.0 | `tourmaline-stack`, `tourmaline-sim` | pile TCP/IP (décision du propriétaire) ; seulement Ethernet, IPv4, DHCPv4, TCP, UDP, sans `std` ni `log` (son résolveur DNS, `socket-dns`, n'est plus compilé depuis la 0.10.0 : celui de `tourmaline-stack` le remplace) | aucun `unsafe` compilé : les 21 occurrences sont dans `phy/sys` (fonctionnalités `phy-*`, non activées) et `rand.rs` (autorisé, non utilisé) ; script de construction : lit des variables `SMOLTCP_*` de taille, aucun C |
| `managed` | 0.8.0 | `smoltcp` | tranches et tables possédées ou empruntées | aucun `unsafe` |
| `heapless` | 0.9.4 | `smoltcp`, `tourmaline-sim` | vecteurs à capacité fixe (adresses DNS) | script de construction : sonde la cible par `rustc`, aucun C |
| `hash32` | 0.3.1 | `heapless` | hachage 32 bits | — |
| `stable_deref_trait` | 1.2.1 | `heapless` | marqueur | — |
| `byteorder` | 1.5.1 | `smoltcp` | lecture gros-boutiste | — |
| `bitflags` | 1.3.2 | `smoltcp` | drapeaux | — |
| `cfg-if` | 1.0.5 | `smoltcp` | macros de configuration | — |
| `onyx-crypto` | 0.18.0 (d86354a) | `tourmaline-manager`, `tourmaline-wpa`, `tourmaline-sim` | `SecretBytes` : octets secrets effacés à la libération ; famille `legacy` (SHA-1, HMAC-SHA1, PBKDF2-HMAC-SHA1, AES key wrap) pour WPA2 seulement, demandée par `tourmaline-wpa` et `tourmaline-sim` | projet de Silex ; vecteurs publics rejoués par Onyx |
| `zeroize` | 1.9.2 | `onyx-crypto`, `tourmaline-wpa` | effacement (dans `tourmaline-wpa` : blocs de la PRF et copie de la KEK sur la pile) | relu par Onyx |
| `sha1` | 0.11.0 | `onyx-crypto` (`legacy`) | SHA-1 (WPA2 l'impose) | moteur logiciel imposé sur la cible nue |
| `hmac` | 0.13.0 | `onyx-crypto` (`legacy`), `pbkdf2` | HMAC-SHA1 | aucun `unsafe` |
| `pbkdf2` | 0.13.0 | `onyx-crypto` (`legacy`) | PBKDF2-HMAC-SHA1 | aucun `unsafe` |
| `aes` | 0.9.4 | `onyx-crypto` (`legacy`), `aes-kw` | AES-128 pour le key wrap | moteur « fixslice » à temps constant imposé sur la cible nue |
| `aes-kw` | 0.3.1 | `onyx-crypto` (`legacy`) | AES key wrap (RFC 3394) | `#![forbid(unsafe_code)]` |
| `cipher`, `crypto-common`, `digest`, `block-buffer`, `hybrid-array`, `inout`, `typenum` | 0.5.2, 0.2.2, 0.11.3, 0.12.2, 0.4.16, 0.2.6, 1.20.1 | RustCrypto | traits et tableaux de la famille | les mêmes qu'Onyx ; `unsafe` borné dans `hybrid-array` et `inout` (conversions de tableaux) |
| `cmov`, `ctutils` | 0.5.4, 0.4.9 | `hmac` (vérification) | sélection et comparaison à temps constant | `unsafe` : assembleur `cmov` sur x86_64, voulu pour le temps constant |
| `cpubits`, `cpufeatures` | 0.1.1, 0.3.2 | `aes`, `sha1`, `sha2` | taille des mots, détection du processeur (inutilisée sur la cible nue, moteurs logiciels imposés) | script de `cpufeatures` : interroge `rustc`, aucun C |
| `onyx-rustls` | 0.18.0 (d86354a) | `tourmaline-tls` | fournisseur cryptographique de `rustls` fait d'Onyx seul : TLS 1.3, x25519, AES-GCM, ChaCha20-Poly1305, vérification ECDSA, Ed25519, RSA ; aucune clé privée | relu par Onyx (`docs/dependencies.md` d'Onyx) |
| `rustls` | 0.23.49 | `tourmaline-tls`, `onyx-rustls` | protocole TLS 1.3 (machine à états, enregistrements), sans fonctionnalité par défaut : ni `std`, ni TLS 1.2, ni fournisseur en C | relu par Onyx ; script : réglage de version, aucun C |
| `rustls-pki-types`, `rustls-webpki`, `untrusted` | 1.16.0, 0.103.17, 0.9.0 | `rustls` ; `rustls-webpki` aussi `tourmaline-tls` (0.8.0, fonctionnalité `alloc` seule, celle que `rustls` demande déjà) | types des certificats, validation des chaînes X.509 (dates, noms, contraintes), lecture DER, lecture des CRL (jugées à l'entrée par `tourmaline-tls`, signature vérifiée par les algorithmes d'Onyx) | relu par Onyx |
| `webpki-roots` | 1.0.12 | `tourmaline-tls` | racines publiques (liste de Mozilla, par la CCADB), des données seules ; licence CDLA-Permissive-2.0 | aucun code exécuté hors des constantes |
| `sha2`, `hkdf`, `aes-gcm`, `ghash`, `polyval`, `ctr`, `aead`, `universal-hash`, `chacha20poly1305`, `chacha20`, `poly1305` | 0.11.3, 0.13.0, 0.11.1, 0.6.0, 0.7.3, 0.10.1, 0.6.1, 0.6.1, 0.11.0, 0.10.2, 0.9.1 | `onyx-crypto` (`tls`) | empreintes, dérivation et chiffrements des enregistrements | relus par Onyx ; moteurs logiciels imposés sur la cible nue (`sha2`, `polyval`, `poly1305`, `chacha20`, `aes`) |
| `curve25519-dalek`, `curve25519-dalek-derive`, `ed25519-dalek`, `ed25519`, `signature` | 5.1.0, 0.1.1, 3.0.0, 3.0.0, 3.0.0 | `onyx-crypto` (`tls`) | x25519, vérification Ed25519 | relus par Onyx ; dorsal `serial` imposé sur la cible nue ; script de `curve25519-dalek` : choix du dorsal par `rustc_version`, aucun C |
| `p256`, `p384`, `ecdsa`, `elliptic-curve`, `primeorder`, `primefield`, `ff`, `group`, `wnaf`, `sec1`, `rfc6979`, `crypto-bigint`, `crypto-primes`, `rsa`, `pkcs1`, `pkcs8`, `spki`, `der`, `const-oid`, `pem-rfc7468`, `base16ct`, `base64ct`, `num-traits`, `rand_core`, `subtle`, `once_cell` | voir `porte.toml` | `onyx-crypto` (`tls`), `rustls` | vérification ECDSA et RSA, encodages, arithmétique | relus par Onyx ; script de `num-traits` : `autocfg`, aucun C |
| `proc-macro2`, `quote`, `syn`, `unicode-ident`, `autocfg`, `rustc_version`, `semver` | 1.0.107, 1.0.47, 2.0.119, 1.0.27, 1.5.2, 0.4.1, 1.0.28 | macros et scripts de construction | outils de compilation, rien de livré | scripts de `proc-macro2` et `quote` : sondent `rustc`, aucun C |

## Limites connues

- Le générateur interne de `smoltcp` est une congruence linéaire de 64
  bits (et non un PCG32, comme ce document le disait à tort) : deux numéros
  de séquence TCP observés suffisent à retrouver son état. Depuis la 0.10.0
  il ne tire plus rien qui protège : identifiant et port source des
  questions DNS, port local et numéro de séquence initial des connexions
  TCP sortent de l'entropie donnée à `Stack::new` (trait `Entropy` ; sous
  Silex, l'entropie du noyau). Il ne lui reste que les identifiants de
  transaction DHCP, semés une fois par la même entropie : un pair du réseau
  local qui les prédit peut répondre à la place du serveur DHCP — ce qu'il
  peut déjà faire en écoutant la demande, diffusée à tous.
- DNS : sans DNSSEC ni chiffrement. Un pair **sur le chemin** (ou sur le
  réseau local) lit la question et forge la réponse ; hors du chemin, il
  lui faut deviner l'identifiant (16 bits) et le port source (14 bits)
  pendant qu'une question attend. La vraie défense reste TLS.
- Aucune relecture complète de `smoltcp` n'est faite ; seul ce qui est
  compilé dans la configuration de Tourmaline a été vérifié sans `unsafe`.
- TLS : révocation par les seules CRL que l'appelant fournit (aucun OCSP,
  aucun téléchargement) ; les racines
  publiques sont celles de `webpki-roots` à sa version figée, et ne changent
  qu'avec une nouvelle version de Tourmaline. Sans heure connue
  (`SecondsClock` rend `None`), tout certificat est refusé.
