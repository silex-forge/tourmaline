# Dépendances de Tourmaline

Règle de Silex : Rust pur, aucun C, aucune crate `-sys`, versions figées
exactement, toute cryptographie par Onyx. La porte (`./check.sh`) compare
l'arbre construit à la liste de `porte.toml` et échoue sur tout écart.

| Crate | Version | Tirée par | Pourquoi | Relecture |
|---|---|---|---|---|
| `smoltcp` | 0.14.0 | `tourmaline-stack`, `tourmaline-sim` | pile TCP/IP (décision du propriétaire) ; seulement Ethernet, IPv4, DHCPv4, DNS, TCP, UDP, sans `std` ni `log` | aucun `unsafe` compilé : les 21 occurrences sont dans `phy/sys` (fonctionnalités `phy-*`, non activées) et `rand.rs` (autorisé, non utilisé) ; script de construction : lit des variables `SMOLTCP_*` de taille, aucun C |
| `managed` | 0.8.0 | `smoltcp` | tranches et tables possédées ou empruntées | aucun `unsafe` |
| `heapless` | 0.9.4 | `smoltcp`, `tourmaline-sim` | vecteurs à capacité fixe (adresses DNS) | script de construction : sonde la cible par `rustc`, aucun C |
| `hash32` | 0.3.1 | `heapless` | hachage 32 bits | — |
| `stable_deref_trait` | 1.2.1 | `heapless` | marqueur | — |
| `byteorder` | 1.5.1 | `smoltcp` | lecture gros-boutiste | — |
| `bitflags` | 1.3.2 | `smoltcp` | drapeaux | — |
| `cfg-if` | 1.0.5 | `smoltcp` | macros de configuration | — |
| `onyx-crypto` | 0.14.0 (1bd8812) | `tourmaline-manager`, `tourmaline-wpa`, `tourmaline-sim` | `SecretBytes` : octets secrets effacés à la libération ; famille `legacy` (SHA-1, HMAC-SHA1, PBKDF2-HMAC-SHA1, AES key wrap) pour WPA2 seulement, demandée par `tourmaline-wpa` et `tourmaline-sim` | projet de Silex ; vecteurs publics rejoués par Onyx |
| `zeroize` | 1.9.2 | `onyx-crypto` | effacement | relu par Onyx |
| `sha1` | 0.11.0 | `onyx-crypto` (`legacy`) | SHA-1 (WPA2 l'impose) | moteur logiciel imposé sur la cible nue |
| `hmac` | 0.13.0 | `onyx-crypto` (`legacy`), `pbkdf2` | HMAC-SHA1 | aucun `unsafe` |
| `pbkdf2` | 0.13.0 | `onyx-crypto` (`legacy`) | PBKDF2-HMAC-SHA1 | aucun `unsafe` |
| `aes` | 0.9.4 | `onyx-crypto` (`legacy`), `aes-kw` | AES-128 pour le key wrap | moteur « fixslice » à temps constant imposé sur la cible nue |
| `aes-kw` | 0.3.1 | `onyx-crypto` (`legacy`) | AES key wrap (RFC 3394) | `#![forbid(unsafe_code)]` |
| `cipher`, `crypto-common`, `digest`, `block-buffer`, `hybrid-array`, `inout`, `typenum` | 0.5.2, 0.2.2, 0.11.3, 0.12.2, 0.4.16, 0.2.6, 1.20.1 | RustCrypto | traits et tableaux de la famille | les mêmes qu'Onyx ; `unsafe` borné dans `hybrid-array` et `inout` (conversions de tableaux) |
| `cmov`, `ctutils` | 0.5.4, 0.4.9 | `hmac` (vérification) | sélection et comparaison à temps constant | `unsafe` : assembleur `cmov` sur x86_64, voulu pour le temps constant |
| `cpubits`, `cpufeatures` | 0.1.1, 0.3.2 | `aes`, `sha1` | taille des mots, détection du processeur (inutilisée sur la cible nue, moteurs logiciels imposés) | script de `cpufeatures` : interroge `rustc`, aucun C |

## Limites connues

- Le générateur interne de `smoltcp` (PCG32), semé par `Stack::new`, tire
  les numéros de transaction DHCP et DNS, les ports source et les numéros de
  séquence TCP : il n'est pas cryptographique. Qui voit assez de trames peut
  prédire les suivants et tenter d'empoisonner une réponse DNS. Sous Silex,
  la graine viendra de l'entropie du noyau ; la vraie défense est TLS
  (rustls sur Onyx, plus tard).
- Aucune relecture complète de `smoltcp` n'est faite ; seul ce qui est
  compilé dans la configuration de Tourmaline a été vérifié sans `unsafe`.
