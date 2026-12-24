# Suites de l'audit indépendant de la 0.9.1 — Tourmaline 0.10.0

Un audit indépendant de la 0.9.1 (`a4095e1`) a rendu sept constats, T1 à
T7. Chacun a été vérifié dans le code, puis par un essai **vu rouge** sur le
code d'avant, avant d'être corrigé. Aucun n'était faux. Ce document dit, pour
chacun, la preuve, la correction, et ce qui reste.

Essais : `crates/tourmaline-sim/tests/ethernet.rs` et `wifi.rs`,
`crates/tourmaline-tls/tests/https.rs`, `crates/tourmaline-wpa/tests/handshake.rs`,
`crates/tourmaline-wpa/src/keys.rs`, `crates/tourmaline-stack/src/dns.rs`.

## Tableau

| Constat | Rouge vu (code d'avant) | Correction | Essai |
|---|---|---|---|
| **T1** — connexion refusée : la place TCP n'est jamais rendue à travers `TlsStream` ; quatre refus = tout TCP `Busy` | la cinquième connexion échoue | la pile rend d'elle-même la place d'une connexion `Closed` sans rien à lire ; `TlsStream` oublie ses octets non envoyés quand TCP est mort et rend la place | `refused_connections_give_their_slot_back` |
| **T2** — aucun délai TCP ni abandon : SYN muet, poignée TLS muette, FIN jamais rendu tiennent une place sans fin | `Connecting` après 60 s ; `Handshaking` après 40 s ; place tenue après `tcp_close` | `TCP_TIMEOUT_MS` (30 s de silence), sondes `TCP_KEEP_ALIVE_MS` (10 s), `TCP_CLOSE_GRACE_MS` (5 s puis RST), `Stack::tcp_abort`, `HANDSHAKE_TIMEOUT_MS` (30 s, `TlsError::TimedOut`), `TlsStream::abort` | `a_silent_peer_does_not_hold_a_connection_forever`, `a_peer_that_never_returns_the_fin_is_reset_after_the_grace`, `a_mute_server_does_not_hold_a_session_forever`, `an_aborted_stream_gives_its_slot_back_at_once` |
| **T3** — quatre messages 1 EAPOL sans MIC (un jumeau du point d'accès) font effacer la phrase Wi-Fi enregistrée | la phrase enregistrée a disparu | le gestionnaire n'efface plus rien sur un refus ; la phrase n'est remplacée que par une phrase qui authentifie, ou oubliée par `Manager::forget` | `a_rejection_nobody_authenticated_never_destroys_the_stored_passphrase`, `a_twin_access_point_cannot_make_the_stored_passphrase_vanish` |
| **T4.1** — générateur de `smoltcp` (congruence linéaire) retrouvable depuis deux numéros de séquence ; il tirait identifiants et ports DNS, ports et numéros de séquence TCP | identifiant DNS prédit depuis la graine | trait `Entropy` donné à `Stack::new` ; identifiant et port DNS, port local et numéro de séquence TCP en sortent | `a_known_generator_state_predicts_neither_dns_nor_tcp_numbers` |
| **T4.2** — contrôle de l'adresse du serveur DNS contournable par le port source 5353 | `Found([6.6.6.6])` depuis une adresse étrangère | résolveur propre : une réponse n'est lue que d'un serveur du bail, port 53 | `a_dns_answer_from_a_stranger_is_ignored` |
| **T4.3** — « ce nom n'existe pas » accepté sans contrôle de la question | `NotFound` sur la réponse d'une autre question | identifiant, drapeaux et question comparés avant tout le reste, code de réponse compris | `a_forged_failure_needs_the_right_question`, `what_is_not_our_answer_is_ignored` |
| **T5** — un message 3 répété n'est jamais remis au supplicant une fois l'authentification quittée | message 4 perdu : jamais connecté | trames EAPOL remises aussi en `Addressing` et `Connected`, verdict ignoré | `a_lost_message_4_is_sent_again_and_the_connection_holds` |
| **T6** — élément RSN du message 3 non comparé à celui de la balise | `Authenticated` avec un autre élément | `Bss::rsne` ; s'il est donné, comparaison octet pour octet (IEEE 802.11, 12.7.6.4) | `a_message_3_whose_rsne_differs_from_the_beacon_fails_the_handshake`, `a_message_3_with_the_rsne_of_the_beacon_completes` |
| **T7** — clé maîtresse nulle en repli silencieux | dérivation refusée = clé nulle rendue | `Pmk::from_passphrase` rend `Result` ; le supplicant ne commence pas de poignée de main sans clé | `a_refused_derivation_is_an_error_not_a_zero_key` |

## Le résolveur DNS

Celui de `smoltcp` n'est plus compilé (`socket-dns` retiré). Le nôtre
(`tourmaline-stack/src/dns.rs`, sans réseau ; `Stack` porte les datagrammes
sur une socket UDP par question) :

- une question : identifiant de 16 bits et port source (49 152 à 65 535)
  tirés de l'entropie ; nom en minuscules, étiquettes de lettres, chiffres,
  tirets et soulignés ASCII ;
- une réponse est **ignorée** (la question attend toujours) si elle ne
  vient pas d'un serveur du bail par le port 53, ou ne porte pas
  l'identifiant, le drapeau de réponse, le code d'opération 0, une seule
  question, et la question elle-même (casse mise à part) ;
- prise, elle donne des adresses, « ce nom n'existe pas », ou
  « inutilisable » (échec, refus, tronquée, mal formée) : on passe alors au
  serveur suivant ;
- bornes : nom de 255 octets, 16 renvois de compression tous vers
  l'arrière, 32 enregistrements lus, 8 alias suivis, 8 adresses rendues ;
  quatre datagrammes et 2 Kio gardés par question ;
- propriétés à graine fixe : 200 000 réponses valables abîmées (octet
  changé, renvoi posé, coupe, répétition, insertion, retrait) et 100 000
  suites d'octets au hasard — aucune panique, aucune boucle, jamais plus de
  8 adresses, et toute réponse prise porte l'identifiant et la question.

## Le numéro de séquence TCP

`smoltcp` tire le numéro de séquence initial du générateur de l'interface
passée à `connect`, et de rien d'autre quand l'adresse locale est donnée
(lu dans `smoltcp` 0.14.0, `socket/tcp.rs`). `tcp_connect` lui prête donc
une interface jetable, semée de 64 bits d'entropie neufs, qui ne sert qu'à
cela. Le générateur de la vraie interface ne tire plus que les identifiants
DHCP.

## Une fuite trouvée par Miri

`onyx_rustls::provider` alloue pour toute la vie du processus l'accord de
clés et l'aléa (32 octets), et le dit. `client_config` et
`client_config_with_revocation` l'appelaient à chaque configuration : 32
octets perdus par configuration bâtie, depuis la 0.7.0. Le fournisseur est
désormais un `Crypto`, fait une fois et partagé.

## Constats du matériel réel, le même jour

La 0.9.1 a tenu sur un vrai portable l'association WPA2, la poignée de
main et DHCP. Deux choses en sont sorties :

- **Le message 3 est arrivé trois fois** avant que la borne voie notre
  message 4. Vérifié, rien à corriger : chaque message 3 reçoit son
  message 4, les clés ne sont posées qu'une fois (les compteurs de paquets
  de la carte ne sont donc jamais remis à zéro une seconde fois), le
  compteur de rejeu du supplicant ne recule pas
  (`three_message_3_in_a_row_install_the_keys_once_and_rewind_nothing`,
  vert d'emblée ; à travers le gestionnaire :
  `a_lost_message_4_is_sent_again_and_the_connection_holds`).
- **Le journal montrait le nom du réseau et l'adresse de la borne**, par
  les sorties `Debug`. `Debug` de `Ssid` ne dit plus que la longueur, celui
  de `MacAddress` que la moitié « fabricant », celui de `SecretId` que sa
  longueur ; `Display` reste entier pour l'interface. Ce qui n'est **pas**
  masqué : les adresses IPv4 (`Ipv4Config`, `Resolution`), et tout ce que
  l'appelant écrit lui-même par `Display` ou `as_bytes`.

## Ce qui n'est pas prouvé, ce qui reste

- Les délais TCP sont prouvés dans le simulateur (horloge donnée à la
  main), pas sur un réseau réel.
- Un pair **sur le chemin** lit identifiant, port et numéro de séquence :
  rien de ceci ne le gêne. La défense est TLS.
- Les identifiants de transaction DHCP sortent toujours du générateur de
  `smoltcp` (semé par l'entropie) ; la demande DHCP est de toute façon
  diffusée à tout le réseau local.
- `Bss::rsne` n'est comparé que si le pilote le remplit. Tant que les
  pilotes de Quartz ne le rapportent pas, T6 reste dans l'état d'avant pour
  le matériel réel (une seule suite offerte : aucune rétrogradation n'a de
  cible aujourd'hui) ; l'état du gestionnaire le dit alors
  (`Announcement::Unverifiable`).
- Le compteur de réception de la clé de groupe est remis au pilote ; ce
  qu'il en fait (le contrôle de rejeu des trames de diffusion) n'est pas
  dans Tourmaline et n'a pas été relu.
- T3 : le refus reste déduit de quatre messages 1 sans MIC. Un jumeau peut
  toujours faire **demander** la phrase à l'utilisateur (gêne), plus la
  faire effacer. Si l'utilisateur tape alors une autre phrase sans demander
  à la retenir, l'ancienne reste enregistrée.
- Une session TLS **ouverte** dont le serveur répond sans rien dire
  d'utile n'a pas d'échéance dans Tourmaline : c'est à l'appelant
  (`TlsStream::abort`).
- Onyx passe de la 0.16.1 (`d9b3149`) à la 0.18.0 (étiquette `v0.18.0`,
  `d86354a`). L'épingle
  n'avait simplement pas été avancée ; la 0.17.0 n'ajoute que des formes
  détachées de l'AEAD (que Tourmaline n'appelle pas), un balayage de pile
  plus rapide et un banc de mesure ; la 0.18.0 rompt l'interface de la
  famille `tls` d'Onyx, que Tourmaline n'appelle pas non plus.

## Relecture de la 0.10.0 (même jour)

Une relecture indépendante du commit `1bcb386` a jugé le code de T1 à T7
juste, mais :

- **l'essai de T4 ne gardait rien** : il rejouait le générateur depuis
  `0x5eed` alors que l'interface est semée des huit premiers octets de
  l'entropie ; refait avec la graine réelle, un témoin (l'identifiant DHCP
  sort de la suite rejouée) et trois mutations vues rouges (numéro de
  séquence, identifiant DNS, port DNS) ;
- **T6 est tranché** : pas de refus sans élément RSN de la balise, mais
  l'état le dit (`Status::announcement`), et l'élément est exigé dès
  qu'une suite se négocie (`Security::requires_rsne`) ;
- quatre constats de la même classe ont été ajoutés et corrigés : place
  DNS tenue sans fin, profil WPA2 remplacé par un jumeau ouvert, compteur
  de réception de la clé de groupe ignoré, sorties `Debug` de `KeyData`,
  `KeyFrame` et `Resolution`. Voir le CHANGELOG de la 0.10.0.
