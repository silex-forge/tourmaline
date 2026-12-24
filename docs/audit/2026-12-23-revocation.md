# Révocation durcie — Tourmaline 0.9.0

Suite de la relecture indépendante de la 0.8.0 (`ae1fe18`, révocation par
CRL). Chaque constat est corrigé ou, quand ce n'est pas faisable ici,
écrit comme limite précise. Les essais sont dans
`crates/tourmaline-tls/tests/https.rs` (listes, certificats et clés Ed25519
fabriqués pendant l'essai, rien de commité ; mesures de mémoire depuis la 0.9.1) et
`src/revocation.rs` (lecture des dates).

L'API publique change (d'où 0.9.0) : `MissingStatus { Accept, Refuse }`
devient `RevocationPolicy { Lenient, Strict }`, sans défaut ;
`RevocationLists::add` rend `CrlRefusal { index, reason }` ; `CrlError` gagne
`UnsupportedVersion`, `DeltaCrl`, `UnsupportedCriticalExtension`,
`UnsupportedScope`, `UnsupportedRevocationReason`, et `Duplicate` porte le
rang de la liste déjà gardée ; `TlsError` gagne `RevocationListRefused` et
`RevocationListNotYetValid` ; nouvelle constante `CRL_CLOCK_SKEW`.

## Constats et décisions

| Constat | Décision | Essai |
|---|---|---|
| M1 — liste écartée = émetteur « sans liste », accepté en silence | Le premier refus d'`add` est retenu ; `client_config_with_revocation` échoue alors avec `TlsError::RevocationListRefused(CrlRefusal { index, reason })`. Aucun chemin où une liste donnée est ignorée. | `a_refused_list_fails_the_whole_configuration`, `forms_the_verifier_would_refuse_are_named_at_entry` |
| M1 — formes que le vérificateur refuserait | Déjà analysées en entier à l'entrée par `OwnedCertRevocationList::from_der` (entête, extensions, IDP, chaque entrée : `rustls-webpki` `crl/types.rs:196`, `:250-269`, `:444-447`). La raison de `rustls-webpki` est désormais rendue, typée. | même essai : delta, extension critique inconnue, IDP `onlySomeReasons`, IDP `indirectCRL`, entrée `certificateIssuer`, motif inconnu ; témoins non critique et IDP simple |
| M2 — échec ouvert contournable (signature croisée, encodage du nom) | Politique choisie par l'appelant : `Strict` (`UnknownStatusPolicy::Deny`) refuse tout chemin dont un maillon n'est pas jugé ; `Lenient` garde la 0.8.0 sous un nom qui dit ce qu'elle fait. Documentation corrigée : `Lenient` ne juge pas « toute la chaîne ». | `a_cross_signed_intermediate_escapes_the_lenient_policy_not_the_strict_one`, `a_name_encoded_otherwise_escapes_the_lenient_policy_not_the_strict_one` |
| m1 — deux listes du même émetteur, la première gagne | Règle unique : refus, et donc échec de la configuration, dès que deux listes du même émetteur (octets) feraient autorité pour les mêmes certificats : `Duplicate { first }` au même champ (toutes deux sans IDP, ou même IDP), `Overlapping { first }` pour une complète et une découpée (webpki sait juger chacune, mais prendrait la première dans l'ordre, `crl/mod.rs:133-136`). Raison indépendante de l'ordre ; IDP différents permis. Pas de choix « la plus récente » : il garderait une liste et en écarterait une autre en silence, contraire à M1. | `two_lists_of_the_same_scope_fail_the_configuration` (dans les deux ordres) |
| Relecture du correctif, m3 — 31 février accepté par la lecture de `thisUpdate` de Tourmaline | Jour plafonné aux jours du mois (bissextiles grégoriennes). Sans effet atteignable avant : `rustls-webpki` valide `thisUpdate` et `nextUpdate` jour par mois (`time.rs:73-74`) et refuse la liste à l'entrée ; aucune autre date n'est lue par Tourmaline. | `dates_are_read_as_seconds_since_1970` (31/02, 30/02, 29/02/2025, 29/02/2100, 31/04, mois 13, heure 24 refusés ; 29/02/2024 et 29/02/2000 acceptés), `an_impossible_issue_date_is_refused_at_entry` |
| m2 — `thisUpdate` futur accepté | `rustls-webpki` lit puis jette `thisUpdate` (`crl/types.rs:379`). Tourmaline la lit à l'entrée et le vérificateur `verifier::RevocationVerifier` refuse, avant `WebPkiServerVerifier`, toute poignée de main dont un certificat présenté a pour émetteur celui d'une liste émise après l'heure de la poignée plus 600 s (`CRL_CLOCK_SKEW`). Jugé à la poignée et non à la configuration : l'heure peut être inconnue quand Silex fait la configuration. | `a_list_issued_in_the_future_is_refused` (600 s accepté, 601 s refusé, autre émetteur sans effet), `dates_are_read_as_seconds_since_1970` |
| m3 — mémoire sous-estimée (« environ le double ») | 0.9.0 : mesure par la mémoire résidente, `add` et configuration seulement (8,7 fois). **0.9.1**, après la mesure de l'assemblage (10,6 fois en pointe) : allocateur qui compte, construction entière ; gardé 4,3 à 5,1 fois, plus haut jusqu'à 11,7 fois (une liste aux entrées minimales). Le pic vient du `Vec` transitoire de `to_owned` de `rustls-webpki`, pas d'une copie de Tourmaline ; non réduit (voir limites). Session stricte : 21 Kio au plus haut, 7 Kio gardés. **0.9.2** : la règle devient des constantes (`revocation_heap_peak`), prouvées par un balayage mesuré ; la règle en prose de la 0.9.1 était fausse (voir limites). | `the_construction_is_measured_whole`, `a_strict_session_is_measured`, `the_heap_rule_holds_for_every_shape` |
| m4 — essais manquants | Ajoutés : extension critique inconnue, delta, IDP partitionné et indirect, entrée indirecte, motif inconnu, intermédiaire sans `cRLSign`, `thisUpdate` futur. Existants : liste périmée, mauvaise signature, mauvais émetteur, intermédiaire révoqué. | `an_issuer_without_the_crl_sign_right_is_refused` et les essais ci-dessus |

## Limites restantes

- **Racine émettrice et `cRLSign`** : `rustls-webpki` ne garde pas l'usage
  de clé d'une ancre (`TrustAnchor` n'a que nom, clé et contraintes) ; une
  liste signée par une racine dont le certificat n'a pas `cRLSign` est
  prise. Seul le détenteur de la clé de la racine peut la faire.
- **Doublon d'un nom codé autrement** : deux listes du même émetteur, l'une
  en PrintableString, l'autre en UTF8String, ne sont pas vues comme doublon
  (comparaison octet pour octet). Chacune ne s'applique qu'aux certificats
  au même codage ; sous `Strict`, un certificat qu'aucune ne couvre est
  refusé.
- **Listes découpées** (même émetteur, IDP différents) : si deux IDP
  partagent une adresse, ou pour un certificat sans point de distribution
  (que toute IDP couvre), `rustls-webpki` juge par la première trouvée
  (`crl/mod.rs:133-136`).
- **`thisUpdate` futur** : jugé pour les émetteurs des certificats que le
  serveur présente (feuille et intermédiaires), pas pour une liste d'un
  émetteur qu'aucun certificat présenté ne nomme (elle ne peut pas servir à
  cette poignée de main).
- **Encore jugé seulement à la poignée de main** : signature de la liste,
  `cRLSign` d'un intermédiaire, `nextUpdate` ; on ne sait pas avant quelle
  clé signe.
- **Pic de mémoire de la construction** (0.9.1) : jusqu'à 11,7 fois la
  taille d'une liste seule aux plus petites entrées ; l'objectif de 6 fois
  n'est pas atteint. Décomposition mesurée : DER tenu (1 fois) + arbre
  gardé (5 fois) + `Vec` transitoire de `BorrowedRevokedCert` que
  `to_owned` remplit en doublant (≈ 6 fois), dans `rustls-webpki`
  (`crl/types.rs:250-269`). L'analyse est bien faite deux fois (à l'entrée
  par Tourmaline pour la forme, puis par `rustls` dans `parse_crls`,
  `webpki/mod.rs:184-191`), mais l'une après l'autre : la première rend
  son tas avant la seconde, et la seconde fixe seule le pic (mesuré :
  10,7 fois pendant les `add`, 11,7 fois en tout). La lui épargner
  demanderait de donner à `rustls` des listes déjà analysées, ce que
  `WebPkiServerVerifier::new` ne permet pas (`pub(crate)`), donc
  d'écrire un vérificateur à la place du sien : ni simple ni sans risque,
  écarté. La règle écrite en 0.9.1 (« 6 fois le total plus 7 fois la plus
  grande liste ») ne tenait pas : mesurée sur 210 formes en
  0.9.2, elle est dépassée par une liste vide (7,7 Kio fixes), par une
  liste seule de 2^k + 1 entrées à numéro d'un octet (13,9 fois) et par 64
  petites listes (jusqu'à 8,1 fois gardées, l'arbre allouant par nœuds
  entiers). Règle en vigueur, en constantes publiques :
  `revocation_heap_peak(listes, total, plus_grande)` = 16 Kio + 2 Kio par
  liste + 7 fois le total + 9 fois la plus grande, listes refusées
  comprises ; au plus près la mesure en atteint 87 %. Elle compte les
  octets demandés à l'allocateur, pas sa fragmentation.
- **Politique intermédiaire** (stricte pour les émetteurs qui ont une liste
  sous la même racine) : évaluée, non faite. `rustls-webpki` ne rend pas le
  chemin retenu au vérificateur de `rustls`, ni le nom de l'ancre ; il
  faudrait refaire la construction du chemin (`EndEntityCert::verify_for_usage`
  et `VerifiedPath`) puis un second jugement, pour couvrir un cas que
  `Strict` couvre déjà quand la PKI est fermée. Pas simple, pas prouvable
  sans un second vérificateur : écarté.

## Aucune donnée applicative avant le verdict (rustls 0.23.49)

Lecture de `~/.cargo/registry/src/*/rustls-0.23.49/src`, version épinglée.

1. Le certificat est jugé dans l'état `ExpectCertificateVerify`
   (`client/tls13.rs:1242-1280`) : `verify_server_cert` est appelé avant la
   signature de la poignée de main ; une erreur envoie l'alerte
   (`send_cert_verify_error_alert`, `common_state.rs:638-646`) et sort.
2. Les états de la poignée de main n'acceptent que des messages de poignée
   de main : `require_handshake_msg!` (`check.rs:10-21`) rend
   `InappropriateMessage` pour tout autre type, dont `ApplicationData`
   (`client/tls13.rs:1250`, `:1434`).
3. Le droit de recevoir et d'envoyer des données n'est donné qu'après
   vérification du `Finished` du serveur (`client/tls13.rs:1437-1446`,
   comparaison en temps constant) : `start_traffic` (`client/tls13.rs:1545`)
   pose `may_receive_application_data` et `may_send_application_data`
   (`common_state.rs:487-503`) ; le texte écrit plus tôt n'est vidé que
   sous `may_send_application_data` (`common_state.rs:508`).
4. Seul `ExpectTraffic` remet des données reçues à l'application
   (`client/tls13.rs:1686-1689` → `take_received_plaintext`,
   `common_state.rs:570-574`).
5. Côté sans tampon : `WriteTraffic` n'est rendu que sous
   `may_send_application_data` (`conn/unbuffered.rs:157-166`,
   `may_encrypt_app_data` `:543-550`) ; `TlsSession` ne chiffre le texte
   écrit que dans `WriteTraffic` (`src/session.rs`). Après une erreur, l'état
   est gardé en erreur et chaque appel suivant la rend sans traiter
   d'octets (`conn/unbuffered.rs:105-128`).
6. Données précoces (0-RTT) : jamais demandées (`enable_early_data` faux par
   défaut, `client/builder.rs:181`, jamais posé par Tourmaline) ; sans `std`,
   la reprise est désactivée (`client/client_conn.rs:672-673`).

Essai : `no_application_data_crosses_before_the_verdict` — le serveur
écrit sa page avant d'avoir rien reçu (données à 0,5 aller-retour), le
client sa requête avant la fin de la poignée ; certificat révoqué : le
client ne reçoit aucun octet clair, le serveur non plus ; certificat
accepté (témoin) : les deux passent.
