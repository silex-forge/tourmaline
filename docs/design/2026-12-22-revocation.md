# Révocation des certificats TLS — note de conception (2026-12-22)

Version visée : Tourmaline 0.8.0. Client concerné : `tourmaline-tls`
(rustls 0.23.49, `rustls-webpki` 0.103.17, fournisseur `onyx-rustls`
d'Onyx).

## Menace

La clé privée d'un site est volée, ou un certificat est émis par erreur.
L'autorité le révoque, mais le certificat reste dans sa période de
validité (aujourd'hui jusqu'à 200 jours, 100 en 2027, 47 en 2029 selon le
calendrier du CA/B Forum). Un attaquant placé sur le chemin (point d'accès,
résolveur, routeur) présente ce certificat : la chaîne, le nom et les dates
sont justes, le client l'accepte. **C'est le cas de Tourmaline 0.7.0.**

## Ce que le client vérifie déjà

`rustls-webpki`, avec les signatures d'Onyx : chaîne jusqu'à une racine
donnée (budget de signatures borné), nom DNS ou adresse, dates à l'heure
de `SecondsClock` (heure inconnue : tout refusé), usage étendu
`serverAuth`, contraintes de base, extensions critiques inconnues
refusées. Rien sur la révocation. Le client envoie déjà `status_request`
(rustls le met toujours dans le ClientHello) ; une réponse OCSP agrafée
arrive donc parfois, et elle est ignorée.

## Variantes

| Variante | Protège | Coûte | Mode d'échec |
|---|---|---|---|
| **A. OCSP agrafé vérifié** (+ must-staple) | les sites dont l'autorité répond encore en OCSP et dont le serveur agrafe | analyseur ASN.1 d'OCSP, vérification du répondeur (délégué : `id-kp-OCSPSigning`, signé par l'émetteur), hachage du CertID ; aucun trafic de plus, aucune fuite | sans agrafe : accepter (sinon presque tout est refusé), sauf must-staple |
| **B. OCSP direct** | idem, sans le serveur | une requête par site **au répondeur, qui apprend le site visité**, en clair (HTTP) ; latence | répondeur muet : accepter, donc inutile contre un attaquant qui bloque la requête — **écartée** |
| **C. CRL vérifiées** | tout certificat d'un émetteur dont la liste est fournie, chaîne comprise | analyse et vérification déjà dans `rustls-webpki` (signature par Onyx) ; mémoire et transfert : de quelques Kio (autorité privée, liste découpée) à des Mio (grosses autorités) ; la liste apprend à son serveur l'émetteur seulement, pas le site | émetteur sans liste : politique ; liste périmée : refus |
| **D. Liste compacte embarquée** (type CRLite) | tous les certificats publics | un service qui la fabrique et la publie chaque jour, et des mises à jour de l'image : Silex n'en a pas | liste vieille : protection en retard |
| **E. Courte durée seulement** | rien de neuf : borne l'exposition à la durée du certificat | rien | — ; fenêtre de 6 à 47 jours selon l'émetteur |

**Le fait qui décide.** En 2026, OCSP disparaît du web public : le CA/B
Forum l'a rendu facultatif et les CRL obligatoires (bulletin SC-063, adopté en 2023, en vigueur en
2024) ; Let's Encrypt, premier émetteur, a cessé de délivrer des
certificats must-staple (début 2025), retiré l'URL OCSP de ses certificats
puis éteint ses répondeurs (2025). La variante A protégerait donc une part
décroissante du web, et pas du tout les certificats de Let's Encrypt. La
variante C est celle que les autorités doivent servir.

**Ce qu'Onyx permet aujourd'hui.** Onyx 0.17.0 n'a ni analyseur OCSP ni
lecture des extensions d'un certificat (must-staple, `1.3.6.1.5.5.7.1.24`).
La règle de Silex interdit de les écrire dans Tourmaline : la variante A
ne peut pas être faite dans cette version (demande écrite à Onyx). La
variante C, elle, n'ajoute aucun analyseur : `rustls-webpki`, déjà dans
l'arbre et déjà chargé de lire les certificats, lit les CRL et en vérifie
la signature avec les algorithmes du fournisseur d'Onyx.

## Recommandation : C, CRL fournies par l'appelant

- `tourmaline-tls` reçoit des CRL (DER) de l'appelant : `RevocationLists`
  les borne (1 Mio chacune, 64 au plus), les analyse une à une (une liste
  illisible est refusée seule, avec sa raison), refuse un doublon (même
  émetteur, même point de distribution) ; `client_config_with_revocation`
  les donne au vérificateur de rustls.
- Toute la chaîne est vérifiée (feuille et intermédiaires), à l'heure de
  `SecondsClock`. Certificat listé : refus, alerte `certificate_revoked`.
  Liste dont la signature n'est pas celle de l'émetteur : refus
  (`handshake_failure`). Liste périmée (`nextUpdate` passé) : refus
  (`unknown_ca`) — une liste donnée exprès qui a vieilli dit que la mise à
  jour a cassé ; le cacher donnerait une fausse assurance, et l'attaquant
  du réseau ne peut pas la faire vieillir.
- *(0.9.0 : `MissingStatus` est devenue `RevocationPolicy { Lenient, Strict }`,
  sans défaut ; une liste refusée fait échouer la configuration ; voir
  docs/audit/2026-12-23-revocation.md. Le texte qui suit est celui de la
  0.8.0.)*
- **Émetteur sans liste : politique `MissingStatus`, explicite.** Défaut :
  `Accept` (échec ouvert). Raison : Silex n'a pas encore de quoi tenir à
  jour les listes des autorités publiques ; avec `Refuse` par défaut, tout
  site public serait refusé, et l'utilisateur apprendrait à contourner.
  `Refuse` est pour une PKI fermée dont toutes les listes sont fournies
  (réseau d'entreprise, image d'essai). Le choix est écrit au manuel.
- Sans aucune liste, le comportement de la 0.7.0 est inchangé.

**Ce qui la rendrait fausse.** (1) Si personne ne fournit de listes
fraîches : la protection est nulle pour le web public, la note le dit.
(2) Si une liste d'un même émetteur était partielle sans point de
distribution : `rustls-webpki` la tient pour complète et accepterait un
certificat révoqué listé ailleurs (refus du doublon seulement si le point
est le même). (3) Si `rustls-webpki` se trompait dans l'analyse des CRL :
on hérite de sa relecture (celle d'Onyx et la nôtre de 0.6.0), et le fuzz
ci-dessous n'en couvre que l'absence de panique.

## Ce qui reste non couvert

- Aucune liste publique n'est encore téléchargée ni rafraîchie : c'est à
  l'assemblage (service `reseau`) ; tant qu'il ne le fait pas, Silex
  reste en échec ouvert pour le web public.
- OCSP agrafé et must-staple : ignorés, en attente d'Onyx. Un certificat
  must-staple sans agrafe est accepté.
- Listes indirectes et listes delta : non gérées par `rustls-webpki`
  (une liste indirecte n'est jamais tenue pour autoritaire : politique).
- Une racine révoquée : seule la liste des racines (mise à jour de
  `webpki-roots` dans l'image) la retire.
- La fenêtre entre la révocation et la liste suivante (jusqu'à 7 jours
  pour une autorité publique, `nextUpdate` dit jusqu'à quand) reste
  ouverte.
