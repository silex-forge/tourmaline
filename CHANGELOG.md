# Journal des versions de Tourmaline

## 0.14.0 — 2026-12-24 · « Le silence aux portes fermées »

Filtre de ce qui entre, **avant** `smoltcp`, dans `tourmaline-stack` :
jalon H3 de la conception du pare-feu (§ 2.7). **Sujet sensible** (ce que
la machine révèle à qui la sonde) : à relire. Changement de comportement
visible sur le fil : version mineure.

**Rien de cette version n'a tourné sous Silex**, ni sous QEMU ni sur
matériel : le filtre est essayé sur l'hôte, dans le réseau simulé.
`tourmaline-policy` et `tourmaline-sockets` ne sont encore branchées à
aucun service.

- **Constat vérifié par essai, rouge avant le filtre** : à un `SYN` vers
  une porte fermée, à un datagramme UDP sans destinataire, à un paquet
  d'un protocole inconnu, la pile réagissait (question ARP pour joindre
  l'expéditeur, puis `RST` ou ICMP « inatteignable ») : un balayage
  apprenait que la machine existe et ce qu'elle n'écoute pas.
- **Filtre** (`filter`, fonction pure de la trame et de ce que la pile a
  ouvert, jugée dans `IpLayer::deliver`, sans allocation tant que la
  trame n'est pas admise) — une trame n'est gardée que si elle nous est
  adressée (notre adresse matérielle ; la diffusion pour l'ARP et le DHCP
  seulement) et si elle est : un segment TCP d'une connexion connue
  (adresse et port du pair, port local, de la demande de connexion à la
  restitution de la place), vers notre adresse ; la réponse du DHCP (du
  port 67 vers le port 68) ; la réponse à une question DNS en cours (du
  port 53 d'un serveur du bail, vers le port de la question, à notre
  adresse) ; une question ARP sur notre adresse ; la réponse ARP,
  adressée à nous seuls, à une question que la pile a posée depuis trois
  secondes au plus (`ARP_ANSWER_MS`), une réponse par question. Tout le
  reste est jeté sans réponse : ICMP en entier, autres protocoles,
  fragments IPv4, IPv6, trames tronquées, d'une autre version ou pour un
  autre.
- **`Stack::refused_frames`** : ce que le filtre a jeté.
- **L'ordre tenu par les types** : la file de la pile ne contient que des
  `filter::Passed`, que seul le filtre construit ; `smoltcp` ne reçoit
  rien d'autre.
- **L'écho ICMP** restait déjà sans réponse (`smoltcp` est construit sans
  `auto-icmp-echo-reply`) : c'est figé par un essai, et le filtre le
  jette quoi qu'il arrive.
- **Essais** : neuf scénarios dans le réseau simulé — `SYN` de la
  passerelle et d'un inconnu, datagramme vers une porte fermée,
  datagramme vers le port 68, écho, protocole inconnu, balayage des 256
  protocoles et de 132 couples de ports en TCP et en UDP (le client
  n'émet **aucune** trame, pas même de l'ARP), réponse ARP jamais
  demandée (la passerelle ne bouge pas), ARP pour d'autres (jeté et
  compté), réponse DNS noyée par des inconnus (elle arrive) ; dix essais
  du filtre seul (destinataire, ARP, questions notées et bornées,
  triplet TCP, pair et ports UDP, DHCP avant le bail, fragments et
  paquets abîmés, ICMP) dont une propriété à graine fixe — 200 000 trames
  abîmées sans panique, rien ne passe qu'une question ARP sur notre
  adresse quand rien n'est ouvert, et ce qui passe nous est adressé. Les
  essais existants (DHCP, DNS, TCP dans les deux sens, refus d'une
  connexion par `RST` du pair) passent inchangés. Miri.
- Simulateur : `Lan::inject_ipv4` (un paquet IPv4 quelconque vers le
  client), `Lan::inject_arp` (une trame ARP forgée).
- **Suites de la relecture indépendante** (tout traité, dans cette
  version même ; chaque essai vu rouge avant son correctif) :
  - *F1* — **la promesse de la version était fausse sur un port** : un
    datagramme vers le port 68 venu d'un autre port que 67 passait le
    filtre et recevait un ICMP « port inatteignable ». Un seul paquet
    révélait la machine. Le port du pair est jugé ; essai du port 68
    depuis la passerelle et un inconnu, et balayage de tous les
    protocoles.
  - *F2* — les réponses DNS n'étaient pas filtrées par leur source : qui
    devinait le port d'une question remplissait sa prise (quatre
    datagrammes) et faisait perdre la vraie réponse. `Bound` porte le
    port local, le port du pair et les pairs admis.
  - *F3* — l'ARP passait sans tri : une réponse jamais demandée donnait à
    la passerelle l'adresse matérielle d'un menteur, et l'ARP destiné à
    d'autres remplissait la file. Tri par cible, réponses seulement aux
    questions posées (notées à l'émission, `Asked`).
  - *F4* — adresse matérielle et adresse IP de destination jugées.
  - *F5* — jugement à `deliver`, usage à `poll` : dit (seul un pair que
    nous avions joint peut voir un `RST`).
  - *F6* — `cited` n'exigeait pas notre adresse comme source citée ;
    `smoltcp` 0.14 ne fait rien des erreurs ICMP : elles sont toutes
    jetées, et le code qui les lisait est ôté.
  - *F7* — deux vecteurs alloués par trame : plus aucun.
  - *F8* — refus comptés.
  - Chaque règle du filtre et de son branchement a été ôtée ou faussée
    à la main : 33 mutations, toutes vues rouges ; une trente-quatrième
    a survécu (la table des questions ARP vidée à l'arrêt) et le code
    qu'elle visait, inutile, est ôté — une question vieille de trois
    secondes n'attend plus rien. La campagne `cargo mutants` d'avant la
    relecture (48 mutants) n'a pas été rejouée sur ce code.
  - *Seconde relecture* (tout traité ici) :
    - *N3* — pendant le bail, un ACK DHCP forgé changeait le serveur DNS
      et un NAK forgé retirait l'adresse (TCP coupé) : `smoltcp` ne
      compare pas le serveur d'un message reçu pendant le bail, et le
      filtre laissait entrer tout ce qui venait du port 67. **Fermé sans
      toucher à `smoltcp`** : le filtre note les messages DHCP que la
      pile émet (comme ses questions ARP) et n'admet une réponse que dix
      secondes après (`DHCP_ANSWER_MS`), de n'importe qui si la demande
      partait en diffusion, de son destinataire seul sinon. Essais : les
      deux attaques dans le réseau simulé (vues rouges : TCP coupé par
      le NAK), le renouvellement d'un bail de 20 s à travers le filtre,
      la règle au filtre. **L'option 54 n'est pas lue** : qui forge
      l'adresse du serveur écrit aussi son identifiant, et `smoltcp` ne
      s'en sert pas pendant le bail ; la lire n'ajoutait que des octets
      hostiles à analyser. **Ce qui reste** : un serveur menteur quand
      la pile demande en diffusion ; dix secondes après l'échange du
      début pour un voisin qui l'a vu ; 32 bits à deviner pendant un
      renouvellement.
    - *N11 (F8)* — `refused_frames` comptait aussi la diffusion des
      autres : `Stack::refused_frames_for_us` compte à part ce qui était
      envoyé à l'adresse matérielle de la carte.
    - *N12* — dit au README : pas de découverte du MTU de chemin (DF
      toujours posé, ICMP « trop grand » jamais lu), une connexion peut
      pendre sur un chemin à petit MTU ; le MSS n'est pas abaissé, et
      pourquoi.
    - Mutation survivante tuée : le filtre jugé à l'heure 0 (une réponse
      ARP admise sans limite de temps) —
      `an_arp_reply_that_comes_too_late_is_not_taken`, dans le réseau
      simulé, et les essais du DHCP. Douze mutations à la main sur ce
      tour.
- **Ce que cette version ne fait pas**, et que la conception demande pour
  la suite : l'écoute TCP (une écoute de profondeur *n* faite de *n*
  prises), donc l'entrée d'un `SYN` vers un port écouté selon la portée
  et le taux ; `MAX_TCP` réglable (il reste à 4) ; les prises UDP
  prêtées. Le filtre n'a aujourd'hui rien à laisser entrer qui n'ait été
  demandé : ces points viendront avec l'API d'écoute, et
  `tourmaline-policy` (`Engine::inbound`) y jugera portée et taux.
- **Limites dites** : la machine répond à l'ARP sur son adresse (un
  voisin du lien sait qu'elle existe) ; **une question ARP forgée
  empoisonne encore** le cache de voisins (`smoltcp` apprend l'adresse de
  qui l'interroge), et qui répond avant le vrai destinataire à une
  question en cours est cru — TLS et SSH sont la défense ; un serveur
  DHCP menteur du lien local est cru quand la pile demande en diffusion
  (voir N3) ; le filtre ne juge pas les sommes
  de contrôle (la pile le fait ensuite) ; une erreur ICMP n'abrège aucune
  attente (c'était déjà le cas) ; une connexion dont la place vient
  d'être rendue ne répond plus aux segments tardifs du pair (silence au
  lieu de `RST`) ; une question DNS en vol quand le bail change de
  serveurs perd sa réponse.

## 0.13.0 — 2026-12-24 · « Une trame, une écriture »

Nouvelle crate **`tourmaline-sockets`** : le protocole des prises réseau
par capacité, jalon H2 de la conception du pare-feu. `no_std` + `alloc`,
sans entrée-sortie ; dépend de `tourmaline-policy` (moteur, codes de
refus, protocole). **Sujet sensible** (données hostiles dans les deux
sens) : à relire.

**`tourmaline-sockets` et `tourmaline-policy` ne sont encore branchées à
aucun service.** Rien de cette version n'a tourné sous Silex, ni sous
QEMU ni sur matériel ; tout est essayé sur l'hôte.

- **Trames** (`wire`) de 256 octets au plus, à la manière de
  `gres_pty::wire` : en-tête de 8 octets (code, version 1, deux octets
  nuls, argument `u32`), puis le corps. Demandes : `Resolve`, `Open`,
  `Connect`, `Listen` (attente de 1 à 8), `Accept`, `SendTo` (1 472
  octets au plus, `DATAGRAM_MAX`), `Shutdown`, `Close`, `Info`, `Status`.
  Réponses : `Done`, `Resolved` (1 à 8 adresses, durée de vie), `Opened`,
  `Accepted`, `WouldBlock`, `Info`, `State(Status)`, `Refused(Code)`,
  `Failed(Failure)`. Étiquette du protocole : « NET1 ».
- **Lecture hostile dans les deux sens**, sans panique ni lecture hors de
  la trame : tout écart est une `WireError`. `encode` n'écrit rien que
  `decode` refuserait. Une trame acceptée se réécrit à l'identique.
- **`Client`** : une demande à la fois ; une réponse qui ne répond pas à
  la demande en cours est refusée (`Unrelated`), et l'échange est clos
  dans tous les cas.
- **`Table`** (côté service) : prises par propriétaire, protocole, état
  (`Fresh`, `Connecting`, `Connected`, `Listening`, `Failed(raison)`,
  `Closed`) ; numéros à génération (un numéro périmé ou d'un autre client
  ne désigne rien, même réponse `BadSocket`) ; `admit` juge l'état que
  suppose une demande ; `set` ne permet que les passages qui existent ;
  `accept` fait naître une prise connectée ; `status` rend l'état relu ;
  `close_all` rend les prises d'un client mort ou coupé.
- **L'état d'une connexion se relit** : `Status(prise)` rend
  `State { Connecting | Connected | Failed(raison) | Closed }`, raisons
  limitées à refusée, délai passé, injoignable. Le service n'envoie
  qu'une notification, « quelque chose a changé ».
- **L'ordre décodage → table → politique → pile, par les types** :
  `Table::admit` rend un `Admitted`, `Admitted::judge(&mut moteur, …)`
  appelle le geste du moteur qui correspond à la demande et rend un
  `Judged`. Aucun des deux ne se construit autrement.
- **`check_manifest`** refuse ce qu'un manifeste demande et que le fil ne
  sait pas faire : `listen udp`, un nom de plus de 248 octets.
- **Essais** : 16 — octets figés de chaque trame, refus par table (cadre,
  valeurs hors bornes), matrice complète réponse × demande, client, table
  (matrice état × demande, matrice des 64 passages), une demande menée du
  fil à la politique, manifeste ; propriétés à graine fixe : 100 000
  allers-retours, 300 000 trames abîmées ou aléatoires lues dans les deux
  sens sans panique et réécrites à l'identique quand elles sont
  acceptées. **Mutants** (campagne d'avant la relecture, non rejouée) :
  130, 15 non compilables, aucun survivant (deux équivalents ôtés). Miri.
- **Suites de la relecture indépendante** (tout traité, dans cette
  version même) :
  - *S1* — le client ne pouvait pas savoir si `Connect` avait réussi :
    `Status` / `State`, `SocketState::Failed` et `Closed`. La question
    ouverte de la conception (par quoi distinguer « prête » d'« échouée »)
    est tranchée ainsi : une notification, un état relu.
  - *S2* — `listen udp` accordé par la politique, impossible sur le fil :
    refusé à la lecture du manifeste par `check_manifest`. Le moteur de
    `tourmaline-policy` reste général (il sait juger un datagramme qui
    arrive) ; c'est ce protocole qui dit ce qu'il ne porte pas.
  - *S3* — l'ordre des étapes n'était qu'une note : jetons `Admitted` et
    `Judged`, essai qui mène des demandes du fil au moteur.
  - *S4* — ce qui reste au service (`Engine::open` avant `Table::accept`,
    `release` après une table pleine, `release` seulement si
    `Table::close` a rendu vrai) est écrit à `Admitted::judge` et au
    README.
  - *S5* — le propriétaire est l'étiquette de l'application : dit.
  - *S6* — `SendTo.length` jusqu'à 65 535 : `DATAGRAM_MAX`, refusé à la
    lecture comme à l'écriture.
  - *S7* — `Table::set` acceptait tout passage : sept passages, tous pour
    TCP ; il rend `Result`.
  - *S8* — une réponse tardive après `abandon` : `Client` suppose que le
    noyau lie réponse et demande ; écrit, **à confirmer** par
    l'assembleur (rien ici ne peut le prouver).
  - *S9* — un nom de 249 à 253 octets accepté au manifeste mais
    impossible à demander : `check_manifest`.
  - Chaque correctif a été ôté à la main pour voir un essai rougir (17
    mutations, toutes vues rouges) ; code et essais ont été écrits
    ensemble.
  - *Seconde relecture* (tout traité ici) :
    - *N4 (S4)* — rien ne disait qu'une prise à l'écoute se ferme par
      `Engine::unlisten` puis `Engine::release` : sans `unlisten`,
      `release` fait cesser l'écoute la plus récente (22 puis 80, fermer
      22 tuait 80). Écrit à `Admitted::judge` et au README, avec le cas
      de l'écoute accordée que la pile refuse ; essai qui tient l'ordre
      et montre le danger. **Le devoir reste au service** : ni le moteur
      ni la table ne lient une écoute à sa prise.
    - *N5* — `Judged` se prend par valeur (l'exemple montrait
      `&accordee`) ; « la pile n'accepte qu'un `Judged` » était faux : la
      pile ne connaît pas le jeton, c'est la discipline du service.
      `Admitted` et `Judged` sont `#[must_use]`.
    - *N6* — dit : un jeton gardé survit à une coupure ; il se consomme
      aussitôt.
    - Mutation survivante tuée : `judge` donnait l'heure 0 au moteur
      (noms sans fin, taux figés, journal daté de 0) sans qu'un essai
      rougisse. `the_policy_judges_at_the_instant_it_is_given` date
      chaque geste ; les cinq mutations (résoudre, ouvrir, connecter,
      écouter, envoyer) vues rouges.
- **Ruptures depuis la version relue** (jamais publiée) : `Table::admit`
  rend `Admitted` ; `Table::set` rend `Result<(), Failure>` ;
  `SocketState` a deux états de plus et n'est plus comparable à un
  tableau fixe de quatre ; codes `10` (`Status`) et `0x88` (`State`).
- **Écarts à la conception** (§ 2.5), à confirmer : une réponse
  `Failed(Failure)` s'ajoute à `Refused(code)` pour ce qui n'est pas la
  politique (prise inconnue, mauvais état, port pris, nom inexistant, pas
  de lien, demande illisible) ; un nom à résoudre fait 248 octets au plus
  (ce qui tient dans une trame), non 253 ; la notification n'est pas une
  trame et n'est pas ici ; pas de réception UDP ; le « serveur sans E/S »
  est la table des prises et ses jetons, pas un automate qui piloterait la
  pile ; la preuve par « fuzzing » est faite de propriétés à graine fixe,
  sans `cargo fuzz`.

## 0.12.0 — 2026-12-24 · « Rien d'accordé hors d'une entrée »

Nouvelle crate **`tourmaline-policy`** : le moteur de politique réseau par
application, jalon H1 de la conception du pare-feu et des prises par
capacité. Pur, `no_std` + `alloc`, sans entrée-sortie, sans horloge, sans
dépendance. **Sujet sensible** (c'est le pare-feu) : à relire.

**`tourmaline-policy` n'est encore branchée à aucun service** : aucun
geste d'aucune application n'est jugé par elle. Rien de cette version n'a
tourné sous Silex, ni sous QEMU ni sur matériel ; tout est essayé sur
l'hôte.

- **Entrées du manifeste** (`Entry::parse`, `parse_list`) :
  `connect|listen tcp|udp <ports> <portée>` — une à huit plages de ports
  séparées par des espaces, portée `loopback`, `local`, `internet`,
  `hosts(nom, …)` ou `ranges(a.b.c.d/n, …)` (huit noms ou blocs au plus).
  Lecture stricte : pas de port 0 ni de zéro de tête, bloc sans bits
  d'hôte, pas d'écoute par noms, aucune forme abrégée de « tous les
  ports », pour seuls blancs l'espace et la tabulation, seize entrées au
  plus (`TooManyEntries`, jugé à la lecture). `Display` écrit ce que
  `parse` relit à l'identique.
- **`is_wide(&entrées)`** dit si la liste, prise ensemble, donne tous les
  ports de tout l'internet ou plus : jugement exact, par tranches de
  ports et réunion des adresses. `Entry::is_wide` en est le cas d'une
  seule entrée.
- **Portées fixes et disjointes**, indépendantes du bail : `loopback`
  (`127/8`), `local` (`10/8`, `172.16/12`, `192.168/16`, `169.254/16`),
  `internet` (le reste, sauf `0/8`, `100.64/10`, les blocs réservés
  `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `198.18.0.0/15`,
  `198.51.100.0/24`, `203.0.113.0/24`, et tout à partir de `224.0.0.0`).
  `internet` ne donne pas le réseau local.
- **Inclusion exacte** (`Entry::includes`) : même sens, même protocole,
  ports et pairs de la demande tous couverts (plages et blocs réunis
  avant de juger) ; des noms ne sont inclus que dans des noms.
- **Moteur** (`Engine`) à refus par défaut : un geste n'est accordé que si
  une même entrée en couvre le sens, le protocole, le port et le pair.
  Jugés : `open` (protocole ; quota de prises, 2 par application par
  défaut, 4 en tout : les quatre places TCP de la pile) et `release`
  (quand la pile a rendu la place), `resolve` puis `resolved` ou
  `unresolved`, `connect` (10 nouvelles connexions par seconde),
  `send_to` (chaque datagramme), `listen` (une écoute tient une prise
  ouverte, un port n'a qu'une écoute par protocole dans la machine),
  `inbound` (port et portée du pair ; 3 arrivées par seconde et par pair,
  10 par écoute, 50 en tout), `bytes` (débit par seau à jetons, `Bucket`).
- **Noms** : un nom n'ouvre que les adresses qu'il a rendues, pour cette
  application, une minute au moins et une heure au plus (16 noms, 8
  adresses par nom) — et seulement celles de l'internet : jamais le
  réseau local, la boucle, la diffusion ni un bloc réservé, quoi que
  donnent les autres entrées. Les noms `….local` et `….home.arpa` partent
  au serveur DNS du bail comme les autres (pas de mDNS). Une résolution n'est
  permise que pour un nom nommé, pour tout nom à qui a tout l'internet,
  pour les seuls `….local` et `….home.arpa` à qui n'a que `local` ; huit
  d'affilée puis deux par seconde, deux en cours ; comptées
  (`Engine::resolutions`). Une réponse n'est retenue que pour une
  question en cours.
- **L'utilisateur ne peut que restreindre** (`Restriction`) : entrées
  retirées (désignées par elles-mêmes, non par leur rang), débit baissé
  (le plus bas vaut), application coupée — tout rend alors `Revoked`, ses
  écoutes, ses noms et ses questions sont oubliés.
- **Codes stables** (`Code`, nom et numéro) : `net.refused.port` (1),
  `.scope` (2), `.direction` (3), `.protocol` (4), `.quota` (5), `.rate`
  (6), `.name` (7), `.revoked` (8), `.in_use` (9).
- **Journal** borné (256 entrées, 32 par application), sans contenu ; les
  refus pareils d'une même minute font une ligne et un compte, sortants
  comme entrants ; une application qui remplit sa part en moins d'une
  minute perd ses refus suivants, comptés (`Engine::journal_lost`), pas
  les premiers ni ceux des autres ; l'anneau plein, c'est qui tient le
  plus de lignes qui cède sa plus ancienne.
- **Essais** : 43, dont quatre propriétés à graine fixe — rien n'est
  accordé hors d'une entrée (120 000 gestes, le moteur comparé à la
  définition écrite à part), inclusion exacte (40 000 paires, jugées aux
  bords des plages et des blocs), un réglage n'accorde jamais plus
  (90 000 gestes sur deux moteurs), une entrée large le reste dans toute
  liste ; les trois portées comparées à leur définition sur 200 000
  adresses et à chaque bord de bloc.
- **Mutants** (`cargo mutants -p tourmaline-policy`, hors de la porte),
  campagne d'avant la relecture : 257 mutants, 37 non compilables, aucun
  survivant. Dix avaient d'abord survécu, sans qu'aucun ne cache une
  faute du code : sept équivalents, ôtés en simplifiant (bornes jugées
  deux fois, aiguillage du journal, comparaison de rangs) ; trois lacunes
  des essais, fermées (`22-+23` et `/008` refusés, deux écoutes du même
  port en TCP et en UDP tenues à part). Au passage, un préfixe à zéro de
  tête (`/08`), jusque-là lu, est refusé comme un port l'est. Cette
  campagne n'a pas été rejouée sur le code corrigé : les correctifs de la
  relecture ont été jugés par 32 mutations à la main, toutes vues
  rouges sauf une, équivalente (chercher la fin d'un mot par tout blanc
  Unicode plutôt que par l'espace et la tabulation : le mot suivant
  commence alors par ce blanc et l'entrée est refusée de même). Deux
  avaient d'abord survécu : l'une était du code sans effet, ôté (juger
  aussi le premier port de chaque plage), l'autre un essai trop faible
  (borne de la table des pairs), refait.
- **Honnêteté sur la méthode** : essais et code ont été écrits ensemble ;
  les propriétés ont été vertes dès la première exécution. Ce sont les
  mutants qui jugent ici la valeur des essais, pas un rouge initial. Il
  en va de même des suites de la relecture : chaque correctif a été ôté
  à la main pour voir un essai rougir.
- **Suites de la relecture indépendante** (tout traité, dans cette
  version même) :
  - *P1* — `hosts(…)` ouvrait la box, la boucle et la diffusion si le DNS
    le disait : voir « Noms ». Essai : les six adresses de la relecture,
    six autres, seules et mêlées à une adresse publique.
  - *P2* — la résolution, canal de fuite sans borne ni trace (1 000 noms
    publics résolus par une application qui n'avait que `local`) : noms
    locaux seulement pour `local`, taux, borne des questions en cours,
    compte. Pour `internet` le canal demeure, borné et dit. La
    conception (tableau 2.5) est corrigée aussi.
  - *P3* — une application effaçait ses traces, et celles des autres,
    par 256 refus : voir « Journal ».
  - *P4* — `is_wide` ne voyait ni `ranges(0.0.0.0/0)` ni deux entrées
    qui se partagent les ports : c'est la liste qui est jugée.
  - *P5* — six blocs réservés ôtés d'`internet`.
  - *P6, P7, P13* — ce que le moteur ne sait pas (diffusion du
    sous-réseau, boucle sans interface, durée de vie d'un nom que la pile
    ne donne pas) est écrit au README, pour `reseau` ; `resolved` prend
    `Option<u64>`.
  - *P8* — `Restriction::removed` par rang : par entrée.
  - *P9* — quotas alignés sur les quatre places TCP ; `close` devient
    `release`, à appeler quand la pile a rendu la place.
  - *P10* — `listen` : un port, une écoute (`InUse`) ; une écoute, une
    prise (`Quota`) ; une prise rendue sans `unlisten` fait cesser
    l'écoute la plus récente.
  - *P11* — part par pair du taux des arrivées (`Limits::inbound_per_peer`,
    16 pairs suivis). Des sources forgées la tournent : dit.
  - *P12* — tout blanc Unicode séparait les mots ; `parse_list` ne
    bornait pas le nombre d'entrées.
  - *Seconde relecture* (tout traité ici) :
    - *N1 (P1)* — avec `connect tcp 22 local` et
      `connect tcp 443 hosts(x)`, un DNS menteur ouvrait
      `192.168.1.1:443` : une adresse locale rendue pour un nom passait
      dès qu'une **autre** entrée donnait cette adresse, à un autre port.
      Un nom n'ouvre plus que l'internet ; la portée d'une entrée par nom
      ne s'unit à aucune autre. Essai du cas, vu rouge.
    - *N2 (P3)* — une application effaçait encore sa trace en une minute,
      `journal_lost` à 0 : une ligne qui cède sa place (part pleine après
      une minute, anneau plein) est comptée perdue avec son compte. Les
      comptes du journal et `journal_lost` font toujours le total des
      refus. **Limite dite** : elle peut toujours effacer ses lignes ; le
      compte est commun à toutes les applications.
    - *N7 (P8)* — le réglage comparait l'écriture : `443 80` ne retirait
      pas `80 443`. Comparaison de sens (`Entry::same_as`, inclusion dans
      les deux sens) ; `Engine::unmatched` rend les réglages devenus sans
      effet.
    - *N8* — dit : `….local` et `….home.arpa` vont au serveur DNS du
      bail.
    - *N9* — `is_wide` ne dit que le cas extrême (`1-65534 internet` n'en
      est pas) : `internet_ports` compte les ports ouverts vers tout
      l'internet, `WIDE_PORTS` (1 024) est le seuil proposé. `is_wide`
      garde son sens exact et se calcule par lui.
    - *N10* — dit : avec quatre places, deux applications au quota par
      défaut les prennent toutes ; la ligne `sockets` n'a pas de plafond
      propre.
    - Deux mutations survivantes tuées par des essais : `restrict` qui ne
      vide plus les questions en attente (une réponse tardive était
      retenue après rétablissement), `peer_arrives` qui ne rafraîchit
      plus l'instant où un pair est vu. Dix-huit mutations à la main
      sur ce tour, toutes vues rouges.
- **Ruptures depuis la version relue** (jamais publiée) : `Restriction`
  n'est plus `Copy` et `removed` est un `Vec<Entry>` ; `Engine::close`
  devient `release` ; `resolved` prend `Option<u64>` et rend `bool` ;
  `Limits` gagne `inbound_per_peer` ; `Code::ALL` a neuf codes ;
  `EntryError::TooManyEntries` ; valeurs par défaut des quotas.
- **Choix à confirmer** (la conception ne les fixe pas) : la définition
  exacte de `local` et d'`internet` ci-dessus (portées fixes plutôt que le
  sous-réseau du bail ; `100.64.0.0/10` dans aucune des deux) ; les ports
  séparés par des espaces et non des virgules (la virgule sépare les
  entrées) ; les bornes de vie d'un nom ; une application inconnue reçoit
  `net.refused.direction` ; `icmp` et le sens `both` de l'étape 3 ne sont
  pas repris (la conception du pare-feu ne les a plus) ; le suffixe du
  bail n'est pas un nom local ; la part par pair (3 par seconde) ; le
  taux des résolutions (8 puis 2 par seconde, 2 en cours).

## 0.11.0 — 2026-12-24 · « HTTP, par morceaux et sans confiance »

Nouvelle crate **`tourmaline-http`** : le client HTTP/1.1 que demandent le
client natif de l'assistant (jalon J1 de sa conception) et Géode. `no_std` +
`alloc`, sans entrée-sortie, une seule dépendance (`zeroize`, déjà dans
l'espace de travail, pour effacer l'en-tête écrit). **Sujet sensible** (données
hostiles) : à relire.

- **Demande** : `Origin::https(hôte, port)` puis
  `Request { method, target, origin, headers, body }` et `encode_head` —
  ligne de demande, `Host`, en-têtes, `Content-Length` si un corps suit
  (`Content-Length: 0` pour `POST`, `PUT` et `PATCH` sans corps). Le corps
  est envoyé par l'appelant, à son rythme et sans copie. Tout ce qui
  changerait le sens de la demande est refusé (`RequestError`) : fin de
  ligne ou caractère de contrôle dans une valeur, nom qui n'est pas un
  jeton, cible mal formée ou à fragment, `*` hors `OPTIONS`, `CONNECT`,
  hôte qui n'est ni un nom DNS ni une adresse IPv4, port nul, en-têtes
  réservés. L'`Origin` porte le nom que TLS vérifie **et** celui de
  `Host` : `TlsStream::https(pile, adresse, origine, config)` ouvre la
  session, `TlsStream::send_head(&demande)` écrit l'en-tête et refuse
  (`RequestError::OtherOrigin`) une demande d'une autre origine.
  `tourmaline-tls` dépend donc de `tourmaline-http`.
- **Rien de secret dans `Debug`** (`Request`, `Origin`, `EncodedHead`,
  `Header`, `Event`, `Response`) : noms d'en-têtes et longueurs seulement.
  `encode_head` rend un `EncodedHead` : un seul bloc de la taille exacte,
  comptée avant d'écrire, effacé quand il est lâché.
- **Réponse** : `Response::feed` lit par morceaux de taille quelconque et
  rend au plus un `Event` par appel — `Head` (code, en-têtes, forme du
  corps), `Data` (une tranche de l'entrée, sans copie), `End`. Corps par
  `Content-Length`, par morceaux (`chunked`, extensions et en-têtes de fin
  lus et jetés) ou jusqu'à la fermeture ; `HEAD`, `204`, `205`, `304` sans
  corps (`Response::answering` lit la méthode dans la demande) ; réponses
  provisoires `1xx` sautées, `101` refusé.
- **Un corps sans cadrage n'est entier qu'après une fermeture propre** :
  `end_of_stream(clean)` rend `Truncated` si la connexion finit sans le
  `close_notify` du serveur. `tourmaline-tls` le dit par
  `TlsStream::peer_closed()` et `TlsSession::peer_closed()`, vrais
  seulement si ce `close_notify` a été reçu (`TlsState::Closed` vaut
  aussi pour notre propre fermeture). À appeler une fois la session
  vidée.
- **Bornes** (`Limits`) : en-tête (16 Kio, 64 champs), ligne de morceau
  (256 octets), morceau (16 Mio), remplissage des lignes de morceau sur
  toute la réponse (zéros de tête et extensions au-delà de quinze octets
  par ligne, 1 Kio, `ChunkPadding`), taille de morceau de seize chiffres
  au plus,
  en-têtes de fin (4 Kio), réponses provisoires (4), corps entier (sans
  plafond par défaut). Le corps n'est jamais accumulé : un flux SSE de
  longue durée passe à mémoire constante. Au-delà de la borne du corps,
  ce qui est rendu avant `BodyTooLarge` ne dépend pas de la découpe.
- **Lecture stricte**, erreur définitive (`HttpError`) : `CR LF` seulement
  (un `LF` nu est refusé dès qu'il est lu, dans l'en-tête comme dans une
  ligne de morceau ou de fin), aucun caractère de contrôle, ni ligne repliée ni espace avant les
  deux-points, `Content-Length` en chiffres, sans valeurs contradictoires
  et jamais avec `Transfer-Encoding`, lequel ne peut être que `chunked`
  (et jamais en HTTP/1.0).
- **Essais** : 56 formes refusées, chacune en un bloc et octet par octet ;
  réponse coupée court à chaque position (`Truncated`) ; propriétés à
  graine fixe — 2 000 réponses valables lues de même quelle que soit la
  découpe, 60 000 réponses abîmées et 40 000 suites aléatoires sans
  panique, sans boucle, sans mémoire au-delà de la borne et au même verdict
  en un bloc ou coupées ; 64 Mio de flux à mémoire constante ; de bout en
  bout dans le réseau simulé (`tourmaline-tls`,
  `a_megabyte_is_posted_and_read_back_in_chunks_over_tls`, et les mêmes à
  corps vide et petit) : un corps de 1 Mo posté par TLS et rendu par
  morceaux.
- **Mutants** (`cargo mutants -p tourmaline-http`, hors de la porte) :
  188 mutants, 27 non compilables, aucun survivant — 5 d'abord manqués
  (borne des réponses provisoires, refus immédiat d'une ligne pleine,
  mesure `held`), tués par deux essais ajoutés et un essai étendu. Ce
  compte est celui d'avant la relecture ; les ajouts de la relecture ont
  été jugés par mutations à la main (voir plus bas).
- **Trouvé par la propriété des découpes** avant toute publication : la
  borne des en-têtes de fin comptait deux fois la ligne en cours quand
  l'entrée arrivait coupée, d'où un verdict différent selon la découpe
  (`TrailersTooLarge` au lieu de `BadHeader`). Seules les lignes finies
  sont maintenant comptées.
- **Écarts à la conception du client** (`conception.md`, jalon J1, § 3.3 et
  5.2) : pas de `gres-secu` (Tourmaline ne dépend pas de Grès ; la crate
  n'a que `zeroize`) ; `httparse` n'est pas pris, même comme référence
  d'essais (liste fermée de crates : la référence est la grammaire des RFC
  9110 et 9112, écrite en cas d'essai) ; l'essai de bout en bout vit dans
  les essais de `tourmaline-tls`, qui ont déjà le serveur HTTPS simulé, et
  non dans `tourmaline-sim` ; le décodeur SSE n'est pas ici (la conception
  le met dans `agate-proto`).

- **Suites de la relecture indépendante** (tout traité, dans cette
  version même) :
  - *M1* — un corps sans cadrage coupé en route était rendu comme entier
    (`End`) : `end_of_stream` prend maintenant la fermeture propre, et
    `tourmaline-tls` la donne (`peer_closed`). Essais : l'analyseur seul,
    et de bout en bout — un serveur qui finit TCP sans `close_notify`
    donne `Truncated`, le même avec `close_notify` donne `End`, et une
    session que nous fermons ne dit pas que le serveur a fermé.
  - *M2* — `Debug` de `Request` montrait les valeurs d'en-têtes (la clé
    d'API) : `Debug` masqué partout ; `encode_head` écrivait dans un
    tampon qui grandissait, laissant des copies partielles dans le tas :
    un seul bloc de taille exacte, effacé. Essai à graine fixe : 2 000
    demandes écrites de même par une écriture indépendante.
  - *m1* — `0\r\nX\n` passait pour la ligne vide de fin (deux octets) :
    la ligne vide est `CR LF`, rien d'autre ; quatre formes à `LF` nu
    ajoutées aux formes refusées.
  - *m2* — 259 000 octets reçus pour 1 000 octets de corps : borne
    `Limits::chunk_padding`. Ce qui reste : cinq octets par morceau.
  - *m3* — octets rendus avant `BodyTooLarge` dépendant de la découpe :
    corrigé, essai à chaque position de coupe.
  - *m4, m5* — `Host` et nom vérifié par TLS en deux paramètres, hôte à
    peine jugé (`]:[::` passait) : `Origin`.
  - *m6* — `#` dans la cible, `*` pour toute méthode, `CONNECT` : refusés.
  - *m7* — `Response::answering(&demande, …)` au lieu d'un booléen.
  - *m8* — `Content-Length: 0`.
  - *m9* — un `LF` nu dans l'en-tête attendait 16 Kio ou la fermeture :
    refusé à l'octet lu ; l'obligation d'une échéance est écrite.
  - *m10* — texte de cette entrée.
  - Chaque garde ajoutée a été ôtée à la main pour voir un essai rougir
    (22 mutations, toutes vues rouges). Pour la demande, le code corrigé
    a été écrit avec ses essais : le rouge vient de ces mutations, non
    d'un essai écrit avant.
  - *Seconde relecture* (N5 à N8, tout traité ici) :
    - *N5* — la borne de 1 Kio de remplissage, sur toute la réponse,
      coupait un flux légitime : un serveur qui écrit ses tailles sur huit
      chiffres était refusé au 171e morceau. Les quinze premiers octets
      de remplissage de chaque ligne ne comptent plus
      (`CHUNK_FREE_PADDING`), et une taille de plus de seize chiffres
      n'en est plus une (`BadChunk`). Un serveur hostile fait lire vingt
      et un octets par octet de corps au plus (six avec la borne
      d'avant, 259 sans borne). Essai : 5 000 morceaux à tailles de huit et de seize
      chiffres, borne exacte au-delà.
    - *N6 (m4)* — `Host` et le nom vérifié par TLS n'étaient liés que
      par convention (`TlsStream::connect` prenait une chaîne) :
      `TlsStream::https` prend l'`Origin`, la session garde son nom et
      son port, `TlsStream::send_head` refuse une demande d'une autre
      origine. **Limite** : `TlsStream::write` reste un flux d'octets ;
      qui y écrit lui-même `encode_head()` n'est pas contrôlé.
    - *N7 (m5)* — `1.2.3.999`, `999`, `0x7f.1` passaient pour des noms :
      ce qui finit par un nombre (décimal ou `0x…`) doit être une adresse
      IPv4 entière et valable.
    - *N8* — une réponse `205` sans cadrage attendait la fermeture : sans
      corps, comme `204` et `304`.
- **Ruptures depuis la version relue** (jamais publiée) : `Request.host`
  devient `Request.origin` ; `encode_head` rend `EncodedHead` (se lit
  comme `&[u8]`) ; `end_of_stream` prend `clean` ; `Limits` gagne
  `chunk_padding` ; `HttpError::ChunkPadding` ;
  `RequestError::OtherOrigin`.

## 0.10.0 — 2026-12-24 · « Rien ne tient sans fin, rien ne se devine »

Suites de l'audit indépendant de la 0.9.1 : ses sept constats (T1 à T7),
chacun vérifié dans le code, vu rouge par un essai, puis corrigé. Aucun
n'était faux. Détail et limites dans
`docs/audit/2026-12-24-audit-independant.md`. **Sujet sensible : à relire.**
**Ruptures d'API** (d'où 0.10.0), listées en fin d'entrée.

- **T1 — une connexion refusée rend sa place.** Quatre connexions TLS
  refusées suffisaient à rendre tout TCP `Busy` pour toujours : `TlsStream`
  gardait ses octets non envoyés et ne fermait jamais. La pile rend
  d'elle-même la place d'une connexion finie sans rien à lire ; `TlsStream`
  lâche ce qui ne partira plus.
- **T2 — des délais partout, et l'abandon.** `TCP_TIMEOUT_MS` (30 s sans
  un paquet du pair : connexion perdue), `TCP_KEEP_ALIVE_MS` (sondes toutes
  les 10 s), `TCP_CLOSE_GRACE_MS` (5 s pour finir une fermeture, puis RST),
  `Stack::tcp_abort`, `Stack::tcp_in_use`, `Stack::now` ;
  `HANDSHAKE_TIMEOUT_MS` (30 s de `connect` à la session ouverte, sinon
  `TlsError::TimedOut`), `TlsStream::abort`, `TlsStream::is_released`. Un
  SYN sans réponse, un serveur muet, un FIN jamais rendu ne tiennent plus
  rien.
- **T3 — un refus non authentifié n'efface plus la phrase Wi-Fi.** Quatre
  messages 1 EAPOL sans MIC, qu'un jumeau du point d'accès peut émettre,
  faisaient effacer la phrase enregistrée. Elle est désormais redemandée,
  jamais détruite : remplacée seulement par une phrase qui authentifie, ou
  oubliée par `Manager::forget`.
- **T4 — plus rien ne sort du générateur de `smoltcp`** (une congruence
  linéaire, retrouvable depuis deux numéros de séquence), sauf les
  identifiants DHCP. Trait `Entropy` donné à `Stack::new` : identifiant et
  port source des questions DNS, port local et numéro de séquence initial
  des connexions TCP en sortent. **Résolveur DNS propre**
  (`tourmaline-stack/src/dns.rs`, celui de `smoltcp` n'est plus compilé) :
  une réponse n'est lue que d'un serveur du bail par le port 53 (le port
  source 5353 ne contourne plus rien), et prise seulement si elle porte
  l'identifiant et la question — code « ce nom n'existe pas » compris.
  Lecture bornée (noms, renvois de compression vers l'arrière, nombre
  d'enregistrements, d'alias, d'adresses), prouvée par 300 000 réponses
  abîmées ou aléatoires à graine fixe : aucune panique, aucune boucle.
  `DNS_WAITS_MS` : trois envois par serveur (1 s, 2 s, 4 s), puis le
  suivant.
- **T5 — message 4 perdu, la connexion tient.** Les trames EAPOL sont
  remises au supplicant aussi une fois l'authentification quittée : un
  message 3 répété reçoit son message 4 (sans repose des clés).
- **T6 — élément RSN de la balise.** `Bss::rsne` : s'il est rapporté par
  le pilote, celui du message 3 doit lui être identique octet pour octet.
- **T7 — jamais de clé nulle.** `Pmk::from_passphrase` rend
  `Result<Pmk, PmkError>`.
- **Rien d'identifiant au journal** (constat du matériel réel, le 24 : le
  journal du système portait `Ssid("…")`, l'adresse de la borne en entier
  et `PassphraseRequired(PassphraseRequest { ssid: Ssid("…"), … })`).
  `Debug` de `Ssid` ne dit plus que sa longueur (`Ssid(<6 octets>)`), celui
  de `MacAddress` que la moitié « fabricant » (`02:aa:10:**:**:**`), celui
  de `SecretId` que sa longueur (son nom porte le SSID en hexadécimal) ;
  tout ce qui les contient (`Bss`, `Event`, `PassphraseRequest`, `Status`,
  `Profile`, magasin) suit. `Display` reste entier, pour l'interface.
  Essais `debug_output_shows_neither_a_network_name_nor_a_whole_address`
  et `nothing_sent_to_a_log_shows_a_network_name_or_its_secret`, vus
  rouges.
- **Message 3 reçu trois fois** (vu sur le matériel réel) : vérifié, sans
  correction à faire — essai
  `three_message_3_in_a_row_install_the_keys_once_and_rewind_nothing` vert
  d'emblée : un message 4 par message 3, clés posées une seule fois, le
  compteur de rejeu ne recule pas, les anciens messages 3 rejoués ne
  reçoivent rien.
- **Fuite corrigée** (trouvée par Miri sur la 0.9.2) : chaque configuration
  TLS bâtie perdait 32 octets pour toujours (fournisseur d'Onyx refait à
  chaque appel, depuis la 0.7.0). Nouveau type `Crypto`, fait une fois.
- **Onyx 0.18.0** (étiquette `v0.18.0`, `d86354a`) au lieu de la 0.16.1
  (`d9b3149`) : l'épingle n'avait pas été avancée ; elle se fait
  désormais par étiquette. La 0.17.0 n'ajoutait que des formes détachées
  de l'AEAD ; la 0.18.0 rompt l'interface de sa famille `tls`
  (`HmacKey::sign` et `Prk::hmac` rendent un `MacTag`, une clé ECDSA
  compressée donne `InvalidKey`) : Tourmaline n'appelle ni l'une ni
  l'autre (seulement `legacy`, `SecretBytes` et `onyx_rustls::provider`),
  aucun code n'a changé pour elle. `Crypto::new` renvoie désormais au
  contrat de `SharedEntropy` d'`onyx-rustls` (ce qui est conforme, ce qui
  n'est que toléré), et `provider()` reste appelé une fois par processus.
- **Suites de la relecture indépendante de cette version** (le commit relu
  était `1bcb386`), chaque essai vu rouge avant son correctif :
  - *L'essai de T4 ne gardait rien* : il rejouait le générateur de
    `smoltcp` depuis `0x5eed`, alors que la pile sème son interface des
    huit premiers octets de son entropie ; le numéro de séquence remis sur
    le générateur de l'interface laissait tout vert. Refait : la graine
    est celle de l'interface, un témoin l'atteste (l'identifiant DHCP du
    client sort de la suite rejouée), et l'essai rougit pour chacune des
    trois mutations (numéro de séquence, identifiant DNS, port DNS).
  - *Une question DNS que personne ne relit tenait sa place sans fin*
    (huit suffisaient à fermer le résolveur) : `Stack::forget_query`
    l'annule, et une issue non lue est oubliée après `DNS_UNREAD_MS`
    (30 s).
  - *`connect` remplaçait un profil WPA2 par un profil ouvert* quand un
    jumeau ouvert était le plus fort de ce nom : trafic en clair et
    connexion automatique à tout réseau ouvert homonyme, sans un mot. Un
    réseau connu ne se rejoint plus qu'avec la sécurité enregistrée (de
    préférence) ou une plus forte ; sinon `ConnectError::Downgrade`, rien
    n'est changé. Pour accepter moins sûr : `Manager::forget` d'abord.
    Rejoint par une sécurité plus forte, le profil ne monte qu'une fois
    la phrase prouvée : un jumeau mieux protégé, seul en vue, faisait
    monter le profil d'un réseau ouvert avant toute authentification, et
    le vrai réseau répondait ensuite `Downgrade` (seconde relecture, N2).
  - *Le compteur de réception de la clé de groupe était ignoré* : le RSC
    du message 3 (authentifié par le MIC) est lu (`KeyFrame::rsc`) et
    remis au pilote par `Wifi::install_keys(…, group_rsc)`, qui doit en
    faire le point de départ de son contrôle de rejeu. Seuls les six
    octets que CCMP définit sont lus : des octets hauts non nuls auraient
    donné un compteur au-delà de 2^48, et un pilote conforme aurait jeté
    toute trame de diffusion (seconde relecture, N1). Tourmaline ne
    déchiffre pas les trames : **la protection n'existe que si le pilote
    s'en sert, et aucun ne le fait encore** (demande écrite à Quartz).
  - *T6, décision* : sans élément RSN de la balise, l'association n'est
    pas refusée (cela couperait le seul Wi-Fi qui marche, sans gain : une
    seule suite est offerte), mais elle est **dite** :
    `Status::announcement` vaut `Unverifiable` (« sécurité annoncée non
    vérifiable »), `Verified` sinon. L'élément devient obligatoire dès
    qu'une suite se négocie : `Security::requires_rsne` (WPA3-Personnel,
    802.1X) et `Bss::is_joinable`, par où passent `connect` et le choix
    automatique. Aucune de ces sécurités n'est encore prise en charge : la
    règle est écrite et essayée, pas exercée de bout en bout.
  - *`Debug`* : `KeyData` montrait la clé de groupe, `KeyFrame` les nonces
    et le MIC (de quoi chercher la phrase hors ligne depuis un journal),
    `Resolution::Found` les adresses ; le simulateur, la phrase et les
    clés de ses points d'accès ; `Lan`, les trames du client ;
    `TlsStream`, les octets en attente d'envoi (le premier message porte
    le nom du serveur). Tous masqués (longueurs, nombres). L'essai
    `no_debug_output_shows_a_name_an_address_a_secret_or_a_key` passe en
    revue 25 types sous `{:?}` et `{:#?}`, dont un événement de chaque
    sorte (un `match` sans joker oblige à suivre `Event`) ;
    `every_type_with_a_debug_output_is_tried_or_excused` lit les sources
    des six crates et rougit si un type public à `Debug` n'est ni essayé
    ni excusé, raison à l'appui ; `TlsStream` est essayé dans
    `tourmaline-tls`. **Les adresses IPv4 du bail restent lisibles**
    (`Ipv4Config`) : c'est un choix, elles ne disent ni qui est la
    machine ni où elle va (seconde relecture, N4).
  - Une pose de clés refusée par la carte finit la poignée de main (un
    second message 3 ne tente plus une seconde pose) ; `Ptk` garde ses
    trois clés dans trois tableaux (plus de clé nulle de repli, même
    inatteignable) ; une connexion TCP fermée par le pair et lue jusqu'au
    bout rend sa place sans attendre `tcp_close` (elle la tenait tant que
    le pair répondait aux sondes) ; le texte clair en attente d'une
    session TLS (écrit pas encore chiffré, déchiffré pas encore lu) est
    effacé dès qu'il a servi et à la libération (`Vec::drain` en laissait
    une copie au-delà de la longueur) — vérifié sur le tampon vivant,
    pas sur les blocs déjà rendus au tas ni dans `rustls`.
  - Documentation : une réponse DNS est prise de **tout** serveur du bail,
    pas seulement du dernier interrogé (écrit tel quel) ; au-delà
    d'`INCOMING_LIMIT` la session échoue **sans alerte TLS** ; le pic
    garanti pour une liste de 128 Kio est 2 115 584 octets, soit
    2,02 Mio (l'entrée 0.9.2 et le README disaient « 2,1 Mio » : c'était
    2,1 Mo).
- Simulateur : services TCP `Mute` et `Lingering`, `Lan::set_dns`,
  `Lan::captured`, `Lan::inject_udp`, `SeededEntropy`,
  `ApOptions::lose_msg4`, `ApHandshake::resend`, `WifiHandle::installs`.
- `docs/dependances.md` disait le générateur de `smoltcp` « PCG32 » : c'est
  une congruence linéaire. Corrigé, avec les limites à jour.

Ruptures : **la demi-fermeture TCP n'existe plus** — quand le pair a fermé
son sens et que tout est lu, la pile ferme le nôtre : `tcp_send`, qui
marchait encore dans cet état, rend `Closed`, et ce qui attendait de
partir a `TCP_CLOSE_GRACE_MS` (5 s) avant le RST. Qui doit encore écrire
après la fin du pair écrit avant de lire jusqu'au bout. Sans effet pour
TLS ; c'est le prix de la place rendue sans `tcp_close` ;
`Stack::new(mac, Box<dyn Entropy>)` (plus de graine `u64`) ;
`client_config(&Crypto, …)` et `client_config_with_revocation(&Crypto, …)`
(plus d'entropie directe) ; `Bss` gagne le champ `rsne` ;
`Pmk::from_passphrase` rend un `Result` ; `TlsError` gagne `TimedOut` ;
`ApOptions` gagne `lose_msg4` ; `tourmaline-sim` dépend de
`tourmaline-stack` ; la sortie `Debug` de `Ssid`, `MacAddress`,
`SecretId`, `KeyData`, `KeyFrame` et `Resolution` change (qui l'analysait
doit passer par `Display`, `as_bytes`, `as_str` ou les champs) ;
**`Stack` n'est plus `Send`** (il tient un `Box<dyn Entropy>` ; il l'était
en 0.9.2) ; `Manager::connect` rend `Result<(), ConnectError>` (plus un
booléen) ; `Wifi::install_keys` prend un quatrième argument, `group_rsc` ;
`KeyFrame` gagne le champ `rsc` ; `Status` gagne le champ `announcement` ;
`KeyData`, `KeyFrame`, `TlsStream` et `Lan` ne dérivent plus `Debug` (ils
l'implémentent) ; `Manager::connect` n'écrit plus le profil d'un réseau
déjà connu.

## 0.9.2 — 2026-12-24 · « La règle, en constantes »

L'assemblage borne ses listes de révocation d'après une règle de mémoire
que Tourmaline n'écrivait qu'en prose. Elle devient des constantes
publiques, prouvées par des essais qui mesurent — et la mesure a montré que
la prose était fausse, puis qu'une session n'avait pas de borne pendant sa
poignée de main. **Sujet sensible** (données hostiles) : à relire.

- **`revocation_heap_peak(listes, total, plus_grande)`**, fonction `const`,
  et ses facteurs : `CRL_HEAP_BASE` (16 Kio), `CRL_HEAP_PER_LIST` (2 Kio),
  `CRL_HEAP_PER_BYTE` (7), `CRL_HEAP_PER_LARGEST_BYTE` (9). Le plus haut du
  tas de la construction entière (`add` puis
  `client_config_with_revocation`), listes refusées comprises. Une liste
  de 128 Kio : 2,1 Mio garantis.
- **Essai `the_heap_rule_holds_for_every_shape`** : allocateur qui compte,
  210 formes (numéros de 1, 2, 3, 16 et 20 octets ; 0 à
  52 000 entrées, autour de chaque doublement ; 64 listes de 0 à 24
  entrées puis jusqu'à 2049 ; quatre d'1 Mio ; grande liste en tête ou en
  queue ; doublon et liste fausse refusés ; émetteur au nom de 60 Kio). Il
  rougit si un pic dépasse la règle ; au plus près, 87 %.
- **La règle de la 0.9.1 était fausse** (« 6 fois le total plus 7 fois la
  plus grande ») : codée telle quelle, elle est dépassée par 91 des 182
  formes du premier balayage, dont une liste vide (7,7 Kio
  fixes, aucun terme fixe dans la règle), une liste seule de 2^k + 1
  entrées à numéro d'un octet (13,9 fois, pour 13 promis), 64 listes de 17
  entrées (8,1 fois gardées). Les quatre mesures de la 0.9.1 étaient
  justes ; c'est la règle qu'on en avait tirée qui ne couvrait ni les
  petites listes ni le pire moment du doublement. README, commentaires et
  revue corrigés.
- **Une session avait un tas sans borne pendant la poignée de main.**
  `rustls` garde dans le tampon de l'appelant tous les enregistrements
  d'un message incomplet : un message de 64 Kio annoncé et livré octet par
  octet faisait tenir 393 Kio (788 Kio de tas mesurés), sans aucune clé,
  donc par quiconque est sur le chemin ; chiffré par un serveur, 1,5 Mio.
  Corrigé : **`INCOMING_LIMIT`** (82 Kio : le plus grand message de
  poignée de main et un enregistrement) ; au-delà la session échoue
  (`TlsError::Protocol`). Rouge d'abord : `a_handshake_in_crumbs_is_cut_short`
  (788 396 octets, session encore en attente), vert à 198 572 octets.
  Conséquence : un serveur qui émiette un grand message en enregistrements
  de moins d'une centaine d'octets est refusé.
- **`SESSION_HEAP_TYPICAL`** (32 Kio ; 21 Kio mesurés, serveur honnête à
  chaîne courte : ce n'est pas une borne) et **`SESSION_HEAP_MAX`**
  (512 Kio, quoi qu'envoie le serveur, pour un appelant qui fait comme
  `TlsStream`). Mesuré : 194 Kio (plus grand message tenu incomplet, par
  enregistrements de 16 Kio, 1 Kio ou 64 octets), 149 Kio (client inondé de
  512 Kio qui ne lit rien, `a_flooded_idle_session_is_measured`). **Non
  mesuré** : les deux tampons pleins ensemble (pas de serveur d'essai qui
  émiette un message d'après la poignée de main) ; borné par le
  raisonnement écrit sur la constante (environ 375 Kio).
- Limites : tout est compté en octets demandés à l'allocateur (ni
  fragmentation, ni en-têtes de bloc) ; `rustls` des essais a `std`
  (magasin de reprise en mémoire, absent du produit).
- Aucune dépendance nouvelle. Rupture d'API : aucune (ajouts seulement).

## 0.9.1 — 2026-12-24 · « Le pic, compté »

Suite du retour de l'assemblage : le « jusqu'à 8,7 fois » de la 0.9.0
sous-estimait le pic (Silex mesure 10,6 fois pour une configuration
entière). Aucun contrôle ni ordre de vérification ne change ; seules des
mesures, des bornes d'essai et de la documentation.

- **Mesure par un allocateur qui compte**, fil par fil, dans
  `tests/https.rs` (seul `unsafe` du dépôt, en essai : `GlobalAlloc` est un
  trait `unsafe`) ; elle remplace `tests/memoire.rs` (mémoire résidente,
  qui ne voyait ni le pic exact ni la construction entière).
- **Construction entière** (`add` puis `client_config_with_revocation`),
  en fois la taille des listes : une liste de 128 Kio, gardé 4,33 et plus
  haut 8,06 (numéros de 16 octets), 5,08 et 11,67 (entrées minimales) ;
  quatre listes d'1 Mio, 4,27 et 5,96 (16 octets), 5,01 et 7,42 (3 octets).
  Règle écrite pour l'appelant : 6 fois le total plus 7 fois la plus
  grande liste.
- **D'où vient le pic** : de l'analyse de `rustls-webpki` (`to_owned`), qui
  remplit en doublant un `Vec` de toutes les entrées en même temps que
  l'arbre gardé, pendant que le DER de toutes les listes est tenu. Ni copie
  en trop dans Tourmaline, ni `Vec` à nous qui double ; l'analyse est faite
  deux fois (forme à l'entrée, puis par `rustls`), mais l'une après
  l'autre, et c'est la seconde qui fixe le pic. Non réduit : il faudrait
  remplacer le vérificateur de `rustls` (`WebPkiServerVerifier::new` n'est
  pas public) ; limite écrite dans la revue.
- **Session TLS mesurée** : une poignée de main stricte (racine,
  intermédiaire, une liste par émetteur) et la page coûtent au client
  21 Kio au plus haut, 7 Kio session ouverte, rien après ; autant sans
  listes.
- Bornes des deux essais : les chiffres mesurés arrondis au-dessus ; README,
  commentaire de `MAX_CRLS_TOTAL` et revue
  `docs/audit/2026-12-23-revocation.md` à jour.

## 0.9.0 — 2026-12-23 · « Révocation durcie »

Suite de la relecture indépendante de la révocation de la 0.8.0 ; tous les
constats corrigés ou écrits comme limite : `docs/audit/2026-12-23-revocation.md`.
**L'API publique change** (d'où une version mineure).

- **Une liste refusée fait échouer la configuration** (M1) : le premier
  refus de `RevocationLists::add` est retenu (`RevocationLists::refusal`),
  et `client_config_with_revocation` rend alors
  `TlsError::RevocationListRefused(CrlRefusal { index, reason })` — rang de
  la liste dans l'ordre donné et raison. Plus aucun chemin où une liste
  donnée est écartée et son émetteur traité « sans liste ». Les raisons de
  `rustls-webpki`, qui analyse déjà chaque liste en entier à l'entrée, sont
  rendues typées : `UnsupportedVersion`, `DeltaCrl`,
  `UnsupportedCriticalExtension`, `UnsupportedScope` (liste indirecte,
  découpée par raisons, point de distribution sans nom complet),
  `UnsupportedRevocationReason`, en plus de `TooLarge`, `Full`, `Malformed`.
- **Politique choisie par l'appelant, sans défaut** (M2) :
  `MissingStatus { Accept, Refuse }` devient `RevocationPolicy { Lenient,
  Strict }`. `Strict` (`UnknownStatusPolicy::Deny`) exige une liste qui
  fait autorité pour chaque maillon du chemin retenu, racine exceptée ; comme
  `rustls-webpki` essaie tous les chemins, un chemin par une signature
  croisée sans liste est refusé lui aussi. `Lenient` garde le comportement
  de la 0.8.0 et la documentation ne dit plus qu'il « juge toute la
  chaîne » : il ne juge que les émetteurs dont une liste est installée, au
  même nom octet pour octet. Les deux refusent une liste périmée qui fait
  autorité (`ExpirationPolicy::Enforce`). Essais : intermédiaire révoqué présenté
  aussi sous une seconde racine sans liste (passe sous `Lenient`, refusé
  sous `Strict`), liste au nom codé en PrintableString (idem).
- **Doublons refusés, jamais « la première gagne »** (m1) : une seconde
  liste du même émetteur au même champ (toutes deux complètes, ou au même
  point de distribution) est refusée (`Duplicate { first }`) ; une liste
  complète et une liste découpée du même émetteur, que `rustls-webpki`
  jugerait par la première dans l'ordre, sont refusées
  (`Overlapping { first }`) ; la raison ne dépend pas de l'ordre, et la
  configuration échoue. Deux points de distribution différents (listes
  découpées) restent permis.
- **Liste émise dans le futur refusée** (m2) : `rustls-webpki` jette
  `thisUpdate` ; Tourmaline la lit à l'entrée, et un vérificateur qui
  enveloppe `WebPkiServerVerifier` refuse la poignée de main quand un
  certificat présenté a pour émetteur celui d'une liste émise plus de
  600 s (`CRL_CLOCK_SKEW`) après l'heure de la poignée :
  `TlsError::RevocationListNotYetValid`, alerte `access_denied`. Jugée à la
  poignée et non à la configuration, car l'heure peut y être inconnue. La
  date relue est validée (jours par mois, années bissextiles, heures,
  minutes, secondes) ; `rustls-webpki` valide déjà ainsi `thisUpdate` et
  `nextUpdate` à l'entrée (essai : une liste au 31 février est refusée).
- **Mémoire mesurée** (m3) : nouvel essai `tests/memoire.rs` (mémoire
  résidente, chaque cas dans un processus neuf) : 4 Mio de listes tiennent
  34,8 Mio aux plus petites entrées (8,7 fois) et 23,1 Mio aux numéros de
  16 octets (5,8 fois), environ 190 à 200 octets par entrée ; commentaire
  et README corrigés (la 0.8.0 disait « environ le double »).
- **Essais manquants ajoutés** (m4) : extension critique inconnue, delta,
  point de distribution partitionné et indirect, entrée indirecte, motif
  inconnu, intermédiaire émetteur sans `cRLSign`, `thisUpdate` futur
  (600 s accepté, 601 s refusé). Trouvé en l'écrivant : une racine
  émettrice n'est pas jugée sur `cRLSign` (`rustls-webpki` ne garde pas
  l'usage de clé d'une ancre) ; limite écrite.
- **Aucune donnée applicative avant le verdict** : preuve par la lecture de
  rustls 0.23.49 (fichier et ligne) dans la revue, et essai
  `no_application_data_crosses_before_the_verdict` (page envoyée tôt par le
  serveur, requête écrite tôt par le client : rien ne passe quand le
  certificat est révoqué).
- Aucune nouvelle dépendance ; README, note de conception et revues à jour.

## 0.8.0 — 2026-12-22 · « Révoqué, donc refusé »

- **Note de conception** `docs/design/2026-12-22-revocation.md` : la
  menace (certificat révoqué encore valable, accepté par la 0.7.0), ce que
  le client vérifiait déjà, cinq variantes (OCSP agrafé et must-staple,
  OCSP direct — écarté : il apprend au répondeur le site visité —, CRL,
  liste compacte embarquée, courte durée), leur coût, leur mode d'échec.
  Retenue : **des CRL fournies par l'appelant**, vérifiées par
  `rustls-webpki` avec les algorithmes d'Onyx. Raisons : OCSP disparaît du
  web public (facultatif pour le CA/B Forum, répondeurs de Let's Encrypt
  éteints en 2025), et Onyx n'a pas d'analyseur OCSP, que la règle de
  Silex interdit d'écrire dans Tourmaline (demande faite à Onyx).
- **`client_config_with_revocation`** : toute la chaîne (serveur et
  intermédiaires) jugée par les listes de `RevocationLists`, à l'heure de
  `SecondsClock` : certificat listé refusé (`TlsError::Revoked`, alerte
  `certificate_revoked`), liste périmée refusée
  (`TlsError::RevocationListExpired`, `unknown_ca`), liste au nom de
  l'émetteur mais d'une autre clé, ou émetteur sans droit de signer des
  listes, refusée (`TlsError::BadRevocationList`, `handshake_failure`).
- **Politique explicite** `MissingStatus` quand aucune liste ne fait
  autorité pour un certificat : `Accept` par défaut (échec ouvert, justifié
  au README : Silex ne tient pas encore à jour les listes publiques), ou
  `Refuse` (`TlsError::RevocationUnknown`, `unknown_ca`) ; `Refuse` sans
  aucune liste est une erreur de configuration, car `rustls` ne jugerait
  alors rien. Sans liste et sous `Accept`, la configuration est celle de
  `client_config`, inchangée.
- **Entrée bornée** : `RevocationLists::add` refuse une liste de plus de
  1 Mio (`MAX_CRL_LEN`, avant toute analyse), au-delà de 4 Mio ou 64
  listes (`MAX_CRLS_TOTAL`, `MAX_CRLS`), illisible (tronquée, suivie
  d'octets, version autre que 2, delta…), ou en double (même émetteur,
  même point de distribution : `rustls-webpki` ne prendrait que la
  première) ; une liste refusée n'ôte pas les autres.
- **Essais** (dix rouges contre une interface sans effet, avant
  l'implémentation : les listes données étaient ignorées), listes et
  certificats d'essai écrits pendant l'essai, clés Ed25519 tirées au
  hasard et jamais gardées : liste fraîche sans le certificat acceptée
  (même sous `Refuse`), certificat révoqué, intermédiaire révoqué, liste
  périmée, liste d'une autre clé, liste d'une autre autorité sous les deux
  politiques, chaîne couverte à chaque niveau, bornes, troncature à chaque
  longueur ; fuzz sans panique (2 000 entrées au hasard, 2 000 SEQUENCE
  imbriquées, longueurs menteuses, chaque octet d'une vraie liste altéré) ;
  chaque octet d'une liste qui révoque, altéré d'un bit, ne laisse jamais
  passer le certificat. Poignée de main en mémoire pour ces essais
  (`handshake`), serveur d'essai factorisé (`server_config`).
- `rustls-webpki` =0.103.17 (déjà dans l'arbre par `rustls`, même
  fonctionnalité `alloc`) lu directement par `tourmaline-tls`.
- Rapport d'audit : constat R1 (révocation) levé en partie et reformulé
  (R1′ échec ouvert sans liste, R2 OCSP ignoré, R3 portée des listes) ;
  README (section « Révocation des certificats »), dépendances à jour.

## 0.7.0 — 2026-12-19 · « Une alerte avant de fermer »

- **Alerte TLS au refus d'un certificat** : le client 0.6.0 refusait un
  certificat et fermait sans rien dire au serveur. `rustls` met pourtant
  l'alerte fatale en file ; `TlsSession` la tire désormais après tout
  échec (`certificate_expired`, `unknown_ca`, `bad_certificate`,
  `decrypt_error`, `decode_error`, `record_overflow`… ; RFC 8446, § 6) et
  `TlsStream` l'envoie avant de fermer la connexion TCP. Le serveur
  d'essai garde l'alerte reçue : les cinq refus de certificat la vérifient
  (rouges sur la 0.6.0).
- **Lecteur lent protégé** : `TlsStream` lisait tout ce que la connexion
  TCP offrait, quel que soit le texte clair non lu ; un serveur qui
  inonde pouvait remplir la mémoire. Au-delà de `PLAIN_BACKLOG` (64 Kio),
  la lecture s'arrête et la fenêtre TCP se ferme. Essai : 512 Kio servis à
  un client qui ne lit rien pendant 10 s simulées, au plus 96 Kio gardés,
  puis tout arrive (524 350 octets gardés sur la 0.6.0). Nouveau :
  `TlsSession::pending`, `TlsStream::pending`.
- **Octets hostiles** : en-têtes qui mentent et 500 suites tirées au
  hasard ne font jamais paniquer la session, et finissent par une alerte
  fatale. L'essai a trouvé une assertion de `rustls` (seconde alerte
  fatale) que le premier jet de la correction déclenchait ; `rustls`
  n'est rappelé que tant qu'il a de quoi envoyer.
- **WPA2, compteur de rejeu** : le message 1, sans MIC, fixait le
  compteur de rejeu ; un faux message 1 au compteur énorme (ANonce
  entendu en clair) faisait ignorer le vrai message 3. Le compteur n'est
  plus retenu qu'après un MIC vérifié (IEEE 802.11, 12.7.2), essai rouge
  puis vert. L'ancien essai « message 3 au compteur du message 1 refusé »
  contredisait cette règle : il vérifie maintenant qu'il est accepté.
- **WPA2, effacement** : les blocs de la PRF-SHA1 (de la PTK) et la copie
  de la KEK sur la pile sont effacés par `zeroize` (1.9.2, déjà tirée par
  Onyx, désormais aussi par `tourmaline-wpa`).
- **Onyx 0.16.1** (`d9b3149`) au lieu de 0.16.0 : seulement des essais
  allégés sous Miri, rien de changé pour Tourmaline.
- Revue de sécurité de `tourmaline-tls` et `tourmaline-wpa` :
  `docs/audit/2026-12-19-tls-wpa.md` (défauts corrigés, limites connues).

## 0.6.0 — 2026-12-19 · « Un client TLS 1.3 »

- Nouvelle crate `tourmaline-tls`, `no_std` + `alloc`, sans `unsafe` :
  client TLS 1.3 de `rustls` =0.23.49 (sans fonctionnalité par défaut)
  sur le fournisseur d'Onyx 0.16.0 (`onyx-rustls`, `266d414`) ; TLS 1.3
  seulement, sans certificat client.
  - `client_config(entropie, horloge, racines)` : l'entropie est un
    `SharedEntropy` statique (sous Silex, le service `entropy`), l'heure
    une `SecondsClock` (secondes depuis 1970, `None` : tout refusé) ;
  - `public_roots()` : racines publiques de `webpki-roots` =1.0.12
    (liste de Mozilla, des données seules) ;
  - `TlsSession` : session sans entrée-sortie autour
    d'`UnbufferedClientConnection` (octets reçus, octets à envoyer, texte
    clair lu et écrit, `close_notify`) ;
  - `TlsStream` : la session portée par une connexion TCP de
    `tourmaline-stack`, menée à chaque tour ;
  - `TlsError` dit pourquoi : certificat expiré, autorité inconnue,
    mauvais nom, autre certificat invalide, alerte, protocole.
- Simulateur : le serveur TCP de la passerelle prend un service
  (`TcpService`, `Lan::with_tcp_service`) ; l'écho en est un (`Echo`).
- Preuves dans le simulateur (`tourmaline-tls/tests/https.rs`) : bail DHCP,
  nom résolu, TCP, TLS 1.3 et une requête HTTPS servie par un serveur
  `rustls` sur le fournisseur d'Onyx ; page de 40 Kio sur plusieurs
  enregistrements ; refusés : certificat expiré, autorité inconnue,
  autorité imposteur du même nom (signature), mauvais nom, autorité
  d'essai absente des racines publiques. Autorité, certificats et clé
  Ed25519 sont tirés pendant l'essai, jamais écrits ni commités.
- Onyx passe à la 0.16.0 (`266d414`) ; sur la cible nue,
  `.cargo/config.toml` impose aussi les moteurs logiciels de Poly1305,
  ChaCha20, POLYVAL, SHA-2 et le dorsal `serial` de Curve25519 (sans
  SHA-2 logiciel, `sha2` choisit à l'exécution SHA-NI ou AVX2, que LLVM
  refuse de compiler pour la cible nue sans optimisation).
- `porte.toml` et `docs/dependances.md` : arbre de TLS relu par Onyx,
  `webpki-roots`, scripts de construction permis (`rustls`,
  `curve25519-dalek`, `num-traits`, `proc-macro2`, `quote`, sans C).

## 0.5.0 — 2026-12-19 · « Toute la cryptographie dans Onyx »

- SHA-1, HMAC-SHA1, PBKDF2-HMAC-SHA1 et l'AES key wrap viennent de la
  famille `legacy` d'Onyx 0.14.0 (`1bd8812`), appelée pour
  `Protocol::Wpa2` ; seules `tourmaline-wpa` et `tourmaline-sim` demandent
  cette fonctionnalité. La proposition `onyx-ajouts/`, migrée dans Onyx, est
  supprimée avec ses vecteurs (Onyx rejoue les siens : FIPS 180, RFC 2202,
  6070, 3394) : Tourmaline ne contient plus de code cryptographique.
- Clé maîtresse rendue par Onyx dans une `Key32`, recopiée dans les octets
  secrets de la `Pmk` ; KEK passée en `Key16` ; données de clé du message 3
  désenveloppées dans des `SecretBytes` d'Onyx.
- Inchangés et verts : les vecteurs de l'IEEE 802.11 (annexes J.3 et J.4),
  la poignée de main complète, le message 3 réel (EAPOL version 2, RSC non
  nul) et les cas hostiles. Liste des dépendances : mêmes crates, tirées
  désormais par Onyx (`porte.toml`, `docs/dependances.md`).

## 0.4.0 — 2026-12-18 · « Le MIC tel qu'il arrive »

- **Correctif de WPA2-Personnel** : le message 3 de la poignée de main
  était relu puis récrit avant la vérification de son MIC, ce qui forçait
  la version EAPOL à 1 et mettait à zéro le compteur de séquence de la GTK
  (RSC). Un vrai point d'accès envoie la version 2 et un RSC non nul,
  couverts par le MIC : le message 3 était refusé et la poignée de main
  finissait en délai dépassé (raison 15). Le MIC est désormais vérifié sur
  les octets reçus, MIC mis à zéro, jusqu'à la longueur annoncée par
  l'en-tête EAPOL (le remplissage Ethernet n'en fait pas partie) :
  `tourmaline_wpa::frame::verify_raw`, et `sign_raw` pour signer de même.
- Le simulateur partageait le code qui récrit la trame et ne pouvait pas
  voir le défaut : son point d'accès sait maintenant envoyer le message 3
  d'un vrai point d'accès (`ApOptions::real_world_msg3` : version EAPOL 2,
  RSC non nul, MIC calculé sur ces octets). Essais : la trame reçue et son
  MIC (`tourmaline-wpa`), la poignée de main complète avec ce message 3, et
  dans `tourmaline-sim` la connexion entière par le gestionnaire et le faux
  pilote Wi-Fi — clés posées avant toute donnée, bail obtenu ; ce dernier
  essai échoue avec le supplicant de la 0.3.0.

## 0.3.0 — 2026-12-18 · « Sous Silex »

- `tourmaline-stack` : client TCP — `tcp_connect` (adresse et port ; port
  local tiré de la plage éphémère à partir de 49152), `tcp_state`
  (`Connecting`, `Established`, `Closing`, `Closed`), `tcp_send`,
  `tcp_recv`, `tcp_close` (FIN) ; quatre connexions au plus
  (`MAX_TCP`), tampons de 16 Kio (`TCP_BUFFER`) ; une connexion refusée ou
  finie se dit `Closed` et son emplacement est repris ; un identifiant
  périmé ne vise jamais une connexion nouvelle (numéro de série) ; toutes
  les connexions oubliées à l'arrêt et quand le bail se perd ; sans adresse,
  `NotConnected`.
- `tourmaline-sim` : serveur d'écho TCP sur la passerelle du réseau simulé
  (`LanConfig::tcp_echo_port`), une vraie interface `smoltcp` ; essais :
  64 Kio dans chaque sens, port fermé dit `Closed`, refus sans adresse.
- Sous Silex : le service `reseau` de l'assemblage (dépôt `os`, branche
  `travail/reseau`) mène ce gestionnaire sur la carte virtio-net de Quartz
  0.21.0 (`quartz-netd`) ; scénario QEMU `reseau` : bail du DHCP de
  l'émulateur, `localhost` résolu par son DNS, écho TCP de 4 096 octets vers
  un serveur de l'hôte, avec et sans KVM.

## 0.2.0 — 2026-12-18 · « WPA2-Personnel »

- Nouvelle crate `tourmaline-wpa` : WPA2-Personnel côté client, CCMP
  seulement. Clé maîtresse PBKDF2-HMAC-SHA1 (4 096 tours) ou clé brute de 64
  chiffres hexadécimaux ; PRF-SHA1 ; PTK découpée en KCK, KEK et TK ; trames
  EAPOL-Key lues sans jamais déborder et écrites, MIC HMAC-SHA1-128 vérifié à
  temps constant ; élément RSN et données de clé (RSN, KDE de la GTK) lus
  de même.
- `Wpa2Supplicant`, branché au gestionnaire par `Authenticator` : message 1
  → SNonce neuf, PTK, message 2 avec notre élément RSN ; message 3 accepté
  seulement avec le même ANonce, un compteur de rejeu croissant et un MIC
  valide (sinon ignoré, sans réponse) ; données désenveloppées par la KEK ;
  élément RSN du point d'accès exigé CCMP + PSK (repli refusé, échec) ;
  message 4 puis pose de la TK et de la GTK ; message 3 répété : message 4
  répété sans reposer les clés (KRACK) ; quatrième message 1 d'une même
  tentative : phrase déclarée refusée.
- `tourmaline-link` : `Wifi::install_keys` et l'élément RSN annoncé
  (`RSNE_WPA2_PSK_CCMP`, que le pilote met dans sa demande d'association) ;
  `Security::Wpa2Personal` précisé : CCMP pour la paire et le groupe.
- `onyx-ajouts/` : **proposition pour Onyx** (le dépôt onyx n'est pas
  touché) — SHA-1, HMAC-SHA1 (étiquette tronquée vérifiée à temps
  constant, 10 octets au moins), PBKDF2-HMAC-SHA1, AES-128 key wrap ;
  enveloppes des crates RustCrypto de la famille d'Onyx 0.13.0 à versions
  figées ; moteurs logiciels imposés sur la cible nue (`.cargo/config.toml`,
  refus de construire sans eux).
- Vecteurs : FIPS 180, RFC 2202, RFC 6070, RFC 3394, IEEE 802.11 annexe J.4
  (trois clés partagées) et annexe J.3 (trois PRF) ; PTK comparée à un
  calcul indépendant (Python, `hashlib`).
- `tourmaline-sim` : le faux point d'accès mène la vraie poignée de main
  (`ApHandshake`) par trames EAPOL, répète le message 1, abandonne après
  quatre répétitions, ne porte les données qu'avec les mêmes clés posées
  des deux côtés ; options d'attaquant (MIC forgé, autre ANonce, compteur
  rejoué, élément RSN dégradé) ; l'authentificateur de simulation de la
  0.1.0 disparaît, les scénarios Wi-Fi passent tous par le vrai supplicant.
- Gestionnaire inchangé ; 87 essais (33 de plus), dont 11 de poignée de main
  et 2 scénarios complets (clés posées avant toute donnée ; point d'accès
  qui dégrade l'élément RSN abandonné sans perdre la phrase). Trois
  mutants faits à la main dans le supplicant (MIC, ANonce, élément RSN non
  contrôlés) sont tués.
- Porte : arbre des dépendances examiné pour l'hôte et la cible nue (plus
  pour toutes les cibles : `libc` n'y entre que pour d'autres
  architectures) ; liste exacte étendue à la famille RustCrypto ;
  `docs/dependances.md` à jour.

## 0.1.0 — 2026-12-18 · « Le cœur du gestionnaire de réseau »

- Nouveau projet : la pierre réseau de Silex, en crates `no_std` + `alloc`,
  sans `unsafe`, sans entrée-sortie, testées sur l'hôte.
- `tourmaline-link` : trait du pilote de lien (`Link`, trames Ethernet) et
  de la carte Wi-Fi (`Wifi` : balayage, association) ; modèle du balayage
  (`Bss` : point d'accès, signal, sécurité), `Ssid` de 1 à 32 octets affiché
  sans caractère de contrôle, `MacAddress`, `Instant`.
- `tourmaline-manager` : profils Wi-Fi sans secret ; choix du réseau connu
  le plus fort (même nom et même sécurité exigés : pas de repli vers un
  point d'accès ouvert qui reprend le nom d'un réseau WPA2) ; machine à
  états pure (déconnecté, association, authentification, attente de la
  phrase secrète, adresse, connecté) avec échéances, trois tentatives par
  phase puis abandon, retour à l'adresse si le bail est perdu, à
  l'association si le lien est perdu ; gestionnaire (`Manager`) qui mène
  pilote, authentificateur et couche IP par `poll`, évite une minute un
  point d'accès en échec, rebalaie toutes les 30 s hors connexion, et
  parle à l'interface par événements.
- Phrases secrètes : vérifiées (8 à 63 caractères ASCII imprimables, ou 64
  chiffres hexadécimaux), gardées dans le `SecretBytes` d'Onyx (effacé à la
  libération), jamais affichées ; magasin derrière le trait `SecretStore`
  (volatil aujourd'hui, Obsidienne demain), écrit seulement après
  acceptation par le point d'accès, oublié quand le point d'accès la
  refuse ou quand le réseau est oublié.
- `tourmaline-stack` : `smoltcp` 0.14.0 enveloppée derrière `IpLayer` —
  client DHCPv4 (adresse, préfixe, passerelle, DNS), résolveur DNS (A, huit
  questions au plus), trames reçues bornées à 64 ; essai de 2 000 tours de
  trames hostiles sans panique.
- `tourmaline-sim` : réseau local simulé (ARP, DHCP, DNS, celui de
  `-netdev user` de QEMU), faux câble qu'on débranche, faux pilote Wi-Fi à
  points d'accès imaginaires (portée, refus d'association) et
  authentificateur de simulation.
- 54 essais : machine à états, choix du réseau, secrets, scénarios Ethernet
  (DHCP, câble débranché, serveur muet, bail expiré, DNS) et Wi-Fi
  (balayage, réseau le plus fort, phrase demandée, refusée, oubliée,
  point d'accès perdu puis revenu, déconnexion, oubli du réseau, aucune
  phrase dans les sorties).
- Porte de qualité (`./check.sh`) : format, arbre des dépendances comparé à
  la liste exacte de `porte.toml` (aucun `-sys`, scripts de construction
  relus), en-têtes, clippy `-D warnings`, construction sans `std`, essais,
  documentation ; intégration continue qui la lance.
