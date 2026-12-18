# Journal des versions de Tourmaline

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
