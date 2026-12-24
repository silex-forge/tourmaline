//! Le filtre de ce qui entre, **avant** `smoltcp` : ce que personne n'a
//! demandé est jeté sans réponse.
//!
//! Laissée à elle-même, la pile répond `RST` à un `SYN` vers une porte
//! fermée, ICMP « port inatteignable » à un datagramme sans destinataire,
//! ICMP « protocole inatteignable » au reste : un balayage apprend que la
//! machine existe et ce qu'elle n'écoute pas. Ici, une trame n'atteint la
//! pile que si elle nous est adressée (notre adresse matérielle ; la
//! diffusion pour l'ARP et le DHCP seulement) et si elle est :
//!
//! - une **question ARP** sur notre adresse IP, ou une **réponse ARP** à
//!   une question que nous venons de poser — une seule réponse par
//!   question, dans les [`ARP_ANSWER_MS`] qui la suivent ;
//! - un segment TCP d'une connexion connue — même adresse et port du pair,
//!   même port local —, vers notre adresse IP ;
//! - un datagramme UDP attendu ([`Bound`]) : port local, port du pair
//!   **et** pair. DHCP : du port 67 vers le port 68 ; DNS : du port 53
//!   d'un serveur du bail vers le port d'une question en cours.
//!
//! Tout le reste est jeté : ICMP en entier (demandes d'écho comme
//! erreurs), autres protocoles, fragments (leurs ports ne se lisent pas),
//! trames tronquées, trames pour d'autres. C'est une fonction pure de la
//! trame et de ce que la pile a ouvert, sans allocation tant que la trame
//! n'est pas admise.
//!
//! # Ce que le filtre ne fait pas
//!
//! - **Les erreurs ICMP sont toutes jetées.** `smoltcp` 0.14 n'en fait
//!   rien (aucune connexion n'échoue plus vite par elles) : les laisser
//!   entrer n'apportait que des octets hostiles de plus à lire. Une pile
//!   qui s'en servirait devrait vérifier que le paquet cité part de
//!   **notre** adresse, d'une connexion connue.
//! - **Une question ARP forgée empoisonne encore** : `smoltcp` apprend
//!   l'adresse matérielle de qui nous interroge, et quiconque sur le lien
//!   local peut interroger au nom de la passerelle. De même, qui répond
//!   avant le vrai destinataire à une question en cours est cru. L'ARP n'a
//!   pas d'authentification : la défense est au-dessus (TLS, SSH), qui
//!   refusent un pair qui n'est pas le bon.
//! - Le jugement a lieu quand la trame arrive ([`Known::pass`], à
//!   `deliver`), l'usage quand la pile tourne (`poll`). Si un `RST` du
//!   pair et un segment de plus attendent dans la même file, le second
//!   trouve la connexion fermée et `smoltcp` répond `RST` : seul un pair
//!   que nous avions joint le voit.
//! - **Le DHCP n'entre qu'en réponse.** Un message du port 67 n'est admis
//!   que dans les [`DHCP_ANSWER_MS`] qui suivent un message DHCP de la
//!   pile, et, si ce message partait vers un serveur précis (le
//!   renouvellement), de ce serveur seulement. Hors de ces fenêtres,
//!   pendant tout le bail, rien du port 67 n'entre : un voisin qui a vu
//!   l'échange du début ne peut plus, à tout moment, changer le serveur
//!   DNS (ACK forgé) ni retirer l'adresse (NAK forgé) — `smoltcp` ne
//!   compare pas le serveur d'un message reçu pendant le bail.
//! - **Ce qui reste du DHCP.** Un serveur menteur du lien local est cru
//!   quand la pile demande en diffusion (au début, et au ré-attachement
//!   si le serveur du bail ne répond plus) : limite du protocole, la
//!   pile ne connaît alors aucun serveur. Dans les dix secondes qui
//!   suivent l'échange du début, un voisin qui l'a vu peut encore forger
//!   un ACK ou un NAK (l'identifiant est passé en diffusion). Pendant un
//!   renouvellement, il lui faudrait l'adresse du serveur (qu'il forge
//!   sans peine) **et** l'identifiant de transaction, tiré à neuf et
//!   envoyé au seul serveur : 32 bits à deviner en dix secondes.

use alloc::vec::Vec;
use core::net::Ipv4Addr;

use smoltcp::wire::{EthernetFrame, EthernetProtocol, IpProtocol, Ipv4Packet};

/// Durée, en millisecondes, pendant laquelle une réponse ARP à l'une de
/// nos questions est admise. `smoltcp` repose sa question chaque seconde
/// tant qu'il attend : une réponse plus tardive répond à la suivante.
pub(crate) const ARP_ANSWER_MS: u64 = 3_000;

/// Durée, en millisecondes, pendant laquelle une réponse DHCP est admise
/// après un message DHCP de la pile. Un serveur peut sonder l'adresse
/// avant de l'offrir (une seconde, souvent) ; `smoltcp` redemande au bout
/// de dix secondes au plus tant qu'il n'a pas de bail, et chaque demande
/// rouvre la fenêtre.
pub(crate) const DHCP_ANSWER_MS: u64 = 10_000;

/// Le port du client DHCP, et celui de son serveur.
pub(crate) const DHCP_CLIENT_PORT: u16 = 68;
pub(crate) const DHCP_SERVER_PORT: u16 = 67;

/// Questions ARP en cours, au plus : autant que le cache de voisins de
/// `smoltcp` a de places.
pub(crate) const ARP_QUESTIONS: usize = 8;

/// L'adresse matérielle de diffusion.
const BROADCAST: [u8; 6] = [0xff; 6];

/// Une connexion TCP connue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Flow {
    /// Le port local.
    pub(crate) local_port: u16,
    /// L'adresse du pair.
    pub(crate) remote: Ipv4Addr,
    /// Le port du pair.
    pub(crate) remote_port: u16,
}

/// De qui un datagramme est attendu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Peers<'a> {
    /// Le DHCP : vers n'importe quelle adresse tant que nous n'en avons
    /// pas, la diffusion comprise, mais **seulement en réponse** à un
    /// message DHCP de la pile ([`Asked::awaits_dhcp`]) — de n'importe
    /// qui s'il partait en diffusion, de son destinataire sinon.
    Unknown,
    /// De l'une de ces adresses seulement, vers la nôtre.
    Among(&'a [Ipv4Addr]),
}

/// Un datagramme UDP attendu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Bound<'a> {
    /// Le port local.
    pub(crate) local_port: u16,
    /// Le port du pair.
    pub(crate) remote_port: u16,
    /// Les pairs admis.
    pub(crate) peers: Peers<'a>,
}

/// Les questions ARP que la pile a posées et dont la réponse est encore
/// attendue. Tenu à l'émission ([`Asked::note`]) : une réponse que rien
/// n'a demandée ne trouve rien ici. Rien n'efface la table quand la pile
/// s'arrête : une question vieille de plus de [`ARP_ANSWER_MS`] n'attend
/// plus rien, et sans adresse aucune réponse n'entre.
///
/// Le second champ est le dernier message DHCP émis : à qui (la diffusion,
/// ou le serveur du bail pour un renouvellement), et quand.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Asked(
    [Option<(Ipv4Addr, u64)>; ARP_QUESTIONS],
    Option<(Ipv4Addr, u64)>,
);

/// Ce qu'une trame ARP (Ethernet, IPv4) dit : opération, adresse IP de
/// l'émetteur, adresse IP de la cible.
fn arp(packet: &[u8]) -> Option<(u16, Ipv4Addr, Ipv4Addr)> {
    let (fixed, rest) = packet.split_first_chunk::<8>()?;
    let [0, 1, 0x08, 0x00, 6, 4, o0, o1] = *fixed else {
        return None;
    };
    let (_sender_mac, rest) = rest.split_first_chunk::<6>()?;
    let (sender, rest) = rest.split_first_chunk::<4>()?;
    let (_target_mac, rest) = rest.split_first_chunk::<6>()?;
    let target = rest.first_chunk::<4>()?;
    Some((
        u16::from_be_bytes([o0, o1]),
        Ipv4Addr::from(*sender),
        Ipv4Addr::from(*target),
    ))
}

const ARP_REQUEST: u16 = 1;
const ARP_REPLY: u16 = 2;

impl Asked {
    /// Note ce que la pile émet : si `frame` est une question ARP, la
    /// réponse de sa cible est attendue à partir de `now_ms` (la table est
    /// bornée : pleine, la question la plus ancienne cède sa place) ; si
    /// c'est un message DHCP, la réponse de son destinataire.
    pub(crate) fn note(&mut self, frame: &[u8], now_ms: u64) {
        let Ok(frame) = EthernetFrame::new_checked(frame) else {
            return;
        };
        if frame.ethertype() == EthernetProtocol::Ipv4 {
            self.note_dhcp(frame.payload(), now_ms);
        }
        if frame.ethertype() != EthernetProtocol::Arp {
            return;
        }
        let Some((ARP_REQUEST, _, target)) = arp(frame.payload()) else {
            return;
        };
        let same = self
            .0
            .iter()
            .position(|slot| matches!(slot, Some((address, _)) if *address == target));
        let free = || self.0.iter().position(Option::is_none);
        let oldest = || {
            self.0
                .iter()
                .enumerate()
                .min_by_key(|(_, slot)| slot.map_or(0, |(_, at)| at))
                .map(|(index, _)| index)
        };
        let index = same.or_else(free).or_else(oldest);
        if let Some(slot) = index.and_then(|index| self.0.get_mut(index)) {
            *slot = Some((target, now_ms));
        }
    }

    /// Si `packet` est un message DHCP de la pile (UDP, du port 68 au port
    /// 67), retient son destinataire et l'instant.
    fn note_dhcp(&mut self, packet: &[u8], now_ms: u64) {
        let Ok(packet) = Ipv4Packet::new_checked(packet) else {
            return;
        };
        if packet.next_header() == IpProtocol::Udp
            && ports(packet.payload()) == Some((DHCP_CLIENT_PORT, DHCP_SERVER_PORT))
        {
            self.1 = Some((packet.dst_addr(), now_ms));
        }
    }

    /// Vrai si un message DHCP de `from` est attendu à `now_ms` : la pile
    /// en a émis un il y a [`DHCP_ANSWER_MS`] au plus, en diffusion ou
    /// vers `from`.
    fn awaits_dhcp(&self, from: Ipv4Addr, now_ms: u64) -> bool {
        self.1.is_some_and(|(to, at)| {
            now_ms.saturating_sub(at) <= DHCP_ANSWER_MS && (to.is_broadcast() || to == from)
        })
    }

    /// Vrai si une réponse de `address` est attendue à `now_ms`.
    fn expects(&self, address: Ipv4Addr, now_ms: u64) -> bool {
        self.0
            .iter()
            .flatten()
            .any(|(asked, at)| *asked == address && now_ms.saturating_sub(*at) <= ARP_ANSWER_MS)
    }

    /// La question posée à `address` a sa réponse : elle n'en attend plus.
    pub(crate) fn answered(&mut self, address: Ipv4Addr) {
        for slot in &mut self.0 {
            if matches!(slot, Some((asked, _)) if *asked == address) {
                *slot = None;
            }
        }
    }
}

/// Ce que la pile a ouvert, à l'instant où la trame arrive.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Known<'a> {
    /// Notre adresse matérielle.
    pub(crate) mac: [u8; 6],
    /// Notre adresse IP, si nous en avons une.
    pub(crate) address: Option<Ipv4Addr>,
    /// L'heure de la pile, en millisecondes.
    pub(crate) now_ms: u64,
    /// Les connexions TCP, de la demande à la fermeture.
    pub(crate) tcp: &'a [Option<Flow>],
    /// Les datagrammes UDP attendus.
    pub(crate) udp: &'a [Option<Bound<'a>>],
    /// Les questions ARP en cours.
    pub(crate) asked: &'a Asked,
}

/// Une trame que le filtre a admise. C'est la seule chose que la file de
/// la pile accepte, et elle ne se construit que par [`Known::pass`] : rien
/// n'atteint `smoltcp` sans avoir été jugé.
#[derive(Debug)]
pub(crate) struct Passed {
    frame: Vec<u8>,
    answers: Option<Ipv4Addr>,
}

impl Passed {
    /// Si la trame est la réponse ARP attendue de cette adresse : la
    /// question est close ([`Asked::answered`]).
    pub(crate) const fn answers(&self) -> Option<Ipv4Addr> {
        self.answers
    }

    /// Les octets de la trame.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.frame
    }
}

/// Les ports source et destination d'un segment TCP ou d'un datagramme UDP.
fn ports(transport: &[u8]) -> Option<(u16, u16)> {
    let [s0, s1, d0, d1] = *transport.first_chunk::<4>()?;
    Some((u16::from_be_bytes([s0, s1]), u16::from_be_bytes([d0, d1])))
}

/// Ce que le filtre a lu d'une trame admise.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    /// Admise, rien de plus.
    Plain,
    /// Admise : la réponse ARP attendue de cette adresse.
    Answer(Ipv4Addr),
}

impl Known<'_> {
    /// Rend `frame` admise si elle peut être donnée à la pile.
    pub(crate) fn pass(&self, frame: &[u8]) -> Option<Passed> {
        let verdict = self.judge(frame)?;
        Some(Passed {
            frame: frame.to_vec(),
            answers: match verdict {
                Verdict::Plain => None,
                Verdict::Answer(address) => Some(address),
            },
        })
    }

    fn judge(&self, frame: &[u8]) -> Option<Verdict> {
        let frame = EthernetFrame::new_checked(frame).ok()?;
        let to = frame.dst_addr().0;
        let unicast = to == self.mac;
        if !unicast && to != BROADCAST {
            return None;
        }
        match frame.ethertype() {
            EthernetProtocol::Arp => self.judge_arp(frame.payload(), unicast),
            EthernetProtocol::Ipv4 => self
                .admits_ipv4(frame.payload(), unicast)
                .then_some(Verdict::Plain),
            _ => None,
        }
    }

    /// Une question sur notre adresse (pour que l'on nous trouve), ou la
    /// réponse, adressée à nous seuls, à une question en cours.
    fn judge_arp(&self, packet: &[u8], unicast: bool) -> Option<Verdict> {
        let (operation, sender, target) = arp(packet)?;
        if self.address != Some(target) {
            return None;
        }
        match operation {
            ARP_REQUEST => Some(Verdict::Plain),
            ARP_REPLY if unicast && self.asked.expects(sender, self.now_ms) => {
                Some(Verdict::Answer(sender))
            }
            _ => None,
        }
    }

    /// Vrai si un segment de `remote:remote_port` vers `local_port` est
    /// d'une connexion connue.
    fn has_flow(&self, local_port: u16, remote: Ipv4Addr, remote_port: u16) -> bool {
        self.tcp.contains(&Some(Flow {
            local_port,
            remote,
            remote_port,
        }))
    }

    /// Vrai si un datagramme de `remote:remote_port` vers `local_port` est
    /// attendu ; `ours` : il vise notre adresse, matérielle et IP ;
    /// `open` : il vise la diffusion, ou nous n'avons pas encore d'adresse.
    fn expects(
        &self,
        local_port: u16,
        remote: Ipv4Addr,
        remote_port: u16,
        ours: bool,
        open: bool,
    ) -> bool {
        self.udp.iter().flatten().any(|bound| {
            bound.local_port == local_port
                && bound.remote_port == remote_port
                && match bound.peers {
                    Peers::Unknown => (ours || open) && self.asked.awaits_dhcp(remote, self.now_ms),
                    Peers::Among(peers) => ours && peers.contains(&remote),
                }
        })
    }

    fn admits_ipv4(&self, packet: &[u8], unicast: bool) -> bool {
        let Ok(packet) = Ipv4Packet::new_checked(packet) else {
            return false;
        };
        if packet.version() != 4 || packet.more_frags() || packet.frag_offset() != 0 {
            return false;
        }
        let (from, to) = (packet.src_addr(), packet.dst_addr());
        let ours = unicast && self.address == Some(to);
        let open = self.address.is_none() || to.is_broadcast();
        let transport = packet.payload();
        match packet.next_header() {
            IpProtocol::Tcp => ports(transport).is_some_and(|(from_port, to_port)| {
                ours && self.has_flow(to_port, from, from_port)
            }),
            IpProtocol::Udp => ports(transport).is_some_and(|(from_port, to_port)| {
                self.expects(to_port, from, from_port, ours, open)
            }),
            _ => false,
        }
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    reason = "essais : données maîtrisées"
)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    const MAC: [u8; 6] = [2, 0, 0, 0, 0, 0x30];
    const ROUTER_MAC: [u8; 6] = [2, 0, 0, 0, 0, 1];
    const US: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 15);
    const ROUTER: Ipv4Addr = Ipv4Addr::new(10, 0, 2, 2);
    const PEER: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
    const OTHER: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 35);
    const SERVERS: [Ipv4Addr; 2] = [Ipv4Addr::new(10, 0, 2, 3), Ipv4Addr::new(9, 9, 9, 9)];
    const EVERYONE: Ipv4Addr = Ipv4Addr::BROADCAST;

    const FLOWS: [Option<Flow>; 3] = [
        Some(Flow {
            local_port: 50_000,
            remote: PEER,
            remote_port: 443,
        }),
        None,
        Some(Flow {
            local_port: 50_001,
            remote: OTHER,
            remote_port: 22,
        }),
    ];
    const BOUNDS: [Option<Bound<'static>>; 3] = [
        Some(Bound {
            local_port: 68,
            remote_port: 67,
            peers: Peers::Unknown,
        }),
        None,
        Some(Bound {
            local_port: 51_000,
            remote_port: 53,
            peers: Peers::Among(&SERVERS),
        }),
    ];
    const NOBODY: Asked = Asked([None; ARP_QUESTIONS], None);
    /// Un message DHCP parti en diffusion une seconde plus tôt.
    const DISCOVERING: Asked = Asked([None; ARP_QUESTIONS], Some((EVERYONE, 9_000)));
    const KNOWN: Known<'static> = Known {
        mac: MAC,
        address: Some(US),
        now_ms: 10_000,
        tcp: &FLOWS,
        udp: &BOUNDS,
        asked: &NOBODY,
    };
    /// Une adresse, rien d'ouvert.
    const NOTHING: Known<'static> = Known {
        tcp: &[],
        udp: &[],
        ..KNOWN
    };
    /// Avant le bail : le DHCP seul.
    const STARTING: Known<'static> = Known {
        address: None,
        tcp: &[],
        asked: &DISCOVERING,
        ..KNOWN
    };
    /// Une adresse, et une demande DHCP en diffusion en cours.
    const REBINDING: Known<'static> = Known {
        asked: &DISCOVERING,
        ..KNOWN
    };

    impl Known<'_> {
        fn admits(&self, frame: &[u8]) -> bool {
            let passed = self.pass(frame);
            if let Some(passed) = &passed {
                assert_eq!(passed.bytes(), frame);
            }
            passed.is_some()
        }
    }

    /// Une trame Ethernet d'ethertype `ethertype`, pour `to`.
    fn ethernet_to(to: [u8; 6], ethertype: [u8; 2], payload: &[u8]) -> Vec<u8> {
        [&to[..], &ROUTER_MAC, &ethertype, payload].concat()
    }

    fn ethernet(ethertype: [u8; 2], payload: &[u8]) -> Vec<u8> {
        ethernet_to(MAC, ethertype, payload)
    }

    /// Un paquet IPv4 (sans somme : le filtre ne la juge pas, la pile oui).
    fn ipv4(from: Ipv4Addr, to: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
        let total = (20 + payload.len()) as u16;
        let mut packet = vec![0x45, 0];
        packet.extend(total.to_be_bytes());
        packet.extend([0, 0, 0, 0, 64, protocol, 0, 0]);
        packet.extend(from.octets());
        packet.extend(to.octets());
        packet.extend(payload);
        packet
    }

    fn frame(from: Ipv4Addr, protocol: u8, payload: &[u8]) -> Vec<u8> {
        ethernet([0x08, 0x00], &ipv4(from, US, protocol, payload))
    }

    /// Le début d'un segment TCP ou d'un datagramme UDP : les ports, puis
    /// de quoi faire un en-tête.
    fn transport(from: u16, to: u16) -> Vec<u8> {
        let mut bytes = vec![0; 20];
        bytes[0..2].copy_from_slice(&from.to_be_bytes());
        bytes[2..4].copy_from_slice(&to.to_be_bytes());
        bytes[12] = 0x50;
        bytes
    }

    /// Une erreur ICMP de type `kind` citant `cited` (un paquet à nous).
    fn icmp_error(kind: u8, cited: &[u8]) -> Vec<u8> {
        [&[kind, 1, 0, 0, 0, 0, 0, 0][..], cited].concat()
    }

    /// Ce que nous aurions envoyé : en-tête IPv4 et huit octets.
    fn sent(to: Ipv4Addr, protocol: u8, from_port: u16, to_port: u16) -> Vec<u8> {
        let mut packet = ipv4(US, to, protocol, &transport(from_port, to_port));
        packet.truncate(28);
        packet
    }

    /// Le corps d'une trame ARP : `operation`, de `sender` pour `target`.
    fn arp_body(operation: u16, sender: ([u8; 6], Ipv4Addr), target: Ipv4Addr) -> Vec<u8> {
        let [o0, o1] = operation.to_be_bytes();
        [
            &[0, 1, 0x08, 0x00, 6, 4, o0, o1][..],
            &sender.0,
            &sender.1.octets(),
            &[0; 6],
            &target.octets(),
        ]
        .concat()
    }

    fn arp_request(to: [u8; 6], sender: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
        ethernet_to(to, [0x08, 0x06], &arp_body(1, (ROUTER_MAC, sender), target))
    }

    fn arp_reply(to: [u8; 6], sender: Ipv4Addr, target: Ipv4Addr) -> Vec<u8> {
        ethernet_to(to, [0x08, 0x06], &arp_body(2, (ROUTER_MAC, sender), target))
    }

    /// Les questions ARP que nous aurions posées à `targets`, à `at_ms`.
    fn asked(targets: &[Ipv4Addr], at_ms: u64) -> Asked {
        let mut asked = Asked::default();
        for target in targets {
            let question = ethernet_to(BROADCAST, [0x08, 0x06], &arp_body(1, (MAC, US), *target));
            asked.note(&question, at_ms);
        }
        asked
    }

    #[test]
    fn nothing_passes_by_default() {
        assert!(!KNOWN.admits(&ethernet([0x86, 0xdd], &[0x60; 40])), "IPv6");
        assert!(!KNOWN.admits(&ethernet([0x88, 0x8e], &[1; 40])), "EAPOL");
        assert!(!KNOWN.admits(&[]));
        let question = arp_request(BROADCAST, ROUTER, US);
        assert!(KNOWN.admits(&question));
        assert!(!KNOWN.admits(&question[..13]), "en-tête Ethernet tronqué");
        for protocol in 0..=255 {
            for payload in [transport(443, 50_000), transport(67, 68)] {
                let any = frame(PEER, protocol, &payload);
                assert!(!NOTHING.admits(&any), "{protocol}");
            }
        }
    }

    #[test]
    fn a_frame_for_someone_else_is_dropped() {
        // F4 : ni l'adresse matérielle ni l'adresse IP de destination
        // n'étaient lues ; la pile jetait ces trames, mais elles tenaient
        // une place dans la file.
        let segment = transport(443, 50_000);
        let ours = ipv4(PEER, US, 6, &segment);
        assert!(KNOWN.admits(&ethernet([0x08, 0x00], &ours)));
        let other_mac = [2, 0, 0, 0, 0, 0x31];
        assert!(!KNOWN.admits(&ethernet_to(other_mac, [0x08, 0x00], &ours)));
        assert!(
            !KNOWN.admits(&ethernet_to(BROADCAST, [0x08, 0x00], &ours)),
            "TCP en diffusion"
        );
        assert!(
            !KNOWN.admits(&ethernet_to([0x01, 0, 0x5e, 0, 0, 1], [0x08, 0x00], &ours)),
            "multidiffusion"
        );
        for to in [
            OTHER,
            EVERYONE,
            Ipv4Addr::new(10, 0, 2, 255),
            Ipv4Addr::UNSPECIFIED,
        ] {
            let theirs = ipv4(PEER, to, 6, &segment);
            assert!(!KNOWN.admits(&ethernet([0x08, 0x00], &theirs)), "{to}");
        }
        // Sans adresse, aucun segment n'est pour nous.
        let unsettled = Known {
            address: None,
            ..KNOWN
        };
        assert!(!unsettled.admits(&ethernet([0x08, 0x00], &ours)));
        // Une réponse DNS : à notre adresse, pas à une autre ni à tous.
        let answer = transport(53, 51_000);
        assert!(KNOWN.admits(&ethernet([0x08, 0x00], &ipv4(SERVERS[0], US, 17, &answer))));
        for to in [OTHER, EVERYONE] {
            let theirs = ipv4(SERVERS[0], to, 17, &answer);
            assert!(!KNOWN.admits(&ethernet([0x08, 0x00], &theirs)), "{to}");
            assert!(!KNOWN.admits(&ethernet_to(BROADCAST, [0x08, 0x00], &theirs)));
        }
        assert!(!KNOWN.admits(&ethernet_to(
            BROADCAST,
            [0x08, 0x00],
            &ipv4(SERVERS[0], US, 17, &answer)
        )));
        // De l'ARP pour une autre carte.
        assert!(!KNOWN.admits(&arp_request(other_mac, ROUTER, US)));
    }

    #[test]
    fn arp_passes_only_as_a_question_about_us_or_an_answer_we_await() {
        // F3 : tout l'ARP passait.
        // Une question sur notre adresse, à tous ou à nous seuls.
        for to in [BROADCAST, MAC] {
            assert!(KNOWN.admits(&arp_request(to, ROUTER, US)));
            assert!(NOTHING.admits(&arp_request(to, ROUTER, US)));
        }
        // Sur l'adresse d'un autre ; sans adresse, sur n'importe laquelle.
        assert!(!KNOWN.admits(&arp_request(BROADCAST, ROUTER, OTHER)));
        assert!(!KNOWN.admits(&arp_request(BROADCAST, US, ROUTER)));
        assert!(!STARTING.admits(&arp_request(BROADCAST, ROUTER, US)));
        assert!(!STARTING.admits(&arp_request(BROADCAST, ROUTER, Ipv4Addr::UNSPECIFIED)));
        // Une réponse que rien n'a demandée.
        assert!(!KNOWN.admits(&arp_reply(MAC, ROUTER, US)));
        // Demandée : elle passe, et dit de qui elle est.
        let pending = asked(&[ROUTER], 9_000);
        let waiting = Known {
            asked: &pending,
            ..KNOWN
        };
        let reply = arp_reply(MAC, ROUTER, US);
        assert_eq!(waiting.pass(&reply).unwrap().answers(), Some(ROUTER));
        assert_eq!(
            waiting
                .pass(&arp_request(MAC, ROUTER, US))
                .unwrap()
                .answers(),
            None
        );
        // D'un autre que celui à qui la question est posée ; pour un
        // autre que nous ; à tous.
        assert!(!waiting.admits(&arp_reply(MAC, PEER, US)));
        assert!(!waiting.admits(&arp_reply(MAC, ROUTER, OTHER)));
        assert!(!waiting.admits(&arp_reply(BROADCAST, ROUTER, US)));
        // Trop tard.
        let just = Known {
            now_ms: 9_000 + ARP_ANSWER_MS,
            ..waiting
        };
        assert!(just.admits(&reply));
        let late = Known {
            now_ms: 9_000 + ARP_ANSWER_MS + 1,
            ..waiting
        };
        assert!(!late.admits(&reply));
        // Une réponse par question.
        let mut once = pending;
        once.answered(ROUTER);
        let answered = Known {
            asked: &once,
            ..KNOWN
        };
        assert!(!answered.admits(&reply));
        // Ni autre opération, ni autre matériel, ni trame tronquée.
        for operation in [0, 3, 4, 8, 0x0100, 0x0201, u16::MAX] {
            let body = arp_body(operation, (ROUTER_MAC, ROUTER), US);
            assert!(
                !waiting.admits(&ethernet([0x08, 0x06], &body)),
                "{operation}"
            );
        }
        let body = arp_body(1, (ROUTER_MAC, ROUTER), US);
        for at in 0..6 {
            let mut other = body.clone();
            other[at] ^= 0x10;
            assert!(!KNOWN.admits(&ethernet([0x08, 0x06], &other)), "octet {at}");
        }
        for length in 0..body.len() {
            assert!(
                !KNOWN.admits(&ethernet([0x08, 0x06], &body[..length])),
                "{length}"
            );
        }
        // Le bourrage d'Ethernet ne gêne pas.
        let padded = [&body[..], &[0; 18]].concat();
        assert!(KNOWN.admits(&ethernet([0x08, 0x06], &padded)));
    }

    #[test]
    fn the_questions_we_ask_are_noted_and_bounded() {
        let mut asked = Asked::default();
        // Rien d'autre qu'une question ARP n'est noté.
        asked.note(&arp_reply(BROADCAST, US, ROUTER), 0);
        asked.note(&frame(PEER, 6, &transport(443, 50_000)), 0);
        asked.note(&[], 0);
        asked.note(&ethernet([0x08, 0x06], &[0; 27]), 0);
        assert!(asked.0.iter().all(Option::is_none));
        // Une question posée deux fois tient une place, à l'heure de la
        // dernière.
        asked.note(&arp_request(BROADCAST, US, ROUTER), 100);
        asked.note(&arp_request(BROADCAST, US, ROUTER), 1_100);
        assert_eq!(asked.0.iter().flatten().count(), 1);
        assert!(asked.expects(ROUTER, 1_100 + ARP_ANSWER_MS));
        assert!(!asked.expects(ROUTER, 1_101 + ARP_ANSWER_MS));
        assert!(!asked.expects(PEER, 1_100));
        // La table est bornée : pleine, la plus ancienne cède.
        let host = |n: u8| Ipv4Addr::new(10, 0, 2, n);
        for n in 0..ARP_QUESTIONS as u8 {
            asked.note(
                &arp_request(BROADCAST, US, host(100 + n)),
                2_000 + u64::from(n),
            );
        }
        assert_eq!(asked.0.iter().flatten().count(), ARP_QUESTIONS);
        assert!(!asked.expects(ROUTER, 2_000), "la plus ancienne a cédé");
        for n in 0..ARP_QUESTIONS as u8 {
            assert!(asked.expects(host(100 + n), 2_010));
        }
        asked.note(&arp_request(BROADCAST, US, ROUTER), 2_020);
        assert!(asked.expects(ROUTER, 2_020));
        assert!(!asked.expects(host(100), 2_020));
        assert!(asked.expects(host(101), 2_020));
        // Répondue, oubliée.
        asked.answered(ROUTER);
        assert!(!asked.expects(ROUTER, 2_020));
        assert_eq!(asked.0.iter().flatten().count(), ARP_QUESTIONS - 1);
    }

    #[test]
    fn a_tcp_segment_passes_only_for_a_known_connection() {
        let segment = |from, from_port, to_port| frame(from, 6, &transport(from_port, to_port));
        assert!(KNOWN.admits(&segment(PEER, 443, 50_000)));
        assert!(KNOWN.admits(&segment(OTHER, 22, 50_001)));
        // Chaque terme du triplet compte.
        assert!(!KNOWN.admits(&segment(OTHER, 443, 50_000)), "autre adresse");
        assert!(
            !KNOWN.admits(&segment(PEER, 444, 50_000)),
            "autre port du pair"
        );
        assert!(
            !KNOWN.admits(&segment(PEER, 443, 50_001)),
            "autre port local"
        );
        assert!(!KNOWN.admits(&segment(PEER, 50_000, 443)), "ports échangés");
        assert!(
            !KNOWN.admits(&segment(PEER, 22, 50_001)),
            "connexions croisées"
        );
        // Un `SYN` vers une porte quelconque : rien.
        let mut syn = transport(40_000, 8080);
        syn[13] = 0x02;
        assert!(!KNOWN.admits(&frame(PEER, 6, &syn)));
        // Trop court pour porter des ports.
        assert!(!KNOWN.admits(&frame(PEER, 6, &[0x01, 0xbb, 0xc3])));
        assert!(KNOWN.admits(&frame(PEER, 6, &[0x01, 0xbb, 0xc3, 0x50])));
    }

    #[test]
    fn a_datagram_passes_only_from_the_peer_it_is_awaited_from() {
        // F1, F2 : seul le port de destination comptait.
        let datagram = |from, from_port, to_port| frame(from, 17, &transport(from_port, to_port));
        // DNS : d'un serveur du bail, port 53, vers le port de la question.
        for server in SERVERS {
            assert!(KNOWN.admits(&datagram(server, 53, 51_000)));
            assert!(!KNOWN.admits(&datagram(server, 5353, 51_000)));
            assert!(!KNOWN.admits(&datagram(server, 53, 51_001)));
            assert!(!KNOWN.admits(&datagram(server, 53, 68)));
            assert!(!KNOWN.admits(&datagram(server, 67, 51_000)));
        }
        assert!(!KNOWN.admits(&datagram(PEER, 53, 51_000)), "pas un serveur");
        assert!(!KNOWN.admits(&datagram(ROUTER, 53, 51_000)));
        // DHCP, une demande en cours : du port 67 vers le port 68, et de
        // rien d'autre.
        assert!(REBINDING.admits(&datagram(ROUTER, 67, 68)));
        assert!(REBINDING.admits(&datagram(PEER, 67, 68)), "serveur inconnu");
        for from_port in [0, 53, 66, 68, 40_000, u16::MAX] {
            assert!(
                !REBINDING.admits(&datagram(ROUTER, from_port, 68)),
                "{from_port}"
            );
        }
        for to_port in [0, 53, 67, 69, 51_000] {
            assert!(
                !REBINDING.admits(&datagram(ROUTER, 67, to_port)),
                "{to_port}"
            );
        }
        assert!(!REBINDING.admits(&frame(ROUTER, 17, &[0, 67, 0])));
        // Un port TCP connu n'ouvre rien en UDP, ni l'inverse.
        assert!(!REBINDING.admits(&frame(PEER, 17, &transport(443, 50_000))));
        assert!(!REBINDING.admits(&frame(ROUTER, 6, &transport(67, 68))));
        assert!(!REBINDING.admits(&frame(SERVERS[0], 6, &transport(53, 51_000))));
    }

    #[test]
    fn the_dhcp_answer_passes_before_we_have_an_address() {
        let offer = transport(67, 68);
        let to = |mac, address| ethernet_to(mac, [0x08, 0x00], &ipv4(ROUTER, address, 17, &offer));
        // Sans adresse : à tous, ou à l'adresse offerte (pas encore nôtre).
        assert!(STARTING.admits(&to(BROADCAST, EVERYONE)));
        assert!(STARTING.admits(&to(MAC, US)));
        assert!(STARTING.admits(&to(MAC, OTHER)));
        assert!(STARTING.admits(&to(BROADCAST, US)));
        // Avec une adresse : à nous, ou à tous ; pas à un autre.
        assert!(REBINDING.admits(&to(MAC, US)));
        assert!(REBINDING.admits(&to(BROADCAST, EVERYONE)));
        assert!(REBINDING.admits(&to(MAC, EVERYONE)));
        assert!(!REBINDING.admits(&to(MAC, OTHER)));
        assert!(!REBINDING.admits(&to(BROADCAST, OTHER)));
        assert!(
            !REBINDING.admits(&to(BROADCAST, US)),
            "notre adresse, en diffusion"
        );
        // Rien d'autre n'entre avant le bail.
        let other = transport(53, 51_000);
        assert!(!STARTING.admits(&ethernet([0x08, 0x00], &ipv4(SERVERS[0], US, 17, &other))));
        assert!(!STARTING.admits(&ethernet(
            [0x08, 0x00],
            &ipv4(ROUTER, US, 17, &transport(40_000, 68))
        )));
    }

    #[test]
    fn a_dhcp_message_passes_only_as_an_answer_and_from_whom_we_asked() {
        // N3 : pendant le bail, rien n'était demandé et tout ce qui venait
        // du port 67 entrait.
        let message = transport(67, 68);
        let from = |src, dst| ethernet_to(MAC, [0x08, 0x00], &ipv4(src, dst, 17, &message));
        let ours = |to| {
            ethernet_to(
                BROADCAST,
                [0x08, 0x00],
                &ipv4(US, to, 17, &transport(68, 67)),
            )
        };
        fn at(asked: &Asked, now_ms: u64) -> Known<'_> {
            Known {
                now_ms,
                asked,
                ..KNOWN
            }
        }
        // Rien de demandé : rien n'entre, avec ou sans adresse.
        assert!(!KNOWN.admits(&from(ROUTER, US)));
        assert!(!KNOWN.admits(&from(ROUTER, EVERYONE)));
        let unasked = Known {
            asked: &NOBODY,
            ..STARTING
        };
        assert!(!unasked.admits(&from(ROUTER, EVERYONE)));
        // Demandé en diffusion : de n'importe qui, dix secondes.
        let mut asked = Asked::default();
        asked.note(&ours(EVERYONE), 1_000);
        assert_eq!(asked.1, Some((EVERYONE, 1_000)));
        for src in [ROUTER, OTHER] {
            assert!(at(&asked, 1_000).admits(&from(src, US)));
            assert!(at(&asked, 1_000 + DHCP_ANSWER_MS).admits(&from(src, US)));
            assert!(!at(&asked, 1_001 + DHCP_ANSWER_MS).admits(&from(src, US)));
        }
        // Demandé au serveur du bail (renouvellement) : de lui seul.
        asked.note(&ours(ROUTER), 50_000);
        assert_eq!(asked.1, Some((ROUTER, 50_000)));
        assert!(at(&asked, 50_100).admits(&from(ROUTER, US)));
        assert!(!at(&asked, 50_100).admits(&from(OTHER, US)));
        assert!(!at(&asked, 50_100).admits(&from(EVERYONE, US)));
        assert!(!at(&asked, 50_001 + DHCP_ANSWER_MS).admits(&from(ROUTER, US)));
        // Seul un message DHCP de la pile ouvre la fenêtre : ni un autre
        // datagramme, ni un segment TCP des mêmes ports, ni une trame
        // tronquée.
        let mut asked = Asked::default();
        let sent = |protocol, from_port, to_port| {
            ethernet_to(
                BROADCAST,
                [0x08, 0x00],
                &ipv4(US, EVERYONE, protocol, &transport(from_port, to_port)),
            )
        };
        asked.note(&sent(17, 68, 53), 0);
        asked.note(&sent(17, 67, 68), 0);
        asked.note(&sent(17, 67, 67), 0);
        asked.note(&sent(6, 68, 67), 0);
        asked.note(&ethernet_to(BROADCAST, [0x08, 0x00], &[0x45; 21]), 0);
        asked.note(&arp_request(BROADCAST, US, ROUTER), 0);
        assert_eq!(asked.1, None);
        assert_eq!(DHCP_ANSWER_MS, 10_000);
    }

    #[test]
    fn fragments_and_broken_packets_are_dropped() {
        let whole = frame(PEER, 6, &transport(443, 50_000));
        assert!(KNOWN.admits(&whole));
        // « D'autres fragments suivent », puis un décalage non nul.
        let mut more = whole.clone();
        more[14 + 6] = 0x20;
        assert!(!KNOWN.admits(&more));
        let mut later = whole.clone();
        later[14 + 7] = 0x01;
        assert!(!KNOWN.admits(&later));
        // Version, longueur d'en-tête, longueur totale.
        let mut version = whole.clone();
        version[14] = 0x65;
        assert!(!KNOWN.admits(&version));
        let mut short_header = whole.clone();
        short_header[14] = 0x44;
        assert!(!KNOWN.admits(&short_header));
        let mut long = whole.clone();
        long[14 + 3] = 0xff;
        assert!(!KNOWN.admits(&long), "plus long que la trame");
        assert!(!KNOWN.admits(&whole[..14 + 19]), "en-tête IPv4 tronqué");
        // Des options IPv4 décalent les ports : ils sont lus où ils sont.
        let mut options = vec![0x46, 0, 0, 44, 0, 0, 0, 0, 64, 6, 0, 0];
        options.extend(PEER.octets());
        options.extend(US.octets());
        options.extend([1, 1, 1, 1]);
        options.extend(transport(443, 50_000));
        assert!(KNOWN.admits(&ethernet([0x08, 0x00], &options)));
        options[20..24].copy_from_slice(&[0x01, 0xbb, 0xc3, 0x50]);
        options[24..28].copy_from_slice(&[0, 0, 0, 0]);
        assert!(!KNOWN.admits(&ethernet([0x08, 0x00], &options)));
    }

    #[test]
    fn icmp_never_passes() {
        // F6 : `smoltcp` ne fait rien des erreurs ICMP ; aucune n'entre,
        // pas même celle qui cite exactement ce que nous avons envoyé.
        let cited = [
            sent(PEER, 6, 50_000, 443),
            sent(OTHER, 6, 50_001, 22),
            sent(SERVERS[0], 17, 51_000, 53),
            Vec::new(),
        ];
        for kind in 0..=255 {
            for cited in &cited {
                for from in [PEER, ROUTER, SERVERS[0]] {
                    let message = frame(from, 1, &icmp_error(kind, cited));
                    assert!(!KNOWN.admits(&message), "{kind}");
                }
            }
        }
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, bound: usize) -> usize {
            (self.next() % bound as u64) as usize
        }
    }

    #[test]
    fn hostile_frames_never_panic_and_nothing_passes_unasked() {
        // Graine fixe : des trames valables abîmées (octets changés,
        // coupées) et des suites au hasard. Jamais de panique ; quand rien
        // n'est ouvert, rien ne passe qu'une question ARP sur notre
        // adresse ; ce qui passe nous est toujours adressé.
        let mut pending = asked(&[ROUTER], 9_500);
        pending.1 = Some((EVERYONE, 9_500));
        let waiting = Known {
            asked: &pending,
            ..KNOWN
        };
        let seeds = [
            frame(PEER, 6, &transport(443, 50_000)),
            frame(SERVERS[0], 17, &transport(53, 51_000)),
            frame(ROUTER, 17, &transport(67, 68)),
            frame(PEER, 1, &icmp_error(3, &sent(PEER, 6, 50_000, 443))),
            arp_request(BROADCAST, ROUTER, US),
            arp_reply(MAC, ROUTER, US),
        ];
        for seed in &seeds[..3] {
            assert!(waiting.admits(seed));
        }
        assert!(!waiting.admits(&seeds[3]));
        assert!(waiting.admits(&seeds[4]) && waiting.admits(&seeds[5]));
        let rounds = if cfg!(miri) { 500 } else { 200_000 };
        let mut rng = Rng(0x6669_6c74_7265_0001);
        let (mut passed, mut dropped) = (0_u32, 0_u32);
        let mut asked = Asked::default();
        for round in 0..rounds {
            let mut bytes = if rng.below(8) == 0 {
                (0..rng.below(80)).map(|_| rng.next() as u8).collect()
            } else {
                seeds[rng.below(seeds.len())].clone()
            };
            for _ in 0..rng.below(4) {
                if rng.below(4) == 0 {
                    bytes.truncate(rng.below(bytes.len() + 1));
                } else if !bytes.is_empty() {
                    let at = rng.below(bytes.len());
                    bytes[at] = rng.next() as u8;
                }
            }
            if waiting.admits(&bytes) {
                passed += 1;
                let to = &bytes[0..6];
                assert!(to == MAC || to == BROADCAST);
            } else {
                dropped += 1;
            }
            let question = bytes.len() >= 14 + 28
                && (bytes[0..6] == MAC || bytes[0..6] == BROADCAST)
                && bytes[12..22] == [0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 1]
                && bytes[38..42] == US.octets();
            assert_eq!(NOTHING.admits(&bytes), question);
            assert!(!STARTING.admits(&bytes) || bytes[23] == 17);
            // Noter une trame hostile comme si nous l'émettions : jamais
            // de panique, jamais plus de places que la table n'en a.
            asked.note(&bytes, round);
            assert!(asked.0.iter().flatten().count() <= ARP_QUESTIONS);
        }
        if !cfg!(miri) {
            assert!(passed > 20_000 && dropped > 20_000, "{passed} {dropped}");
        }
    }
}
