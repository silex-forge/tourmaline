//! Trames hostiles : aléatoires, tronquées ou retournées, données à la pile
//! en pleine recherche d'adresse ; elle ne doit jamais paniquer, et ne
//! retient jamais plus de trames que sa borne.

#![allow(
    clippy::unwrap_used,
    clippy::arithmetic_side_effects,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation,
    reason = "essais : données maîtrisées"
)]

use tourmaline_link::{Instant, Link, LinkError, LinkKind, MacAddress};
use tourmaline_manager::IpLayer;
use tourmaline_stack::{MAX_PENDING_FRAMES, Stack};

const MAC: MacAddress = MacAddress([0x02, 0, 0, 0, 0, 0x30]);

/// Lien qui avale tout ce qu'on lui envoie et compte.
#[derive(Default)]
struct Sink {
    sent: usize,
}

impl Link for Sink {
    fn kind(&self) -> LinkKind {
        LinkKind::Ethernet
    }
    fn mac(&self) -> MacAddress {
        MAC
    }
    fn is_up(&self) -> bool {
        true
    }
    fn transmit(&mut self, _: &[u8]) -> Result<(), LinkError> {
        self.sent += 1;
        Ok(())
    }
    fn receive(&mut self, _: &mut [u8]) -> Option<usize> {
        None
    }
}

/// Générateur déterministe (xorshift64*).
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

/// Une trame Ethernet IPv4/UDP vers le port DHCP du client, sinon
/// aléatoire, de longueur quelconque jusqu'à 1 514 octets.
fn hostile_frame(rng: &mut Rng) -> Vec<u8> {
    let len = rng.below(1_515);
    let mut frame: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
    if len >= 42 && rng.below(2) == 0 {
        frame[..6].copy_from_slice(&MAC.0);
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        frame[14] = 0x45;
        frame[23] = 17;
        frame[36..38].copy_from_slice(&68_u16.to_be_bytes());
    }
    frame
}

#[test]
fn hostile_frames_never_make_the_stack_panic() {
    let mut rng = Rng(0x7041_524d_414c_494e);
    let mut stack = Stack::new(MAC, Box::new(|out: &mut [u8]| out.fill(0x5a)));
    let mut link = Sink::default();
    stack.start(Instant::from_millis(0));
    for round in 0..2_000_u64 {
        for _ in 0..rng.below(8) {
            stack.deliver(&hostile_frame(&mut rng));
        }
        assert_eq!(
            stack.poll(Instant::from_millis(round * 50), &mut link),
            None
        );
    }
    // La pile a bien travaillé : des DHCPDISCOVER sont partis.
    assert!(link.sent > 0);
}

#[test]
fn received_frames_are_bounded_and_dropped_when_stopped() {
    let mut stack = Stack::new(MAC, Box::new(|out: &mut [u8]| out.fill(0x5a)));
    let mut link = Sink::default();
    // Une trame que le filtre laisse passer avant le bail : une réponse
    // de DHCP (du port 67 vers le port 68), à tous.
    let dhcp = |length: usize| {
        let mut frame = vec![0_u8; length];
        frame[0..6].fill(0xff);
        frame[12..14].copy_from_slice(&[0x08, 0x00]);
        let total = u16::try_from(length - 14).unwrap();
        frame[14] = 0x45;
        frame[16..18].copy_from_slice(&total.to_be_bytes());
        frame[23] = 17;
        frame[30..34].fill(0xff);
        frame[34..38].copy_from_slice(&[0, 67, 0, 68]);
        frame
    };
    let (answer, large) = (dhcp(60), dhcp(2_000));
    // Arrêtée, la pile n'accepte rien, et ne compte rien.
    stack.deliver(&answer);
    stack.deliver(&[0; 60]);
    assert_eq!((stack.pending_frames(), stack.refused_frames()), (0, 0));
    stack.start(Instant::from_millis(0));
    // Tant que la pile n'a rien demandé au DHCP, sa « réponse » n'entre
    // pas non plus (N3) ; la demande partie, elle est attendue.
    stack.deliver(&answer);
    assert_eq!((stack.pending_frames(), stack.refused_frames()), (0, 1));
    assert_eq!(stack.poll(Instant::from_millis(0), &mut link), None);
    assert!(link.sent >= 1, "la demande DHCP est partie");
    let refused = stack.refused_frames();
    // Ce que personne n'a demandé n'est même pas gardé ; c'est compté
    // (F8). De l'ARP sans adresse à nous, un autre port que 67, une trame
    // pour une autre carte.
    let mut arp = [0_u8; 60];
    arp[0..6].fill(0xff);
    arp[12..22].copy_from_slice(&[0x08, 0x06, 0, 1, 0x08, 0x00, 6, 4, 0, 1]);
    let mut other_port = dhcp(60);
    other_port[35] = 66;
    let mut other_card = dhcp(60);
    other_card[0..6].copy_from_slice(&[2, 0, 0, 0, 0, 0x99]);
    for (count, frame) in [&[0; 60][..], &arp, &other_port, &other_card]
        .into_iter()
        .enumerate()
    {
        stack.deliver(frame);
        assert_eq!(stack.pending_frames(), 0, "{count}");
        assert_eq!(stack.refused_frames(), refused + count as u64 + 1);
    }
    // N11 : rien de tout cela ne nous était adressé (diffusion, autre
    // carte) — le bruit d'un réseau ordinaire. Ce qui visait notre carte
    // est compté à part.
    assert_eq!(stack.refused_frames_for_us(), 0);
    let mut aimed = other_port.clone();
    aimed[0..6].copy_from_slice(&MAC.0);
    stack.deliver(&aimed);
    assert_eq!(stack.refused_frames_for_us(), 1);
    assert_eq!(stack.refused_frames(), refused + 5);
    let refused = refused + 1;
    // Une trame trop grande n'est pas gardée, même attendue.
    stack.deliver(&large);
    assert_eq!(
        (stack.pending_frames(), stack.refused_frames()),
        (0, refused + 4)
    );
    for _ in 0..(MAX_PENDING_FRAMES * 4) {
        stack.deliver(&answer);
    }
    assert_eq!(stack.pending_frames(), MAX_PENDING_FRAMES);
    stack.deliver(&large);
    assert_eq!(stack.pending_frames(), MAX_PENDING_FRAMES);
    // Ni la file pleine ni la trame trop grande ne sont des refus du
    // filtre.
    assert_eq!(stack.refused_frames(), refused + 4);
    let sent = link.sent;
    stack.stop();
    assert_eq!(stack.pending_frames(), 0);
    assert_eq!(stack.poll(Instant::from_millis(0), &mut link), None);
    assert_eq!(link.sent, sent);
}
