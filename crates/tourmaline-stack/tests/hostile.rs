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
    // Arrêtée, la pile n'accepte rien.
    stack.deliver(&[0; 60]);
    stack.start(Instant::from_millis(0));
    for _ in 0..(MAX_PENDING_FRAMES * 4) {
        stack.deliver(&[0; 60]);
    }
    assert_eq!(stack.pending_frames(), MAX_PENDING_FRAMES);
    stack.deliver(&[0; 2_000]);
    assert_eq!(stack.pending_frames(), MAX_PENDING_FRAMES);
    stack.stop();
    assert_eq!(stack.pending_frames(), 0);
    assert_eq!(stack.poll(Instant::from_millis(0), &mut link), None);
    assert_eq!(link.sent, 0);
}
