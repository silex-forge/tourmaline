//! Scénarios Wi-Fi : des points d'accès imaginaires qui mènent la vraie
//! poignée de main WPA2, le faux pilote, le vrai supplicant, la vraie pile
//! smoltcp et le vrai gestionnaire.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "essais : un échec doit paniquer, les données sont maîtrisées"
)]

use tourmaline_link::{Bss, Instant, MacAddress, Security, Ssid};
use tourmaline_manager::machine::{Failure, Phase, PromptReason, Timeouts};
use tourmaline_manager::{
    Announcement, ConnectError, Event, Manager, Passphrase, PassphraseRequest, Profile, SecretId,
    SecretStore, VolatileSecrets,
};
use tourmaline_sim::{AccessPoint, CounterNonces, Lan, LanConfig, SimWifi, WifiHandle};
use tourmaline_stack::Stack;
use tourmaline_wpa::Wpa2Supplicant;

const MAC: MacAddress = MacAddress([0x02, 0, 0, 0, 0, 0x20]);
/// Une clé donnée telle quelle (64 chiffres hexadécimaux) : pas de PBKDF2,
/// l'essai qui s'en sert reste jouable sous Miri.
const RAW_PSK: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

type WifiManager = Manager<SimWifi, Wpa2Supplicant<CounterNonces>, Stack, VolatileSecrets>;

fn ssid(name: &str) -> Ssid {
    Ssid::new(name.as_bytes()).unwrap()
}

fn ap(last: u8, name: &str, signal_dbm: i8, passphrase: Option<&str>) -> AccessPoint {
    let security = if passphrase.is_some() {
        Security::Wpa2Personal
    } else {
        Security::Open
    };
    AccessPoint::new(
        Bss {
            bssid: MacAddress([0x02, 0xaa, 0, 0, 0, last]),
            ssid: ssid(name),
            channel: 6,
            signal_dbm,
            security,
            rsne: passphrase.map(|_| tourmaline_link::RSNE_WPA2_PSK_CCMP.to_vec()),
        },
        passphrase.map(str::as_bytes),
        Lan::new(LanConfig::default()),
    )
}

fn manager(aps: Vec<AccessPoint>) -> (WifiManager, WifiHandle) {
    let (link, handle) = SimWifi::new(MAC, aps);
    let auth = Wpa2Supplicant::new(CounterNonces::new(0x3c));
    let manager = Manager::new(
        link,
        auth,
        Stack::new(MAC, tourmaline_sim::SeededEntropy::boxed(0x5eed)),
        VolatileSecrets::default(),
        Timeouts::default(),
    );
    (manager, handle)
}

fn events(manager: &mut WifiManager) -> Vec<Event> {
    let mut all = Vec::new();
    while let Some(event) = manager.next_event() {
        all.push(event);
    }
    all
}

/// Fait tourner par pas de 10 ms jusqu'à ce que `done` soit vrai.
fn run_until(
    manager: &mut WifiManager,
    from: u64,
    span: u64,
    mut done: impl FnMut(&mut WifiManager) -> bool,
) -> u64 {
    let mut now = from;
    while now < from + span {
        manager.poll(Instant::from_millis(now));
        if done(manager) {
            return now;
        }
        now += 10;
    }
    panic!("rien atteint en {span} ms ; état : {:?}", manager.status());
}

fn connected(m: &mut WifiManager) -> bool {
    m.status().phase == Phase::Connected
}

#[test]
fn scan_lists_visible_networks_strongest_first() {
    let (mut manager, _handle) = manager(vec![
        ap(1, "Voisin", -70, Some("voisin-secret")),
        ap(2, "Café", -40, None),
        ap(3, "Maison", -55, Some("cle-de-maison")),
    ]);
    run_until(&mut manager, 0, 1_000, |m| !m.networks().is_empty());
    let names: Vec<_> = manager.networks().iter().map(|b| b.ssid).collect();
    assert_eq!(names, vec![ssid("Café"), ssid("Maison"), ssid("Voisin")]);
    assert!(events(&mut manager).contains(&Event::ScanCompleted));
    // Aucun réseau connu : on ne se connecte à rien.
    assert_eq!(manager.status().phase, Phase::Disconnected);
}

#[test]
fn known_open_network_is_joined_automatically() {
    let (mut manager, _handle) = manager(vec![ap(2, "Café", -40, None)]);
    manager.add_profile(Profile::wifi(ssid("Café"), Security::Open));
    run_until(&mut manager, 0, 5_000, connected);
    assert_eq!(manager.status().ssid, Some(ssid("Café")));
    assert!(manager.status().address.is_some());
}

#[test]
fn the_strongest_known_network_wins() {
    let (mut manager, handle) = manager(vec![
        ap(1, "Maison", -75, Some("cle-de-maison")),
        ap(2, "Bureau", -45, Some("cle-du-bureau")),
        ap(3, "Inconnu", -20, None),
    ]);
    for (name, key) in [("Maison", "cle-de-maison"), ("Bureau", "cle-du-bureau")] {
        manager.add_profile(Profile::wifi(ssid(name), Security::Wpa2Personal));
        manager
            .secrets_mut()
            .store(
                &SecretId::wifi(&ssid(name)),
                &Passphrase::new(key.as_bytes()).unwrap(),
            )
            .unwrap();
    }
    run_until(&mut manager, 0, 5_000, connected);
    assert_eq!(manager.status().ssid, Some(ssid("Bureau")));
    assert_eq!(
        handle.associated(),
        Some(MacAddress([0x02, 0xaa, 0, 0, 0, 2]))
    );
}

#[test]
fn missing_passphrase_is_asked_then_remembered_once_accepted() {
    let (mut manager, _handle) = manager(vec![ap(3, "Maison", -55, Some("cle-de-maison"))]);
    run_until(&mut manager, 0, 1_000, |m| !m.networks().is_empty());
    assert_eq!(
        manager.connect(&ssid("Maison"), Instant::from_millis(1_000)),
        Ok(())
    );
    let now = run_until(&mut manager, 1_000, 2_000, |m| {
        m.status().phase == Phase::AwaitingPassphrase
    });
    assert!(
        events(&mut manager).contains(&Event::PassphraseRequired(PassphraseRequest {
            ssid: ssid("Maison"),
            reason: PromptReason::Missing,
        }))
    );
    let given = Passphrase::new(b"cle-de-maison").unwrap();
    assert!(manager.provide_passphrase(&ssid("Maison"), given, true, Instant::from_millis(now)));
    run_until(&mut manager, now, 5_000, connected);
    let stored = manager.secrets_mut().load(&SecretId::wifi(&ssid("Maison")));
    assert_eq!(stored.unwrap().expose(), b"cle-de-maison");
}

#[test]
fn wrong_passphrase_is_asked_again_and_never_stored() {
    let (mut manager, _handle) = manager(vec![ap(3, "Maison", -55, Some("cle-de-maison"))]);
    run_until(&mut manager, 0, 1_000, |m| !m.networks().is_empty());
    manager
        .connect(&ssid("Maison"), Instant::from_millis(1_000))
        .unwrap();
    let now = run_until(&mut manager, 1_000, 2_000, |m| {
        m.status().phase == Phase::AwaitingPassphrase
    });
    events(&mut manager);
    let wrong = Passphrase::new(b"mauvaise-cle").unwrap();
    manager.provide_passphrase(&ssid("Maison"), wrong, true, Instant::from_millis(now));
    run_until(&mut manager, now, 2_000, |m| {
        m.status().phase == Phase::AwaitingPassphrase
    });
    assert!(
        events(&mut manager).contains(&Event::PassphraseRequired(PassphraseRequest {
            ssid: ssid("Maison"),
            reason: PromptReason::Rejected,
        }))
    );
    assert!(
        manager
            .secrets_mut()
            .load(&SecretId::wifi(&ssid("Maison")))
            .is_none()
    );
}

#[test]
fn a_rejection_nobody_authenticated_never_destroys_the_stored_passphrase() {
    // T3 : « phrase refusée » se déduit de messages 1 répétés, sans MIC,
    // que n'importe qui à portée peut émettre (un jumeau du point d'accès
    // suffit). La phrase enregistrée n'est donc pas effacée : elle est
    // redemandée, et remplacée seulement par une phrase qui authentifie.
    let (mut manager, _handle) = manager(vec![ap(3, "Maison", -55, Some("nouvelle-cle"))]);
    manager.add_profile(Profile::wifi(ssid("Maison"), Security::Wpa2Personal));
    let id = SecretId::wifi(&ssid("Maison"));
    manager
        .secrets_mut()
        .store(&id, &Passphrase::new(b"ancienne-cle").unwrap())
        .unwrap();
    let now = run_until(&mut manager, 0, 5_000, |m| {
        m.status().phase == Phase::AwaitingPassphrase
    });
    assert!(
        events(&mut manager).contains(&Event::PassphraseRequired(PassphraseRequest {
            ssid: ssid("Maison"),
            reason: PromptReason::Rejected,
        }))
    );
    assert_eq!(
        manager.secrets_mut().load(&id).unwrap().expose(),
        b"ancienne-cle"
    );
    // Une phrase fausse de plus : toujours rien de perdu.
    let wrong = Passphrase::new(b"mauvaise-cle").unwrap();
    assert!(manager.provide_passphrase(&ssid("Maison"), wrong, true, Instant::from_millis(now)));
    let now = run_until(&mut manager, now + 10, 5_000, |m| {
        m.status().phase == Phase::AwaitingPassphrase
    });
    assert_eq!(
        manager.secrets_mut().load(&id).unwrap().expose(),
        b"ancienne-cle"
    );
    // La bonne, acceptée par le point d'accès : elle remplace l'ancienne.
    let right = Passphrase::new(b"nouvelle-cle").unwrap();
    assert!(manager.provide_passphrase(&ssid("Maison"), right, true, Instant::from_millis(now)));
    run_until(&mut manager, now + 10, 5_000, connected);
    assert_eq!(
        manager.secrets_mut().load(&id).unwrap().expose(),
        b"nouvelle-cle"
    );
}

#[test]
fn a_twin_access_point_cannot_make_the_stored_passphrase_vanish() {
    // T3, le scénario de l'audit : un jumeau plus fort, qui ne connaît pas
    // la phrase, fait échouer la poignée de main ; la phrase enregistrée
    // pour le vrai réseau est toujours là quand il s'en va.
    let twin = ap(9, "Maison", -30, Some("le-jumeau-ne-sait-pas"));
    let real = ap(3, "Maison", -60, Some("cle-de-maison"));
    let (mut manager, handle) = manager(vec![twin, real]);
    manager.add_profile(Profile::wifi(ssid("Maison"), Security::Wpa2Personal));
    let id = SecretId::wifi(&ssid("Maison"));
    manager
        .secrets_mut()
        .store(&id, &Passphrase::new(b"cle-de-maison").unwrap())
        .unwrap();
    let now = run_until(&mut manager, 0, 5_000, |m| {
        m.status().phase == Phase::AwaitingPassphrase
    });
    assert_eq!(
        manager.secrets_mut().load(&id).unwrap().expose(),
        b"cle-de-maison"
    );
    // Le jumeau parti, la demande de phrase laissée sans réponse, la
    // connexion automatique reprend : la phrase enregistrée sert, sans
    // rien retaper.
    handle.set_in_range(MacAddress([0x02, 0xaa, 0, 0, 0, 9]), false);
    manager.disconnect(Instant::from_millis(now));
    manager.resume();
    run_until(&mut manager, now + 10, 60_000, connected);
    assert_eq!(
        handle.associated(),
        Some(MacAddress([0x02, 0xaa, 0, 0, 0, 3]))
    );
}

#[test]
fn a_lost_message_4_is_sent_again_and_the_connection_holds() {
    // T5 : notre message 4 se perd ; le point d'accès répète le message 3
    // alors que le gestionnaire a déjà quitté l'authentification. Le
    // supplicant doit le recevoir quand même et répéter le message 4
    // (sans reposer les clés) : une seule poignée de main, connexion tenue.
    let mut lossy = ap(3, "Maison", -55, Some(RAW_PSK));
    lossy.options.lose_msg4 = 2;
    let (mut manager, handle) = manager(vec![lossy]);
    manager.add_profile(Profile::wifi(ssid("Maison"), Security::Wpa2Personal));
    manager
        .secrets_mut()
        .store(
            &SecretId::wifi(&ssid("Maison")),
            &Passphrase::new(RAW_PSK.as_bytes()).unwrap(),
        )
        .unwrap();
    // La première demande DHCP est partie pendant que le point d'accès
    // attendait encore le message 4 : la suivante part 10 s plus tard.
    let now = run_until(&mut manager, 0, 40_000, connected);
    assert!(handle.handshake_complete());
    assert_eq!(handle.handshakes(), 1);
    assert_eq!(handle.installs(), 1, "clés posées une seule fois");
    // Et elle tient.
    let mut later = now;
    while later < now + 5_000 {
        later += 10;
        manager.poll(Instant::from_millis(later));
    }
    assert!(connected(&mut manager));
    assert_eq!(handle.handshakes(), 1);
}

#[test]
fn a_passphrase_nobody_asked_for_is_refused() {
    let (mut manager, _handle) = manager(vec![ap(3, "Maison", -55, Some("cle-de-maison"))]);
    let other = Passphrase::new(b"cle-de-maison").unwrap();
    assert!(!manager.provide_passphrase(&ssid("Maison"), other, true, Instant::from_millis(0)));
}

#[test]
fn an_access_point_refusing_association_is_avoided_for_the_next_one() {
    let mut refusing = ap(1, "Maison", -30, None);
    refusing.accepts = false;
    let (mut manager, handle) = manager(vec![refusing, ap(2, "Maison", -60, None)]);
    manager.add_profile(Profile::wifi(ssid("Maison"), Security::Open));
    run_until(&mut manager, 0, 60_000, connected);
    assert_eq!(
        handle.associated(),
        Some(MacAddress([0x02, 0xaa, 0, 0, 0, 2]))
    );
    assert!(events(&mut manager).contains(&Event::GaveUp {
        ssid: Some(ssid("Maison")),
        failure: Failure::Association,
    }));
}

#[test]
fn losing_the_access_point_reconnects_when_it_comes_back() {
    let (mut manager, handle) = manager(vec![ap(2, "Café", -40, None)]);
    manager.add_profile(Profile::wifi(ssid("Café"), Security::Open));
    let now = run_until(&mut manager, 0, 5_000, connected);
    let bssid = MacAddress([0x02, 0xaa, 0, 0, 0, 2]);
    handle.set_in_range(bssid, false);
    let now = run_until(&mut manager, now, 1_000, |m| {
        m.status().phase != Phase::Connected
    });
    assert_eq!(manager.status().address, None);
    handle.set_in_range(bssid, true);
    run_until(&mut manager, now, 120_000, connected);
}

#[test]
fn disconnect_stays_disconnected_until_resumed() {
    let (mut manager, handle) = manager(vec![ap(2, "Café", -40, None)]);
    manager.add_profile(Profile::wifi(ssid("Café"), Security::Open));
    let now = run_until(&mut manager, 0, 5_000, connected);
    manager.disconnect(Instant::from_millis(now));
    for t in (now..now + 60_000).step_by(100) {
        manager.poll(Instant::from_millis(t));
    }
    assert_eq!(manager.status().phase, Phase::Disconnected);
    assert_eq!(handle.associated(), None);
    manager.resume();
    run_until(&mut manager, now + 60_000, 60_000, connected);
}

#[test]
fn forgetting_a_network_drops_profile_secret_and_connection() {
    let (mut manager, _handle) = manager(vec![ap(3, "Maison", -55, Some("cle-de-maison"))]);
    manager.add_profile(Profile::wifi(ssid("Maison"), Security::Wpa2Personal));
    let id = SecretId::wifi(&ssid("Maison"));
    manager
        .secrets_mut()
        .store(&id, &Passphrase::new(b"cle-de-maison").unwrap())
        .unwrap();
    let now = run_until(&mut manager, 0, 5_000, connected);
    manager.forget(&ssid("Maison"), Instant::from_millis(now));
    assert!(manager.profiles().is_empty());
    assert!(manager.secrets_mut().load(&id).is_none());
    assert_eq!(manager.status().phase, Phase::Disconnected);
}

#[test]
fn the_passphrase_never_appears_in_status_events_or_debug_output() {
    let (mut manager, _handle) = manager(vec![ap(3, "Maison", -55, Some("cle-de-maison"))]);
    manager.add_profile(Profile::wifi(ssid("Maison"), Security::Wpa2Personal));
    manager
        .secrets_mut()
        .store(
            &SecretId::wifi(&ssid("Maison")),
            &Passphrase::new(b"cle-de-maison").unwrap(),
        )
        .unwrap();
    run_until(&mut manager, 0, 5_000, connected);
    let all = events(&mut manager);
    let store = format!("{:?}", manager.secrets_mut());
    let shown = format!(
        "{:?} {all:?} {:?} {store}",
        manager.status(),
        manager.profiles(),
    );
    assert!(!shown.contains("cle-de-maison"), "{shown}");
}

/// Le réseau « Maison » connu, en WPA2-Personnel, sa phrase gardée.
fn knows_maison(manager: &mut WifiManager) {
    manager.add_profile(Profile::wifi(ssid("Maison"), Security::Wpa2Personal));
    manager
        .secrets_mut()
        .store(
            &SecretId::wifi(&ssid("Maison")),
            &Passphrase::new(b"cle-de-maison").unwrap(),
        )
        .unwrap();
}

/// La poignée de main avec `access_point`, jusqu'à l'adresse obtenue.
fn joins_with_keys_before_any_data(access_point: AccessPoint) -> WifiHandle {
    let (mut manager, handle) = manager(vec![access_point]);
    knows_maison(&mut manager);
    run_until(&mut manager, 0, 5_000, |m| {
        m.status().phase == Phase::Addressing
    });
    assert!(handle.handshake_complete());
    assert!(handle.installed_keys().is_some());
    run_until(&mut manager, 0, 5_000, connected);
    let bssid = MacAddress([0x02, 0xaa, 0, 0, 0, 3]);
    assert!(handle.lan(bssid, |lan| lan.counters().dhcp_acks).unwrap() >= 1);
    handle
}

#[test]
fn wpa2_handshake_installs_the_access_point_keys_before_any_data() {
    let handle = joins_with_keys_before_any_data(ap(3, "Maison", -55, Some("cle-de-maison")));
    assert_eq!(handle.group_rsc(), Some(0));
}

#[test]
fn a_real_access_point_message_3_with_eapol_version_2_and_a_group_counter_is_accepted() {
    // Un vrai point d'accès envoie ses trames EAPOL en version 2 et pose le
    // compteur de la GTK (RSC) dans le message 3 ; le MIC couvre ces octets
    // tels qu'ils arrivent. Avant Tourmaline 0.4.0, le message 3 était
    // récrit (version 1, RSC nul) avant la vérification du MIC, refusé, et
    // la poignée de main finissait en délai dépassé.
    let mut real = ap(3, "Maison", -55, Some("cle-de-maison"));
    real.options.real_world_msg3 = true;
    let handle = joins_with_keys_before_any_data(real);
    // M4 : le compteur de réception de la clé de groupe (2a 01 00 …, en
    // petit-boutiste) arrive jusqu'à la carte.
    assert_eq!(handle.group_rsc(), Some(0x012a));
}

#[test]
fn a_downgrading_access_point_is_given_up_without_data() {
    let mut rogue = ap(3, "Maison", -55, Some("cle-de-maison"));
    let mut tkip = tourmaline_link::RSNE_WPA2_PSK_CCMP.to_vec();
    tkip[13] = 2;
    rogue.options.msg3_rsne = Some(tkip);
    let (mut manager, handle) = manager(vec![rogue]);
    knows_maison(&mut manager);
    run_until(&mut manager, 0, 60_000, |m| {
        events(m).contains(&Event::GaveUp {
            ssid: Some(ssid("Maison")),
            failure: Failure::Authentication,
        })
    });
    assert!(handle.installed_keys().is_none());
    assert!(handle.handshakes() >= 3);
    // La phrase n'est pas en cause : elle reste gardée.
    assert!(
        manager
            .secrets_mut()
            .load(&SecretId::wifi(&ssid("Maison")))
            .is_some()
    );
}

/// Le réseau « Maison » connu en WPA2-Personnel, sa clé donnée telle
/// quelle ([`RAW_PSK`]).
fn knows_maison_raw(manager: &mut WifiManager) {
    manager.add_profile(Profile::wifi(ssid("Maison"), Security::Wpa2Personal));
    manager
        .secrets_mut()
        .store(
            &SecretId::wifi(&ssid("Maison")),
            &Passphrase::new(RAW_PSK.as_bytes()).unwrap(),
        )
        .unwrap();
}

#[test]
fn a_network_stored_with_a_passphrase_is_never_joined_through_an_open_twin() {
    // M3 : un jumeau ouvert, plus fort que le vrai point d'accès. `connect`
    // prenait le plus fort de ce nom et récrivait le profil en « ouvert,
    // connexion automatique » : tout le trafic en clair, sans un mot.
    let twin = MacAddress([0x02, 0xaa, 0, 0, 0, 9]);
    let wpa2 = Profile::wifi(ssid("Maison"), Security::Wpa2Personal);
    let (mut manager, handle) = manager(vec![
        ap(3, "Maison", -60, Some(RAW_PSK)),
        ap(9, "Maison", -30, None),
    ]);
    knows_maison_raw(&mut manager);
    let now = run_until(&mut manager, 0, 1_000, |m| m.networks().len() == 2);
    // Le vrai point d'accès est en vue : c'est lui qui est joint.
    assert_eq!(
        manager.connect(&ssid("Maison"), Instant::from_millis(now)),
        Ok(())
    );
    run_until(&mut manager, now, 5_000, connected);
    assert_eq!(
        handle.associated(),
        Some(MacAddress([0x02, 0xaa, 0, 0, 0, 3]))
    );
    assert_eq!(manager.profiles().find(&ssid("Maison")), Some(&wpa2));

    // Seul le jumeau est en vue. Refus, dit comme tel ; le profil ne bouge
    // pas, rien n'est joint.
    let (mut manager, handle) = self::manager(vec![ap(9, "Maison", -30, None)]);
    knows_maison_raw(&mut manager);
    let now = run_until(&mut manager, 0, 1_000, |m| !m.networks().is_empty());
    assert_eq!(
        manager.connect(&ssid("Maison"), Instant::from_millis(now)),
        Err(ConnectError::Downgrade)
    );
    for step in 0..300 {
        manager.poll(Instant::from_millis(now + step * 10));
        assert_eq!(handle.associated(), None);
    }
    assert_eq!(manager.profiles().find(&ssid("Maison")), Some(&wpa2));
    assert_eq!(manager.status().phase, Phase::Disconnected);
    // Oublié à la demande, le réseau se rejoint ouvert : c'est alors le
    // choix de l'utilisateur.
    let now = now + 3_000;
    manager.forget(&ssid("Maison"), Instant::from_millis(now));
    assert_eq!(
        manager.connect(&ssid("Maison"), Instant::from_millis(now)),
        Ok(())
    );
    run_until(&mut manager, now, 5_000, connected);
    assert_eq!(handle.associated(), Some(twin));
}

/// Mène `manager` de la demande de phrase à la connexion, avec `phrase`.
fn give(manager: &mut WifiManager, name: &str, phrase: &str, from: u64) -> u64 {
    let now = run_until(manager, from, from + 2_000, |m| {
        m.status().phase == Phase::AwaitingPassphrase
    });
    let given = Passphrase::new(phrase.as_bytes()).unwrap();
    assert!(manager.provide_passphrase(&ssid(name), given, false, Instant::from_millis(now)));
    now
}

#[test]
fn a_network_stored_open_may_be_joined_with_a_better_security() {
    // « La sécurité enregistrée ou mieux » : un réseau connu ouvert qui
    // se montre protégé se rejoint. Son profil ne monte qu'une fois la
    // phrase prouvée (N2), pas à la demande de connexion.
    let (mut manager, _handle) = manager(vec![ap(3, "Maison", -60, Some(RAW_PSK))]);
    manager.add_profile(Profile::wifi(ssid("Maison"), Security::Open));
    let security = |m: &WifiManager| m.profiles().find(&ssid("Maison")).unwrap().security;
    let now = run_until(&mut manager, 0, 1_000, |m| !m.networks().is_empty());
    assert_eq!(
        manager.connect(&ssid("Maison"), Instant::from_millis(now)),
        Ok(())
    );
    assert_eq!(security(&manager), Security::Open, "rien n'est prouvé");
    assert_eq!(
        manager.connect(&ssid("Ailleurs"), Instant::from_millis(now)),
        Err(ConnectError::NotSeen)
    );
    let now = give(&mut manager, "Maison", RAW_PSK, now);
    run_until(&mut manager, now, now + 5_000, connected);
    assert_eq!(security(&manager), Security::Wpa2Personal);
}

#[test]
fn a_protected_twin_cannot_raise_the_profile_of_an_open_network() {
    // N2 : seul un jumeau protégé est en vue quand l'utilisateur choisit
    // son réseau ouvert. Le profil montait à WPA2 avant toute
    // authentification, et le vrai réseau répondait ensuite « repli »
    // jusqu'à ce qu'on l'oublie.
    let truth = MacAddress([0x02, 0xaa, 0, 0, 0, 1]);
    let twin = MacAddress([0x02, 0xaa, 0, 0, 0, 2]);
    let (mut manager, handle) = manager(vec![
        ap(1, "Maison", -50, None),
        ap(2, "Maison", -40, Some(RAW_PSK)),
    ]);
    handle.set_in_range(truth, false);
    let mut profile = Profile::wifi(ssid("Maison"), Security::Open);
    profile.autoconnect = false;
    manager.add_profile(profile);
    let security = |m: &WifiManager| m.profiles().find(&ssid("Maison")).unwrap().security;
    let now = run_until(&mut manager, 0, 1_000, |m| !m.networks().is_empty());
    assert_eq!(
        manager.connect(&ssid("Maison"), Instant::from_millis(now)),
        Ok(())
    );
    // Une phrase que le jumeau n'accepte pas : rien n'est prouvé.
    let wrong = "ff".repeat(32);
    let now = give(&mut manager, "Maison", &wrong, now);
    let now = run_until(&mut manager, now, now + 30_000, |m| {
        matches!(
            m.status().phase,
            Phase::AwaitingPassphrase | Phase::Disconnected
        )
    });
    assert_eq!(security(&manager), Security::Open);
    // Le vrai réseau revient, le jumeau s'en va : il se rejoint.
    handle.set_in_range(twin, false);
    handle.set_in_range(truth, true);
    manager.disconnect(Instant::from_millis(now));
    // (le profil ne se rejoint pas tout seul : le balayage seul reprend)
    manager.resume();
    manager.scan();
    let now = run_until(&mut manager, now, now + 5_000, |m| {
        m.networks().iter().any(|bss| bss.bssid == truth)
            && m.networks().iter().all(|bss| bss.bssid != twin)
    });
    assert_eq!(
        manager.connect(&ssid("Maison"), Instant::from_millis(now)),
        Ok(())
    );
    run_until(&mut manager, now, now + 5_000, connected);
    assert_eq!(security(&manager), Security::Open);
}

#[test]
fn an_unsupported_security_is_refused_and_said() {
    let mut wep = ap(4, "Vieux", -40, Some(RAW_PSK));
    wep.bss.security = Security::Wep;
    let (mut manager, _handle) = manager(vec![wep]);
    let now = run_until(&mut manager, 0, 1_000, |m| !m.networks().is_empty());
    assert_eq!(
        manager.connect(&ssid("Vieux"), Instant::from_millis(now)),
        Err(ConnectError::Unsupported)
    );
}

#[test]
fn the_status_says_whether_the_announced_security_could_be_verified() {
    // T6 : sans l'élément RSN de la balise (pilote qui ne le rapporte
    // pas), l'association n'est pas refusée, mais l'état le dit.
    let (mut manager, _handle) = manager(vec![ap(3, "Maison", -55, Some(RAW_PSK))]);
    assert_eq!(manager.status().announcement, Announcement::None);
    knows_maison_raw(&mut manager);
    run_until(&mut manager, 0, 5_000, connected);
    assert_eq!(manager.status().announcement, Announcement::Verified);

    let mut silent = ap(3, "Maison", -55, Some(RAW_PSK));
    silent.bss.rsne = None;
    let (mut manager, _handle) = self::manager(vec![silent]);
    knows_maison_raw(&mut manager);
    run_until(&mut manager, 0, 5_000, |m| {
        m.status().phase == Phase::Addressing
    });
    assert_eq!(manager.status().announcement, Announcement::Unverifiable);
    run_until(&mut manager, 0, 5_000, connected);
    assert_eq!(manager.status().announcement, Announcement::Unverifiable);

    let (mut manager, _handle) = self::manager(vec![ap(2, "Café", -40, None)]);
    manager.add_profile(Profile::wifi(ssid("Café"), Security::Open));
    run_until(&mut manager, 0, 5_000, connected);
    assert_eq!(manager.status().announcement, Announcement::None);
}
