//! Vecteurs officiels : FIPS 180 (SHA-1), RFC 2202 (HMAC-SHA1), RFC 6070
//! (PBKDF2-HMAC-SHA1), RFC 3394 (AES key wrap).

#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    reason = "essais : un échec doit paniquer"
)]

use onyx_ajouts::{
    KeyWrapError, aes128_unwrap, aes128_wrap, hmac_sha1, hmac_sha1_verify_truncated,
    pbkdf2_hmac_sha1, sha1,
};

fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn sha1_fips_180() {
    assert_eq!(
        sha1(&[b""]).to_vec(),
        hex("da39a3ee5e6b4b0d3255bfef95601890afd80709")
    );
    assert_eq!(
        sha1(&[b"abc"]).to_vec(),
        hex("a9993e364706816aba3e25717850c26c9cd0d89d")
    );
    assert_eq!(
        sha1(&[b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"]).to_vec(),
        hex("84983e441c3bd26ebaae4aa1f95129e5e54670f1")
    );
    let million = vec![b'a'; 1_000_000];
    assert_eq!(
        sha1(&[&million]).to_vec(),
        hex("34aa973cd4c4daa4f61eeb2bdbad27316534016f")
    );
}

#[test]
fn sha1_of_parts_is_sha1_of_the_concatenation() {
    assert_eq!(sha1(&[b"a", b"", b"bc"]), sha1(&[b"abc"]));
}

#[test]
fn hmac_sha1_rfc_2202() {
    let cases: [(Vec<u8>, Vec<u8>, &str); 5] = [
        (
            vec![0x0b; 20],
            b"Hi There".to_vec(),
            "b617318655057264e28bc0b6fb378c8ef146be00",
        ),
        (
            b"Jefe".to_vec(),
            b"what do ya want for nothing?".to_vec(),
            "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79",
        ),
        (
            vec![0xaa; 20],
            vec![0xdd; 50],
            "125d7342b9ac11cd91a39af48aa17b4f63f175d3",
        ),
        (
            vec![0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            "aa4ae5e15272d00e95705637ce8a3b55ed402112",
        ),
        (
            vec![0xaa; 80],
            b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data".to_vec(),
            "e8e99d0f45237d786d6bbaa7965c7808bbff1a91",
        ),
    ];
    for (key, data, expected) in cases {
        assert_eq!(hmac_sha1(&key, &[&data]).to_vec(), hex(expected));
    }
}

#[test]
fn truncated_hmac_is_checked_on_its_first_bytes_only() {
    let tag = hmac_sha1(b"Jefe", &[b"what do ya want for nothing?"]);
    let key: &[u8] = b"Jefe";
    let parts: [&[u8]; 1] = [b"what do ya want for nothing?"];
    assert!(hmac_sha1_verify_truncated(key, &parts, &tag[..16]));
    let mut wrong = tag;
    wrong[15] ^= 1;
    assert!(!hmac_sha1_verify_truncated(key, &parts, &wrong[..16]));
    // Une étiquette vide ou trop courte ne prouve rien.
    assert!(!hmac_sha1_verify_truncated(key, &parts, &[]));
    assert!(!hmac_sha1_verify_truncated(key, &parts, &tag[..9]));
}

#[test]
fn pbkdf2_hmac_sha1_rfc_6070() {
    let cases: [(&[u8], &[u8], u32, &str); 4] = [
        (
            b"password",
            b"salt",
            1,
            "0c60c80f961f0e71f3a9b524af6012062fe037a6",
        ),
        (
            b"password",
            b"salt",
            2,
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957",
        ),
        (
            b"password",
            b"salt",
            4096,
            "4b007901b765489abead49d926f721d065a429c1",
        ),
        (
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038",
        ),
    ];
    for (password, salt, rounds, expected) in cases {
        let expected = hex(expected);
        let mut out = vec![0; expected.len()];
        pbkdf2_hmac_sha1(password, salt, rounds, &mut out);
        assert_eq!(out, expected);
    }
}

#[test]
fn aes128_key_wrap_rfc_3394() {
    let kek: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let key = hex("00112233445566778899aabbccddeeff");
    let wrapped = hex("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5");
    let mut out = [0; 24];
    assert_eq!(aes128_wrap(&kek, &key, &mut out).unwrap(), &wrapped[..]);
    let mut back = [0; 16];
    assert_eq!(aes128_unwrap(&kek, &wrapped, &mut back).unwrap(), &key[..]);
}

#[test]
fn aes128_unwrap_refuses_tampered_or_badly_sized_input() {
    let kek = [0; 16];
    let mut wrapped = [0; 24];
    aes128_wrap(&kek, &[7; 16], &mut wrapped).unwrap();
    wrapped[3] ^= 0x80;
    let mut out = [0; 16];
    assert_eq!(
        aes128_unwrap(&kek, &wrapped, &mut out),
        Err(KeyWrapError::Integrity)
    );
    assert_eq!(
        aes128_unwrap(&kek, &wrapped[..20], &mut out),
        Err(KeyWrapError::Size)
    );
    assert_eq!(
        aes128_unwrap(&kek, &wrapped, &mut [0; 8]),
        Err(KeyWrapError::Size)
    );
    assert_eq!(
        aes128_wrap(&kek, &[0; 12], &mut [0; 24]),
        Err(KeyWrapError::Size)
    );
}
