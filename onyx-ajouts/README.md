# onyx-ajouts — proposition pour Onyx

Ce dossier n'est pas une partie durable de Tourmaline : c'est une
**proposition pour Onyx**, la seule couche cryptographique de Silex, écrite
à sa façon pour migrer dans `onyx-crypto` (le dépôt onyx n'est pas modifié
d'ici).

| Fonction | Norme | Vecteurs |
|---|---|---|
| `sha1` | FIPS 180-4 | FIPS 180 (« », « abc », 448 bits, un million de « a ») |
| `hmac_sha1`, `hmac_sha1_verify_truncated` | RFC 2104 | RFC 2202 (cas 1, 2, 3, 6, 7) ; étiquette tronquée de 10 à 20 octets, à temps constant |
| `pbkdf2_hmac_sha1` | RFC 8018 | RFC 6070 (1, 2 et 4 096 tours ; sortie de 25 octets) |
| `aes128_wrap`, `aes128_unwrap` | RFC 3394 | RFC 3394 § 4.1 ; altération et tailles refusées |

Enveloppes des crates RustCrypto de la famille d'Onyx 0.13.0, versions
figées : `sha1` 0.11.0, `hmac` 0.13.0 (déjà tirée par le `hkdf` d'Onyx),
`pbkdf2` 0.13.0, `aes` 0.9.4, `aes-kw` 0.3.1, avec `zeroize`. Sur la cible
nue, les moteurs logiciels sont imposés (`--cfg aes_backend="soft"`,
`--cfg sha1_backend="soft"`, voir `.cargo/config.toml`), comme Onyx le fait
pour ChaCha20 et Poly1305 ; sans eux, la crate refuse de se construire.

SHA-1 n'est plus résistant aux collisions : rien ici ne doit servir à autre
chose que WPA2, qui impose HMAC-SHA1 et PBKDF2-HMAC-SHA1 (constructions qui
n'en dépendent pas).

Pour la migration : un module par primitive derrière une fonctionnalité
(`wpa2` par exemple), les sorties secrètes (PMK) en `Key32` plutôt que dans
un tampon de l'appelant, et les vecteurs ajoutés au dossier `vecteurs`
d'Onyx.
