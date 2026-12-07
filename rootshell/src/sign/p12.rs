//! PKCS#12 (RFC 7292) for the certificate AltStore-family apps sign with:
//! SideStore and AltStore read `ALTCertificate.p12` from their bundle (with
//! `ALTCertificateID` in Info.plist naming the certificate) and open it with
//! the certificate's portal machine identifier as the password; without it
//! they ask Apple for a new certificate or to revoke one. The key bag uses
//! PBES2 (PBKDF2-HMAC-SHA256, AES-256-CBC), the MAC HMAC-SHA256, as current
//! OpenSSL and Apple's Security framework write them. `key` reads the key
//! back out of SideStore's certificate export (Tools › Certificates › Use
//! SideStore's certificate): SideSign's unencrypted shape, or OpenSSL's.

use aes::cipher::{block_padding::{NoPadding, Pkcs7}, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use rsa::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::RsaPrivateKey;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::der;

const ITERATIONS: u64 = 2048;
const DATA: &str = "1.2.840.113549.1.7.1";

fn bmp(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_be_bytes).collect()
}

/// The hash PKCS#12's key derivation and MAC use.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Hash {
    Sha1,
    Sha256,
}

impl Hash {
    fn digest(self, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Hash::Sha1 => {
                let mut h = Sha1::new();
                parts.iter().for_each(|p| h.update(p));
                h.finalize().to_vec()
            }
            Hash::Sha256 => {
                let mut h = Sha256::new();
                parts.iter().for_each(|p| h.update(p));
                h.finalize().to_vec()
            }
        }
    }
}

/// The password as PKCS#12's key derivation takes it: BMPString with two
/// zero bytes. An empty one may have been written as nothing at all, as
/// OpenSSL does for no password: both are tried (BariStore 1.3.4).
fn secrets(password: &str) -> Vec<Vec<u8>> {
    let mut pw = bmp(password);
    pw.extend_from_slice(&[0, 0]);
    if password.is_empty() { vec![pw, Vec::new()] } else { vec![pw] }
}

/// RFC 7292 appendix B.2 key derivation (v = 64 for SHA-1 and SHA-256);
/// `secret` from `secrets`.
fn pkcs12_kdf(secret: &[u8], salt: &[u8], id: u8, iterations: u64, n: usize, hash: Hash) -> Vec<u8> {
    const V: usize = 64;
    let fill = |src: &[u8]| -> Vec<u8> {
        if src.is_empty() {
            return Vec::new();
        }
        let len = V * src.len().div_ceil(V);
        src.iter().copied().cycle().take(len).collect()
    };
    let mut i: Vec<u8> = [fill(salt), fill(secret)].concat();
    let mut out = Vec::new();
    while out.len() < n {
        let mut a = hash.digest(&[&[id; V], &i]);
        for _ in 1..iterations {
            a = hash.digest(&[&a]);
        }
        let b: Vec<u8> = a.iter().copied().cycle().take(V).collect();
        for block in i.chunks_mut(V) {
            let mut carry = 1u16;
            for k in (0..V).rev() {
                let sum = block[k] as u16 + b[k] as u16 + carry;
                block[k] = sum as u8;
                carry = sum >> 8;
            }
        }
        let take = a.len().min(n - out.len());
        out.extend_from_slice(&a[..take]);
    }
    out
}

// RC2 (RFC 2268), decryption only: what older .p12 files lock their
// certificates with (BariStore 1.3.4).
const PITABLE: [u8; 256] = [
    0xd9, 0x78, 0xf9, 0xc4, 0x19, 0xdd, 0xb5, 0xed, 0x28, 0xe9, 0xfd, 0x79, 0x4a, 0xa0, 0xd8, 0x9d,
    0xc6, 0x7e, 0x37, 0x83, 0x2b, 0x76, 0x53, 0x8e, 0x62, 0x4c, 0x64, 0x88, 0x44, 0x8b, 0xfb, 0xa2,
    0x17, 0x9a, 0x59, 0xf5, 0x87, 0xb3, 0x4f, 0x13, 0x61, 0x45, 0x6d, 0x8d, 0x09, 0x81, 0x7d, 0x32,
    0xbd, 0x8f, 0x40, 0xeb, 0x86, 0xb7, 0x7b, 0x0b, 0xf0, 0x95, 0x21, 0x22, 0x5c, 0x6b, 0x4e, 0x82,
    0x54, 0xd6, 0x65, 0x93, 0xce, 0x60, 0xb2, 0x1c, 0x73, 0x56, 0xc0, 0x14, 0xa7, 0x8c, 0xf1, 0xdc,
    0x12, 0x75, 0xca, 0x1f, 0x3b, 0xbe, 0xe4, 0xd1, 0x42, 0x3d, 0xd4, 0x30, 0xa3, 0x3c, 0xb6, 0x26,
    0x6f, 0xbf, 0x0e, 0xda, 0x46, 0x69, 0x07, 0x57, 0x27, 0xf2, 0x1d, 0x9b, 0xbc, 0x94, 0x43, 0x03,
    0xf8, 0x11, 0xc7, 0xf6, 0x90, 0xef, 0x3e, 0xe7, 0x06, 0xc3, 0xd5, 0x2f, 0xc8, 0x66, 0x1e, 0xd7,
    0x08, 0xe8, 0xea, 0xde, 0x80, 0x52, 0xee, 0xf7, 0x84, 0xaa, 0x72, 0xac, 0x35, 0x4d, 0x6a, 0x2a,
    0x96, 0x1a, 0xd2, 0x71, 0x5a, 0x15, 0x49, 0x74, 0x4b, 0x9f, 0xd0, 0x5e, 0x04, 0x18, 0xa4, 0xec,
    0xc2, 0xe0, 0x41, 0x6e, 0x0f, 0x51, 0xcb, 0xcc, 0x24, 0x91, 0xaf, 0x50, 0xa1, 0xf4, 0x70, 0x39,
    0x99, 0x7c, 0x3a, 0x85, 0x23, 0xb8, 0xb4, 0x7a, 0xfc, 0x02, 0x36, 0x5b, 0x25, 0x55, 0x97, 0x31,
    0x2d, 0x5d, 0xfa, 0x98, 0xe3, 0x8a, 0x92, 0xae, 0x05, 0xdf, 0x29, 0x10, 0x67, 0x6c, 0xba, 0xc9,
    0xd3, 0x00, 0xe6, 0xcf, 0xe1, 0x9e, 0xa8, 0x2c, 0x63, 0x16, 0x01, 0x3f, 0x58, 0xe2, 0x89, 0xa9,
    0x0d, 0x38, 0x34, 0x1b, 0xab, 0x33, 0xff, 0xb0, 0xbb, 0x48, 0x0c, 0x5f, 0xb9, 0xb1, 0xcd, 0x2e,
    0xc5, 0xf3, 0xdb, 0x47, 0xe5, 0xa5, 0x9c, 0x77, 0x0a, 0xa6, 0x20, 0x68, 0xfe, 0x7f, 0xc1, 0xad,
];

/// The 64 words of RC2's expanded key, `bits` its effective key length.
fn rc2_key(key: &[u8], bits: usize) -> [u16; 64] {
    let (t, t8) = (key.len(), bits.div_ceil(8));
    let mut lk = [0u8; 128];
    lk[..t].copy_from_slice(key);
    for i in t..128 {
        lk[i] = PITABLE[(lk[i - 1].wrapping_add(lk[i - t])) as usize];
    }
    let tm = (255u32 % (1u32 << (8 + bits - 8 * t8))) as u8;
    lk[128 - t8] = PITABLE[(lk[128 - t8] & tm) as usize];
    for i in (0..128 - t8).rev() {
        lk[i] = PITABLE[(lk[i + 1] ^ lk[i + t8]) as usize];
    }
    std::array::from_fn(|i| u16::from(lk[2 * i]) | u16::from(lk[2 * i + 1]) << 8)
}

fn rc2_decrypt_block(k: &[u16; 64], block: &[u8]) -> [u8; 8] {
    let mut r: [u16; 4] = std::array::from_fn(|i| u16::from(block[2 * i]) | u16::from(block[2 * i + 1]) << 8);
    let mut j = 63usize;
    for rounds in [5i32, -1, 6, -1, 5] {
        if rounds < 0 {
            // One mashing round, reversed.
            for i in [3usize, 2, 1, 0] {
                r[i] = r[i].wrapping_sub(k[(r[(i + 3) % 4] & 63) as usize]);
            }
            continue;
        }
        for _ in 0..rounds {
            for (i, s) in [(3usize, 5u32), (2, 3), (1, 2), (0, 1)] {
                let x = r[i].rotate_right(s);
                let (a, b, c) = (r[(i + 3) % 4], r[(i + 2) % 4], r[(i + 1) % 4]);
                r[i] = x.wrapping_sub(k[j]).wrapping_sub(a & b).wrapping_sub(!a & c);
                j = j.wrapping_sub(1);
            }
        }
    }
    let mut out = [0u8; 8];
    for (i, w) in r.iter().enumerate() {
        out[2 * i..2 * i + 2].copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn rc2_cbc_decrypt(key: &[u8], bits: usize, iv: &[u8], data: &[u8]) -> Vec<u8> {
    let k = rc2_key(key, bits);
    let mut out = Vec::with_capacity(data.len());
    let mut prev = iv.to_vec();
    for block in data.chunks(8) {
        out.extend(rc2_decrypt_block(&k, block).iter().zip(&prev).map(|(a, b)| a ^ b));
        prev = block.to_vec();
    }
    out
}

fn content_info_data(content: &[u8]) -> Vec<u8> {
    der::seq(&[der::oid(DATA), der::ctx(0, &der::octets(content))])
}

fn attributes(local_key_id: &[u8], name: &str) -> Vec<u8> {
    der::set(&[
        der::seq(&[der::oid("1.2.840.113549.1.9.20"), der::set(&[der::tlv(0x1E, &bmp(name))])]),
        der::seq(&[der::oid("1.2.840.113549.1.9.21"), der::set(&[der::octets(local_key_id)])]),
    ])
}

/// The certificate and its key as a .p12 protected by `password`.
pub fn pkcs12(cert: &[u8], key: &RsaPrivateKey, password: &str, name: &str) -> Result<Vec<u8>, String> {
    let pkcs8 = key.to_pkcs8_der().map_err(|e| e.to_string())?;
    let local_key_id = Sha1::digest(cert).to_vec();
    let attrs = attributes(&local_key_id, name);

    let cert_bag = der::seq(&[
        der::oid("1.2.840.113549.1.12.10.1.3"),
        der::ctx(0, &der::seq(&[der::oid("1.2.840.113549.1.9.22.1"), der::ctx(0, &der::octets(cert))])),
        attrs.clone(),
    ]);

    let salt: [u8; 16] = rand::random();
    let iv: [u8; 16] = rand::random();
    let mut aes_key = [0u8; 32];
    pbkdf2::pbkdf2::<Hmac<Sha256>>(password.as_bytes(), &salt, ITERATIONS as u32, &mut aes_key)
        .map_err(|e| e.to_string())?;
    let sealed = cbc::Encryptor::<aes::Aes256>::new(&aes_key.into(), &iv.into())
        .encrypt_padded_vec_mut::<Pkcs7>(pkcs8.as_bytes());
    let pbes2 = der::seq(&[
        der::oid("1.2.840.113549.1.5.13"),
        der::seq(&[
            der::seq(&[
                der::oid("1.2.840.113549.1.5.12"),
                der::seq(&[der::octets(&salt), der::int(ITERATIONS),
                           der::seq(&[der::oid("1.2.840.113549.2.9"), der::null()])]),
            ]),
            der::seq(&[der::oid("2.16.840.1.101.3.4.1.42"), der::octets(&iv)]),
        ]),
    ]);
    let key_bag = der::seq(&[
        der::oid("1.2.840.113549.1.12.10.1.2"),
        der::ctx(0, &der::seq(&[pbes2, der::octets(&sealed)])),
        attrs,
    ]);

    let auth_safe = der::seq(&[
        content_info_data(&der::seq(&[cert_bag])),
        content_info_data(&der::seq(&[key_bag])),
    ]);
    let mac_salt: [u8; 16] = rand::random();
    let mac_key = pkcs12_kdf(&secrets(password)[0], &mac_salt, 3, ITERATIONS, 32, Hash::Sha256);
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&mac_key).map_err(|e| e.to_string())?;
    mac.update(&auth_safe);
    let digest = mac.finalize().into_bytes();
    let mac_data = der::seq(&[
        der::seq(&[der::seq(&[der::oid("2.16.840.1.101.3.4.2.1"), der::null()]), der::octets(&digest)]),
        der::octets(&mac_salt),
        der::int(ITERATIONS),
    ]);
    Ok(der::seq(&[der::int(3), content_info_data(&auth_safe), mac_data]))
}

const ENCRYPTED_DATA: &str = "1.2.840.113549.1.7.6";
const KEY_BAG: &str = "1.2.840.113549.1.12.10.1.1";
const SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const OLD_ENCRYPTION: &str = "This .p12 uses an encryption siboot X can't open. Export it again with another tool.";
pub const WRONG_PASSWORD: &str = "Wrong password for the .p12.";
/// pkcs-12PbeIds: (Triple DES?, key length). The RC4 ones (.1, .2) aren't used for keys and certificates.
const LEGACY: [(&str, bool, usize); 4] = [("1.2.840.113549.1.12.1.3", true, 24), ("1.2.840.113549.1.12.1.4", true, 16),
                                         ("1.2.840.113549.1.12.1.5", false, 16), ("1.2.840.113549.1.12.1.6", false, 5)];
const NOT_P12: &str = "That isn't a certificate siboot X can read.";

fn is(t: &der::Tlv, dotted: &str) -> bool {
    t.raw == der::oid(dotted).as_slice()
}

/// The parts of a SEQUENCE (or of an explicit [n] wrapper).
fn parts<'a>(t: &der::Tlv<'a>) -> Result<Vec<der::Tlv<'a>>, String> {
    if t.tag & 0x20 == 0 {
        return Err(NOT_P12.into());
    }
    der::children(t.content)
}

fn first<'a>(content: &'a [u8]) -> Result<der::Tlv<'a>, String> {
    der::read(content).map(|(t, _)| t)
}

fn iterations(t: Option<&der::Tlv>) -> Result<u32, String> {
    let t = t.filter(|t| t.tag == 0x02 && t.content.len() <= 4).ok_or(OLD_ENCRYPTION)?;
    let n = t.content.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b));
    if n == 0 || n > 1 << 24 {
        return Err(OLD_ENCRYPTION.into());
    }
    Ok(n)
}

/// Which cipher `unseal` opens with.
enum Cipher {
    Aes,
    Des3,
    Rc2,
}

/// Decrypted and unpadded; WRONG_PASSWORD when the padding says so.
fn unseal(cipher: Cipher, key: &[u8], iv: &[u8], data: &[u8]) -> Result<Vec<u8>, String> {
    let block = if matches!(cipher, Cipher::Aes) { 16 } else { 8 };
    if data.is_empty() || data.len() % block != 0 || iv.len() != block {
        return Err(OLD_ENCRYPTION.into());
    }
    let bad = |_| OLD_ENCRYPTION.to_string();
    let plain = match cipher {
        Cipher::Aes => {
            let mut buf = data.to_vec();
            match key.len() {
                16 => cbc::Decryptor::<aes::Aes128>::new_from_slices(key, iv).map_err(bad)?.decrypt_padded_mut::<NoPadding>(&mut buf).map(<[u8]>::to_vec),
                24 => cbc::Decryptor::<aes::Aes192>::new_from_slices(key, iv).map_err(bad)?.decrypt_padded_mut::<NoPadding>(&mut buf).map(<[u8]>::to_vec),
                _ => cbc::Decryptor::<aes::Aes256>::new_from_slices(key, iv).map_err(bad)?.decrypt_padded_mut::<NoPadding>(&mut buf).map(<[u8]>::to_vec),
            }.map_err(|_| OLD_ENCRYPTION.to_string())?
        }
        Cipher::Des3 => {
            // A 16-byte key is given as the 24 bytes it stands for.
            let key = if key.len() == 16 { [key, &key[..8]].concat() } else { key.to_vec() };
            let mut buf = data.to_vec();
            cbc::Decryptor::<des::TdesEde3>::new_from_slices(&key, iv).map_err(bad)?
                .decrypt_padded_mut::<NoPadding>(&mut buf).map_err(|_| OLD_ENCRYPTION.to_string())?.to_vec()
        }
        Cipher::Rc2 => rc2_cbc_decrypt(key, key.len() * 8, iv, data),
    };
    let n = *plain.last().unwrap_or(&0) as usize;
    if n == 0 || n > block || plain.len() < n || plain[plain.len() - n..].iter().any(|&b| b as usize != n) {
        return Err(WRONG_PASSWORD.into());
    }
    Ok(plain[..plain.len() - n].to_vec())
}

/// PBES2 (PBKDF2 with HMAC-SHA1/224/256/384/512; AES-128/192/256-CBC or
/// Triple DES) or PKCS#12's own (SHA-1, Triple DES or RC2; BariStore 1.3.4:
/// as Keychain Access, OpenSSL 1.x and certificate sellers write it).
fn decrypt(alg: &der::Tlv, data: &[u8], password: &str, secrets: &[Vec<u8>]) -> Result<Vec<u8>, String> {
    let alg = parts(alg)?;
    if let Some((_, des3, size)) = alg.first().and_then(|a| LEGACY.iter().find(|(oid, _, _)| is(a, oid))) {
        let params = parts(alg.get(1).ok_or(OLD_ENCRYPTION)?)?;
        let salt = params.first().filter(|t| t.tag == 0x04).ok_or(OLD_ENCRYPTION)?.content;
        let iterations = u64::from(iterations(params.get(1))?);
        let mut last = Err(WRONG_PASSWORD.to_string());
        for secret in secrets {
            let key = pkcs12_kdf(secret, salt, 1, iterations, *size, Hash::Sha1);
            let iv = pkcs12_kdf(secret, salt, 2, iterations, 8, Hash::Sha1);
            last = unseal(if *des3 { Cipher::Des3 } else { Cipher::Rc2 }, &key, &iv, data);
            match &last {
                Err(e) if e == WRONG_PASSWORD => continue,
                _ => return last,
            }
        }
        return last;
    }
    if alg.len() < 2 || !is(&alg[0], "1.2.840.113549.1.5.13") {
        return Err(OLD_ENCRYPTION.into());
    }
    let scheme = parts(&alg[1])?;
    let (kdf, enc) = (parts(scheme.first().ok_or(OLD_ENCRYPTION)?)?, parts(scheme.get(1).ok_or(OLD_ENCRYPTION)?)?);
    if kdf.len() < 2 || !is(&kdf[0], "1.2.840.113549.1.5.12") || enc.len() < 2 {
        return Err(OLD_ENCRYPTION.into());
    }
    let params = parts(&kdf[1])?;
    let salt = params.first().filter(|t| t.tag == 0x04).ok_or(OLD_ENCRYPTION)?.content;
    let iterations = iterations(params.get(1))?;
    let prf = match params.iter().find(|t| t.tag == 0x30).map(parts).transpose()?.as_deref() {
        None => "1.2.840.113549.2.7",
        Some([prf, ..]) => ["1.2.840.113549.2.7", "1.2.840.113549.2.8", "1.2.840.113549.2.9", "1.2.840.113549.2.10",
                            "1.2.840.113549.2.11"].into_iter().find(|o| is(prf, o)).ok_or(OLD_ENCRYPTION)?,
        _ => return Err(OLD_ENCRYPTION.into()),
    };
    let (cipher, size, iv_len) = [("2.16.840.1.101.3.4.1.2", 16, 16), ("2.16.840.1.101.3.4.1.22", 24, 16),
                                  ("2.16.840.1.101.3.4.1.42", 32, 16), ("1.2.840.113549.3.7", 24, 8)]
        .iter().find(|(oid, _, _)| is(&enc[0], oid)).map(|(o, n, iv)| (*o, *n, *iv)).ok_or(OLD_ENCRYPTION)?;
    if enc[1].tag != 0x04 || enc[1].content.len() != iv_len {
        return Err(OLD_ENCRYPTION.into());
    }
    let mut key = vec![0u8; size];
    let pw = password.as_bytes();
    match prf {
        "1.2.840.113549.2.7" => pbkdf2::pbkdf2::<Hmac<Sha1>>(pw, salt, iterations, &mut key),
        "1.2.840.113549.2.8" => pbkdf2::pbkdf2::<Hmac<sha2::Sha224>>(pw, salt, iterations, &mut key),
        "1.2.840.113549.2.9" => pbkdf2::pbkdf2::<Hmac<Sha256>>(pw, salt, iterations, &mut key),
        "1.2.840.113549.2.10" => pbkdf2::pbkdf2::<Hmac<sha2::Sha384>>(pw, salt, iterations, &mut key),
        _ => pbkdf2::pbkdf2::<Hmac<sha2::Sha512>>(pw, salt, iterations, &mut key),
    }.map_err(|e| e.to_string())?;
    unseal(if cipher == "1.2.840.113549.3.7" { Cipher::Des3 } else { Cipher::Aes }, &key, enc[1].content, data)
}

/// The password's forms (`secrets`) the file's MAC takes; WRONG_PASSWORD
/// when it takes none. A file without a MAC, or with one siboot X doesn't
/// know (SHA-1 and SHA-256 are), keeps them all.
fn mac_secrets(pfx: &[der::Tlv], auth_safe: &[u8], password: &str) -> Result<Vec<Vec<u8>>, String> {
    let all = secrets(password);
    let Some(mac) = pfx.get(2).filter(|t| t.tag == 0x30) else { return Ok(all) };
    let mac = parts(mac)?;
    let info = match mac.first().filter(|t| t.tag == 0x30) { Some(t) => parts(t)?, None => return Ok(all) };
    let alg = match info.first().filter(|t| t.tag == 0x30) { Some(t) => parts(t)?, None => return Ok(all) };
    let hash = match alg.first() {
        Some(a) if is(a, "1.3.14.3.2.26") => Hash::Sha1,
        Some(a) if is(a, "2.16.840.1.101.3.4.2.1") => Hash::Sha256,
        _ => return Ok(all),
    };
    let (Some(digest), Some(salt)) = (info.get(1), mac.get(1).filter(|t| t.tag == 0x04)) else { return Ok(all) };
    let iterations = if mac.len() > 2 { u64::from(iterations(mac.get(2))?) } else { 1 };
    let good: Vec<Vec<u8>> = all.into_iter().filter(|s| {
        let key = pkcs12_kdf(s, salt.content, 3, iterations, digest.content.len(), hash);
        let ours = match hash {
            Hash::Sha1 => Hmac::<Sha1>::new_from_slice(&key).map(|mut m| { m.update(auth_safe); m.finalize().into_bytes().to_vec() }),
            Hash::Sha256 => Hmac::<Sha256>::new_from_slice(&key).map(|mut m| { m.update(auth_safe); m.finalize().into_bytes().to_vec() }),
        };
        ours.is_ok_and(|o| o == digest.content)
    }).collect();
    if good.is_empty() {
        return Err(WRONG_PASSWORD.into());
    }
    Ok(good)
}

/// The content of a ContentInfo of type data: [0] { OCTET STRING }.
fn data_content<'a>(info: &[der::Tlv<'a>]) -> Result<&'a [u8], String> {
    match info {
        [kind, wrapped, ..] if is(kind, DATA) && wrapped.tag == 0xA0 => {
            let octets = first(wrapped.content)?;
            if octets.tag != 0x04 {
                return Err(NOT_P12.into());
            }
            Ok(octets.content)
        }
        _ => Err(NOT_P12.into()),
    }
}

/// The RSA key a .p12 holds. SideStore sends the archive it keeps: from
/// SideSign (SideStore 0.6.4 on) unencrypted, the key in a plain keyBag;
/// from an AltSign build OpenSSL's, encrypted. The certificate is found in
/// Apple's list by this key, so a bag of certificates encrypted the older
/// way (RC2) is passed over.
/// The key from the first of `passwords` that opens the .p12, and that
/// password (siboot 2.1.1: SideStore's certificate). A wrong password moves
/// on to the next; any other error stops. All wrong: WRONG_PASSWORD.
pub fn key_trying(p12: &[u8], passwords: &[&str]) -> Result<(RsaPrivateKey, String), String> {
    for password in passwords {
        match key(p12, password) {
            Ok(k) => return Ok((k, password.to_string())),
            Err(e) if e == WRONG_PASSWORD => continue,
            Err(e) => return Err(e),
        }
    }
    Err(WRONG_PASSWORD.into())
}

pub fn key(p12: &[u8], password: &str) -> Result<RsaPrivateKey, String> {
    let pfx = parts(&first(p12)?)?;
    let auth_safe = data_content(&parts(pfx.get(1).ok_or(NOT_P12)?)?)?;
    let secrets = mac_secrets(&pfx, auth_safe, password)?;
    let (mut keys, mut passed_over) = (Vec::new(), false);
    for info in parts(&first(auth_safe)?)? {
        let info = parts(&info)?;
        let bags = if info.first().is_some_and(|k| is(k, ENCRYPTED_DATA)) {
            // [0] { EncryptedData { version, { type, algorithm, [0] IMPLICIT content } } }
            let encrypted = parts(&first(info.get(1).ok_or(NOT_P12)?.content)?)?;
            let content = parts(encrypted.get(1).ok_or(NOT_P12)?)?;
            let sealed = content.get(2).filter(|t| t.tag == 0x80).ok_or(OLD_ENCRYPTION)?;
            match decrypt(content.get(1).ok_or(NOT_P12)?, sealed.content, password, &secrets) {
                Ok(bags) => bags,
                Err(e) if e == OLD_ENCRYPTION => {
                    passed_over = true;
                    continue;
                }
                Err(e) => return Err(e),
            }
        } else {
            data_content(&info)?.to_vec()
        };
        for bag in parts(&first(&bags)?)? {
            let bag = parts(&bag)?;
            let (Some(kind), Some(value)) = (bag.first(), bag.get(1)) else { continue };
            let value = first(value.content)?;
            if is(kind, KEY_BAG) {
                keys.push(value.raw.to_vec());
            } else if is(kind, SHROUDED_KEY_BAG) {
                let shrouded = parts(&value)?;
                let sealed = shrouded.get(1).ok_or(NOT_P12)?;
                keys.push(decrypt(&shrouded[0], sealed.content, password, &secrets)?);
            }
        }
    }
    let key = keys.first().ok_or(if passed_over { OLD_ENCRYPTION } else { "That certificate came without its key." })?;
    RsaPrivateKey::from_pkcs8_der(key).map_err(|_| "Wrong password, or not an RSA key.".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openssl_opens_it() {
        let dir = crate::state::scratch("p12");
        std::fs::create_dir_all(&dir).unwrap();
        let key_path = dir.join("k.pem");
        let cert_path = dir.join("c.der");
        let ok = std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Test", "-days", "1",
                   "-outform", "DER", "-keyout", key_path.to_str().unwrap(), "-out", cert_path.to_str().unwrap()])
            .output().unwrap().status.success();
        assert!(ok);
        use rsa::pkcs8::DecodePrivateKey;
        let key = RsaPrivateKey::from_pkcs8_pem(&std::fs::read_to_string(&key_path).unwrap()).unwrap();
        let cert = std::fs::read(&cert_path).unwrap();
        let p12 = pkcs12(&cert, &key, "A1B2C3D4-MACHINE", "BariStore").unwrap();
        let p12_path = dir.join("t.p12");
        std::fs::write(&p12_path, p12).unwrap();
        let out = std::process::Command::new("openssl")
            .args(["pkcs12", "-in", p12_path.to_str().unwrap(), "-passin", "pass:A1B2C3D4-MACHINE", "-nodes"])
            .output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert!(text.contains("BEGIN CERTIFICATE") && text.contains("BEGIN PRIVATE KEY"));
        assert!(text.contains("friendlyName: BariStore"));
        let wrong = std::process::Command::new("openssl")
            .args(["pkcs12", "-in", p12_path.to_str().unwrap(), "-passin", "pass:wrong", "-nodes"])
            .output().unwrap();
        assert!(!wrong.status.success());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Our own .p12 and one OpenSSL 3 wrote (AES-256, its certificate bag
    /// encrypted too) open with their password, and only with it.
    #[test]
    fn opens_ours_and_openssls() {
        let dir = crate::state::scratch("p12-open");
        std::fs::create_dir_all(&dir).unwrap();
        let (key_path, cert_path) = (dir.join("k.pem"), dir.join("c.pem"));
        assert!(std::process::Command::new("openssl")
            .args(["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=Test", "-days", "1",
                   "-keyout", key_path.to_str().unwrap(), "-out", cert_path.to_str().unwrap()])
            .output().unwrap().status.success());
        let der_path = dir.join("c.der");
        assert!(std::process::Command::new("openssl")
            .args(["x509", "-in", cert_path.to_str().unwrap(), "-outform", "DER", "-out", der_path.to_str().unwrap()])
            .output().unwrap().status.success());
        let key = RsaPrivateKey::from_pkcs8_pem(&std::fs::read_to_string(&key_path).unwrap()).unwrap();
        let cert = std::fs::read(&der_path).unwrap();
        let ours = pkcs12(&cert, &key, "pw-1", "BariStore").unwrap();
        assert_eq!(super::key(&ours, "pw-1").unwrap(), key);
        assert_eq!(super::key(&ours, "pw-2").unwrap_err(), WRONG_PASSWORD);
        let theirs = dir.join("o.p12");
        let out = std::process::Command::new("openssl")
            .args(["pkcs12", "-export", "-inkey", key_path.to_str().unwrap(), "-in", cert_path.to_str().unwrap(),
                   "-passout", "pass:secret", "-out", theirs.to_str().unwrap()])
            .output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let theirs = std::fs::read(&theirs).unwrap();
        assert_eq!(super::key(&theirs, "secret").unwrap(), key);
        assert!(super::key(&theirs, "wrong").is_err());
        assert!(super::key(b"not a p12", "x").is_err());
        // SideSign's shape: nothing encrypted, the key in a plain keyBag.
        let plain = dir.join("p.p12");
        let out = std::process::Command::new("openssl")
            .args(["pkcs12", "-export", "-inkey", key_path.to_str().unwrap(), "-in", cert_path.to_str().unwrap(),
                   "-keypbe", "NONE", "-certpbe", "NONE", "-nomac", "-passout", "pass:", "-out", plain.to_str().unwrap()])
            .output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(super::key(&std::fs::read(&plain).unwrap(), "anything").unwrap(), key);
        // The older encryption, as Keychain Access, OpenSSL 1.x and certificate sellers write it (BariStore
        // 1.3.4: a Kravasign .p12): SHA-1 key derivation, RC2 and Triple DES; PBES2 with Triple DES; no password.
        for (name, password, extra) in [
            ("rc2-40", "secret", &["-certpbe", "PBE-SHA1-RC2-40", "-keypbe", "PBE-SHA1-3DES", "-macalg", "sha1"][..]),
            ("rc2-128", "secret", &["-certpbe", "PBE-SHA1-RC2-128", "-keypbe", "PBE-SHA1-2DES"][..]),
            ("pbes2-3des", "secret", &["-certpbe", "DES-EDE3-CBC", "-keypbe", "DES-EDE3-CBC"][..]),
            ("empty", "", &["-certpbe", "PBE-SHA1-RC2-40", "-keypbe", "PBE-SHA1-3DES"][..]),
        ] {
            let path = dir.join(format!("{name}.p12"));
            let out = std::process::Command::new("openssl")
                .args(["pkcs12", "-export", "-legacy", "-inkey", key_path.to_str().unwrap(), "-in",
                       cert_path.to_str().unwrap(), "-passout", &format!("pass:{password}"), "-out", path.to_str().unwrap()])
                .args(extra).output().unwrap();
            if !out.status.success() {
                eprintln!("this OpenSSL can't write {name}: {}", String::from_utf8_lossy(&out.stderr));
                continue;
            }
            let data = std::fs::read(&path).unwrap();
            assert_eq!(super::key(&data, password).unwrap(), key, "{name}");
            assert_eq!(super::key(&data, "wrong").unwrap_err(), WRONG_PASSWORD, "{name}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// siboot 2.1.1's fixtures: SideStore's certificate as SideSign writes
    /// it (no password at all), as an AltSign build does (the empty one)
    /// and as OpenSSL does with a certificate ID for its password.
    #[test]
    fn sidestore_certificates() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../ashell/tests/p12");
        let read = |n: &str| std::fs::read(dir.join(n)).unwrap();
        let (side, alt, ossl) = (read("sidesign.p12"), read("altsign.p12"), read("openssl.p12"));
        let k = super::key(&ossl, "5A3C9F01D2E4B6A8").unwrap();
        assert_eq!(super::key(&alt, "").unwrap(), k);
        assert_eq!(super::key(&side, "anything").unwrap(), k);
        assert_eq!(super::key(&ossl, "").unwrap_err(), WRONG_PASSWORD);
        assert_eq!(super::key(&alt, "sent").unwrap_err(), WRONG_PASSWORD);
        let (got, pw) = super::key_trying(&ossl, &["sent", "", "ABC", "5A3C9F01D2E4B6A8"]).unwrap();
        assert_eq!((got, pw.as_str()), (k.clone(), "5A3C9F01D2E4B6A8"));
        assert_eq!(super::key_trying(&alt, &["sent", ""]).unwrap().1, "");
        assert_eq!(super::key_trying(&ossl, &["sent", ""]).unwrap_err(), WRONG_PASSWORD);
        assert_ne!(super::key_trying(b"junk", &["sent"]).unwrap_err(), WRONG_PASSWORD);
    }

    /// RFC 2268's test vectors: (key, effective bits, plaintext, ciphertext).
    #[test]
    fn rc2_vectors() {
        let hex = |s: &str| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect::<Vec<u8>>();
        for (key, bits, plain, sealed) in [
            ("0000000000000000", 63, "0000000000000000", "ebb773f993278eff"),
            ("ffffffffffffffff", 64, "ffffffffffffffff", "278b27e42e2f0d49"),
            ("3000000000000000", 64, "1000000000000001", "30649edf9be7d2c2"),
            ("88", 64, "0000000000000000", "61a8a244adacccf0"),
            ("88bca90e90875a", 64, "0000000000000000", "6ccf4308974c267f"),
            ("88bca90e90875a7f0f79c384627bafb2", 64, "0000000000000000", "1a807d272bbe5db1"),
            ("88bca90e90875a7f0f79c384627bafb2", 128, "0000000000000000", "2269552ab0f85ca6"),
            ("88bca90e90875a7f0f79c384627bafb216f80a6f85920584c42fceb0be255daf1e", 129, "0000000000000000", "5b78d3a43dfff1f1"),
        ] {
            assert_eq!(rc2_decrypt_block(&rc2_key(&hex(key), bits), &hex(sealed)).to_vec(), hex(plain), "{key}/{bits}");
        }
    }
}
