//! The computer's own certificate authority and the server certificate it
//! issues (ADR 0037).
//!
//! The authority is name-constrained to private addresses and `.local`
//! names, so its key could not vouch for a public website even if it
//! leaked. The phone installs it once; the server certificate is reissued
//! whenever the computer's addresses change, without the phone noticing.

use std::{
    collections::BTreeSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints, PKCS_ECDSA_P256_SHA256, SanType,
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use sha2::Digest as _;

/// How long a server certificate is valid.
pub const LEAF_DAYS: i64 = 30;
/// A server certificate older than this is replaced.
pub const RENEW_AFTER: Duration = Duration::from_secs(20 * 24 * 3600);

/// The private ranges the authority may vouch for, with their prefixes.
const PRIVATE_V4: [([u8; 4], u8); 5] = [
    ([10, 0, 0, 0], 8),
    ([172, 16, 0, 0], 12),
    ([192, 168, 0, 0], 16),
    ([169, 254, 0, 0], 16),
    ([127, 0, 0, 0], 8),
];

/// Whether `ip` is private, link-local or loopback: the only addresses the
/// phone server answers and the authority vouches for.
pub fn is_private(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local() || v4.is_loopback(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_private(IpAddr::V4(v4));
            }
            let first = v6.segments()[0];
            v6.is_loopback() || (first & 0xfe00) == 0xfc00 || (first & 0xffc0) == 0xfe80
        }
    }
}

/// The computer's `.local` name: the host name, lowercased, letters,
/// digits and dashes only.
pub fn local_name(host: &str) -> Option<String> {
    let host = host.trim().to_ascii_lowercase();
    let host = host.strip_suffix(".local").unwrap_or(&host);
    let host = host.split('.').next().unwrap_or_default();
    let clean: String = host
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let clean = clean.trim_matches('-');
    (!clean.is_empty()).then(|| format!("{clean}.local"))
}

/// The certificate authority of this computer.
pub struct Authority {
    key: KeyPair,
    params: CertificateParams,
    der: CertificateDer<'static>,
    name: String,
    fingerprint: String,
}

impl std::fmt::Debug for Authority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Authority")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

fn files(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    (dir.join("ca.key"), dir.join("ca.crt"), dir.join("ca.name"))
}

fn ca_params(name: &str) -> CertificateParams {
    let mut p = CertificateParams::default();
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, name);
    dn.push(DnType::OrganizationName, "Hopdir");
    p.distinguished_name = dn;
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let mut permitted: Vec<GeneralSubtree> = PRIVATE_V4
        .iter()
        .map(|(a, n)| GeneralSubtree::IpAddress(CidrSubnet::from_v4_prefix(*a, *n)))
        .collect();
    for (a, n) in [
        (Ipv6Addr::LOCALHOST, 128),
        (Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0), 7),
        (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10),
    ] {
        permitted.push(GeneralSubtree::IpAddress(CidrSubnet::from_v6_prefix(
            a.octets(),
            n,
        )));
    }
    permitted.push(GeneralSubtree::DnsName("local".into()));
    p.name_constraints = Some(NameConstraints {
        permitted_subtrees: permitted,
        excluded_subtrees: vec![],
    });
    let now = time::OffsetDateTime::now_utc();
    p.not_before = now - time::Duration::days(1);
    p.not_after = now + time::Duration::days(3650);
    p
}

/// `3F9A 21C7`: the first four bytes of the SHA-256 of the public key.
fn fingerprint(key: &KeyPair) -> String {
    let h = sha2::Sha256::digest(rcgen::PublicKeyData::subject_public_key_info(key));
    format!("{:02X}{:02X} {:02X}{:02X}", h[0], h[1], h[2], h[3])
}

/// Writes `data` readable by this user only.
pub(crate) fn write_private(file: &Path, data: &[u8]) -> io::Result<()> {
    let dir = file.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".{}.tmp",
        file.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("hopdir")
    ));
    std::fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, file)
}

impl Authority {
    /// Loads the authority from `dir`, or creates it there, named after
    /// `computer`.
    pub fn load_or_create(dir: &Path, computer: &str) -> io::Result<Self> {
        let (key_file, crt_file, name_file) = files(dir);
        if key_file.exists() {
            let key = KeyPair::from_pem(&std::fs::read_to_string(&key_file)?)
                .map_err(|e| io::Error::other(format!("certificate key: {e}")))?;
            let crt = std::fs::read(&crt_file)?;
            let name = std::fs::read_to_string(&name_file)?.trim().to_owned();
            let fingerprint = fingerprint(&key);
            return Ok(Self {
                params: ca_params(&name),
                der: CertificateDer::from(crt),
                key,
                name,
                fingerprint,
            });
        }
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let fingerprint = fingerprint(&key);
        let name = format!("Hopdir on {computer} · {fingerprint}");
        let params = ca_params(&name);
        let cert = params
            .self_signed(&key)
            .map_err(|e| io::Error::other(e.to_string()))?;
        write_private(&key_file, key.serialize_pem().as_bytes())?;
        write_private(&crt_file, cert.der())?;
        write_private(&name_file, name.as_bytes())?;
        Ok(Self {
            der: cert.der().clone(),
            key,
            params,
            name,
            fingerprint,
        })
    }

    /// The certificate the phone installs (DER).
    pub fn der(&self) -> &[u8] {
        &self.der
    }

    /// Its name as the phone shows it.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The fingerprint in the name.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// A server certificate for `ips` (private ones only) and `dns`
    /// (`.local` names only), valid for [`LEAF_DAYS`].
    pub fn issue(&self, ips: &BTreeSet<IpAddr>, dns: &[String]) -> io::Result<CertifiedKey> {
        let mut p = CertificateParams::default();
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Hopdir phone server");
        p.distinguished_name = dn;
        p.subject_alt_names = ips
            .iter()
            .filter(|ip| is_private(**ip))
            .map(|ip| SanType::IpAddress(*ip))
            .collect();
        for d in dns.iter().filter(|d| d.ends_with(".local")) {
            p.subject_alt_names.push(SanType::DnsName(
                d.clone()
                    .try_into()
                    .map_err(|e: rcgen::Error| io::Error::other(e.to_string()))?,
            ));
        }
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        p.use_authority_key_identifier_extension = true;
        let now = time::OffsetDateTime::now_utc();
        p.not_before = now - time::Duration::hours(1);
        p.not_after = now + time::Duration::days(LEAF_DAYS);
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = p
            .signed_by(&key, &issuer)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let signer = rustls::crypto::ring::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(
            PrivatePkcs8KeyDer::from(key.serialize_der()),
        ))
        .map_err(|e| io::Error::other(e.to_string()))?;
        Ok(CertifiedKey::new(
            vec![cert.der().clone(), self.der.clone()],
            signer,
        ))
    }
}

/// Hands out the current server certificate; replaced when the addresses
/// change.
#[derive(Debug, Default)]
pub struct Current(RwLock<Option<Arc<CertifiedKey>>>);

impl Current {
    /// Uses `key` from now on.
    pub fn set(&self, key: CertifiedKey) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(key));
    }
}

impl ResolvesServerCert for Current {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

/// The addresses a server certificate covers: the private ones of `ips`
/// plus loopback.
pub fn cover(ips: impl IntoIterator<Item = IpAddr>) -> BTreeSet<IpAddr> {
    let mut set: BTreeSet<IpAddr> = ips.into_iter().filter(|ip| is_private(*ip)).collect();
    set.insert(IpAddr::V4(Ipv4Addr::LOCALHOST));
    set.insert(IpAddr::V6(Ipv6Addr::LOCALHOST));
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_addresses() {
        for ip in [
            "10.1.2.3",
            "172.20.0.1",
            "192.168.1.20",
            "169.254.3.4",
            "127.0.0.1",
            "::1",
            "fd12::1",
            "fe80::1",
            "::ffff:192.168.0.2",
        ] {
            assert!(is_private(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["8.8.8.8", "172.32.0.1", "2001:db8::1", "::ffff:1.1.1.1"] {
            assert!(!is_private(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn local_names() {
        assert_eq!(
            local_name("Ana-MacBook.local").as_deref(),
            Some("ana-macbook.local")
        );
        assert_eq!(
            local_name("DESKTOP_42").as_deref(),
            Some("desktop-42.local")
        );
        assert_eq!(local_name("box.example.com").as_deref(), Some("box.local"));
        assert_eq!(local_name("--"), None);
    }

    #[test]
    fn the_authority_is_kept_and_issues() {
        let dir = tempfile::tempdir().unwrap();
        let a = Authority::load_or_create(dir.path(), "laptop").unwrap();
        assert!(a.name().starts_with("Hopdir on laptop · "));
        assert_eq!(a.fingerprint().len(), 9);
        let b = Authority::load_or_create(dir.path(), "other").unwrap();
        assert_eq!(a.name(), b.name());
        assert_eq!(a.der(), b.der());
        let key = b
            .issue(
                &cover(["192.168.1.20".parse().unwrap()]),
                &["laptop.local".into()],
            )
            .unwrap();
        assert_eq!(key.cert.len(), 2);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(dir.path().join("ca.key"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }
}
