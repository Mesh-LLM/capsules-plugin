//! The process-level TLS provider (aws-lc-rs, installed by the plugin's `main`)
//! under the HTTP clients the plugin builds with reqwest: a good certificate
//! is accepted and the hybrid X25519MLKEM768 group is negotiated, a classical
//! server falls back to X25519, and a certificate from another CA or for
//! another name is refused. The local server offers only the groups a test
//! names, so what is negotiated is observed, not assumed. The relay
//! (`nostr_announce`) and witness (`witness_status`, ureq 3) paths are tested
//! in their own modules.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::sync::{mpsc, Arc};

use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::NamedGroup;

fn install_tls_provider() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

struct Ca {
    der: CertificateDer<'static>,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

fn ca(name: &str) -> Ca {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    let cert = params.self_signed(&key).unwrap();
    Ca {
        der: cert.der().clone(),
        issuer: rcgen::Issuer::new(params, key),
    }
}

impl Ca {
    fn leaf(&self, name: &str) -> (Vec<CertificateDer<'static>>, PrivateKeyDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        (
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
    }
}

fn mlkem() -> &'static dyn SupportedKxGroup {
    rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768
}

fn x25519() -> &'static dyn SupportedKxGroup {
    rustls::crypto::aws_lc_rs::kx_group::X25519
}

/// An HTTPS server on 127.0.0.1 answering `{"ok":true}`, offering only
/// `groups`; each connection reports its negotiated group or handshake error.
fn serve(
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    groups: Vec<&'static dyn SupportedKxGroup>,
) -> (SocketAddr, mpsc::Receiver<Result<NamedGroup, String>>) {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.kx_groups = groups;
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        for mut tcp in listener.incoming().flatten() {
            let mut conn = rustls::ServerConnection::new(config.clone()).unwrap();
            while conn.is_handshaking() {
                if let Err(error) = conn.complete_io(&mut tcp) {
                    let _ = sender.send(Err(error.to_string()));
                    break;
                }
            }
            if conn.is_handshaking() {
                continue;
            }
            let _ = sender.send(Ok(conn.negotiated_key_exchange_group().unwrap().name()));
            let mut tls = rustls::Stream::new(&mut conn, &mut tcp);
            let mut head = [0u8; 4096];
            let _ = tls.read(&mut head);
            let body = r#"{"ok":true}"#;
            let _ = write!(
                tls,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.flush();
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    (address, receiver)
}

fn client_trusting(ca: &Ca) -> reqwest::Client {
    install_tls_provider();
    reqwest::Client::builder()
        .add_root_certificate(reqwest::Certificate::from_der(ca.der.as_ref()).unwrap())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap()
}

async fn get(client: &reqwest::Client, addr: SocketAddr) -> Result<serde_json::Value, String> {
    let response = client
        .get(format!("https://localhost:{}/", addr.port()))
        .send()
        .await
        .map_err(|e| format!("{e:?}"))?;
    response.json().await.map_err(|e| format!("{e:?}"))
}

#[tokio::test]
async fn a_good_certificate_is_accepted_over_the_hybrid_group() {
    let ca = ca("test ca");
    let (chain, key) = ca.leaf("localhost");
    let (addr, server) = serve(chain, key, vec![mlkem(), x25519()]);
    let body = get(&client_trusting(&ca), addr).await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(server.recv().unwrap().unwrap(), NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn a_server_without_the_hybrid_group_falls_back_to_x25519() {
    let ca = ca("test ca");
    let (chain, key) = ca.leaf("localhost");
    let (addr, server) = serve(chain, key, vec![x25519()]);
    let body = get(&client_trusting(&ca), addr).await.unwrap();
    assert_eq!(body["ok"], true);
    assert_eq!(server.recv().unwrap().unwrap(), NamedGroup::X25519);
}

#[tokio::test]
async fn a_certificate_from_an_unknown_ca_is_refused() {
    let trusted = ca("trusted ca");
    let other = ca("other ca");
    let (chain, key) = other.leaf("localhost");
    let (addr, _server) = serve(chain, key, vec![mlkem(), x25519()]);
    let error = get(&client_trusting(&trusted), addr).await.unwrap_err();
    assert!(error.contains("UnknownIssuer"), "{error}");
}

#[tokio::test]
async fn a_certificate_for_another_name_is_refused() {
    let ca = ca("test ca");
    let (chain, key) = ca.leaf("other.test");
    let (addr, _server) = serve(chain, key, vec![mlkem(), x25519()]);
    let error = get(&client_trusting(&ca), addr).await.unwrap_err();
    assert!(error.contains("NotValidForName"), "{error}");
}
