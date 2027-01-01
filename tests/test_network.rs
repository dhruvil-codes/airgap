//! The HTTP client on company networks: a private certificate authority and a proxy.
use std::{
    io::{BufRead, BufReader, Read},
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Command, Output, Stdio},
    sync::{mpsc, Arc},
    time::Duration,
};

use rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    ServerConfig, ServerConnection, StreamOwned,
};

/// Runs `airgap doctor`, which makes one model gateway request, with a clean environment.
fn doctor(home: &Path, base_url: &str, environment: &[(&str, &str)]) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_airgap"));
    command
        .args(["doctor", "--offline"])
        .current_dir(home)
        .env_clear()
        .env("HOME", home)
        .env("USERPROFILE", home)
        .env("PATH", "")
        .env("GMI_MAAS_API_KEY", "synthetic-inference")
        .env("GMI_MAAS_BASE_URL", base_url)
        .envs(environment.iter().copied())
        .stdin(Stdio::null());
    if let Ok(root) = std::env::var("SystemRoot") {
        command.env("SystemRoot", root);
    }
    command.output().unwrap()
}

/// Sends what `serve` makes of the first connection, if one arrives.
fn first_connection<T: Send + 'static>(
    serve: impl FnOnce(TcpStream) -> T + Send + 'static,
) -> (u16, mpsc::Receiver<T>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let _ = sender.send(serve(stream));
    });
    (port, receiver)
}

fn request_reaches_private_server(trust_certificate: bool) -> bool {
    let home = tempfile::tempdir().unwrap();
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/tls");
    let certificate = fixtures.join("server.pem");
    let key = std::fs::read(fixtures.join("server-key.der")).unwrap();
    let config =
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_file(&certificate).unwrap()],
                PrivateKeyDer::try_from(key).unwrap(),
            )
            .unwrap();
    let (port, received) = first_connection(move |stream| {
        let connection = ServerConnection::new(Arc::new(config)).unwrap();
        let mut first = [0u8; 4];
        StreamOwned::new(connection, stream)
            .read_exact(&mut first)
            .is_ok_and(|()| &first == b"GET ")
    });
    let path = certificate.to_str().unwrap();
    let environment: &[(&str, &str)] = if trust_certificate {
        &[("SSL_CERT_FILE", path)]
    } else {
        &[]
    };
    doctor(
        home.path(),
        &format!("https://127.0.0.1:{port}/v1"),
        environment,
    );
    received.recv_timeout(Duration::from_secs(10)).unwrap()
}

#[test]
fn a_certificate_the_computer_trusts_is_accepted_and_any_other_is_not() {
    assert!(request_reaches_private_server(true));
    assert!(!request_reaches_private_server(false));
}

fn first_line(stream: TcpStream) -> String {
    let mut line = String::new();
    let _ = BufReader::new(stream).read_line(&mut line);
    line.trim_end().to_owned()
}

#[test]
fn https_requests_use_the_proxy_from_the_environment() {
    for name in ["HTTPS_PROXY", "https_proxy", "ALL_PROXY"] {
        let home = tempfile::tempdir().unwrap();
        let (port, received) = first_connection(first_line);
        let proxy = format!("http://127.0.0.1:{port}");
        doctor(home.path(), "https://models.invalid/v1", &[(name, &proxy)]);
        assert_eq!(
            received.recv_timeout(Duration::from_secs(10)).as_deref(),
            Ok("CONNECT models.invalid:443 HTTP/1.1"),
            "{name}"
        );
    }
}

#[test]
fn no_proxy_hosts_and_workspace_env_files_do_not_reach_a_proxy() {
    let home = tempfile::tempdir().unwrap();
    let (port, received) = first_connection(first_line);
    let proxy = format!("http://127.0.0.1:{port}");
    doctor(
        home.path(),
        "https://models.invalid/v1",
        &[("HTTPS_PROXY", &proxy), ("NO_PROXY", "models.invalid")],
    );
    std::fs::write(home.path().join(".env"), format!("HTTPS_PROXY={proxy}\n")).unwrap();
    doctor(home.path(), "https://models.invalid/v1", &[]);
    assert!(received.recv_timeout(Duration::from_millis(200)).is_err());
}

#[test]
fn an_unusable_proxy_is_named_and_nothing_goes_around_it() {
    for proxy in [
        "http://user:hunter2@proxy:port",
        "htps://user:hunter2@proxy:8080",
    ] {
        let home = tempfile::tempdir().unwrap();
        let (port, received) = first_connection(first_line);
        let output = doctor(
            home.path(),
            &format!("https://127.0.0.1:{port}/v1"),
            &[("HTTPS_PROXY", proxy)],
        );
        let shown =
            String::from_utf8_lossy(&output.stdout) + String::from_utf8_lossy(&output.stderr);
        assert!(
            shown.contains("HTTPS_PROXY is not a valid proxy URL"),
            "{shown}"
        );
        assert!(
            shown.contains("MaaS gateway"),
            "doctor stopped early: {shown}"
        );
        assert!(!shown.contains("hunter2"), "{shown}");
        assert!(received.recv_timeout(Duration::from_millis(200)).is_err());
    }
}

#[test]
fn an_unusable_certificate_file_does_not_stop_airgap() {
    let home = tempfile::tempdir().unwrap();
    let bundle = home.path().join("broken.pem");
    std::fs::write(
        &bundle,
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let (port, received) = first_connection(first_line);
    let output = doctor(
        home.path(),
        "https://models.invalid/v1",
        &[
            ("SSL_CERT_FILE", bundle.to_str().unwrap()),
            ("HTTPS_PROXY", &format!("http://127.0.0.1:{port}")),
        ],
    );
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("SSL_CERT_FILE"), "{error}");
    assert!(received.recv_timeout(Duration::from_secs(10)).is_ok());
}
