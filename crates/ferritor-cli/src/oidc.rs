//! `ferritor login --oidc`: a person signs in at their organization's
//! identity provider with the OAuth 2.0 device flow (RFC 8628), and the ID
//! token it gives is exchanged at the server like a workload's token, for a
//! short-lived client certificate. The device flow, because the CLI runs
//! anywhere (an SSH session, a jump host): the person approves in any
//! browser, typing a short code, and nothing listens on the CLI's machine.
//!
//! The protocol is the `openidconnect` crate's: discovery (the document's
//! issuer must be the one given, exactly), the device authorization
//! request, and the polling (`authorization_pending`, `slow_down`). Its
//! HTTP goes through [`Http`], hyper on rustls with ring, as the rest of
//! ferritor (reqwest's rustls would bring the platform's verifier, which
//! a macOS cross-build can't link): every address `https://`, verified with
//! `--oidc-ca` or the public web PKI roots, or `http://` on loopback only (a
//! test's); no redirect followed; an answer at most [`MAX_BODY`], each call
//! within [`CALL_TIMEOUT`]. The ID token goes
//! nowhere but the exchange: never stdout, a file or a log. The server
//! verifies it (signature, issuer, audience, age), as any token it
//! exchanges.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use http_body_util::{BodyExt as _, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper_util::rt::TokioIo;
use openidconnect::http;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::pem::PemObject as _;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore};

use openidconnect::core::{
    CoreAuthDisplay, CoreClaimName, CoreClaimType, CoreClient, CoreClientAuthMethod,
    CoreDeviceAuthorizationResponse, CoreGrantType, CoreJsonWebKey,
    CoreJweContentEncryptionAlgorithm, CoreJweKeyManagementAlgorithm, CoreResponseMode,
    CoreResponseType, CoreSubjectIdentifierType,
};
use openidconnect::{
    AdditionalProviderMetadata, ClientId, DeviceAuthorizationUrl, DeviceCodeErrorResponseType,
    HttpRequest, HttpResponse, IssuerUrl, ProviderMetadata, RequestTokenError, Scope,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

/// How long one call to the provider may take.
const CALL_TIMEOUT: Duration = Duration::from_secs(10);
/// The largest answer read from the provider.
const MAX_BODY: usize = 256 * 1024;

/// Where to sign in.
#[derive(Clone, Debug)]
pub struct Provider {
    /// The provider's issuer, exactly as its tokens' `iss`.
    pub issuer: String,
    /// This CLI's client at the provider: a public client with the device
    /// flow allowed, no secret. Also the ID token's audience, which the
    /// server's issuer must expect.
    pub client_id: String,
    /// A CA (PEM) to verify the provider with, for a private one; without
    /// it, the public web PKI roots.
    pub ca: Option<PathBuf>,
    /// Scopes past `openid` (`profile`, a provider's `groups`).
    pub scopes: Vec<String>,
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    #[error("{0:?}: not an address")]
    Address(String),
    #[error("reading {}", .0.display())]
    Ca(PathBuf, #[source] std::io::Error),
    #[error("{}: not a PEM certificate", .0.display())]
    CaPem(PathBuf, #[source] BoxError),
    #[error("discovering the identity provider (its .well-known/openid-configuration)")]
    Discovery(#[source] BoxError),
    #[error(
        "the identity provider has no device flow (no device_authorization_endpoint): allow \
         the device authorization grant for the client"
    )]
    NoDeviceFlow,
    #[error("asking the identity provider for a device code")]
    DeviceCode(#[source] BoxError),
    #[error("the sign-in was refused at the identity provider")]
    Denied,
    #[error("the code expired before the sign-in was approved; run login again")]
    Expired,
    #[error("waiting for the sign-in")]
    Token(#[source] BoxError),
    #[error("the identity provider gave no ID token: is `openid` among the client's scopes?")]
    NoIdToken,
}

/// Why the CLI's HTTP client gave no answer.
#[derive(Debug, thiserror::Error)]
pub enum HttpError {
    #[error("{0:?}: the identity provider's addresses must be https:// (http:// only on loopback)")]
    NotHttps(String),
    #[error("{0}: no answer")]
    Unreachable(String, #[source] BoxError),
    #[error("{0}: no answer within {secs} s", secs = CALL_TIMEOUT.as_secs())]
    Timeout(String),
    #[error("{0}: an answer over {MAX_BODY} bytes")]
    TooLarge(String),
}

/// The device authorization endpoint, which the core metadata leaves out.
#[derive(Clone, Debug, Deserialize, Serialize)]
struct DeviceEndpoint {
    device_authorization_endpoint: Option<DeviceAuthorizationUrl>,
}

impl AdditionalProviderMetadata for DeviceEndpoint {}

type Metadata = ProviderMetadata<
    DeviceEndpoint,
    CoreAuthDisplay,
    CoreClientAuthMethod,
    CoreClaimName,
    CoreClaimType,
    CoreGrantType,
    CoreJweContentEncryptionAlgorithm,
    CoreJweKeyManagementAlgorithm,
    CoreJsonWebKey,
    CoreResponseMode,
    CoreResponseType,
    CoreSubjectIdentifierType,
>;

/// What the person is told: where to go and the code to type, on stderr.
pub trait Prompt {
    fn show(&mut self, verification_uri: &str, user_code: &str, complete: Option<&str>);
}

/// The ID token, once the person approved the sign-in.
pub async fn sign_in(
    provider: &Provider,
    prompt: &mut impl Prompt,
) -> Result<Zeroizing<String>, OidcError> {
    let http = http(provider)?;
    let call = |request: HttpRequest| http.call(request);
    let issuer = IssuerUrl::new(provider.issuer.clone())
        .map_err(|_| OidcError::Address(provider.issuer.clone()))?;
    let metadata = Metadata::discover_async(issuer, &call)
        .await
        .map_err(|e| OidcError::Discovery(Box::new(e)))?;
    let device_url = metadata
        .additional_metadata()
        .device_authorization_endpoint
        .clone()
        .ok_or(OidcError::NoDeviceFlow)?;
    let client = CoreClient::from_provider_metadata(
        metadata,
        ClientId::new(provider.client_id.clone()),
        None,
    )
    .set_device_authorization_url(device_url);

    let mut request = client.exchange_device_code();
    for scope in provider.scopes.iter().filter(|s| *s != "openid") {
        request = request.add_scope(Scope::new(scope.clone()));
    }
    let device: CoreDeviceAuthorizationResponse = request
        .request_async(&call)
        .await
        .map_err(|e| OidcError::DeviceCode(Box::new(e)))?;
    // Where the person types their code, and their password: held to the
    // same rule as every address the CLI calls.
    let verification = device.verification_uri().as_str();
    let complete = device
        .verification_uri_complete()
        .map(|complete| complete.secret().as_str());
    for shown in std::iter::once(verification).chain(complete) {
        shown_safely(shown).map_err(|e| OidcError::DeviceCode(Box::new(e)))?;
    }
    prompt.show(verification, device.user_code().secret(), complete);

    let answer = client
        .exchange_device_access_token(&device)
        .map_err(|e| OidcError::Token(Box::new(e)))?
        .request_async(&call, tokio::time::sleep, None)
        .await
        .map_err(|e| match &e {
            RequestTokenError::ServerResponse(refusal) => match refusal.error() {
                DeviceCodeErrorResponseType::AccessDenied => OidcError::Denied,
                DeviceCodeErrorResponseType::ExpiredToken => OidcError::Expired,
                _ => OidcError::Token(Box::new(e)),
            },
            _ => OidcError::Token(Box::new(e)),
        })?;
    // Only the ID token leaves: the access token isn't ferritor's to use.
    let token = answer
        .extra_fields()
        .id_token()
        .ok_or(OidcError::NoIdToken)?;
    Ok(Zeroizing::new(token.to_string()))
}

/// The provider's HTTP: one connection per call (a sign-in makes a few),
/// HTTP/1.1, TLS with `tls`.
struct Http {
    tls: Arc<ClientConfig>,
}

impl Http {
    async fn call(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let url = request.uri().to_string();
        tokio::time::timeout(CALL_TIMEOUT, self.call_unbounded(request))
            .await
            .map_err(|_| HttpError::Timeout(url))?
    }

    async fn call_unbounded(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let url = request.uri().to_string();
        let unreachable = |e: BoxError| HttpError::Unreachable(url.clone(), e);
        let https = checked(request.uri())?;
        let host = request.uri().host().unwrap_or_default();
        // An IPv6 literal without its brackets, to connect and to name.
        let bare = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host)
            .to_owned();
        let port = request
            .uri()
            .port_u16()
            .unwrap_or(if https { 443 } else { 80 });
        let tcp = TcpStream::connect((bare.as_str(), port))
            .await
            .map_err(|e| unreachable(Box::new(e)))?;
        let (mut parts, body) = request.into_parts();
        // HTTP/1.1 sends the path, with the host in its header.
        let path = parts
            .uri
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .parse()
            .map_err(|e: http::uri::InvalidUri| unreachable(Box::new(e)))?;
        let authority = parts.uri.authority().map(|a| a.as_str().to_owned());
        parts.uri = path;
        if let Some(authority) = authority {
            let value = authority
                .parse()
                .map_err(|e: http::header::InvalidHeaderValue| unreachable(Box::new(e)))?;
            parts.headers.insert(http::header::HOST, value);
        }
        let request = http::Request::from_parts(parts, Full::new(Bytes::from(body)));
        let response = if https {
            let name = ServerName::try_from(bare).map_err(|e| unreachable(Box::new(e)))?;
            let stream = TlsConnector::from(Arc::clone(&self.tls))
                .connect(name, tcp)
                .await
                .map_err(|e| unreachable(Box::new(e)))?;
            send(stream, request).await
        } else {
            send(tcp, request).await
        }
        .map_err(unreachable)?;
        let (parts, body) = response.into_parts();
        let body = Limited::new(body, MAX_BODY)
            .collect()
            .await
            .map_err(|e| {
                if e.is::<http_body_util::LengthLimitError>() {
                    HttpError::TooLarge(url.clone())
                } else {
                    unreachable(e)
                }
            })?
            .to_bytes()
            .to_vec();
        Ok(http::Response::from_parts(parts, body))
    }
}

/// One request on its own HTTP/1.1 connection over `io`.
async fn send<S>(
    io: S,
    request: http::Request<Full<Bytes>>,
) -> Result<http::Response<Incoming>, BoxError>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(connection);
    Ok(sender.send_request(request).await?)
}

/// An address shown to the person: [`checked`] as one the CLI calls.
fn shown_safely(address: &str) -> Result<(), HttpError> {
    let uri: http::Uri = address
        .parse()
        .map_err(|_| HttpError::NotHttps(address.to_owned()))?;
    checked(&uri).map(drop)
}

/// `https://` (true), or `http://` to a loopback host (false).
fn checked(uri: &http::Uri) -> Result<bool, HttpError> {
    let loopback = uri.host().is_some_and(ferritor_core::net::is_loopback_host);
    match uri.scheme_str() {
        Some("https") if uri.host().is_some() => Ok(true),
        Some("http") if loopback => Ok(false),
        _ => Err(HttpError::NotHttps(uri.to_string())),
    }
}

/// TLS for the provider: `--oidc-ca`, or the public web PKI roots.
fn http(provider: &Provider) -> Result<Http, OidcError> {
    let mut roots = RootCertStore::empty();
    match &provider.ca {
        Some(ca) => {
            let pem = std::fs::read(ca).map_err(|e| OidcError::Ca(ca.clone(), e))?;
            for cert in CertificateDer::pem_slice_iter(&pem) {
                let cert = cert.map_err(|e| OidcError::CaPem(ca.clone(), Box::new(e)))?;
                roots
                    .add(cert)
                    .map_err(|e| OidcError::CaPem(ca.clone(), Box::new(e)))?;
            }
            // A file without a PEM certificate (DER, empty) would trust
            // nothing, and fail later as an unknown issuer.
            if roots.is_empty() {
                return Err(OidcError::CaPem(
                    ca.clone(),
                    "no PEM certificate in it".into(),
                ));
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let mut config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| OidcError::CaPem(PathBuf::new(), Box::new(e)))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Http {
        tls: Arc::new(config),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A CA file with no PEM certificate is refused as such, not trusted as
    /// nothing.
    #[test]
    fn a_ca_file_without_a_certificate_is_refused() {
        let file = std::env::temp_dir().join(format!("ferritor-oidc-ca-{}", std::process::id()));
        std::fs::write(&file, b"not a certificate").unwrap();
        let provider = Provider {
            issuer: "https://idp.example".to_owned(),
            client_id: "x".to_owned(),
            ca: Some(file.clone()),
            scopes: Vec::new(),
        };
        let refused = http(&provider).err().unwrap();
        std::fs::remove_file(&file).ok();
        assert!(matches!(refused, OidcError::CaPem(..)), "{refused}");
    }

    /// The verification address the person is sent to follows the same
    /// rule: never plaintext to another host.
    #[test]
    fn a_plaintext_verification_address_is_never_shown() {
        assert!(shown_safely("https://idp.example/device?user_code=X").is_ok());
        assert!(shown_safely("http://127.0.0.1:1/device").is_ok());
        for refused in [
            "http://idp.example/device",
            "javascript:alert(1)",
            "not an address",
        ] {
            assert!(shown_safely(refused).is_err(), "{refused}");
        }
    }

    #[test]
    fn addresses_are_https_or_loopback_http() {
        for ok in [
            "https://idp.example/realms/x",
            "http://127.0.0.1:8080/x",
            "http://localhost/x",
            "http://[::1]:1/x",
        ] {
            assert!(checked(&ok.parse().unwrap()).is_ok(), "{ok}");
        }
        for refused in [
            "http://idp.example/x",
            "http://10.0.0.1/x",
            "ftp://idp.example/x",
            "idp.example",
        ] {
            let refused_uri: http::Uri = refused.parse().unwrap();
            assert!(checked(&refused_uri).is_err(), "{refused}");
        }
    }
}
