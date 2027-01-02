//! The audit log to syslog (`[audit_syslog]`): every line, as written to
//! the file, becomes one syslog message whose text is the line itself,
//! byte for byte but its newline, so the chain verifies from what the
//! daemon stored (`ferritor audit verify` over the messages, one per line,
//! in order).
//!
//! Two transports:
//!
//! - **The local daemon's socket** (`socket`, `/dev/log`: journald or
//!   rsyslog), one datagram per message, as `syslog(3)` sends them
//!   (`<PRI>ferritor-server[PID]: <line>`). A send returns once the daemon's
//!   socket holds the message (a full one makes it wait, never drops it):
//!   the closest syslog comes to an acknowledgement. What the daemon then
//!   does with it is its config's (a rate limit, a size limit, a queue that
//!   drops).
//! - **A remote collector over TCP** (`endpoint`, `tls://host:6514`,
//!   RFC 5425; `tcp://` on loopback only), RFC 5424 messages with octet
//!   counting. A write returns once the kernel took the bytes, not once
//!   the collector has them: a connection that breaks loses what was in
//!   flight, unnoticed (syslog has no acknowledgement). The connection is
//!   looked at before every batch (a collector that closed it is noticed
//!   then, and connected to again), and a write that fails refuses the
//!   batch.
//!
//! As with `[audit_otlp]`, the writer thread sends a batch's lines once
//! they're written, and answers its entries only after: a send that fails
//! or takes longer than the timeout refuses them (fail closed), and the
//! next line starts a new chain, which every output gets. A datagram send
//! that fails is tried once more on a fresh socket (the daemon restarted):
//! a datagram sent is whole or not at all. A TCP write never is: part of
//! it may have arrived, and a repeat would duplicate lines.

use std::io::{self, Read};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant};

use jiff::Timestamp;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore};
use zeroize::Zeroizing;

/// The messages' APP-NAME (RFC 5424) and tag (the local socket).
pub const APP_NAME: &str = "ferritor-server";
/// RFC 5424's MSGID: what a collector routes audit messages by.
pub const MSG_ID: &str = "audit";
/// Severity: informational (6), every entry alike.
const SEVERITY: u8 = 6;

/// What `[audit_syslog]` resolved to (the files read).
#[derive(Clone)]
pub struct SyslogSettings {
    pub target: SyslogTarget,
    /// The facility's number (`authpriv`, 10, by default).
    pub facility: u8,
}

/// Where the messages go.
#[derive(Clone)]
pub enum SyslogTarget {
    /// The local daemon's datagram socket (`/dev/log`).
    Socket(PathBuf),
    /// A collector over TCP, TLS unless it's on loopback.
    Tcp {
        host: String,
        port: u16,
        tls: Option<SyslogTls>,
    },
}

/// TLS to a collector: a CA to trust besides the public roots, and a client
/// certificate and key to present (mTLS), PEM.
#[derive(Clone, Default)]
pub struct SyslogTls {
    pub ca_pem: Option<Vec<u8>>,
    pub client: Option<(Vec<u8>, Zeroizing<Vec<u8>>)>,
}

/// The facilities by name, as `syslog.conf` has them (no aliases, such as
/// `security` for `auth`), but for `kern`
/// (0), the kernel's: `syslog(3)` makes it `user` for any process, and
/// journald stores no facility for 0, so `imjournal` reads it as `user`
/// and a rule selecting `kern` would match none of the entries.
pub const FACILITIES: &[(&str, u8)] = &[
    ("user", 1),
    ("mail", 2),
    ("daemon", 3),
    ("auth", 4),
    ("syslog", 5),
    ("lpr", 6),
    ("news", 7),
    ("uucp", 8),
    ("cron", 9),
    ("authpriv", 10),
    ("ftp", 11),
    ("local0", 16),
    ("local1", 17),
    ("local2", 18),
    ("local3", 19),
    ("local4", 20),
    ("local5", 21),
    ("local6", 22),
    ("local7", 23),
];

/// The default facility: the one for security messages kept from other
/// users (`auth.log` on Debian, `secure` on Red Hat).
pub const DEFAULT_FACILITY: &str = "authpriv";

/// A facility's number by its name.
pub fn facility(name: &str) -> Option<u8> {
    FACILITIES
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, number)| *number)
}

/// The daemon or collector, and the messages waiting for the next send.
pub(crate) struct Syslog {
    transport: Transport,
    pending: Vec<Vec<u8>>,
    timeout: Duration,
    priority: u8,
    hostname: String,
    pid: u32,
}

enum Transport {
    /// The local daemon's socket, blocking: a send to it is one call.
    Local {
        path: PathBuf,
        socket: Option<UnixDatagram>,
    },
    /// A collector, through tokio and tokio-rustls, so one timeout bounds
    /// the whole send: lookup, connect, handshake and write.
    Remote(Remote),
}

struct Remote {
    /// Always there but in `drop`.
    runtime: Option<Runtime>,
    link: Link,
}

impl Drop for Remote {
    fn drop(&mut self) {
        // A lookup stuck in the system's resolver mustn't hold the
        // writer's exit.
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

struct Link {
    host: String,
    port: u16,
    tls: Option<TlsConnector>,
    stream: Option<Stream>,
    /// A name lookup that outlived its batch's deadline, still running:
    /// the next connect waits for it rather than starting another, so a
    /// stalled resolver costs one thread, never one a batch.
    lookup: Option<JoinHandle<io::Result<Vec<SocketAddr>>>>,
}

enum Stream {
    Tcp(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl Syslog {
    /// The sender for `settings`, connecting when first used (a daemon or
    /// collector down at startup refuses requests until it's up, rather
    /// than the server not starting). A send that takes longer than
    /// `timeout` fails.
    pub(crate) fn new(settings: &SyslogSettings, timeout: Duration) -> io::Result<Self> {
        let transport = match &settings.target {
            SyslogTarget::Socket(path) => Transport::Local {
                path: path.clone(),
                socket: None,
            },
            SyslogTarget::Tcp { host, port, tls } => Transport::Remote(Remote {
                runtime: Some(
                    tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()?,
                ),
                link: Link {
                    host: host.clone(),
                    port: *port,
                    tls: match tls {
                        Some(tls) => Some(TlsConnector::from(Arc::new(client_config(tls)?))),
                        None => None,
                    },
                    stream: None,
                    lookup: None,
                },
            }),
        };
        Ok(Self {
            transport,
            pending: Vec::new(),
            timeout,
            priority: settings.facility * 8 + SEVERITY,
            hostname: hostname(),
            pid: std::process::id(),
        })
    }

    /// `line` (newline included) as a message for the next send.
    pub(crate) fn push(&mut self, line: &[u8]) {
        let text = line.strip_suffix(b"\n").unwrap_or(line);
        let message = match &self.transport {
            Transport::Local { .. } => {
                let mut message =
                    format!("<{}>{APP_NAME}[{}]: ", self.priority, self.pid).into_bytes();
                message.extend_from_slice(text);
                message
            }
            Transport::Remote(_) => {
                let time = timestamp(Timestamp::now());
                let mut message = format!(
                    "<{}>1 {time} {} {APP_NAME} {} {MSG_ID} - ",
                    self.priority, self.hostname, self.pid
                )
                .into_bytes();
                message.extend_from_slice(text);
                // Octet counting (RFC 6587, RFC 5425): the length, a space,
                // the message; never a newline, which the line may not
                // hold but a collector would split at.
                let mut framed = format!("{} ", message.len()).into_bytes();
                framed.extend_from_slice(&message);
                framed
            }
        };
        self.pending.push(message);
    }

    /// Sends everything pushed since the last send, failing at `deadline`
    /// (the batch's, shared with the other outputs) or after the timeout,
    /// whichever comes first. Nothing pending: nothing sent (and nothing
    /// connected).
    pub(crate) fn export(&mut self, deadline: Instant) -> io::Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let deadline = deadline.min(Instant::now() + self.timeout);
        let messages = std::mem::take(&mut self.pending);
        match &mut self.transport {
            Transport::Local { path, socket } => {
                let sent = send_datagrams(path, socket, &messages, deadline);
                if sent.is_err() {
                    // Connected again at the next batch.
                    *socket = None;
                }
                sent
            }
            Transport::Remote(Remote { runtime, link }) => {
                let runtime = runtime
                    .as_ref()
                    .ok_or_else(|| io::Error::other("the syslog sender is gone"))?;
                // Spent already: nothing sent (tokio would try once first).
                remaining(deadline)?;
                let batch = messages.concat();
                let deadline = tokio::time::Instant::from_std(deadline);
                let sent = runtime
                    .block_on(async {
                        tokio::time::timeout_at(deadline, link.send(&batch, deadline)).await
                    })
                    .unwrap_or_else(|_| Err(timed_out()));
                if sent.is_err() {
                    // Never written again: part of it may have arrived.
                    link.stream = None;
                }
                sent
            }
        }
    }
}

impl Link {
    async fn send(&mut self, batch: &[u8], deadline: tokio::time::Instant) -> io::Result<()> {
        if let Some(stream) = &mut self.stream
            && closed(stream).await
        {
            tracing::info!("the syslog collector closed the connection: connecting again");
            self.stream = None;
        }
        if self.stream.is_none() {
            self.stream = Some(self.connect(deadline).await?);
        }
        match &mut self.stream {
            Some(Stream::Tcp(stream)) => write(stream, batch).await,
            Some(Stream::Tls(stream)) => write(&mut **stream, batch).await,
            None => Err(io::Error::other("not connected")),
        }
    }

    /// A connection to the first of the host's addresses that takes one,
    /// each tried (its TLS handshake included) for an equal share of the
    /// time left, so an address that drops connection attempts, or stalls
    /// or fails the handshake, leaves the next one time to answer. Nothing
    /// is written before a connection is made, so trying another sends
    /// nothing twice.
    async fn connect(&mut self, deadline: tokio::time::Instant) -> io::Result<Stream> {
        let mut last = io::Error::new(
            io::ErrorKind::NotFound,
            format!("{} has no address", self.host),
        );
        let name = match &self.tls {
            Some(_) => Some(
                ServerName::try_from(self.host.clone())
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?,
            ),
            None => None,
        };
        let addresses = self.resolve().await?;
        for (tried, address) in addresses.iter().enumerate() {
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            let share = left / u32::try_from(addresses.len() - tried).unwrap_or(u32::MAX);
            let attempt = async {
                let stream = TcpStream::connect(address).await?;
                stream.set_nodelay(true)?;
                match (&self.tls, &name) {
                    (Some(tls), Some(name)) => Ok(Stream::Tls(Box::new(
                        tls.connect(name.clone(), stream).await?,
                    ))),
                    _ => Ok(Stream::Tcp(stream)),
                }
            };
            match tokio::time::timeout(share, attempt).await {
                Ok(Ok(stream)) => return Ok(stream),
                Ok(Err(e)) => last = e,
                Err(_) => {
                    last = io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("connecting to {address} timed out"),
                    );
                }
            }
        }
        Err(last)
    }

    /// The host's addresses. A name (an address needs none) is looked up on
    /// a blocking thread, since the system's lookup can't be cut short: kept
    /// in `lookup` until it ends, whichever batch it ends in.
    async fn resolve(&mut self) -> io::Result<Vec<SocketAddr>> {
        if let Ok(address) = self.host.parse::<IpAddr>() {
            return Ok(vec![SocketAddr::new(address, self.port)]);
        }
        let lookup = self.lookup.get_or_insert_with(|| {
            let name = (self.host.clone(), self.port);
            tokio::task::spawn_blocking(move || name.to_socket_addrs().map(Iterator::collect))
        });
        let found = lookup.await;
        self.lookup = None;
        found.map_err(io::Error::other)?
    }
}

async fn write(stream: &mut (impl AsyncWrite + Unpin), batch: &[u8]) -> io::Result<()> {
    stream.write_all(batch).await?;
    stream.flush().await
}

/// Whether the collector has closed the connection, looked at without
/// waiting. A syslog collector sends nothing but to end it; over TLS,
/// tokio-rustls takes what isn't data (a session ticket) itself, and reads
/// a close as the end.
async fn closed(stream: &mut Stream) -> bool {
    // A yield lets the runtime poll its driver (without waiting), so the
    // read sees what the socket got since the last batch.
    tokio::task::yield_now().await;
    let mut buffer = [0u8; 512];
    let mut read = ReadBuf::new(&mut buffer);
    let polled = std::future::poll_fn(|cx| {
        Poll::Ready(match &mut *stream {
            Stream::Tcp(stream) => Pin::new(stream).poll_read(cx, &mut read),
            Stream::Tls(stream) => Pin::new(&mut **stream).poll_read(cx, &mut read),
        })
    })
    .await;
    match polled {
        // Nothing to read: open.
        Poll::Pending => false,
        // The end, or data a collector shouldn't send (dropped).
        Poll::Ready(Ok(())) => read.filled().is_empty(),
        Poll::Ready(Err(_)) => true,
    }
}

fn send_datagrams(
    path: &Path,
    socket: &mut Option<UnixDatagram>,
    messages: &[Vec<u8>],
    deadline: Instant,
) -> io::Result<()> {
    let mut retried = false;
    let mut next = 0;
    while let Some(message) = messages.get(next) {
        let connected = match socket {
            Some(connected) => connected,
            None => {
                let fresh = UnixDatagram::unbound()?;
                fresh.connect(path)?;
                socket.insert(fresh)
            }
        };
        connected.set_write_timeout(Some(remaining(deadline)?))?;
        match connected.send(message) {
            Ok(_) => {
                next += 1;
                // Each datagram gets its own retry: the daemon may restart
                // more than once in a batch.
                retried = false;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            // A message the socket can't take whole: no retry helps.
            Err(e) if too_large(&e) => {
                return Err(io::Error::new(
                    e.kind(),
                    format!(
                        "an audit entry of {} bytes is too large for the syslog socket",
                        message.len()
                    ),
                ));
            }
            Err(e) if !retried && e.kind() != io::ErrorKind::WouldBlock => {
                // The daemon restarted: its new socket, once. A datagram
                // that failed wasn't sent, so none is sent twice.
                retried = true;
                *socket = None;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Whether a send failed for a datagram larger than the socket takes
/// (`EMSGSIZE`). Linux only, the server's platform; elsewhere (built only
/// for other crates' tests) such a send is retried like any other.
#[cfg(target_os = "linux")]
fn too_large(error: &io::Error) -> bool {
    error.raw_os_error() == Some(rustix::io::Errno::MSGSIZE.raw_os_error())
}

#[cfg(not(target_os = "linux"))]
fn too_large(_error: &io::Error) -> bool {
    false
}

fn timed_out() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "the audit timeout ran out sending to syslog",
    )
}

/// What's left until `deadline`, or `TimedOut` once it's spent (a socket
/// timeout can't be zero: that would mean none).
fn remaining(deadline: Instant) -> io::Result<Duration> {
    let left = deadline.saturating_duration_since(Instant::now());
    if left < Duration::from_millis(1) {
        return Err(timed_out());
    }
    Ok(left)
}

/// RFC 5424's TIMESTAMP: RFC 3339 in UTC with at most six fractional
/// digits (microseconds), which the RFC allows no more of.
fn timestamp(time: Timestamp) -> String {
    let utc = jiff::tz::Offset::UTC.to_datetime(time);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:06}Z",
        utc.year(),
        utc.month(),
        utc.day(),
        utc.hour(),
        utc.minute(),
        utc.second(),
        utc.subsec_nanosecond() / 1000
    )
}

/// TLS to the collector: the public roots and the configured CA, the
/// client certificate if any; aws-lc-rs, as all of ferritor's TLS.
pub(crate) fn client_config(tls: &SyslogTls) -> io::Result<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(ca) = &tls.ca_pem {
        for cert in CertificateDer::pem_slice_iter(ca) {
            roots
                .add(cert.map_err(io::Error::other)?)
                .map_err(io::Error::other)?;
        }
    }
    let builder = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(io::Error::other)?
    .with_root_certificates(roots);
    match &tls.client {
        None => Ok(builder.with_no_client_auth()),
        Some((cert, key)) => {
            let chain = CertificateDer::pem_slice_iter(cert)
                .collect::<Result<Vec<_>, _>>()
                .map_err(io::Error::other)?;
            let key = PrivateKeyDer::from_pem_slice(key).map_err(io::Error::other)?;
            builder
                .with_client_auth_cert(chain, key)
                .map_err(io::Error::other)
        }
    }
}

/// This host's name for RFC 5424's HOSTNAME (a pod's name in a pod), `-`
/// (none) if it can't be read.
fn hostname() -> String {
    let mut name = String::new();
    let read = std::fs::File::open("/proc/sys/kernel/hostname")
        .and_then(|mut file| file.read_to_string(&mut name));
    let name = name.trim();
    // RFC 5424: printable US-ASCII, at most 255.
    if read.is_ok()
        && !name.is_empty()
        && name.len() <= 255
        && name.bytes().all(|b| b.is_ascii_graphic())
    {
        name.to_owned()
    } else {
        "-".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use tokio_rustls::rustls::StreamOwned;

    use super::*;

    /// RFC 5424 allows six fractional digits at most.
    #[test]
    fn a_timestamp_has_microseconds() {
        let time = Timestamp::from_nanosecond(1_765_000_000_123_456_789).unwrap();
        assert_eq!(timestamp(time), "2025-12-06T05:46:40.123456Z");
    }

    /// A batch whose deadline has passed isn't sent: it fails, never waits.
    #[test]
    fn a_spent_deadline_fails_the_send() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut syslog = Syslog::new(&tcp(port), Duration::from_secs(5)).unwrap();
        syslog.push(b"{}\n");
        let error = syslog.export(Instant::now()).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    /// Over TLS 1.3 the collector's session tickets arrive after the
    /// handshake: read as data, they'd look like a close, and every batch
    /// would connect again. Both batches go over one connection.
    #[test]
    fn tls_keeps_its_connection_across_batches() {
        use tokio_rustls::rustls::{ServerConfig, ServerConnection};
        let ca = ferritor_testkit::pki::Ca::new().unwrap();
        let server = ca.server().unwrap();
        let chain = CertificateDer::pem_slice_iter(server.cert.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        let key = PrivateKeyDer::from_pem_slice(server.key.as_bytes()).unwrap();
        let config = Arc::new(
            ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap(),
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let collector = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            let mut stream = StreamOwned::new(ServerConnection::new(config).unwrap(), socket);
            let mut received = Vec::new();
            let mut buffer = [0u8; 4096];
            // Until the client goes (without a close_notify: an error).
            while let Ok(n @ 1..) = stream.read(&mut buffer) {
                received.extend_from_slice(&buffer[..n]);
            }
            listener.set_nonblocking(true).unwrap();
            let again = listener.accept().is_ok();
            (String::from_utf8(received).unwrap(), again)
        });
        let settings = SyslogSettings {
            target: SyslogTarget::Tcp {
                host: "localhost".to_owned(),
                port,
                tls: Some(SyslogTls {
                    ca_pem: Some(ca.cert.clone().into_bytes()),
                    client: None,
                }),
            },
            facility: 10,
        };
        let mut syslog = Syslog::new(&settings, Duration::from_secs(5)).unwrap();
        syslog.push(b"{\"event\":\"a\"}\n");
        syslog
            .export(Instant::now() + Duration::from_secs(5))
            .unwrap();
        // The tickets have come by now.
        std::thread::sleep(Duration::from_millis(200));
        syslog.push(b"{\"event\":\"b\"}\n");
        syslog
            .export(Instant::now() + Duration::from_secs(5))
            .unwrap();
        drop(syslog);
        let (received, again) = collector.join().unwrap();
        assert!(!again, "connected twice");
        assert!(received.contains("{\"event\":\"a\"}"), "{received}");
        assert!(received.contains("{\"event\":\"b\"}"), "{received}");
    }

    /// A collector that takes the connection but never answers the
    /// handshake fails the batch at its deadline, not the timeout's.
    #[test]
    fn a_silent_collector_fails_at_the_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let settings = SyslogSettings {
            target: SyslogTarget::Tcp {
                host: "127.0.0.1".to_owned(),
                port,
                tls: Some(SyslogTls::default()),
            },
            facility: 10,
        };
        let mut syslog = Syslog::new(&settings, Duration::from_secs(30)).unwrap();
        syslog.push(b"{}\n");
        let started = Instant::now();
        let error = syslog
            .export(started + Duration::from_millis(200))
            .unwrap_err();
        assert!(
            matches!(
                error.kind(),
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
            ),
            "{error}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        drop(listener);
    }

    fn tcp(port: u16) -> SyslogSettings {
        SyslogSettings {
            target: SyslogTarget::Tcp {
                host: "127.0.0.1".to_owned(),
                port,
                tls: None,
            },
            facility: 10,
        }
    }

    /// A message over TCP is RFC 5424 with octet counting, its text the
    /// line without its newline.
    #[test]
    fn a_tcp_message_is_rfc_5424_framed_by_its_length() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut syslog = Syslog::new(&tcp(port), Duration::from_secs(5)).unwrap();
        syslog.push(b"{\"event\":\"a\"}\n");
        syslog.push(b"{\"event\":\"b\"}\n");
        syslog
            .export(Instant::now() + Duration::from_secs(5))
            .unwrap();
        let (mut accepted, _) = listener.accept().unwrap();
        drop(syslog);
        let mut received = String::new();
        accepted.read_to_string(&mut received).unwrap();
        let mut rest = received.as_str();
        let mut texts = Vec::new();
        while !rest.is_empty() {
            let (length, after) = rest.split_once(' ').unwrap();
            let length: usize = length.parse().unwrap();
            let (message, after) = after.split_at(length);
            assert!(message.starts_with("<86>1 "), "{message}");
            let fields: Vec<&str> = message.splitn(8, ' ').collect();
            assert_eq!(fields[3], APP_NAME);
            assert_eq!(fields[5], MSG_ID);
            assert_eq!(fields[6], "-");
            texts.push(fields[7].to_owned());
            rest = after;
        }
        assert_eq!(texts, ["{\"event\":\"a\"}", "{\"event\":\"b\"}"]);
    }

    /// A collector that closed the connection is noticed before the next
    /// batch, which goes over a new one.
    #[test]
    fn a_closed_connection_is_opened_again() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mut syslog = Syslog::new(&tcp(port), Duration::from_secs(5)).unwrap();
        syslog.push(b"first\n");
        syslog
            .export(Instant::now() + Duration::from_secs(5))
            .unwrap();
        let (first, _) = listener.accept().unwrap();
        drop(first);
        std::thread::sleep(Duration::from_millis(50));
        syslog.push(b"second\n");
        syslog
            .export(Instant::now() + Duration::from_secs(5))
            .unwrap();
        let (mut second, _) = listener.accept().unwrap();
        drop(syslog);
        let mut received = String::new();
        second.read_to_string(&mut received).unwrap();
        assert!(received.ends_with(" second"), "{received}");
    }

    /// Nobody listening: the send fails (and refuses its entries).
    #[test]
    fn no_collector_is_a_failed_send() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let mut syslog = Syslog::new(&tcp(port), Duration::from_secs(5)).unwrap();
        syslog.push(b"lost\n");
        assert!(
            syslog
                .export(Instant::now() + Duration::from_secs(5))
                .is_err()
        );
    }

    /// The local socket gets `syslog(3)`'s format, one datagram a line; a
    /// daemon restarted (its socket made again) is reached again.
    #[test]
    fn the_local_socket_gets_one_datagram_a_line() {
        let dir = std::env::temp_dir().join(format!("ferritor-syslog-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("log");
        std::fs::remove_file(&path).ok();
        let daemon = UnixDatagram::bind(&path).unwrap();
        let settings = SyslogSettings {
            target: SyslogTarget::Socket(path.clone()),
            facility: 4,
        };
        let mut syslog = Syslog::new(&settings, Duration::from_secs(5)).unwrap();
        syslog.push(b"{\"event\":\"a\"}\n");
        syslog
            .export(Instant::now() + Duration::from_secs(5))
            .unwrap();
        let mut buffer = [0u8; 256];
        let n = daemon.recv(&mut buffer).unwrap();
        let pid = std::process::id();
        assert_eq!(
            std::str::from_utf8(&buffer[..n]).unwrap(),
            format!("<38>{APP_NAME}[{pid}]: {{\"event\":\"a\"}}")
        );

        drop(daemon);
        std::fs::remove_file(&path).unwrap();
        let daemon = UnixDatagram::bind(&path).unwrap();
        syslog.push(b"again\n");
        syslog
            .export(Instant::now() + Duration::from_secs(5))
            .unwrap();
        let n = daemon.recv(&mut buffer).unwrap();
        assert!(buffer[..n].ends_with(b": again"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn facilities_by_name() {
        assert_eq!(facility(DEFAULT_FACILITY), Some(10));
        assert_eq!(facility("local7"), Some(23));
        assert_eq!(facility("security"), None);
        assert_eq!(facility("kern"), None, "the kernel's");
    }
}
