//! Proxy tunnelling for the gateway websocket connection.
//!
//! The gateway websocket is opened by `tokio_tungstenite::connect_async_with_config`, which
//! hard-codes `TcpStream::connect` to the gateway host and offers no hook to replace the
//! underlying socket. This module supplies the missing piece: it establishes the TCP connection
//! to a SOCKS5 or HTTP `CONNECT` proxy, completes the tunnel handshake, and hands the
//! *still-a-`TcpStream`* socket back so the caller can run the normal TLS + websocket handshake
//! over it via `client_async_tls_with_config`.
//!
//! Because the tunnel unwraps back to a plain [`TcpStream`], the stream type of
//! [`WsClient`](super::WsClient) is unchanged and nothing downstream of the connection needs to
//! know a proxy was involved.

use std::fmt;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
#[cfg(feature = "gateway_proxy")]
use tokio_socks::tcp::Socks5Stream;

use super::GatewayError;
use crate::{Error, Result};

/// Builds a proxy failure carrying `why`'s message.
///
/// Takes [`Display`] rather than `Into<String>` so that `io::Error` and the SOCKS5 error type,
/// neither of which converts into `String`, can be passed straight through.
fn proxy_err(why: impl fmt::Display) -> Error {
    Error::Gateway(GatewayError::Proxy(why.to_string()))
}

/// The tunnel protocol spoken to the proxy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyKind {
    /// SOCKS5 with the target hostname resolved by the proxy (`socks5h`).
    Socks5RemoteDns,
    /// SOCKS5 with the target hostname resolved locally (`socks5`).
    Socks5LocalDns,
    /// HTTP `CONNECT` tunnelling (`http` / `https`).
    HttpConnect,
}

impl ProxyKind {
    /// A short human-readable label, used in log lines.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Socks5RemoteDns => "socks5h",
            Self::Socks5LocalDns => "socks5",
            Self::HttpConnect => "http-connect",
        }
    }
}

/// A proxy used to reach the gateway websocket.
///
/// Obtained from a URL such as `socks5://127.0.0.1:10808`, `socks5h://user:pass@host:1080` or
/// `http://127.0.0.1:8080`. Any password is replaced by `***` in `Debug` and `Display` output,
/// because a proxy URL may embed a credential.
#[derive(Clone)]
pub struct GatewayProxy {
    kind: ProxyKind,
    host: String,
    port: u16,
    username: Option<String>,
    password: Option<String>,
}

impl GatewayProxy {
    /// Parses a proxy URL.
    ///
    /// # Errors
    ///
    /// Returns [`GatewayError::BuildingUrl`] if the URL is malformed, carries an unsupported
    /// scheme, or has no host/port.
    pub fn new(url: &str) -> Result<Self> {
        let url = url::Url::parse(url).map_err(|why| {
            tracing::debug!("Invalid proxy url: {why}");

            Error::Gateway(GatewayError::BuildingUrl)
        })?;

        let kind = match url.scheme().to_ascii_lowercase().as_str() {
            // `socks5h` is the conventional spelling for "let the proxy resolve DNS".
            "socks5" => ProxyKind::Socks5LocalDns,
            "socks5h" => ProxyKind::Socks5RemoteDns,
            // An `https://` proxy means "speak TLS to the proxy itself", which reqwest supports
            // but a hand-rolled CONNECT handshake does not. Treat it as plain CONNECT so the
            // common case stays usable instead of failing with a confusing IO error.
            "http" | "https" => ProxyKind::HttpConnect,
            other => {
                tracing::debug!("Unsupported proxy scheme: {other}");

                return Err(Error::Gateway(GatewayError::BuildingUrl));
            },
        };

        let host = url.host_str().ok_or(GatewayError::BuildingUrl)?.to_owned();

        if host.is_empty() {
            return Err(Error::Gateway(GatewayError::BuildingUrl));
        }

        // `Url::port_or_known_default` only knows the schemes the `url` crate was taught, and
        // `socks5h` is not one of them, so the defaults are applied here instead. An explicit
        // port of 0 is a misconfiguration rather than an omission: defaulting it would
        // silently connect somewhere the caller never asked for, so it is rejected.
        let port = match url.port() {
            Some(0) => return Err(Error::Gateway(GatewayError::BuildingUrl)),
            Some(port) => port,
            None => match kind {
                ProxyKind::HttpConnect if url.scheme().eq_ignore_ascii_case("https") => 443,
                ProxyKind::HttpConnect => 80,
                ProxyKind::Socks5LocalDns | ProxyKind::Socks5RemoteDns => 1080,
            },
        };

        let password = url.password().map(ToOwned::to_owned);
        let username = match url.username() {
            "" => None,
            user => Some(user.to_owned()),
        };

        Ok(Self {
            kind,
            host,
            port,
            username,
            password,
        })
    }

    /// The tunnel protocol this proxy speaks.
    #[must_use]
    pub const fn kind(&self) -> ProxyKind {
        self.kind
    }

    /// Opens a tunnel to `target_host:target_port` and returns the proxied socket.
    ///
    /// The returned stream is a plain [`TcpStream`] already connected to the target through the
    /// proxy, but carrying **no** TLS session yet: the caller is responsible for running the TLS
    /// and websocket handshakes on top of it.
    ///
    /// # Errors
    ///
    /// Returns an error if the proxy is unreachable, refuses the tunnel, or answers with a
    /// protocol this implementation does not understand.
    pub async fn tunnel(&self, target_host: &str, target_port: u16) -> Result<TcpStream> {
        let stream = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(proxy_err)?;

        // Discord sends a very low volume of small control frames, so Nagle only adds latency.
        let _ = stream.set_nodelay(true);

        // The local address is the proxy, not Discord, which is the clearest evidence that the
        // websocket is not being dialled directly.
        tracing::info!(
            proxy = %self.redacted(),
            kind = self.kind.label(),
            local_addr = ?stream.local_addr(),
            target = %format_args!("{target_host}:{target_port}"),
            "Opened gateway tunnel through proxy"
        );

        match self.kind {
            #[cfg(feature = "gateway_proxy")]
            ProxyKind::Socks5RemoteDns => {
                // The proxy resolves the name, so the hostname is handed over untouched.
                self.socks5(stream, (target_host.to_owned(), target_port)).await
            },
            #[cfg(feature = "gateway_proxy")]
            ProxyKind::Socks5LocalDns => {
                let addrs = tokio::net::lookup_host((target_host, target_port))
                    .await
                    .map_err(proxy_err)?
                    .collect::<Vec<_>>();

                let addr = addrs
                    .first()
                    .copied()
                    .ok_or_else(|| proxy_err("target resolved to no addresses"))?;

                self.socks5(stream, addr).await
            },
            #[cfg(not(feature = "gateway_proxy"))]
            ProxyKind::Socks5RemoteDns | ProxyKind::Socks5LocalDns => Err(proxy_err(
                "socks5 proxy support requires the `gateway_proxy` feature",
            )),
            ProxyKind::HttpConnect => self.http_connect(stream, target_host, target_port).await,
        }
    }

    /// Performs the SOCKS5 handshake over the already-connected `stream` and unwraps it back to
    /// the inner [`TcpStream`].
    ///
    /// The socket variants are used rather than `Socks5Stream::connect` because the latter opens
    /// its own TCP connection, which would discard the `local_addr` evidence logged above and
    /// split the connection across two code paths.
    #[cfg(feature = "gateway_proxy")]
    async fn socks5<T>(&self, stream: TcpStream, target: T) -> Result<TcpStream>
    where
        T: tokio_socks::IntoTargetAddr<'static>,
    {
        let socks = match (&self.username, &self.password) {
            (Some(user), Some(pass)) => {
                Socks5Stream::connect_with_password_and_socket(stream, target, user, pass).await
            },
            _ => Socks5Stream::connect_with_socket(stream, target).await,
        };

        let socks = socks.map_err(|why| {
            tracing::debug!("SOCKS5 handshake with {} failed: {why}", self.redacted());

            proxy_err(why)
        })?;

        Ok(socks.into_inner())
    }

    /// Performs an HTTP `CONNECT` handshake and returns the tunnelled socket.
    async fn http_connect(
        &self,
        mut stream: TcpStream,
        target_host: &str,
        target_port: u16,
    ) -> Result<TcpStream> {
        let authority = format!("{target_host}:{target_port}");
        let mut request = format!(
            "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\nProxy-Connection: Keep-Alive\r\n"
        );

        if let (Some(user), Some(pass)) = (&self.username, &self.password) {
            let credentials = BASE64.encode(format!("{user}:{pass}"));
            request.push_str(&format!("Proxy-Authorization: Basic {credentials}\r\n"));
        }

        request.push_str("\r\n");

        stream.write_all(request.as_bytes()).await.map_err(proxy_err)?;
        stream.flush().await.map_err(proxy_err)?;

        // Read only the response head. The tunnel carries the TLS session from the very next
        // byte, so the read must stop at the end of the header block rather than overrunning
        // into the handshake and swallowing part of it.
        let mut head = Vec::with_capacity(256);
        let mut byte = [0_u8; 1];

        loop {
            if stream.read(&mut byte).await.map_err(proxy_err)? == 0 {
                return Err(proxy_err(
                    "proxy closed the connection during the CONNECT handshake",
                ));
            }

            head.push(byte[0]);

            if head.ends_with(b"\r\n\r\n") {
                break;
            }

            if head.len() > 8192 {
                return Err(proxy_err("proxy sent an oversized CONNECT response"));
            }
        }

        let head = String::from_utf8_lossy(&head);
        let status = head
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .ok_or_else(|| proxy_err("malformed CONNECT response"))?;

        if !(200..300).contains(&status) {
            return Err(proxy_err(format!("proxy refused CONNECT with status {status}")));
        }

        Ok(stream)
    }

    /// The proxy URL with any password replaced, safe to log.
    #[must_use]
    pub fn redacted(&self) -> String {
        let user = self.username.as_deref().unwrap_or("");
        let credentials = if user.is_empty() && self.password.is_none() {
            String::new()
        } else {
            format!("{user}:***@")
        };

        format!("{}://{credentials}{}:{}", self.kind.label(), self.host, self.port)
    }
}

impl fmt::Debug for GatewayProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewayProxy")
            .field("kind", &self.kind)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("username", &self.username)
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl fmt::Display for GatewayProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redacted())
    }
}

#[cfg(test)]
mod tests {
    use super::{GatewayProxy, ProxyKind};

    /// Both SOCKS spellings must survive parsing, because the two differ in *where* the
    /// hostname is resolved and a bot behind a proxy generally needs the remote variant.
    #[test]
    fn parses_both_socks_schemes() {
        let remote = GatewayProxy::new("socks5h://127.0.0.1:10808").unwrap();
        assert_eq!(remote.kind(), ProxyKind::Socks5RemoteDns);
        assert_eq!(remote.redacted(), "socks5h://127.0.0.1:10808");

        let local = GatewayProxy::new("socks5://127.0.0.1:10808").unwrap();
        assert_eq!(local.kind(), ProxyKind::Socks5LocalDns);
        assert_eq!(local.redacted(), "socks5://127.0.0.1:10808");
    }

    /// `http` and `https` both map to the hand-rolled CONNECT handshake.
    #[test]
    fn parses_http_connect_schemes() {
        let http = GatewayProxy::new("http://127.0.0.1:8080").unwrap();
        assert_eq!(http.kind(), ProxyKind::HttpConnect);
        assert_eq!(http.redacted(), "http-connect://127.0.0.1:8080");

        let https = GatewayProxy::new("https://proxy.example:8443").unwrap();
        assert_eq!(https.kind(), ProxyKind::HttpConnect);
    }

    /// A missing port falls back to the scheme's well-known default rather than failing,
    /// so `http://proxy` works as written.
    #[test]
    fn applies_default_ports() {
        assert_eq!(GatewayProxy::new("http://proxy.example").unwrap().redacted(), "http-connect://proxy.example:80");
        assert_eq!(GatewayProxy::new("socks5h://proxy.example").unwrap().redacted(), "socks5h://proxy.example:1080");
    }

    /// A malformed or unusable URL is rejected at construction, not on the first connection.
    #[test]
    fn rejects_invalid_urls() {
        for raw in [
            "",
            "not a url",
            "127.0.0.1:10808",
            "ftp://127.0.0.1:21",
            "socks4://127.0.0.1:1080",
            "http://",
            "http://:8080",
            "http://127.0.0.1:0",
        ] {
            assert!(GatewayProxy::new(raw).is_err(), "{raw:?} must be rejected");
        }
    }

    /// A proxy URL routinely carries a password. It must never reach a log line.
    #[test]
    fn redacts_credentials() {
        let proxy = GatewayProxy::new("socks5h://alice:hunter2@127.0.0.1:10808").unwrap();

        let redacted = proxy.redacted();
        assert!(!redacted.contains("hunter2"), "password leaked: {redacted}");
        assert!(redacted.contains("alice"), "user should remain: {redacted}");
        assert!(redacted.contains("127.0.0.1:10808"), "host should remain: {redacted}");

        let debug = format!("{proxy:?}");
        assert!(!debug.contains("hunter2"), "password leaked in Debug: {debug}");
        assert!(debug.contains("<redacted>"));

        let display = proxy.to_string();
        assert!(!display.contains("hunter2"), "password leaked in Display: {display}");
    }

    /// A password with no username is still masked rather than treated as absent.
    #[test]
    fn redacts_password_without_username() {
        let proxy = GatewayProxy::new("http://:hunter2@127.0.0.1:8080").unwrap();
        assert!(!proxy.redacted().contains("hunter2"));
    }

    /// A proxy with no credentials logs unchanged.
    #[test]
    fn leaves_credential_free_url_intact() {
        let proxy = GatewayProxy::new("http://127.0.0.1:8080").unwrap();
        assert_eq!(proxy.redacted(), "http-connect://127.0.0.1:8080");
    }
}
