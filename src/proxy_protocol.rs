//! PROXY protocol, version 1, on :443.
//!
//! Another proxy on the same machine or network can hand its connections to this edge
//! still encrypted. It then says in one line who connected, and the edge treats that
//! address as the peer: Cloudflare checks, limits and logs work as if the visitor had
//! connected here. Only the addresses in `[security].proxy_protocol_from` may do this,
//! and from them the line is required.
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use arc_swap::ArcSwap;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::config::TrustedNets;

/// The longest line the specification allows, line end included.
const MAX_LINE: usize = 107;

static FROM: once_cell::sync::Lazy<ArcSwap<TrustedNets>> =
    once_cell::sync::Lazy::new(|| ArcSwap::from_pointee(TrustedNets::default()));

pub fn configure(from: TrustedNets) {
    FROM.store(std::sync::Arc::new(from));
}

/// Connections from this address start with a PROXY line.
pub fn expected_from(ip: &IpAddr) -> bool {
    FROM.load().contains(ip)
}

/// Read the line and return who really connected. Nothing after it is consumed.
/// None: no valid line within 3 seconds, so the connection has to be dropped.
pub async fn read(stream: &mut TcpStream) -> Option<SocketAddr> {
    timeout(Duration::from_secs(3), async {
        let mut buf = [0u8; MAX_LINE];
        let mut seen = 0;
        loop {
            let n = stream.peek(&mut buf).await.ok()?;
            let head = buf.get(..n)?;
            if let Some(end) = head.windows(2).position(|w| w == b"\r\n") {
                let peer = parse(head.get(..end)?)?;
                stream.read_exact(buf.get_mut(..end + 2)?).await.ok()?;
                return Some(peer);
            }
            if n == 0 || n == MAX_LINE || !b"PROXY ".starts_with(head.get(..n.min(6))?) {
                return None;
            }
            if n == seen {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            seen = n;
        }
    })
    .await
    .ok()
    .flatten()
}

/// "PROXY TCP4 <source> <destination> <source port> <destination port>"
fn parse(line: &[u8]) -> Option<SocketAddr> {
    let mut parts = std::str::from_utf8(line).ok()?.split(' ');
    if parts.next()? != "PROXY" {
        return None;
    }
    let v4 = match parts.next()? {
        "TCP4" => true,
        "TCP6" => false,
        _ => return None,
    };
    let source: IpAddr = parts.next()?.parse().ok()?;
    let destination: IpAddr = parts.next()?.parse().ok()?;
    let port: u16 = parts.next()?.parse().ok()?;
    let _: u16 = parts.next()?.parse().ok()?;
    let same_family = source.is_ipv4() == v4 && destination.is_ipv4() == v4;
    (same_family && parts.next().is_none()).then_some(SocketAddr::new(source, port))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    #[test]
    fn only_a_complete_line_names_a_peer() {
        let peer = parse(b"PROXY TCP4 203.0.113.7 198.51.100.1 51000 443");
        assert_eq!(peer, "203.0.113.7:51000".parse().ok());
        let peer = parse(b"PROXY TCP6 2001:db8::7 2001:db8::1 51000 443");
        assert_eq!(peer, "[2001:db8::7]:51000".parse().ok());
        for bad in [
            "",
            "PROXY",
            "PROXY UNKNOWN",
            "PROXY TCP4 203.0.113.7 198.51.100.1 51000",
            "PROXY TCP4 203.0.113.7 198.51.100.1 51000 443 more",
            "PROXY TCP4 203.0.113.7 198.51.100.1 70000 443",
            "PROXY TCP6 203.0.113.7 198.51.100.1 51000 443",
            "PROXY TCP4  203.0.113.7 198.51.100.1 51000 443",
            "proxy TCP4 203.0.113.7 198.51.100.1 51000 443",
        ] {
            assert_eq!(parse(bad.as_bytes()), None, "{bad}");
        }
    }

    async fn read_from(chunks: &'static [&'static [u8]]) -> (Option<SocketAddr>, Vec<u8>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut s = TcpStream::connect(at).await.unwrap();
            for c in chunks {
                s.write_all(c).await.unwrap();
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
        let (mut stream, _) = listener.accept().await.unwrap();
        let peer = read(&mut stream).await;
        let mut rest = Vec::new();
        if peer.is_some() {
            stream.read_to_end(&mut rest).await.unwrap();
        }
        (peer, rest)
    }

    #[tokio::test]
    async fn the_line_is_taken_off_and_the_rest_is_left_alone() {
        let (peer, rest) =
            read_from(&[b"PROXY TCP4 203.0.113.7 198.51.100.1 51000 443\r\n\x16\x03\x01hello"])
                .await;
        assert_eq!(peer, "203.0.113.7:51000".parse().ok());
        assert_eq!(rest, b"\x16\x03\x01hello");

        // In pieces, cut inside the line end.
        let (peer, rest) = read_from(&[
            b"PRO",
            b"XY TCP4 203.0.113.7 198.51.100.1 51000 443\r",
            b"\n\x16",
        ])
        .await;
        assert_eq!(peer, "203.0.113.7:51000".parse().ok());
        assert_eq!(rest, b"\x16");

        // A visitor that sends TLS right away, one that hangs up, one that never ends the line.
        assert_eq!(read_from(&[b"\x16\x03\x01\x02\x00"]).await.0, None);
        assert_eq!(read_from(&[]).await.0, None);
        assert_eq!(read_from(&[&[b'P'; 200]]).await.0, None);
    }
}
