//! Where a request came from, for rate limiting.
//!
//! By default the TCP peer address. Behind a reverse proxy that is the proxy's
//! address, which would put every user in one bucket. In that case set
//! `CLIENT_IP_HEADER` (for example `x-forwarded-for`) and the address is read
//! from that header instead. Only do this when the proxy sets or appends the
//! header itself. If clients can reach the server directly, they can forge it.

use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};

use axum::{
    extract::{ConnectInfo, FromRequestParts},
    http::request::Parts,
};

use crate::state::AppState;

pub struct ClientIp(pub Option<IpAddr>);

impl FromRequestParts<AppState> for ClientIp {
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let ip = match &state.config.client_ip_header {
            Some(name) => parts
                .headers
                .get(name.as_str())
                .and_then(|v| v.to_str().ok())
                .and_then(last_forwarded_ip),
            None => parts
                .extensions
                .get::<ConnectInfo<SocketAddr>>()
                .map(|info| info.0.ip()),
        };
        Ok(ClientIp(ip))
    }
}

/// The right-most entry: the one our own proxy appended. Entries further left
/// were supplied by the client and can be anything.
fn last_forwarded_ip(value: &str) -> Option<IpAddr> {
    value.rsplit(',').next()?.trim().parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_the_rightmost_entry() {
        assert_eq!(
            last_forwarded_ip("9.9.9.9, 10.0.0.1, 203.0.113.7"),
            Some("203.0.113.7".parse().unwrap())
        );
        assert_eq!(
            last_forwarded_ip("203.0.113.7"),
            Some("203.0.113.7".parse().unwrap())
        );
        assert_eq!(
            last_forwarded_ip("2001:db8::1"),
            Some("2001:db8::1".parse().unwrap())
        );
    }

    #[test]
    fn junk_gives_none() {
        assert_eq!(last_forwarded_ip(""), None);
        assert_eq!(last_forwarded_ip("not an ip"), None);
        assert_eq!(last_forwarded_ip("1.2.3.4, banana"), None);
    }
}
