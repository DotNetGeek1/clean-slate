//! Shared M7 network contract and socket model.
//!
//! Layering (each layer depends only on the layers below it):
//!
//! ```text
//! NetworkLink device contract  (#82 VirtIO, #83 service bridge)
//!        |
//! userspace network service + TrustedCaller / NetworkRequest IPC
//!        |
//! protocol stack (#84 Ethernet/ARP/IPv4/ICMP, #124 UDP, #125 TCP)
//!        |
//! DNS (#85) and TLS (#86)
//! ```
//!
//! Linux socket ABI compatibility is explicitly out of scope until M9. This
//! crate must not embed Linux-specific socket option semantics.

#![cfg_attr(not(any(test, feature = "std")), no_std)]

#[cfg(any(test, feature = "alloc"))]
extern crate alloc;

pub mod addr;
pub mod buffer;
pub mod config;
pub mod device;
pub mod error;
/// The hermetic M7 lab network's vocabulary. Only test builds and the `fixture` feature (the M7
/// test kernels and xtask) compile it, so the production network service cannot reach it
/// (#355; `cargo xtask test-net-acceptance` checks the service's feature set).
#[cfg(any(test, feature = "fixture"))]
pub mod fixture;
pub mod limits;
pub mod protocol;
pub mod session;

pub mod arp;
pub mod checksum;
pub mod dhcp;
pub mod dns;
pub mod ethernet;
pub mod icmp;
pub mod ipv4;
pub mod rng;
pub mod stack;
pub mod tcp;
pub mod udp;

#[cfg(feature = "tls")]
pub mod tls;

#[cfg(any(test, feature = "alloc"))]
pub mod fake;

#[cfg(test)]
mod tests {
    use super::addr::{BoundedHostname, Ipv4Addr, MacAddr, SocketAddrV4};
    use super::buffer::{FrameBuf, FrameBufError};
    use super::error::{DenialReason, NetworkError};
    use super::fixture::{
        APP_REQUEST_BYTES, APP_RESPONSE_BYTES, FIXTURE_A_RECORD, FIXTURE_HOSTNAME, GUEST_IPV4,
        PEER_IPV4, TLS_SERVER_NAME,
    };
    use super::limits::{MAX_APPLICATION_PAYLOAD_BYTES, MAX_REQUEST_HOSTNAME_LEN};
    use super::protocol::{
        NetworkRequest, NetworkRequestDecodeError, NetworkResponse, NetworkResponseDecodeError,
        NETWORK_PROTOCOL_VERSION, NETWORK_REQUEST_BYTES, NETWORK_RESPONSE_BYTES,
    };
    use super::session::{SessionGeneration, SessionId, SocketKind};

    #[test]
    fn addr_parsing_bounds() {
        assert!(MacAddr::from_bytes(&[0; 5]).is_err());
        assert!(Ipv4Addr::from_bytes(&[0; 3]).is_err());
        let addr = SocketAddrV4::new(Ipv4Addr::new([1, 2, 3, 4]), 8080);
        let encoded = addr.encode();
        assert_eq!(SocketAddrV4::decode(&encoded).unwrap(), addr);
        assert!(BoundedHostname::try_from_str("").is_err());
        assert!(BoundedHostname::try_from_str(&"a".repeat(MAX_REQUEST_HOSTNAME_LEN + 1)).is_err());
        assert!(BoundedHostname::try_from_str(&"a".repeat(MAX_REQUEST_HOSTNAME_LEN)).is_ok());
        assert!(BoundedHostname::try_from_str("héllo").is_err());
        let name = BoundedHostname::try_from_str(FIXTURE_HOSTNAME).unwrap();
        assert_eq!(name.as_str().unwrap(), FIXTURE_HOSTNAME);
    }

    #[test]
    fn resolve_request_max_length_hostname_fits_frame() {
        let longest = "a".repeat(MAX_REQUEST_HOSTNAME_LEN);
        let name = BoundedHostname::try_from_str(&longest).unwrap();
        let encoded = NetworkRequest::Resolve { name }.encode();
        assert_eq!(encoded.len(), NETWORK_REQUEST_BYTES);
        let decoded = NetworkRequest::decode(&encoded).unwrap();
        assert_eq!(decoded, NetworkRequest::Resolve { name });
    }

    #[test]
    fn resolve_request_rejects_oversized_or_empty_name_length() {
        let name = BoundedHostname::try_from_str(FIXTURE_HOSTNAME).unwrap();
        let encoded = NetworkRequest::Resolve { name }.encode();

        let mut oversized = encoded;
        oversized[8] = (MAX_REQUEST_HOSTNAME_LEN + 1) as u8;
        assert_eq!(
            NetworkRequest::decode(&oversized),
            Err(NetworkRequestDecodeError::InvalidHostname)
        );

        let mut empty = encoded;
        empty[8] = 0;
        assert_eq!(
            NetworkRequest::decode(&empty),
            Err(NetworkRequestDecodeError::InvalidHostname)
        );

        let mut non_ascii = encoded;
        non_ascii[9] = 0xFF;
        assert_eq!(
            NetworkRequest::decode(&non_ascii),
            Err(NetworkRequestDecodeError::InvalidHostname)
        );
    }

    #[test]
    fn wire_rejects_bad_header_fields() {
        let encoded = NetworkRequest::Close {
            session: SessionId::new(SessionGeneration::new(1), 0),
        }
        .encode();

        let mut bad_magic = encoded;
        bad_magic[0] ^= 0xFF;
        assert_eq!(
            NetworkRequest::decode(&bad_magic),
            Err(NetworkRequestDecodeError::BadMagic)
        );

        let mut bad_version = encoded;
        bad_version[4..6].copy_from_slice(&(NETWORK_PROTOCOL_VERSION + 1).to_le_bytes());
        assert_eq!(
            NetworkRequest::decode(&bad_version),
            Err(NetworkRequestDecodeError::UnsupportedVersion(
                NETWORK_PROTOCOL_VERSION + 1
            ))
        );

        let mut bad_kind = encoded;
        bad_kind[6] = 0xEE;
        assert_eq!(
            NetworkRequest::decode(&bad_kind),
            Err(NetworkRequestDecodeError::InvalidKind(0xEE))
        );

        let mut bad_socket_kind = NetworkRequest::Open {
            kind: SocketKind::Udp,
        }
        .encode();
        bad_socket_kind[8] = 0x7F;
        assert_eq!(
            NetworkRequest::decode(&bad_socket_kind),
            Err(NetworkRequestDecodeError::InvalidSocketKind(0x7F))
        );

        let response = NetworkResponse::Close.encode();
        let mut bad_status = response;
        bad_status[7] = 9;
        assert_eq!(
            NetworkResponse::decode(&bad_status),
            Err(NetworkResponseDecodeError::InvalidStatus(9))
        );
        assert_eq!(
            NetworkResponse::decode(&response[..NETWORK_RESPONSE_BYTES - 1]),
            Err(NetworkResponseDecodeError::Truncated)
        );
    }

    #[test]
    fn socket_kind_variants_roundtrip_open_wire() {
        for kind in [SocketKind::Datagram, SocketKind::Stream] {
            let wire = NetworkRequest::Open { kind }.encode();
            let decoded = NetworkRequest::decode(&wire).unwrap();
            assert!(matches!(decoded, NetworkRequest::Open { kind: k } if k == kind));
        }
        assert!(SocketKind::Datagram.is_udp());
        assert!(!SocketKind::Stream.is_udp());
        assert!(SocketKind::Udp.is_udp());
    }

    /// #440: the kinds were renamed (`LinuxUdp` is `Datagram`, `LinuxTcp` is `Stream`); their
    /// wire values, which the native ABI's `NET_SOCKET_*` constants and the Linux personality
    /// share, are fixed.
    #[test]
    fn socket_kinds_keep_their_wire_values() {
        let kinds = [
            (SocketKind::Udp, 1),
            (SocketKind::Tcp, 2),
            (SocketKind::Datagram, 3),
            (SocketKind::Stream, 4),
        ];
        for (kind, raw) in kinds {
            assert_eq!(kind as u8, raw, "{kind:?}");
            assert_eq!(SocketKind::from_repr(raw), Some(kind));
            let wire = NetworkRequest::Open { kind }.encode();
            assert_eq!(wire[8], raw, "{kind:?} on the Open wire");
        }
        assert_eq!(SocketKind::from_repr(0), None);
        assert_eq!(SocketKind::from_repr(5), None);
    }

    #[test]
    fn session_id_packs_generation_and_index() {
        let session = SessionId::new(SessionGeneration::new(0xABCD), 0xFFFF_FFFF);
        assert_eq!(session.generation(), SessionGeneration::new(0xABCD));
        assert_eq!(session.index(), 0xFFFF_FFFF);
        assert_eq!(SessionId::from_raw(session.raw()), session);
    }

    #[test]
    fn frame_buf_push_and_truncate_bounds() {
        let mut buf = FrameBuf::empty();
        buf.push_bytes(&[1, 2, 3]).unwrap();
        assert_eq!(buf.len(), 3);
        buf.truncate(2).unwrap();
        assert_eq!(buf.as_slice(), &[1, 2]);
        assert_eq!(buf.truncate(5), Err(FrameBufError::TruncateOutOfBounds));
        let mut big = FrameBuf::empty();
        let chunk = [0u8; 500];
        for _ in 0..3 {
            assert!(big.push_bytes(&chunk).is_ok());
        }
        assert_eq!(big.push_bytes(&chunk), Err(FrameBufError::WouldOverflow));
    }

    #[test]
    fn request_response_roundtrip() {
        let name = BoundedHostname::try_from_str(FIXTURE_HOSTNAME).unwrap();
        let requests = [
            NetworkRequest::Resolve { name },
            NetworkRequest::Open {
                kind: SocketKind::Datagram,
            },
            NetworkRequest::Open {
                kind: SocketKind::Stream,
            },
            NetworkRequest::Open {
                kind: SocketKind::Tcp,
            },
            NetworkRequest::Connect {
                session: SessionId::new(SessionGeneration::new(9), 1),
                dest: SocketAddrV4::new(FIXTURE_A_RECORD, 443),
            },
            NetworkRequest::Send {
                session: SessionId::new(SessionGeneration::new(9), 1),
                payload_len: APP_REQUEST_BYTES.len() as u32,
            },
            NetworkRequest::Receive {
                session: SessionId::new(SessionGeneration::new(9), 1),
                max_len: 64,
            },
            NetworkRequest::Close {
                session: SessionId::new(SessionGeneration::new(9), 1),
            },
            NetworkRequest::Listen {
                session: SessionId::new(SessionGeneration::new(9), 2),
                port: 7000,
            },
            NetworkRequest::Accept {
                session: SessionId::new(SessionGeneration::new(9), 2),
            },
            NetworkRequest::Stats { max_len: 4096 },
        ];
        for request in requests {
            assert_eq!(
                request.session().is_some(),
                !matches!(
                    request,
                    NetworkRequest::Resolve { .. }
                        | NetworkRequest::Open { .. }
                        | NetworkRequest::Stats { .. }
                )
            );
            let encoded = request.encode();
            let decoded = NetworkRequest::decode(&encoded).unwrap();
            assert_eq!(decoded, request);
        }

        let responses = [
            NetworkResponse::Resolve {
                addr: PEER_IPV4,
                ttl: 120,
            },
            NetworkResponse::Open {
                session: SessionId::new(SessionGeneration::new(3), 7),
            },
            NetworkResponse::Connect,
            NetworkResponse::Send {
                bytes_sent: APP_REQUEST_BYTES.len() as u32,
            },
            NetworkResponse::Receive {
                payload_len: APP_RESPONSE_BYTES.len() as u32,
            },
            NetworkResponse::Close,
            NetworkResponse::Listen,
            NetworkResponse::Accept {
                session: SessionId::new(SessionGeneration::new(3), 8),
                peer: SocketAddrV4::new(PEER_IPV4, 51_000),
            },
            NetworkResponse::Stats {
                rows: 3,
                apps: 5,
                untracked: 70_000,
            },
            NetworkResponse::Error {
                code: NetworkError::Protocol.code(),
            },
        ];
        for response in responses {
            let encoded = response.encode();
            let decoded = NetworkResponse::decode(&encoded).unwrap();
            assert_eq!(decoded, response);
        }
    }

    #[test]
    fn wire_rejects_truncated_and_oversized() {
        let encoded = NetworkRequest::Send {
            session: SessionId::new(SessionGeneration::new(1), 0),
            payload_len: 64,
        }
        .encode();
        assert!(NetworkRequest::decode(&encoded[..8]).is_err());
        let mut bad = encoded;
        bad[16..20].copy_from_slice(&(MAX_APPLICATION_PAYLOAD_BYTES as u32 + 1).to_le_bytes());
        assert!(NetworkRequest::decode(&bad).is_err());
        let mut stats = NetworkRequest::Stats { max_len: 0 }.encode();
        stats[8..12].copy_from_slice(&(MAX_APPLICATION_PAYLOAD_BYTES as u32 + 1).to_le_bytes());
        assert_eq!(
            NetworkRequest::decode(&stats),
            Err(NetworkRequestDecodeError::OversizedField)
        );
    }

    #[test]
    fn session_generation_mismatch() {
        let session = SessionId::new(SessionGeneration::new(4), 2);
        assert!(session.matches_generation(SessionGeneration::new(4)));
        assert!(!session.matches_generation(SessionGeneration::new(5)));
    }

    #[test]
    fn error_codes_stable_and_unique() {
        let codes = [
            NetworkError::InvalidRequest.code(),
            NetworkError::Denied(DenialReason::NoCapability).code(),
            NetworkError::Denied(DenialReason::MissingRight).code(),
            NetworkError::Denied(DenialReason::StaleGeneration).code(),
            NetworkError::Denied(DenialReason::Revoked).code(),
            NetworkError::Unreachable.code(),
            NetworkError::Timeout.code(),
            NetworkError::Reset.code(),
            NetworkError::Protocol.code(),
            NetworkError::Transport(super::device::NetworkDeviceError::QueueFull).code(),
            NetworkError::QueueFull.code(),
            NetworkError::SessionExhausted.code(),
            NetworkError::NotFound.code(),
            NetworkError::Closed.code(),
        ];
        for (i, a) in codes.iter().enumerate() {
            for (j, b) in codes.iter().enumerate() {
                if i != j {
                    assert_ne!(a, b);
                }
            }
        }
    }

    #[test]
    fn fixture_constants_self_consistent() {
        assert_eq!(TLS_SERVER_NAME, FIXTURE_HOSTNAME);
        assert_eq!(GUEST_IPV4, super::fixture::GUEST_SOCKET.addr);
    }

    /// Deterministic LCG parser fuzz: no panic on random lengths 0..=1514.
    #[test]
    fn parsers_never_panic_on_random_slices() {
        use super::arp::ArpPacket;
        use super::ethernet::EthernetHeader;
        use super::icmp::IcmpMessage;
        use super::ipv4::Ipv4Header;
        use crate::limits::MAX_ETHERNET_FRAME_BYTES;

        let mut state = 0xDEAD_BEEF_u32;
        for _ in 0..512 {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let len = (state as usize) % (MAX_ETHERNET_FRAME_BYTES + 1);
            let mut buf = [0u8; MAX_ETHERNET_FRAME_BYTES];
            for byte in buf.iter_mut().take(len) {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *byte = (state >> 16) as u8;
            }
            let slice = &buf[..len];
            let _ = EthernetHeader::parse(slice);
            let _ = ArpPacket::parse(slice);
            let _ = Ipv4Header::parse(slice);
            let _ = IcmpMessage::parse(slice);
        }
    }
}
