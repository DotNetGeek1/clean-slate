//! Privacy-ledger access records (#407): allowed accesses a serving service reports on behalf
//! of the app it served, carried in the capability audit ring as [`AuditKind::Access`] records.
//!
//! An access record reuses the 64-byte [`AuditEvent`] layout:
//!
//! | `AuditEvent` field | access record meaning                                              |
//! |--------------------|--------------------------------------------------------------------|
//! | `kind`             | [`AuditKind::Access`]                                              |
//! | `actor`            | the client process the access was for; its ring budget is charged  |
//! | `subject`          | `detail`: a class-specific word (not a holder)                     |
//! | `handle`           | `app`: the attested app (`TrustedCaller::domain`), kernel-written  |
//! | `class`            | what was accessed: `Network` (#408), `PersistentObject` (#409)     |
//! | `resource_id`      | the destination or object                                          |
//! | `requested`        | the rights the access used                                         |
//! | `depth`            | `phase`: a class-specific code (for `Network`, [`NetAccessPhase`]) |
//! | `count`            | how many accesses the record stands for                            |
//! | `outcome`          | always allowed                                                     |
//!
//! The serving service never writes `app`: it names the client by `(pid, instance
//! generation)` and the kernel fills in the app it attested for that pair. The ring never
//! merges access records, and an authorization merges past them (see
//! [`crate::BoundedAuditLog`]). The network layout is documented in `docs/NETWORK.md`
//! (Privacy ledger records).

use crate::audit::{write_u64, AuditEvent, AuditKind, AuditOutcome, NetDestination, NetTransport};
use crate::holder::HolderId;
use crate::resource::{ResourceClass, ResourceRef};
use crate::rights::Rights;

/// One access record, decoded from (or encoded into) an [`AuditEvent`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessRecord {
    /// Assigned by the ring; 0 before the record is stored.
    pub sequence: u64,
    pub timestamp_ns: u64,
    pub actor: HolderId,
    pub app: u64,
    pub class: ResourceClass,
    pub resource_id: u64,
    pub detail: u64,
    pub requested: Rights,
    pub phase: u8,
    pub count: u32,
}

impl AccessRecord {
    pub const fn new(
        actor: HolderId,
        app: u64,
        class: ResourceClass,
        resource_id: u64,
        requested: Rights,
        phase: u8,
    ) -> Self {
        Self {
            sequence: 0,
            timestamp_ns: 0,
            actor,
            app,
            class,
            resource_id,
            detail: 0,
            requested,
            phase,
            count: 1,
        }
    }

    pub const fn with_detail(mut self, detail: u64) -> Self {
        self.detail = detail;
        self
    }

    pub const fn with_count(mut self, count: u32) -> Self {
        self.count = count;
        self
    }

    pub fn into_event(self) -> AuditEvent {
        let mut event = AuditEvent::new(
            AuditKind::Access,
            self.actor,
            ResourceRef {
                class: self.class,
                id: self.resource_id,
                instance_generation: 0,
            },
            self.requested,
        );
        event.sequence = self.sequence;
        event.timestamp_ns = self.timestamp_ns;
        event.subject = HolderId(self.detail);
        event.handle = self.app;
        event.depth = self.phase;
        event.count = self.count;
        event
    }

    /// The access record `event` holds, if it is one.
    pub fn from_event(event: &AuditEvent) -> Option<Self> {
        if event.kind != AuditKind::Access || event.outcome != AuditOutcome::allowed() {
            return None;
        }
        Some(Self {
            sequence: event.sequence,
            timestamp_ns: event.timestamp_ns,
            actor: event.actor,
            app: event.handle,
            class: event.class,
            resource_id: event.resource_id,
            detail: event.subject.0,
            requested: event.requested,
            phase: event.depth,
            count: event.count,
        })
    }

    /// The network phase of a `Network` record.
    pub fn net_phase(&self) -> Option<NetAccessPhase> {
        (self.class == ResourceClass::Network)
            .then(|| NetAccessPhase::from_u8(self.phase))
            .flatten()
    }

    /// The tail of a kernel `[AUD ]` line for this record, after `kind=access`.
    pub fn write_to(&self, f: &mut impl core::fmt::Write) -> core::fmt::Result {
        f.write_str(" actor=")?;
        write_u64(self.actor.0, f)?;
        write!(f, " app={:#x} class={}", self.app, self.class.name())?;
        match self.net_phase() {
            Some(phase) => {
                write!(f, " phase={}", phase.name())?;
                match phase {
                    NetAccessPhase::Name => {
                        let chunk = net_name_chunk_bytes(self.resource_id, self.detail);
                        let len = chunk.iter().position(|&b| b == 0).unwrap_or(chunk.len());
                        f.write_str(" at=")?;
                        write_u64(u64::from(self.count), f)?;
                        f.write_str(" text=")?;
                        for &byte in &chunk[..len] {
                            let shown = if byte.is_ascii_graphic() { byte } else { b'?' };
                            f.write_char(char::from(shown))?;
                        }
                        return Ok(());
                    }
                    NetAccessPhase::Lookup => {
                        let lookup = NetLookup::decode(self.detail);
                        write!(
                            f,
                            " len={} type={} answers={}",
                            lookup.name_len, lookup.record_type, lookup.answers
                        )?;
                        if let Some(dest) = NetDestination::decode(self.resource_id) {
                            let [a, b, c, d] = dest.addr;
                            write!(f, " first={a}.{b}.{c}.{d}")?;
                        }
                    }
                    _ => {
                        if let Some(dest) = NetDestination::decode(self.resource_id) {
                            f.write_str(" to=")?;
                            dest.write_to(f)?;
                        }
                        if phase == NetAccessPhase::Closed {
                            let bytes = NetCloseBytes::decode(self.detail);
                            write!(f, " in={} out={}", bytes.bytes_in, bytes.bytes_out)?;
                        }
                    }
                }
            }
            None => {
                f.write_str(" resource=")?;
                write_u64(self.resource_id, f)?;
                f.write_str(" phase=")?;
                write_u64(u64::from(self.phase), f)?;
                f.write_str(" detail=")?;
                write_u64(self.detail, f)?;
            }
        }
        f.write_str(" count=")?;
        write_u64(u64::from(self.count), f)?;
        f.write_str(" t=")?;
        write_u64(self.timestamp_ns, f)
    }
}

/// What a `Network` access record says (#408), in its `phase`.
///
/// - `Connected`: the app's first connection this boot (or since the service last forgot the
///   destination) to `resource_id`, a TCP or UDP [`NetDestination`]; rights `NET_CONNECT`.
/// - `Accepted`: the first connection a listener of the app's accepted from a peer address on
///   a local port: `resource_id` is a [`NetTransport::TcpListen`] destination whose address is
///   the peer's and whose port is the local one; rights `NET_RECEIVE`.
/// - `Closed`: connections to the destination of an earlier `Connected` or `Accepted` record
///   that have closed since the last `Closed` record for it: `count` of them, with the
///   application bytes they moved in `detail` ([`NetCloseBytes`]). Rights as the opening record.
/// - `Lookup`: name lookups through the service's resolver that the app made, `count` of them
///   since the last `Lookup` record for the name. `resource_id` is a [`NetTransport::Resolve`]
///   destination holding the first answer's address (0.0.0.0 when there was none); `detail` is a
///   [`NetLookup`]. The name follows in `Name` records. Rights `NET_RESOLVE`.
/// - `Name`: [`NET_NAME_CHUNK_BYTES`] bytes of the name of the `Lookup` record just before it
///   for the same actor, starting at byte `count`, in `resource_id` then `detail`
///   ([`net_name_chunk_words`]), zero-padded. Rights `NET_RESOLVE`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NetAccessPhase {
    Connected = 0,
    Accepted = 1,
    Closed = 2,
    Lookup = 3,
    Name = 4,
}

impl NetAccessPhase {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0 => Some(Self::Connected),
            1 => Some(Self::Accepted),
            2 => Some(Self::Closed),
            3 => Some(Self::Lookup),
            4 => Some(Self::Name),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Connected => "connected",
            Self::Accepted => "accepted",
            Self::Closed => "closed",
            Self::Lookup => "lookup",
            Self::Name => "name",
        }
    }

    /// The rights a record of this phase names, for a destination of `transport` (which
    /// tells a closed accepted connection from a closed outgoing one).
    pub const fn rights(self, transport: NetTransport) -> Rights {
        match self {
            Self::Lookup | Self::Name => Rights::NET_RESOLVE,
            Self::Accepted => Rights::NET_RECEIVE,
            Self::Connected => Rights::NET_CONNECT,
            Self::Closed => match transport {
                NetTransport::TcpListen => Rights::NET_RECEIVE,
                _ => Rights::NET_CONNECT,
            },
        }
    }
}

/// Bytes of a name one `Name` record carries.
pub const NET_NAME_CHUNK_BYTES: usize = 16;

/// The two record words (`resource_id`, `detail`) holding `chunk` (at most
/// [`NET_NAME_CHUNK_BYTES`], zero-padded), little-endian.
pub fn net_name_chunk_words(chunk: &[u8]) -> (u64, u64) {
    let mut bytes = [0u8; NET_NAME_CHUNK_BYTES];
    let len = chunk.len().min(NET_NAME_CHUNK_BYTES);
    bytes[..len].copy_from_slice(&chunk[..len]);
    let mut low = [0u8; 8];
    let mut high = [0u8; 8];
    low.copy_from_slice(&bytes[..8]);
    high.copy_from_slice(&bytes[8..]);
    (u64::from_le_bytes(low), u64::from_le_bytes(high))
}

/// The inverse of [`net_name_chunk_words`].
pub fn net_name_chunk_bytes(resource_id: u64, detail: u64) -> [u8; NET_NAME_CHUNK_BYTES] {
    let mut bytes = [0u8; NET_NAME_CHUNK_BYTES];
    bytes[..8].copy_from_slice(&resource_id.to_le_bytes());
    bytes[8..].copy_from_slice(&detail.to_le_bytes());
    bytes
}

/// The `detail` of a `Closed` record: application bytes received (`bytes_in`, low 32 bits) and
/// sent (`bytes_out`, high 32 bits) by the connections it closes. Each saturates at
/// `u32::MAX`; the service reports early rather than let a sum of several connections pass it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetCloseBytes {
    pub bytes_in: u32,
    pub bytes_out: u32,
}

impl NetCloseBytes {
    pub const fn encode(self) -> u64 {
        (self.bytes_in as u64) | ((self.bytes_out as u64) << 32)
    }

    pub const fn decode(raw: u64) -> Self {
        Self {
            bytes_in: raw as u32,
            bytes_out: (raw >> 32) as u32,
        }
    }
}

/// The `detail` of a `Lookup` record: the name's length in bytes (bits 0..8), the DNS record
/// type asked for (bits 8..24; 1 is A) and how many answers came back (bits 24..32, 0 for a
/// name that does not exist).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetLookup {
    pub name_len: u8,
    pub record_type: u16,
    pub answers: u8,
}

impl NetLookup {
    /// DNS type A, the only one the resolver asks for.
    pub const TYPE_A: u16 = 1;

    pub const fn encode(self) -> u64 {
        (self.name_len as u64) | ((self.record_type as u64) << 8) | ((self.answers as u64) << 24)
    }

    pub const fn decode(raw: u64) -> Self {
        Self {
            name_len: raw as u8,
            record_type: (raw >> 8) as u16,
            answers: (raw >> 24) as u8,
        }
    }
}

/// What a `Graphics` access record says (#507), in its `phase`.
///
/// - `Paste`: the actor's app received a clipboard paste. `app` is the destination (the
///   actor, charged), `resource_id` the app that set the text (0 when it has none), `detail` a
///   [`PasteDetail`]; `count` 1; rights `GFX_CONNECT`. Never the text. The kernel writes it
///   when the live compositor reports a paste between two of its clients.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GraphicsAccessPhase {
    Paste = 1,
}

impl GraphicsAccessPhase {
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::Paste),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Paste => "paste",
        }
    }
}

/// The `detail` of a `Paste` record: the bytes pasted (low 32 bits) and the pid of the process
/// that set the text (high 32 bits).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PasteDetail {
    pub bytes: u32,
    pub source_pid: u32,
}

impl PasteDetail {
    pub const fn encode(self) -> u64 {
        (self.bytes as u64) | ((self.source_pid as u64) << 32)
    }

    pub const fn decode(raw: u64) -> Self {
        Self {
            bytes: raw as u32,
            source_pid: (raw >> 32) as u32,
        }
    }
}

impl AccessRecord {
    /// The record of a paste of `bytes` from `source_pid` (app `source_app`) into
    /// `destination` (app `destination_app`), charged to the destination (#507).
    pub fn paste(
        destination: HolderId,
        destination_app: u64,
        source_pid: u32,
        source_app: u64,
        bytes: u32,
    ) -> Self {
        Self::new(
            destination,
            destination_app,
            ResourceClass::Graphics,
            source_app,
            Rights::GFX_CONNECT,
            GraphicsAccessPhase::Paste as u8,
        )
        .with_detail(PasteDetail { bytes, source_pid }.encode())
    }

    /// The paste this record holds, if it is one: the source app and the detail.
    pub fn as_paste(&self) -> Option<(u64, PasteDetail)> {
        (self.class == ResourceClass::Graphics
            && GraphicsAccessPhase::from_u8(self.phase) == Some(GraphicsAccessPhase::Paste))
        .then(|| (self.resource_id, PasteDetail::decode(self.detail)))
    }
}

#[cfg(test)]
mod paste_tests {
    use super::*;

    #[test]
    fn a_paste_record_round_trips_through_the_event_and_names_no_text() {
        let record = AccessRecord::paste(HolderId(9), 0x5305, 7, 0x5304, 16_384);
        let event = record.into_event();
        assert!(event.is_ledger_record(), "it uses the ledger budget");
        assert_eq!(event.charged_holder(), HolderId(9));
        let back = AccessRecord::from_event(&event).unwrap();
        assert_eq!(back, record);
        assert_eq!(
            back.as_paste(),
            Some((
                0x5304,
                PasteDetail {
                    bytes: 16_384,
                    source_pid: 7
                }
            ))
        );
        assert_eq!(back.app, 0x5305);
        assert_eq!(back.count, 1);
        let network = AccessRecord::new(
            HolderId(9),
            1,
            ResourceClass::Network,
            0,
            Rights::NET_CONNECT,
            GraphicsAccessPhase::Paste as u8,
        );
        assert_eq!(network.as_paste(), None);
        assert_eq!(GraphicsAccessPhase::from_u8(0), None);
        assert_eq!(GraphicsAccessPhase::Paste.name(), "paste");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::format_audit_line;

    extern crate std;
    use std::string::String;

    #[test]
    fn an_access_record_round_trips_through_an_audit_event() {
        let record = AccessRecord::new(
            HolderId(12),
            0x5304,
            ResourceClass::Network,
            0xdead_beef,
            Rights::NET_CONNECT,
            NetAccessPhase::Closed as u8,
        )
        .with_detail(
            NetCloseBytes {
                bytes_in: 7,
                bytes_out: 9,
            }
            .encode(),
        )
        .with_count(3);
        let event = record.into_event();
        assert_eq!(event.kind, AuditKind::Access);
        assert_eq!(event.charged_holder(), HolderId(12));
        assert!(event.is_allowed());
        assert_eq!(AccessRecord::from_event(&event), Some(record));
    }

    #[test]
    fn only_access_events_decode_as_access_records() {
        let event = AuditEvent::new(
            AuditKind::Authorize,
            HolderId(3),
            ResourceRef {
                class: ResourceClass::Network,
                id: 1,
                instance_generation: 0,
            },
            Rights::NET_CONNECT,
        );
        assert_eq!(AccessRecord::from_event(&event), None);
    }

    #[test]
    fn name_chunks_round_trip() {
        let (low, high) = net_name_chunk_words(b"example.com");
        let bytes = net_name_chunk_bytes(low, high);
        assert_eq!(&bytes[..11], b"example.com");
        assert!(bytes[11..].iter().all(|&b| b == 0));
    }

    #[test]
    fn lookup_and_close_details_round_trip() {
        let lookup = NetLookup {
            name_len: 253,
            record_type: NetLookup::TYPE_A,
            answers: 1,
        };
        assert_eq!(NetLookup::decode(lookup.encode()), lookup);
        let bytes = NetCloseBytes {
            bytes_in: u32::MAX,
            bytes_out: 1,
        };
        assert_eq!(NetCloseBytes::decode(bytes.encode()), bytes);
    }

    #[test]
    fn the_kernel_line_names_the_app_and_destination() {
        let dest = NetDestination {
            transport: NetTransport::Tcp,
            addr: [10, 0, 2, 2],
            port: 80,
        };
        let mut event = AccessRecord::new(
            HolderId(12),
            0x5304,
            ResourceClass::Network,
            dest.encode(),
            Rights::NET_CONNECT,
            NetAccessPhase::Connected as u8,
        )
        .into_event();
        event.sequence = 4;
        let mut line = String::new();
        format_audit_line(&event, &mut line).unwrap();
        assert_eq!(
            line,
            "[AUD ] seq=4 kind=access actor=12 app=0x5304 class=network phase=connected \
             to=10.0.2.2:80/tcp count=1 t=0"
        );
    }
}
