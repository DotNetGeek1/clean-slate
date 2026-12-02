//! Hermetic M7 QEMU raw-Ethernet peer (host-side smoltcp stack).

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration as StdDuration;

use clean_slate_network::addr::{EtherType, IpProtocol};
use clean_slate_network::ethernet::EthernetHeader;
use clean_slate_network::fixture::{
    DNS_SERVER_PORT, FIXTURE_A_RECORD, FIXTURE_A_TTL_SECS, FIXTURE_HOSTNAME, PEER_IPV4, PEER_MAC,
    UDP_ECHO_PORT,
};
use clean_slate_network::ipv4::Ipv4Header;
use clean_slate_network::tcp::{parse_tcp_segment, TcpFlags, TcpSegment};
use smoltcp::iface::{Config, Interface, SocketSet};
use smoltcp::phy::{self, Device, DeviceCapabilities, Medium};
use smoltcp::socket::udp;

use crate::m7_fixture_impair::{
    destined_to_poison_mac, forged_dns_replies, tcp_frame, ArpImpairer, DnsImpairer, GuestArp,
    ImpairCounts, TcpImpairer, TcpImpairment, DNS_FORGERY_PORT,
};
use crate::m7_fixture_tcp::{
    FixtureTlsCert, HoldEvent, HttpOutcome, M9BannerService, M9HoldService, M9HttpService,
    TcpEchoService, TlsEvent, TlsService,
};
use crate::m7_guest_values::GuestValues;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr};

const MAX_FRAME_BYTES: usize = 1514;

#[derive(Clone, Copy, Debug)]
pub enum WhichCert {
    Correct,
    WrongName,
}

#[derive(Clone, Copy, Debug)]
pub struct FixtureOptions {
    pub tls_cert: WhichCert,
    pub dns_reply_delay: StdDuration,
    /// M9 #105: DNS A → 10.77.0.50, HTTP on 10.77.0.50:4001 (M7 tests keep default false).
    pub m9_profile: bool,
    /// #221: drop, forge, split, reorder and duplicate on the wire (`m7_fixture_impair`).
    pub impaired: bool,
}

impl Default for FixtureOptions {
    fn default() -> Self {
        Self {
            tls_cert: WhichCert::Correct,
            dns_reply_delay: StdDuration::ZERO,
            m9_profile: false,
            impaired: false,
        }
    }
}

/// How long a real DNS answer is held back after its forgeries, so every forgery reaches the
/// guest first.
const DNS_FORGERY_LEAD: StdDuration = StdDuration::from_millis(20);

pub struct M7FixturePeer {
    port: u16,
    stop: Arc<AtomicBool>,
    seen: Arc<FixtureSeen>,
    handle: Option<JoinHandle<()>>,
}

/// What the peer has served so far, for lanes that confirm an exchange from the peer's side.
#[derive(Default)]
struct FixtureSeen {
    /// DNS replies sent, of any kind.
    dns_replies: AtomicU32,
    /// DNS replies sent that carry an A record for `FIXTURE_HOSTNAME`.
    fixture_a_answers: AtomicU32,
    /// DNS replies sent with rcode 3 (NXDOMAIN).
    nxdomain_answers: AtomicU32,
    /// TCP echo connections answered with the fixture response.
    tcp_echoes: AtomicU32,
    /// TLS connections the TLS service accepted.
    tls_connections: AtomicU32,
    /// TLS handshakes the fixture's server side completed.
    tls_handshakes: AtomicU32,
    /// TLS connections on which the fixture received the request and sent the app response.
    tls_app_responses: AtomicU32,
    /// HTTP responses the M9 HTTP service sent, each to a complete request it received.
    http_responses: AtomicU32,
    /// HTTP connections the M9 HTTP service closed unanswered, without a complete request.
    http_refused: AtomicU32,
    /// Connections the M9 hold service has taken and is not answering.
    held_connections: AtomicU32,
    /// Held connections on which a complete HTTP request head has arrived (still unanswered).
    held_requests: AtomicU32,
    /// What the impaired wire did to the guest.
    impaired: Mutex<ImpairCounts>,
    /// The ISSs, source ports and DNS IDs the guest chose (#221).
    guest: Mutex<GuestValues>,
}

impl FixtureSeen {
    fn record(&self, update: impl FnOnce(&mut ImpairCounts)) {
        update(&mut self.impaired.lock().expect("impairment counters"));
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FixtureCounts {
    pub dns_replies: u32,
    pub fixture_a_answers: u32,
    pub nxdomain_answers: u32,
    pub tcp_echoes: u32,
    pub tls_connections: u32,
    pub tls_handshakes: u32,
    pub tls_app_responses: u32,
    pub http_responses: u32,
    pub http_refused: u32,
    pub held_connections: u32,
    pub held_requests: u32,
    pub impaired: ImpairCounts,
}

impl FixtureCounts {
    pub const ZERO: Self = Self {
        impaired: ImpairCounts::ZERO,
        dns_replies: 0,
        fixture_a_answers: 0,
        nxdomain_answers: 0,
        tcp_echoes: 0,
        tls_connections: 0,
        tls_handshakes: 0,
        tls_app_responses: 0,
        http_responses: 0,
        http_refused: 0,
        held_connections: 0,
        held_requests: 0,
    };

    /// #223: a lane whose guest reports DNS, TCP or TLS exchanges passes only if the fixture
    /// served exactly those exchanges over the whole run, and nothing else.
    pub fn require_exactly(&self, lane: &str, expected: FixtureCounts) -> Result<(), String> {
        if *self == expected {
            return Ok(());
        }
        Err(format!(
            "{lane}: the fixture served {self:?}, expected {expected:?}"
        ))
    }

    /// #255: a lane whose evidence is `expected` HTTP exchanges passes only if the
    /// fixture received and answered exactly that many well-formed requests.
    pub fn require_http_requests(&self, lane: &str, expected: u32) -> Result<(), String> {
        if self.http_responses == expected && self.http_refused == 0 {
            return Ok(());
        }
        Err(format!(
            "{lane}: the fixture answered {} of {expected} expected HTTP requests and refused {} connection(s) without a complete request",
            self.http_responses, self.http_refused
        ))
    }
}

impl M7FixturePeer {
    pub fn start() -> std::io::Result<Self> {
        Self::start_with(FixtureOptions::default())
    }

    pub fn start_with(options: FixtureOptions) -> std::io::Result<Self> {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0)))?;
        let port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);
        let seen = Arc::new(FixtureSeen::default());
        let peer_seen = Arc::clone(&seen);
        let handle = thread::spawn(move || run_peer(listener, stop_flag, peer_seen, options));
        Ok(Self {
            port,
            stop,
            seen,
            handle: Some(handle),
        })
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn counts(&self) -> FixtureCounts {
        let load = |counter: &AtomicU32| counter.load(Ordering::SeqCst);
        FixtureCounts {
            dns_replies: load(&self.seen.dns_replies),
            fixture_a_answers: load(&self.seen.fixture_a_answers),
            nxdomain_answers: load(&self.seen.nxdomain_answers),
            tcp_echoes: load(&self.seen.tcp_echoes),
            tls_connections: load(&self.seen.tls_connections),
            tls_handshakes: load(&self.seen.tls_handshakes),
            tls_app_responses: load(&self.seen.tls_app_responses),
            http_responses: load(&self.seen.http_responses),
            http_refused: load(&self.seen.http_refused),
            held_connections: load(&self.seen.held_connections),
            held_requests: load(&self.seen.held_requests),
            impaired: *self.seen.impaired.lock().expect("impairment counters"),
        }
    }

    /// What the guest has put on the wire so far (#478: a lane that must see nothing sent to a
    /// destination reads this while the guest still runs).
    pub fn guest_values(&self) -> GuestValues {
        self.seen.guest.lock().expect("guest values").clone()
    }

    /// Stops the peer and returns what it served over the whole run.
    pub fn shutdown(self) -> FixtureCounts {
        self.shutdown_with_guest_values().0
    }

    /// [`Self::shutdown`], plus the values the guest chose on the wire.
    pub fn shutdown_with_guest_values(mut self) -> (FixtureCounts, GuestValues) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
        let guest = self.seen.guest.lock().expect("guest values").clone();
        (self.counts(), guest)
    }
}

fn run_peer(
    listener: TcpListener,
    stop: Arc<AtomicBool>,
    seen: Arc<FixtureSeen>,
    options: FixtureOptions,
) {
    listener
        .set_nonblocking(true)
        .expect("fixture listener nonblocking");
    let deadline = std::time::Instant::now() + StdDuration::from_secs(120);
    let mut stream = None;
    while std::time::Instant::now() < deadline && !stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((client, _)) => {
                stream = Some(client);
                break;
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(StdDuration::from_millis(10));
            }
            Err(error) => {
                eprintln!("[FIX ] accept error: {error}");
                return;
            }
        }
    }
    let Some(stream) = stream else {
        return;
    };
    if stream.set_nonblocking(true).is_err() {
        return;
    }

    let tcp_impairer = options.impaired.then(TcpImpairer::default);
    let arp_impairer = options.impaired.then(ArpImpairer::default);
    let mut device = QemuSocketDevice::new(
        stream,
        options.m9_profile,
        tcp_impairer,
        arp_impairer,
        Arc::clone(&seen),
    );
    let peer_octets = PEER_IPV4.octets();
    let mut config = Config::new(HardwareAddress::Ethernet(EthernetAddress(
        PEER_MAC.octets(),
    )));
    config.random_seed = 0x4d37_0001;
    let mut iface = Interface::new(config, &mut device, Instant::from_millis(0));
    iface.update_ip_addrs(|addrs| {
        addrs
            .push(IpCidr::new(
                IpAddress::v4(
                    peer_octets[0],
                    peer_octets[1],
                    peer_octets[2],
                    peer_octets[3],
                ),
                24,
            ))
            .expect("fixture IPv4");
        if options.m9_profile {
            addrs
                .push(IpCidr::new(IpAddress::v4(10, 77, 0, 50), 24))
                .expect("fixture M9 IPv4");
        }
    });

    let mut sockets = SocketSet::new(vec![]);
    let udp_echo = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 2048]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 2048]),
    );
    let udp_handle = sockets.add(udp_echo);
    let udp_dns = udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 2048]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 2048]),
    );
    let dns_handle = sockets.add(udp_dns);
    let forgery_handle = sockets.add(udp::Socket::new(
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 2048]),
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0; 2048]),
    ));
    let mut dns_impairer = options.impaired.then(DnsImpairer::default);
    let mut held_dns_answers: VecDeque<HeldDnsAnswer> = VecDeque::new();

    let mut tcp_echo_service = if options.m9_profile {
        None
    } else {
        Some(TcpEchoService::new(&mut sockets))
    };

    let tls_cert = match options.tls_cert {
        WhichCert::Correct => FixtureTlsCert::Correct,
        WhichCert::WrongName => FixtureTlsCert::WrongName,
    };
    let mut tls_service = TlsService::new(&mut sockets, tls_cert);

    let mut m9_http_service = None;
    let mut m9_banner_service = None;
    let mut m9_hold_service = None;
    if options.m9_profile {
        m9_http_service = Some(M9HttpService::new(&mut sockets));
        m9_banner_service = Some(M9BannerService::new(&mut sockets));
        m9_hold_service = Some(M9HoldService::new(&mut sockets));
    }

    let mut timestamp = Instant::from_millis(0);
    while !stop.load(Ordering::SeqCst) {
        timestamp += Duration::from_millis(1);
        iface.poll(timestamp, &mut device, &mut sockets);

        let socket = sockets.get_mut::<udp::Socket>(udp_handle);
        if !socket.is_open() {
            socket.bind(UDP_ECHO_PORT).expect("bind udp echo");
        }
        if let Ok((payload, endpoint)) = socket.recv() {
            let len = payload.len();
            let echoed = payload.to_vec();
            if socket.send_slice(&echoed, endpoint).is_ok() {
                println!("[FIX ] udp echo len={len}");
            }
        }

        let dns_socket = sockets.get_mut::<udp::Socket>(dns_handle);
        if !dns_socket.is_open() {
            dns_socket.bind(DNS_SERVER_PORT).expect("bind udp dns");
        }
        if let Ok((payload, endpoint)) = dns_socket.recv() {
            let query = payload.to_vec();
            if dns_impairer
                .as_mut()
                .is_some_and(|dns| dns.drop_first_copy(&query))
            {
                println!(
                    "[FIX ] impair dns query dropped id={:#06x}",
                    u16::from_be_bytes([query[0], query[1]])
                );
                seen.record(|counts| counts.dns_queries_dropped += 1);
            } else if let Some((name, response)) = build_dns_response(&query, options.m9_profile) {
                if !options.dns_reply_delay.is_zero() {
                    thread::sleep(options.dns_reply_delay);
                }
                let mut release_at = std::time::Instant::now();
                if dns_impairer.is_some() {
                    if let Some(forged) = forged_dns_replies(&query) {
                        let sent_53 = forged
                            .from_port_53
                            .iter()
                            .filter(|reply| dns_socket.send_slice(reply, endpoint).is_ok())
                            .count() as u32;
                        let forgery_socket = sockets.get_mut::<udp::Socket>(forgery_handle);
                        if !forgery_socket.is_open() {
                            forgery_socket
                                .bind(DNS_FORGERY_PORT)
                                .expect("bind dns forgery port");
                        }
                        let sent_other = u32::from(
                            forgery_socket
                                .send_slice(&forged.from_other_port, endpoint)
                                .is_ok(),
                        );
                        println!("[FIX ] impair dns forged replies={}", sent_53 + sent_other);
                        seen.record(|counts| counts.dns_forged_replies += sent_53 + sent_other);
                        release_at += DNS_FORGERY_LEAD;
                    }
                }
                held_dns_answers.push_back(HeldDnsAnswer {
                    name,
                    response,
                    endpoint,
                    release_at,
                });
            }
        }
        while held_dns_answers
            .front()
            .is_some_and(|held| held.release_at <= std::time::Instant::now())
        {
            let held = held_dns_answers.pop_front().expect("front checked");
            let dns_socket = sockets.get_mut::<udp::Socket>(dns_handle);
            let rcode = (held.response[3] & 0x0F) as u32;
            if dns_socket.send_slice(&held.response, held.endpoint).is_ok() {
                println!("[FIX ] dns query name={} rcode={rcode}", held.name);
                seen.dns_replies.fetch_add(1, Ordering::SeqCst);
                if carries_fixture_a_record(&held.name, &held.response) {
                    seen.fixture_a_answers.fetch_add(1, Ordering::SeqCst);
                }
                if rcode == 3 {
                    seen.nxdomain_answers.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
        if let Some(echo) = tcp_echo_service.as_mut() {
            if echo.poll(&mut sockets) {
                seen.tcp_echoes.fetch_add(1, Ordering::SeqCst);
            }
        }
        for event in tls_service.poll(&mut sockets) {
            let counter = match event {
                TlsEvent::Accepted => &seen.tls_connections,
                TlsEvent::HandshakeComplete => &seen.tls_handshakes,
                TlsEvent::AppResponseSent => &seen.tls_app_responses,
            };
            counter.fetch_add(1, Ordering::SeqCst);
        }
        if let Some(http) = m9_http_service.as_mut() {
            match http.poll(&mut sockets) {
                Some(HttpOutcome::Answered) => {
                    seen.http_responses.fetch_add(1, Ordering::SeqCst);
                }
                Some(HttpOutcome::Refused) => {
                    seen.http_refused.fetch_add(1, Ordering::SeqCst);
                }
                None => {}
            }
        }
        if let Some(banner) = m9_banner_service.as_mut() {
            banner.poll(&mut sockets);
        }
        if let Some(hold) = m9_hold_service.as_mut() {
            match hold.poll(&mut sockets) {
                Some(HoldEvent::Held) => {
                    seen.held_connections.fetch_add(1, Ordering::SeqCst);
                }
                Some(HoldEvent::RequestReceived) => {
                    seen.held_requests.fetch_add(1, Ordering::SeqCst);
                }
                None => {}
            }
        }
        for event in device.drain_events() {
            println!("{event}");
        }
        thread::sleep(StdDuration::from_millis(1));
    }
}

/// A DNS answer waiting until `release_at`, so the forgeries sent for it reach the guest first.
struct HeldDnsAnswer {
    name: String,
    response: Vec<u8>,
    endpoint: udp::UdpMetadata,
    release_at: std::time::Instant,
}

const M9_REFUSED_PORT: u16 = 0x1339;

/// Set to `1` to log every TCP segment the fixture receives or sends (`[FIX ] trace ...`).
const FRAME_TRACE_ENV: &str = "CLEAN_SLATE_FIXTURE_TRACE";

fn frame_trace_enabled() -> bool {
    std::env::var_os(FRAME_TRACE_ENV).is_some_and(|value| value == "1")
}

/// One-line summary of a TCP-over-IPv4 Ethernet frame, or `None` for anything else.
fn describe_tcp_frame(direction: &str, frame: &[u8]) -> Option<String> {
    let (eth, l3) = EthernetHeader::parse(frame).ok()?;
    if eth.ethertype != EtherType::IPV4 {
        return None;
    }
    let (ip, ip_payload) = Ipv4Header::parse(l3).ok()?;
    if ip.protocol != IpProtocol::TCP {
        return None;
    }
    let (seg, payload) = parse_tcp_segment(ip.src, ip.dst, ip_payload).ok()?;
    Some(format!(
        "[FIX ] trace {direction} tcp {}:{} -> {}:{} seq={} ack={} flags={:#04x} len={}",
        ip.src,
        seg.src_port,
        ip.dst,
        seg.dst_port,
        seg.seq,
        seg.ack,
        seg.flags.0,
        payload.len()
    ))
}

struct QemuSocketDevice {
    stream: TcpStream,
    m9_profile: bool,
    trace_frames: bool,
    tcp_impairer: Option<TcpImpairer>,
    arp_impairer: Option<ArpImpairer>,
    seen: Arc<FixtureSeen>,
    /// Bytes received from QEMU that do not yet form a complete
    /// length-prefixed frame. The socket is non-blocking, so a read may stop
    /// mid-prefix or mid-frame; buffering keeps the stream in sync.
    pending: Vec<u8>,
    rx_queue: VecDeque<Vec<u8>>,
    events: Vec<String>,
}

impl QemuSocketDevice {
    fn new(
        stream: TcpStream,
        m9_profile: bool,
        tcp_impairer: Option<TcpImpairer>,
        arp_impairer: Option<ArpImpairer>,
        seen: Arc<FixtureSeen>,
    ) -> Self {
        Self {
            stream,
            m9_profile,
            trace_frames: frame_trace_enabled(),
            tcp_impairer,
            arp_impairer,
            seen,
            pending: Vec::with_capacity(4 * (4 + MAX_FRAME_BYTES)),
            rx_queue: VecDeque::new(),
            events: Vec::new(),
        }
    }

    fn drain_events(&mut self) -> impl Iterator<Item = String> + '_ {
        self.events.drain(..)
    }

    /// Answer SYN to `M9_REFUSED_PORT` with RST|ACK (Linux ECONNREFUSED path).
    fn try_answer_m9_refused_syn(&mut self, frame: &[u8]) -> bool {
        let (eth, l3) = match EthernetHeader::parse(frame) {
            Ok(parsed) => parsed,
            Err(_) => return false,
        };
        if eth.ethertype != EtherType::IPV4 {
            return false;
        }
        let (ip, ip_payload) = match Ipv4Header::parse(l3) {
            Ok(parsed) => parsed,
            Err(_) => return false,
        };
        if ip.protocol != IpProtocol::TCP {
            return false;
        }
        let (seg, _) = match parse_tcp_segment(ip.src, ip.dst, ip_payload) {
            Ok(parsed) => parsed,
            Err(_) => return false,
        };
        if seg.dst_port != M9_REFUSED_PORT
            || !seg.flags.contains(TcpFlags::SYN)
            || seg.flags.contains(TcpFlags::ACK)
        {
            return false;
        }
        let reply_eth = EthernetHeader {
            dst: eth.src,
            src: eth.dst,
            ethertype: EtherType::IPV4,
        };
        let rst = TcpSegment {
            src_port: seg.dst_port,
            dst_port: seg.src_port,
            seq: 0,
            ack: seg.seq.wrapping_add(1),
            data_offset: 5,
            flags: TcpFlags::RST.union(TcpFlags::ACK),
            window: 0,
            checksum: 0,
            urgent: 0,
            mss_option: None,
        };
        tcp_frame(reply_eth, ip.dst, ip.src, &rst, &[])
            .is_some_and(|reply| self.write_frame_to_socket(&reply).is_ok())
    }

    fn read_frames_from_socket(&mut self) {
        let mut chunk = [0u8; 4096];
        loop {
            match self.stream.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => self.pending.extend_from_slice(&chunk[..n]),
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    break;
                }
                Err(_) => break,
            }
        }
        self.parse_pending_frames();
    }

    /// Splits complete `[u32 BE len][frame]` records out of `pending`.
    /// Oversized or zero-length records are skipped in full so the stream
    /// never desynchronises.
    fn parse_pending_frames(&mut self) {
        let mut offset = 0usize;
        while self.pending.len() - offset >= 4 {
            let len_bytes: [u8; 4] = self.pending[offset..offset + 4]
                .try_into()
                .expect("4-byte slice");
            let frame_len = u32::from_be_bytes(len_bytes) as usize;
            if self.pending.len() - offset - 4 < frame_len {
                break;
            }
            let start = offset + 4;
            let end = start + frame_len;
            if frame_len != 0 && frame_len <= MAX_FRAME_BYTES {
                let frame = self.pending[start..end].to_vec();
                self.seen
                    .guest
                    .lock()
                    .expect("guest values")
                    .observe(&frame);
                if frame.len() >= 14 && u16::from_be_bytes([frame[12], frame[13]]) == 0x0806 {
                    self.events.push("[FIX ] arp request".to_owned());
                }
                if self.trace_frames {
                    self.events.extend(describe_tcp_frame("guest", &frame));
                }
                let arp_action = self
                    .arp_impairer
                    .as_mut()
                    .map(|arp| arp.on_guest_request(&frame))
                    .unwrap_or(GuestArp::Forward);
                let suppress_request = match arp_action {
                    GuestArp::Poison(poison) => {
                        if self.write_frame_to_socket(&poison).is_ok() {
                            self.events
                                .push("[FIX ] impair arp poison reply".to_owned());
                            self.seen.record(|counts| counts.arp_poison_replies += 1);
                        }
                        true
                    }
                    GuestArp::Hold => true,
                    GuestArp::Forward => false,
                };
                let dropped = self
                    .tcp_impairer
                    .as_mut()
                    .and_then(|wire| wire.guest_frame(&frame));
                let answered_here =
                    suppress_request || (self.m9_profile && self.try_answer_m9_refused_syn(&frame));
                if destined_to_poison_mac(&frame) {
                    if let Some(arp) = self.arp_impairer.as_mut() {
                        arp.note_poisoned_destination();
                    }
                    self.events
                        .push("[FIX ] impair arp poisoned destination dropped".to_owned());
                } else if let Some(impairment) = dropped {
                    self.record_tcp_impairment(impairment);
                } else if !answered_here {
                    self.rx_queue.push_back(frame);
                }
            } else {
                self.events
                    .push(format!("[FIX ] dropped frame len={frame_len}"));
            }
            offset = end;
        }
        self.pending.drain(..offset);
    }

    fn record_tcp_impairment(&mut self, impairment: TcpImpairment) {
        self.events
            .push(format!("[FIX ] impair tcp {impairment:?}"));
        self.seen.record(|counts| match impairment {
            TcpImpairment::SynDropped => counts.tcp_syns_dropped += 1,
            TcpImpairment::GuestDataDropped => counts.tcp_guest_data_dropped += 1,
            TcpImpairment::FixtureDataScripted => {
                counts.tcp_blind_rsts += 1;
                counts.tcp_reordered += 1;
                counts.tcp_stale_duplicates += 1;
            }
        });
    }

    /// Writes a fixture frame to QEMU, or the impaired wire's replacement frames for it.
    fn send_fixture_frame(&mut self, frame: &[u8]) {
        let Some(wire) = self.tcp_impairer.as_mut() else {
            let _ = self.write_frame_to_socket(frame);
            return;
        };
        let (frames, impairment) = wire.fixture_frame(frame);
        if let Some(impairment) = impairment {
            self.record_tcp_impairment(impairment);
        }
        for frame in frames {
            let _ = self.write_frame_to_socket(&frame);
        }
    }

    fn write_frame_to_socket(&mut self, frame: &[u8]) -> std::io::Result<()> {
        let len = u32::try_from(frame.len()).expect("frame length fits in u32");
        self.stream.write_all(&len.to_be_bytes())?;
        self.stream.write_all(frame)?;
        self.stream.flush()
    }
}

impl Device for QemuSocketDevice {
    type RxToken<'a> = QemuRxToken;
    type TxToken<'a> = QemuTxToken<'a>;

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.max_transmission_unit = MAX_FRAME_BYTES;
        caps.medium = Medium::Ethernet;
        caps
    }

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.read_frames_from_socket();
        if let Some(frame) = self
            .arp_impairer
            .as_mut()
            .and_then(|arp| arp.take_released_request())
        {
            self.rx_queue.push_back(frame);
        }
        let frame = self.rx_queue.pop_front()?;
        Some((QemuRxToken { frame }, QemuTxToken { device: self }))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(QemuTxToken { device: self })
    }
}

struct QemuRxToken {
    frame: Vec<u8>,
}

impl phy::RxToken for QemuRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.frame)
    }
}

struct QemuTxToken<'a> {
    device: &'a mut QemuSocketDevice,
}

const M9_HTTP_ADDR: [u8; 4] = [10, 77, 0, 50];

/// A reply for `FIXTURE_HOSTNAME` with no error and at least one answer, which
/// [`build_dns_response`] only sends for an A query.
fn carries_fixture_a_record(name: &str, response: &[u8]) -> bool {
    name.eq_ignore_ascii_case(FIXTURE_HOSTNAME)
        && response.len() >= 8
        && response[3] & 0x0F == 0
        && u16::from_be_bytes([response[6], response[7]]) > 0
}

fn build_dns_response(query: &[u8], m9_profile: bool) -> Option<(String, Vec<u8>)> {
    if query.len() < 12 {
        return None;
    }
    let id = [query[0], query[1]];
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    if qdcount != 1 {
        return None;
    }
    let (name, qend) = parse_dns_qname(query, 12)?;
    if qend + 4 > query.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([query[qend], query[qend + 1]]);
    if qtype == 28 && m9_profile {
        let question = query.get(12..qend + 4)?.to_vec();
        let mut response = Vec::with_capacity(question.len() + 16);
        response.extend_from_slice(&id);
        response.extend_from_slice(&0x8180u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&question);
        return Some((name, response));
    }
    if qtype != 1 && m9_profile {
        // Frozen `fixture-responder.py`: every other query type is NXDOMAIN (e.g. the
        // reverse PTR lookup BusyBox nslookup issues after the A/AAAA exchange).
        let question = query.get(12..qend + 4)?.to_vec();
        let mut response = Vec::with_capacity(question.len() + 12);
        response.extend_from_slice(&id);
        response.extend_from_slice(&0x8183u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&question);
        return Some((name, response));
    }
    if qtype != 1 {
        return None;
    }
    let question = query.get(12..qend + 4)?.to_vec();
    let mut response = Vec::with_capacity(question.len() + 32);
    response.extend_from_slice(&id);
    let flags_ok = 0x8480u16;
    let answer: [u8; 4] = if m9_profile {
        M9_HTTP_ADDR
    } else {
        FIXTURE_A_RECORD.octets()
    };
    if name.eq_ignore_ascii_case(FIXTURE_HOSTNAME) {
        response.extend_from_slice(&flags_ok.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&question);
        response.push(0xC0);
        response.push(0x0C);
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&FIXTURE_A_TTL_SECS.to_be_bytes());
        response.extend_from_slice(&4u16.to_be_bytes());
        response.extend_from_slice(&answer);
    } else {
        let flags_nx = flags_ok | 3u16;
        response.extend_from_slice(&flags_nx.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&0u16.to_be_bytes());
        response.extend_from_slice(&question);
    }
    Some((name, response))
}

pub(crate) fn parse_dns_qname(msg: &[u8], mut offset: usize) -> Option<(String, usize)> {
    let mut name = String::new();
    let mut first = true;
    while offset < msg.len() {
        let len = msg[offset] as usize;
        if len == 0 {
            offset += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            return None;
        }
        offset += 1;
        if offset + len > msg.len() {
            return None;
        }
        if !first {
            name.push('.');
        }
        first = false;
        let label = msg.get(offset..offset + len)?;
        name.push_str(core::str::from_utf8(label).ok()?);
        offset += len;
    }
    Some((name, offset))
}

impl phy::TxToken for QemuTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        let result = f(&mut buffer);
        if buffer.len() >= 14 {
            let eth_type = u16::from_be_bytes([buffer[12], buffer[13]]);
            if eth_type == 0x0806 {
                self.device.events.push("[FIX ] arp reply".to_owned());
            } else if eth_type == 0x0800 && buffer.len() >= 34 && buffer[23] == 1 {
                self.device.events.push("[FIX ] icmp echo".to_owned());
            }
        }
        if self.device.trace_frames {
            self.device
                .events
                .extend(describe_tcp_frame("fixture", &buffer));
        }
        self.device.send_fixture_frame(&buffer);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::{build_dns_response, carries_fixture_a_record, FixtureCounts, FIXTURE_HOSTNAME};

    #[test]
    fn a_lane_needs_exactly_its_http_requests_and_no_refusals() {
        let report = |http_responses, http_refused| FixtureCounts {
            http_responses,
            http_refused,
            ..FixtureCounts::default()
        };
        assert!(report(9, 0).require_http_requests("lane", 9).is_ok());
        let missing = report(0, 9).require_http_requests("lane", 9).unwrap_err();
        assert!(missing.contains("answered 0 of 9"), "{missing}");
        assert!(report(8, 0).require_http_requests("lane", 9).is_err());
        assert!(report(10, 0).require_http_requests("lane", 9).is_err());
        assert!(report(9, 1).require_http_requests("lane", 9).is_err());
    }

    #[test]
    fn a_lane_needs_exactly_the_exchanges_it_reports() {
        let expected = FixtureCounts {
            dns_replies: 2,
            fixture_a_answers: 1,
            nxdomain_answers: 1,
            ..FixtureCounts::ZERO
        };
        assert!(expected.require_exactly("lane", expected).is_ok());
        let nothing = FixtureCounts::ZERO
            .require_exactly("lane", expected)
            .unwrap_err();
        assert!(nothing.contains("lane: the fixture served"), "{nothing}");
        // A "cache hit" that queried the fixture again.
        let requeried = FixtureCounts {
            dns_replies: 3,
            fixture_a_answers: 2,
            ..expected
        };
        assert!(requeried.require_exactly("lane", expected).is_err());
        // Anything extra the lane did not report also fails it.
        let extra = FixtureCounts {
            tls_connections: 1,
            ..expected
        };
        assert!(extra.require_exactly("lane", expected).is_err());
    }

    #[test]
    fn nxdomain_and_a_answers_are_told_apart() {
        let query = |name: &str| {
            let mut query = vec![0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
            for label in name.split('.') {
                query.push(label.len() as u8);
                query.extend_from_slice(label.as_bytes());
            }
            query.extend_from_slice(&[0, 0, 1, 0, 1]);
            query
        };
        let (name, answer) = build_dns_response(&query(FIXTURE_HOSTNAME), false).unwrap();
        assert!(carries_fixture_a_record(&name, &answer));
        assert_eq!(answer[3] & 0x0F, 0);
        let (name, nx) = build_dns_response(&query("nope.fixture.test"), false).unwrap();
        assert!(!carries_fixture_a_record(&name, &nx));
        assert_eq!(nx[3] & 0x0F, 3);
    }

    /// PTR query/reply bytes from `fixtures/busybox/frozen/traces/nslookup-fixture.strace`.
    const FROZEN_PTR_QUERY: &[u8] =
        b"L2\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x0250\x010\x0277\x0210\x07in-addr\x04arpa\x00\x00\x0c\x00\x01";
    const FROZEN_PTR_REPLY: &[u8] =
        b"L2\x81\x83\x00\x01\x00\x00\x00\x00\x00\x00\x0250\x010\x0277\x0210\x07in-addr\x04arpa\x00\x00\x0c\x00\x01";

    #[test]
    fn m9_profile_answers_ptr_with_frozen_nxdomain_bytes() {
        let (name, reply) = build_dns_response(FROZEN_PTR_QUERY, true).expect("PTR reply");
        assert_eq!(name, "50.0.77.10.in-addr.arpa");
        assert_eq!(reply, FROZEN_PTR_REPLY);
    }

    #[test]
    fn m7_profile_still_ignores_ptr() {
        assert!(build_dns_response(FROZEN_PTR_QUERY, false).is_none());
    }
}
