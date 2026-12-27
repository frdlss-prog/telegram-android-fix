use crate::protocol::{packet_length, Tunnel};
use bytes::BytesMut;
use ctr::cipher::StreamCipher;
use futures_util::{FutureExt, SinkExt, StreamExt};
use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet, VecDeque},
    io::{self, Write},
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{watch, Semaphore},
    task::JoinSet,
    time::{interval, timeout, timeout_at},
};
use tokio_tungstenite::{
    client_async_with_config,
    tungstenite::{
        client::IntoClientRequest, http::HeaderValue, protocol::WebSocketConfig, Message,
    },
    MaybeTlsStream, WebSocketStream,
};

const CONNECT: Duration = Duration::from_secs(8);
const TCP_CONNECT: Duration = Duration::from_secs(4);
const LEGACY_CF_BASES: [&str; 8] = [
    "pclead.co.uk",
    "offshor.co.uk",
    "cakeisalie.co.uk",
    "noskomnadzor.co.uk",
    "lovetrue.co.uk",
    "sorokdva.co.uk",
    "pyatdesyatdva.co.uk",
    "kartoshka.co.uk",
];
// The public upstream list rotates. Keep a bundled snapshot and refresh it over verified HTTPS.
const CF_LIST_URL: &str = "https://raw.githubusercontent.com/Flowseal/tg-ws-proxy/main/.github/cfproxy-domains.txt";
const CF_LIST: &str = include_str!("cfproxy-domains.txt");
const CF_LIST_MAX: usize = 8192;
const CF_PORTS: [u16; 13] = [443, 8443, 80, 2053, 8080, 2083, 2087, 2096, 8880, 2052, 2082, 2086, 2095];
const CF_TLS_PORTS: [u16; 6] = [443, 8443, 2053, 2083, 2087, 2096];
const WS_HANDSHAKE: Duration = Duration::from_secs(6);
const CF_ROUTE_BUDGET: Duration = Duration::from_secs(32);
const ROUTE_SELECTION_BUDGET: Duration = Duration::from_secs(38);
const IO: Duration = Duration::from_secs(30);
type Socket = WebSocketStream<MaybeTlsStream<EndpointStream>>;
type Result<T> = std::result::Result<T, String>;
#[derive(Clone, Debug, Eq, PartialEq, Hash)]
struct Route {
    host: String,
    ip: Option<Ipv4Addr>,
    sni: String,
}
impl Route {
    fn new(host: impl Into<String>, ip: Option<Ipv4Addr>) -> Self {
        let host = host.into();
        Self {
            sni: host.clone(),
            host,
            ip,
        }
    }
    fn fronted(host: impl Into<String>, ip: Option<Ipv4Addr>, sni: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            ip,
            sni: sni.into(),
        }
    }
    fn label(&self) -> String {
        let mut label = self.host.clone();
        if self.sni != self.host {
            label.push_str(&format!(" SNI {}", self.sni));
        }
        if let Some(ip) = self.ip {
            label.push_str(&format!(" через {ip}"));
        } else {
            label.push_str(" через DNS");
        }
        label
    }
}

fn encode_route_store(
    preferred: &HashMap<i16, Route>,
    fronts: &[Ipv4Addr],
    ports: &HashMap<String, u16>,
) -> String {
    let mut lines = vec!["v1".to_owned()];
    let mut dcs: Vec<_> = preferred.keys().copied().collect();
    dcs.sort_unstable();
    for dc in dcs {
        let route = &preferred[&dc];
        let ip = route
            .ip
            .map(|value| value.to_string())
            .unwrap_or_else(|| "-".into());
        lines.push(format!("dc {dc} {} {ip} {}", route.host, route.sni));
    }
    for ip in fronts {
        lines.push(format!("front {ip}"));
    }
    let mut hosts: Vec<_> = ports.keys().cloned().collect();
    hosts.sort();
    for host in hosts {
        lines.push(format!("cfport {host} {}", ports[&host]));
    }
    lines.push(String::new());
    lines.join("\n")
}

fn parse_route_store(text: &str) -> (HashMap<i16, Route>, Vec<Ipv4Addr>, HashMap<String, u16>) {
    let mut preferred = HashMap::new();
    let mut fronts = Vec::new();
    let mut ports = HashMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line == "v1" || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        match parts.next() {
            Some("dc") => {
                let (Some(dc), Some(host), Some(ip), Some(sni), None) = (
                    parts.next().and_then(|value| value.parse().ok()),
                    parts.next(),
                    parts.next(),
                    parts.next(),
                    parts.next(),
                ) else {
                    continue;
                };
                let ip = if ip == "-" {
                    None
                } else {
                    match ip.parse() {
                        Ok(value) => Some(value),
                        Err(_) => continue,
                    }
                };
                preferred.insert(dc, Route::fronted(host, ip, sni));
            }
            Some("front") => {
                if let Some(Ok(ip)) = parts.next().map(str::parse) {
                    if !fronts.contains(&ip) {
                        fronts.push(ip);
                    }
                }
            }
            Some("cfport") => {
                if let (Some(host), Some(Ok(port))) =
                    (parts.next(), parts.next().map(str::parse::<u16>))
                {
                    if CF_PORTS.contains(&port) {
                        ports.insert(host.to_owned(), port);
                    }
                }
            }
            _ => {}
        }
    }
    (preferred, fronts, ports)
}

fn write_route_store(
    path: &Path,
    preferred: &HashMap<i16, Route>,
    fronts: &[Ipv4Addr],
    ports: &HashMap<String, u16>,
) -> io::Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(encode_route_store(preferred, fronts, ports).as_bytes())?;
    temporary.persist(path)?;
    Ok(())
}
const WARM_AGE: Duration = Duration::from_secs(90);
const WARM_REFRESH: Duration = Duration::from_secs(60);
const WARM_ACTIVITY: Duration = Duration::from_secs(120);
const UPLOAD_SAMPLE: Duration = Duration::from_secs(2);
const UPLOAD_MIN_BYTES: u64 = 128 * 1024;
const UPLOAD_EVIDENCE_SAMPLES: usize = 3;
const UPLOAD_HISTORY_LIMIT: usize = 5;
const UPLOAD_SWITCH_COOLDOWN: Duration = Duration::from_secs(120);
const UPLOAD_MIN_GAIN_BPS: u64 = 2_000_000;
const ROUTE_SETTLE: Duration = Duration::from_millis(1000);
const SAVED_ROUTE_HEDGE: Duration = Duration::from_millis(850);
const FAST_ROUTE_RTT_US: u32 = 80_000;

#[derive(Clone, Copy)]
struct TcpInfo {
    rtt_us: u32,
    min_rtt_us: u32,
    bytes_sent: u64,
    bytes_acked: u64,
    bytes_retrans: u64,
    cwnd: u64,
    snd_wnd: u64,
    bytes_in_flight: u64,
    has_upload_metrics: bool,
}

struct EndpointStream {
    tcp: TcpStream,
    split_handshake: bool,
    remaining: usize,
    pause: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl EndpointStream {
    fn new(tcp: TcpStream, split_handshake: bool) -> Self {
        Self { tcp, split_handshake, remaining: if split_handshake { 1024 } else { 0 }, pause: None }
    }
    fn peer_addr(&self) -> io::Result<SocketAddr> { self.tcp.peer_addr() }
    fn finish_handshake(&mut self) { self.remaining = 0; self.pause = None; }
}

impl AsRawFd for EndpointStream {
    fn as_raw_fd(&self) -> std::os::fd::RawFd { self.tcp.as_raw_fd() }
}
impl AsyncRead for EndpointStream {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_read(cx, buf)
    }
}
impl AsyncWrite for EndpointStream {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if self.remaining == 0 { return Pin::new(&mut self.tcp).poll_write(cx, buf); }
        if let Some(pause) = &mut self.pause {
            if pause.as_mut().poll(cx).is_pending() { return Poll::Pending; }
            self.pause = None;
        }
        let chunk = buf.len().min(self.remaining).min(48);
        match Pin::new(&mut self.tcp).poll_write(cx, &buf[..chunk]) {
            Poll::Ready(Ok(written)) => {
                self.remaining -= written;
                if written != 0 && self.remaining != 0 {
                    self.pause = Some(Box::pin(tokio::time::sleep(Duration::from_millis(18))));
                }
                Poll::Ready(Ok(written))
            }
            other => other,
        }
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.tcp).poll_shutdown(cx)
    }
}

fn finish_ws_handshake(socket: &mut Socket) {
    match socket.get_mut() {
        MaybeTlsStream::Plain(stream) => stream.finish_handshake(),
        MaybeTlsStream::Rustls(stream) => stream.get_mut().0.finish_handshake(),
        _ => {},
    }
}

fn split_hints() -> &'static Mutex<HashSet<(String, String, SocketAddr)>> {
    static HINTS: OnceLock<Mutex<HashSet<(String, String, SocketAddr)>>> = OnceLock::new();
    HINTS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn configure_upstream(tcp: &TcpStream) {
    // Leave SO_SNDBUF/SO_RCVBUF untouched. On Windows a manual buffer size
    // disables TCP autotuning and caps throughput when RTT is not tiny.
    let _ = tcp.set_nodelay(true);
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(256 * 1024)
        .write_buffer_size(512 * 1024)
}

fn tcp_info(socket: std::os::fd::RawFd) -> Option<TcpInfo> {
    // Linux TCP_INFO is extended by appending fields. Older Android kernels
    // return a shorter structure; use RTT but skip upload decisions if needed.
    let mut buffer = [0u8; 256];
    let mut length = buffer.len() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(socket, libc::IPPROTO_TCP, libc::TCP_INFO,
            buffer.as_mut_ptr().cast(), &mut length)
    };
    if result != 0 || length < 104 { return None; }
    let field32 = |offset: usize| -> u32 {
        if offset + 4 <= length as usize {
            u32::from_ne_bytes(buffer[offset..offset+4].try_into().unwrap())
        } else { 0 }
    };
    let field64 = |offset: usize| -> u64 {
        if offset + 8 <= length as usize {
            u64::from_ne_bytes(buffer[offset..offset+8].try_into().unwrap())
        } else { 0 }
    };
    let mss = u64::from(field32(16));
    Some(TcpInfo {
        rtt_us: field32(68), min_rtt_us: field32(148),
        bytes_sent: field64(200), bytes_acked: field64(120),
        bytes_retrans: field64(208), cwnd: u64::from(field32(80)) * mss,
        snd_wnd: u64::from(field32(228)),
        bytes_in_flight: u64::from(field32(24)) * mss,
        has_upload_metrics: length >= 232,
    })
}
fn socket_rtt_us(ws: &Socket) -> u32 {
    tcp_info(ws.get_ref().get_ref().as_raw_fd())
        .and_then(|info| [info.rtt_us, info.min_rtt_us].into_iter().find(|rtt| *rtt > 0))
        .unwrap_or(500_000)
}

fn route_rank(route: &Route, rtt_us: u32) -> (u32, u8) {
    (rtt_us, u8::from(is_cf_host(&route.host)))
}

fn direct_telegram(route: &Route) -> bool {
    route.host.ends_with(".web.telegram.org")
}

struct UploadSample {
    updated: tokio::time::Instant,
    rate_bps: u64,
    saturated: bool,
    active_connections: usize,
}

#[derive(Default)]
struct UploadHistory {
    samples: VecDeque<UploadSample>,
}

impl UploadHistory {
    fn add(&mut self, sample: UploadSample) {
        self.samples
            .retain(|sample| sample.updated.elapsed() < WARM_ACTIVITY);
        // Parallel sessions can report the same interval. Count only separate observations.
        if self.samples.back().is_some_and(|last| {
            sample.updated.saturating_duration_since(last.updated) < UPLOAD_SAMPLE
        }) {
            return;
        }
        self.samples.push_back(sample);
        while self.samples.len() > UPLOAD_HISTORY_LIMIT {
            self.samples.pop_front();
        }
    }

    fn bounds(
        &self,
        saturated_only: bool,
        active_connections: Option<usize>,
    ) -> Option<(u64, u64)> {
        let mut rates: Vec<_> = self
            .samples
            .iter()
            .filter(|sample| {
                sample.updated.elapsed() < WARM_ACTIVITY
                    && (!saturated_only || sample.saturated)
                    && active_connections.is_none_or(|count| sample.active_connections == count)
            })
            .map(|sample| sample.rate_bps)
            .collect();
        if rates.len() < UPLOAD_EVIDENCE_SAMPLES {
            return None;
        }
        rates.sort_unstable();
        let last = rates.len() - 1;
        // Compare a conservative lower quartile for the candidate with the
        // upper quartile of the current route; tolerate variation in transfer rate.
        Some((rates[last / 4], rates[(last * 3).div_ceil(4)]))
    }
}

struct WarmSocket {
    route: Route,
    socket: Socket,
    created: tokio::time::Instant,
}

#[derive(Clone, Copy, Debug)]
pub enum Level {
    Info,
    Success,
    Warning,
}
#[derive(Clone, Debug)]
pub struct LogEntry {
    pub timestamp: String,
    pub message: String,
    pub level: Level,
}

#[derive(Default)]
pub struct Stats {
    pub active: AtomicUsize,
    pub connecting: AtomicUsize,
    pub last_activity_ms: AtomicU64,
    activity_notification_ms: AtomicU64,
    pub screen_off: AtomicBool,
    network_events: OnceLock<watch::Sender<(u64, bool)>>,
    pub total: AtomicU64,
    pub client_handshakes: AtomicU64,
    pub bytes: AtomicU64,
    pub uploaded: AtomicU64,
    pub errors: AtomicU64,
    pub logs: Mutex<std::collections::VecDeque<LogEntry>>,
    log_limits: Mutex<std::collections::HashMap<String, (tokio::time::Instant, u64)>>,
    preferred: Mutex<HashMap<i16, Route>>,
    last_success: Mutex<HashMap<i16, tokio::time::Instant>>,
    warm: Mutex<HashMap<i16, VecDeque<WarmSocket>>>,
    upload_quality: Mutex<HashMap<(i16, Route), UploadHistory>>,
    upload_switch_at: Mutex<HashMap<i16, tokio::time::Instant>>,
    recent_upload: Mutex<HashMap<i16, tokio::time::Instant>>,
    handshake_limit: OnceLock<Arc<Semaphore>>,
    probe_limit: OnceLock<Arc<Semaphore>>,
    cf_bases: Mutex<Vec<String>>,
    routes: Mutex<std::collections::HashMap<Route, (u32, tokio::time::Instant)>>,
    working_fronts: Mutex<Vec<Ipv4Addr>>,
    confirmed: Mutex<HashSet<i16>>,
    session_failures: Mutex<HashMap<(i16, Route), (tokio::time::Instant, u32)>>,
    network_generation: AtomicU64,
    latency_checked: Mutex<HashMap<i16, tokio::time::Instant>>,
    latency_busy: AtomicBool,
    store: Mutex<Option<PathBuf>>,
    persisted_cf_ports: Mutex<HashMap<String, u16>>,
    pub probing: AtomicBool,
}

fn cf_ports() -> &'static Mutex<HashMap<String, u16>> {
    static PORTS: OnceLock<Mutex<HashMap<String, u16>>> = OnceLock::new();
    PORTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn cf_port_order(cached: Option<u16>) -> Vec<u16> {
    let mut ports = CF_PORTS.to_vec();
    if let Some(port) = cached.filter(|port| CF_PORTS.contains(port)) {
        ports.retain(|candidate| *candidate != port);
        ports.insert(0, port);
    }
    ports
}

fn valid_cf_base(base: &str) -> bool {
    base.len() <= 253 && base.contains('.') && !base.ends_with(".telegram.org")
        && base != "telegram.org" && base.split('.').all(|label| {
            !label.is_empty() && label.len() <= 63 && !label.starts_with('-')
                && !label.ends_with('-') && label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && base.rsplit('.').next().is_some_and(|tld| tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase()))
}

fn parse_cf_domains(text: &str) -> Vec<String> {
    let mut bases = Vec::new();
    for line in text.lines() {
        let base = line.trim().to_ascii_lowercase();
        if valid_cf_base(&base) && !bases.contains(&base) {
            bases.push(base);
            if bases.len() == 32 { break; }
        }
    }
    bases
}

// The upstream snapshot encodes its rotating .co.uk domains with a Caesar shift.
fn parse_upstream_cf_domains(text: &str) -> Vec<String> {
    let decoded = parse_cf_domains(text).into_iter().map(|base| {
        if let Some(name) = base.strip_suffix(".com").filter(|name| !name.contains('.')) {
            let shift = (name.bytes().filter(u8::is_ascii_alphabetic).count() % 26) as u8;
            let name: String = name.bytes().map(|b| {
                if b.is_ascii_lowercase() { (b'a' + (b - b'a' + 26 - shift) % 26) as char }
                else { b as char }
            }).collect();
            format!("{name}.co.uk")
        } else { base }
    }).collect::<Vec<_>>().join("\n");
    parse_cf_domains(&decoded)
}

fn merge_cf_domains(mut fresh: Vec<String>) -> Vec<String> {
    for base in parse_upstream_cf_domains(CF_LIST).into_iter().chain(LEGACY_CF_BASES.iter().map(|base| (*base).to_owned())) {
        if !fresh.contains(&base) { fresh.push(base); }
    }
    fresh
}

fn endpoint_limit() -> Arc<Semaphore> {
    static LIMIT: OnceLock<Arc<Semaphore>> = OnceLock::new();
    LIMIT.get_or_init(|| Arc::new(Semaphore::new(24))).clone()
}

fn remember_cf_port(host: &str, port: u16) {
    cf_ports().lock().unwrap().insert(host.to_owned(), port);
}
fn elapsed_realtime_ms() -> u64 {
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time) } != 0 { return 0; }
    (time.tv_sec as u64) * 1000 + (time.tv_nsec as u64) / 1_000_000
}

impl Stats {
    fn record_activity(&self) {
        let now = elapsed_realtime_ms();
        if now == 0 { return; }
        self.last_activity_ms.fetch_max(now, Ordering::Relaxed);
        if !self.screen_off.load(Ordering::Relaxed) { return; }
        let previous = self.activity_notification_ms.load(Ordering::Relaxed);
        if (previous == 0 || now.saturating_sub(previous) >= 2000)
            && self.activity_notification_ms.compare_exchange(previous, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            crate::notify_traffic(now);
        }
    }

    pub fn log(&self, message: impl Into<String>) {
        self.write_log(Level::Info, message.into());
    }
    pub fn warning(&self, message: impl Into<String>) {
        self.write_log(Level::Warning, message.into());
    }
    fn candidate_failure(&self, dc: i16, error: &str) {
        // A failed probe is expected while other candidates can still connect.
        self.limited_log(
            format!("route-candidate:{dc}:{}", if error.contains("Cloudflare") { "cf" } else { "direct" }),
            Level::Info,
            format!("{} · пробный маршрут отклонён · {error}", dc_label(dc)),
        );
    }

    fn write_log(&self, level: Level, message: String) {
        let seconds = unsafe { libc::time(std::ptr::null_mut()) };
        let mut local: libc::tm = unsafe { std::mem::zeroed() };
        unsafe { libc::localtime_r(&seconds, &mut local); }
        let timestamp = format!("{:02}:{:02}:{:02}", local.tm_hour, local.tm_min, local.tm_sec);
        if let Ok(mut logs) = self.logs.lock() {
            if logs.len() >= 400 {
                logs.pop_front();
            }
            logs.push_back(LogEntry {
                timestamp,
                message,
                level,
            });
        }
    }
    // An actual upstream failure is penalized. Ordinary client disconnects never
    // remove a route that has successfully delivered Telegram traffic.
    fn route_failed(&self, dc: i16, route: &Route) {
        let mut preferred = self.preferred.lock().unwrap();
        let dropped = preferred.get(&dc) == Some(route);
        if dropped {
            preferred.remove(&dc);
        }
        drop(preferred);
        if dropped {
            self.confirmed.lock().unwrap().remove(&dc);
            self.upload_switch_at.lock().unwrap().remove(&dc);
            self.persist_routes();
        }
        self.upload_quality
            .lock()
            .unwrap()
            .remove(&(dc, route.clone()));
        let mut warm = self.warm.lock().unwrap();
        if let Some(bucket) = warm.get_mut(&dc) {
            bucket.retain(|entry| &entry.route != route);
        }
        drop(warm);
        let mut routes = self.routes.lock().unwrap();
        let failures = routes
            .get(route)
            .map_or(1, |(count, _)| count.saturating_add(1));
        let delay = Duration::from_secs(15 * (1u64 << failures.saturating_sub(1).min(3)));
        routes.insert(
            route.clone(),
            (failures, tokio::time::Instant::now() + delay),
        );
    }

    fn established_session_failed(&self, dc: i16, route: &Route) -> bool {
        let now = tokio::time::Instant::now();
        let repeated = {
            let mut failures = self.session_failures.lock().unwrap();
            failures.retain(|_, (last, _)| last.elapsed() < Duration::from_secs(60));
            let entry = failures.entry((dc, route.clone())).or_insert((now, 0));
            entry.0 = now;
            entry.1 += 1;
            entry.1 >= 3
        };
        if repeated { self.route_failed(dc, route); }
        repeated
    }

    fn remember_front(&self, ip: Ipv4Addr) {
        let mut fronts = self.working_fronts.lock().unwrap();
        if !fronts.contains(&ip) {
            fronts.push(ip);
            drop(fronts);
            self.persist_routes();
        }
    }

    fn known_fronts(&self) -> Vec<Ipv4Addr> {
        self.working_fronts.lock().unwrap().clone()
    }

    fn route_succeeded(&self, dc: i16, route: &Route) {
        if route.host.ends_with(".web.telegram.org") {
            if let Some(ip) = route.ip {
                self.remember_front(ip);
            }
        }
        let confirmed = self.confirmed.lock().unwrap().contains(&dc);
        let mut preferred = self.preferred.lock().unwrap();
        let keep_saved = confirmed && preferred.get(&dc).is_some_and(|saved| saved != route);
        let changed = if keep_saved {
            false
        } else {
            preferred.insert(dc, route.clone()) != Some(route.clone())
        };
        drop(preferred);
        self.confirmed.lock().unwrap().insert(dc);
        self.last_success
            .lock()
            .unwrap()
            .insert(dc, tokio::time::Instant::now());
        self.routes.lock().unwrap().remove(route);
        let current_port = cf_ports().lock().unwrap().get(&route.host).copied();
        let port_changed = current_port.is_some()
            && self
                .persisted_cf_ports
                .lock()
                .unwrap()
                .get(&route.host)
                .copied()
                != current_port;
        if changed || !confirmed || port_changed {
            self.persist_routes();
        }
    }

    fn preferred_route(&self, dc: i16) -> Option<Route> {
        let preferred = self.preferred.lock().unwrap();
        if let Some(route) = preferred.get(&dc) {
            return Some(route.clone());
        }
        if dc < 0 {
            return preferred.get(&-dc).cloned();
        }
        None
    }

    fn confirmed_route(&self, dc: i16, route: &Route) -> bool {
        self.confirmed.lock().unwrap().contains(&dc)
            && self.preferred.lock().unwrap().get(&dc) == Some(route)
    }

    fn keep_warm(&self, dc: i16, route: Route, socket: Socket) {
        self.last_success
            .lock()
            .unwrap()
            .insert(dc, tokio::time::Instant::now());
        let target = self.warm_target(dc);
        let mut warm = self.warm.lock().unwrap();
        let bucket = warm.entry(dc).or_default();
        bucket.push_back(WarmSocket {
            route,
            socket,
            created: tokio::time::Instant::now(),
        });
        while bucket.len() > target {
            bucket.pop_front();
        }
    }

    fn load_routes(&self, path: PathBuf) {
        *self.store.lock().unwrap() = Some(path.clone());
        let Ok(text) = std::fs::read_to_string(&path) else {
            return;
        };
        let (preferred, fronts, ports) = parse_route_store(&text);
        *self.persisted_cf_ports.lock().unwrap() = ports.clone();
        *cf_ports().lock().unwrap() = ports;
        if preferred.is_empty() && fronts.is_empty() {
            return;
        }
        *self.confirmed.lock().unwrap() = preferred.keys().copied().collect();
        *self.preferred.lock().unwrap() = preferred;
        *self.working_fronts.lock().unwrap() = fronts;
    }

    fn persist_routes(&self) {
        let store = self.store.lock().unwrap();
        let Some(path) = store.as_ref() else {
            return;
        };
        let preferred = self.preferred.lock().unwrap().clone();
        let fronts = self.working_fronts.lock().unwrap().clone();
        let ports = cf_ports().lock().unwrap().clone();
        if let Err(error) = write_route_store(path, &preferred, &fronts, &ports) {
            self.limited_log(
                "route-store".into(),
                Level::Warning,
                format!("Не удалось сохранить рабочие маршруты: {error}"),
            );
        } else {
            *self.persisted_cf_ports.lock().unwrap() = ports;
        }
    }

    fn saved_route_count(&self) -> usize {
        self.preferred.lock().unwrap().len()
    }

    pub fn clear_saved_routes(&self, path: &Path) -> io::Result<()> {
        self.preferred.lock().unwrap().clear();
        self.confirmed.lock().unwrap().clear();
        self.working_fronts.lock().unwrap().clear();
        self.warm.lock().unwrap().clear();
        self.upload_quality.lock().unwrap().clear();
        self.upload_switch_at.lock().unwrap().clear();
        self.recent_upload.lock().unwrap().clear();
        self.routes.lock().unwrap().clear();
        self.last_success.lock().unwrap().clear();
        self.session_failures.lock().unwrap().clear();
        self.latency_checked.lock().unwrap().clear();
        self.network_generation.fetch_add(1, Ordering::Relaxed);
        cf_ports().lock().unwrap().clear();
        split_hints().lock().unwrap().clear();
        self.persisted_cf_ports.lock().unwrap().clear();
        *self.store.lock().unwrap() = Some(path.to_path_buf());
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn network_events(&self) -> &watch::Sender<(u64, bool)> {
        self.network_events.get_or_init(|| watch::channel((0, true)).0)
    }

    pub fn network_changed(&self, description: String, available: bool) {
        let generation = self.network_generation.fetch_add(1, Ordering::Relaxed) + 1;
        self.latency_checked.lock().unwrap().clear();
        self.session_failures.lock().unwrap().clear();
        self.routes.lock().unwrap().clear();
        self.warm.lock().unwrap().clear();
        split_hints().lock().unwrap().clear();
        self.network_events().send_replace((generation, available));
        self.log(if available {
            format!("Сеть изменена · {description} · автоматически восстанавливаем подключения.")
        } else { "Сеть недоступна · ожидаем восстановления.".into() });
    }

    fn known_cf_base(&self) -> Option<String> {
        self.preferred.lock().unwrap().values().find_map(|route| {
            cf_base(&route.host).map(str::to_owned)
        })
    }

    fn candidate_cf_bases(&self) -> Vec<String> {
        let bases = self.cf_bases.lock().unwrap();
        if bases.is_empty() { merge_cf_domains(Vec::new()) } else { bases.clone() }
    }

    fn load_cf_domains(&self, path: &Path) {
        let fresh = std::fs::read_to_string(path).ok()
            .filter(|text| text.len() <= CF_LIST_MAX).map_or_else(Vec::new, |text| parse_upstream_cf_domains(&text));
        *self.cf_bases.lock().unwrap() = merge_cf_domains(fresh);
    }

    fn upload_priority(&self, dc: i16, route: &Route) -> (u8, Reverse<u64>) {
        self.upload_quality
            .lock()
            .unwrap()
            .get(&(dc, route.clone()))
            .and_then(|history| history.bounds(false, None))
            .map_or((1, Reverse(0)), |(lower, _)| (0, Reverse(lower)))
    }

    fn record_upload_sample(&self, dc: i16, route: &Route, sample: UploadSample) {
        let current = self.preferred.lock().unwrap().get(&dc).cloned();
        let active_connections = Some(sample.active_connections);
        let mut quality = self.upload_quality.lock().unwrap();
        quality.entry((dc, route.clone())).or_default().add(sample);
        let Some(current) = current else {
            return;
        };
        // Only a genuinely busy current connection can establish a throughput
        // limit. Telegram may otherwise be pacing reads or uploads itself.
        let Some((_, current_upper)) = quality
            .get(&(dc, current.clone()))
            .and_then(|history| history.bounds(true, active_connections))
        else {
            return;
        };
        let better = quality
            .iter()
            .filter(|((candidate_dc, candidate), _)| *candidate_dc == dc && *candidate != current)
            .filter_map(|((_, candidate), history)| {
                history
                    .bounds(false, active_connections)
                    .map(|(lower, _)| (candidate.clone(), lower))
            })
            .filter(|(_, lower)| {
                *lower >= current_upper.saturating_add(UPLOAD_MIN_GAIN_BPS)
                    && *lower >= current_upper.saturating_mul(125) / 100
            })
            .max_by_key(|(_, lower)| *lower);
        drop(quality);
        let Some((candidate, candidate_lower)) = better else {
            return;
        };
        if self
            .routes
            .lock()
            .unwrap()
            .get(&candidate)
            .is_some_and(|(_, until)| *until > tokio::time::Instant::now())
        {
            return;
        }
        if !self.confirmed.lock().unwrap().contains(&dc) {
            return;
        }
        let mut switched = self.upload_switch_at.lock().unwrap();
        if switched
            .get(&dc)
            .is_some_and(|last| last.elapsed() < UPLOAD_SWITCH_COOLDOWN)
        {
            return;
        }
        let mut preferred = self.preferred.lock().unwrap();
        if preferred.get(&dc) != Some(&current) {
            return;
        }
        preferred.insert(dc, candidate.clone());
        switched.insert(dc, tokio::time::Instant::now());
        drop(preferred);
        drop(switched);
        // Existing encrypted sessions are unaffected. New connections will use
        // the route whose measured transfer rate is consistently higher.
        self.warm.lock().unwrap().remove(&dc);
        self.persist_routes();
        self.limited_log(
            format!("upload-switch:{dc}"),
            Level::Success,
            format!(
                "{} · подтверждён более быстрый маршрут · {:.1} → {:.1} Мбит/с · {}",
                dc_label(dc),
                current_upper as f64 / 1e6,
                candidate_lower as f64 / 1e6,
                candidate.label()
            ),
        );
    }

    fn warm_target(&self, dc: i16) -> usize {
        if dc < 0
            || self
                .recent_upload
                .lock()
                .unwrap()
                .get(&dc)
                .is_some_and(|last| last.elapsed() < WARM_ACTIVITY)
        {
            2
        } else {
            1
        }
    }

    fn observe_upload(
        &self,
        dc: i16,
        route: &Route,
        previous: &TcpInfo,
        current: &TcpInfo,
        elapsed: Duration,
    ) {
        if !current.has_upload_metrics || !previous.has_upload_metrics { return; }
        let sent = current.bytes_sent.saturating_sub(previous.bytes_sent);
        if sent < UPLOAD_MIN_BYTES || elapsed < UPLOAD_SAMPLE || elapsed > Duration::from_secs(8) { return; }
        let retrans = current.bytes_retrans.saturating_sub(previous.bytes_retrans);
        let window = current.cwnd.min(current.snd_wnd);
        let acknowledged = current.bytes_acked.saturating_sub(previous.bytes_acked);
        let rate_bps = (acknowledged as f64 * 8.0 / elapsed.as_secs_f64()) as u64;
        let rtt = current.rtt_us as f64 / 1000.0;
        let loss = retrans.saturating_mul(1000) as f64 / sent as f64 / 10.0;
        if acknowledged >= UPLOAD_MIN_BYTES {
            self.record_upload_sample(dc, route, UploadSample {
                updated: tokio::time::Instant::now(), rate_bps,
                saturated: window > 0 && current.bytes_in_flight * 5 >= window * 4,
                active_connections: self.active.load(Ordering::Relaxed),
            });
        }
        self.recent_upload
            .lock()
            .unwrap()
            .insert(dc, tokio::time::Instant::now());
        self.last_success
            .lock()
            .unwrap()
            .insert(dc, tokio::time::Instant::now());
        self.limited_log(
            format!("upload:{dc}"),
            Level::Info,
            format!(
                "DC{} · TCP-отправка {:.1} Мбит/с · RTT {:.0}/{:.0} мс · окно {}/{} КБ · в полёте {} КБ · повторы {:.1}% · {}",
                dc.unsigned_abs(),
                rate_bps as f64 / 1e6,
                rtt,
                current.min_rtt_us as f64 / 1000.0,
                current.cwnd / 1024,
                current.snd_wnd / 1024,
                current.bytes_in_flight / 1024,
                loss,
                route.label()
            ),
        );
    }

    fn limited_log(&self, key: String, level: Level, message: String) {
        let now = tokio::time::Instant::now();
        let suppressed = {
            let mut limits = self.log_limits.lock().unwrap();
            match limits.get_mut(&key) {
                Some((last, count)) if now.duration_since(*last) < Duration::from_secs(30) => {
                    *count += 1;
                    return;
                }
                Some((last, count)) => {
                    *last = now;
                    std::mem::take(count)
                }
                None => {
                    limits.insert(key, (now, 0));
                    0
                }
            }
        };
        let message = if suppressed > 0 {
            format!("{message} (повторов за интервал: {suppressed})")
        } else {
            message
        };
        self.write_log(level, message);
    }
}
struct Connecting(Arc<Stats>);
impl Drop for Connecting {
    fn drop(&mut self) {
        self.0.connecting.fetch_sub(1, Ordering::Relaxed);
    }
}
struct Active(Arc<Stats>);
impl Drop for Active {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::Relaxed);
    }
}
fn dc_ip(dc: u16) -> Ipv4Addr {
    match dc {
        1 => Ipv4Addr::new(149, 154, 175, 50),
        2 => Ipv4Addr::new(149, 154, 167, 51),
        3 => Ipv4Addr::new(149, 154, 175, 100),
        4 => Ipv4Addr::new(149, 154, 167, 91),
        5 => Ipv4Addr::new(149, 154, 171, 5),
        _ => Ipv4Addr::new(91, 105, 192, 100),
    }
}
fn dc_front(dc: u16) -> Ipv4Addr {
    match dc {
        1 | 3 => Ipv4Addr::new(149, 154, 174, 100),
        5 => Ipv4Addr::new(149, 154, 170, 100),
        _ => Ipv4Addr::new(149, 154, 167, 99),
    }
}
fn shared_front(dc: u16) -> bool {
    matches!(dc, 2 | 4 | 203)
}
fn cross_fronts() -> [Ipv4Addr; 3] {
    [
        Ipv4Addr::new(149, 154, 170, 100),
        Ipv4Addr::new(149, 154, 170, 96),
        Ipv4Addr::new(149, 154, 174, 100),
    ]
}
fn ws_domains(dc: i16) -> Vec<String> {
    let id = dc.unsigned_abs();
    let domain_id = if id == 203 { 2 } else { id };
    let primary = format!("kws{domain_id}.web.telegram.org");
    let media = format!("kws{domain_id}-1.web.telegram.org");
    if dc < 0 {
        vec![media, primary]
    } else {
        vec![primary, media]
    }
}
fn push_route(candidates: &mut Vec<Route>, domain: &str, ip: Option<Ipv4Addr>) {
    let route = Route::new(domain, ip);
    if !candidates.contains(&route) {
        candidates.push(route);
    }
}
fn push_fronted(candidates: &mut Vec<Route>, host: &str, ip: Option<Ipv4Addr>, sni: &str) {
    let route = Route::fronted(host, ip, sni);
    if !candidates.contains(&route) {
        candidates.push(route);
    }
}
fn fronting_sni() -> &'static str {
    "kws5.web.telegram.org"
}
fn cf_host(dc: i16, base: &str) -> String {
    let id = dc.unsigned_abs();
    let domain_id = if id == 203 { 2 } else { id };
    format!("kws{domain_id}.{base}")
}
fn cf_base(host: &str) -> Option<&str> {
    let (prefix, base) = host.split_once('.')?;
    if matches!(prefix, "kws1" | "kws2" | "kws3" | "kws4" | "kws5") && valid_cf_base(base) {
        Some(base)
    } else { None }
}
fn is_cf_host(host: &str) -> bool { cf_base(host).is_some() }
async fn resolve_addrs(domain: &str) -> Result<Vec<SocketAddr>> {
    resolve_addrs_port(domain, 443).await
}
async fn resolve_addrs_port(domain: &str, port: u16) -> Result<Vec<SocketAddr>> {
    let lookup = timeout(
        Duration::from_secs(3),
        tokio::net::lookup_host((domain, port)),
    )
    .await
    .map_err(|_| format!("Таймаут DNS {domain}"))?
    .map_err(|error| format!("DNS {domain}: {error}"))?;
    let mut ipv6 = Vec::new();
    let mut ipv4 = Vec::new();
    for address in lookup {
        match address.ip() {
            IpAddr::V6(_) => ipv6.push(address),
            IpAddr::V4(_) => ipv4.push(address),
        }
    }
    // IPv6 first: on some networks Telegram IPv4 fronts time out, while AAAA still answers.
    ipv6.extend(ipv4);
    if ipv6.is_empty() {
        Err(format!("DNS {domain}: нет адресов"))
    } else {
        Ok(ipv6)
    }
}
async fn connect_addrs(addrs: Vec<SocketAddr>) -> Result<TcpStream> {
    if addrs.is_empty() {
        return Err("нет адресов для подключения".into());
    }
    let mut jobs = JoinSet::new();
    let has_ipv6 = addrs.iter().any(SocketAddr::is_ipv6);
    for address in addrs {
        let delay = if has_ipv6 && address.is_ipv4() {
            Duration::from_millis(250)
        } else {
            Duration::ZERO
        };
        jobs.spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            match timeout(TCP_CONNECT, TcpStream::connect(address)).await {
                Ok(result) => result,
                Err(_) => Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("таймаут TCP {address}"),
                )),
            }
        });
    }
    let mut last_error = "не удалось подключиться".to_owned();
    while let Some(result) = jobs.join_next().await {
        match result {
            Ok(Ok(tcp)) => {
                jobs.abort_all();
                configure_upstream(&tcp);
                return Ok(tcp);
            }
            Ok(Err(error)) => last_error = error.to_string(),
            Err(_) => {}
        }
    }
    Err(last_error)
}
async fn connect_ipv4(ip: Ipv4Addr) -> Result<TcpStream> {
    connect_addrs(vec![SocketAddr::from((ip, 443))]).await
}
async fn connect_domain(domain: &str) -> Result<TcpStream> {
    connect_addrs(resolve_addrs(domain).await?).await
}
// A Telegram DC front may present a certificate for telegram.org while its
// WebSocket Host and SNI select different Telegram subdomains. Validate the
// public certificate chain, handshake signature and an explicit Telegram name.
#[derive(Debug)]
struct TelegramFrontVerifier(Arc<rustls::client::WebPkiServerVerifier>);
impl rustls::client::danger::ServerCertVerifier for TelegramFrontVerifier {
    fn verify_server_cert(&self, end: &rustls::pki_types::CertificateDer<'_>, chain: &[rustls::pki_types::CertificateDer<'_>], name: &rustls::pki_types::ServerName<'_>, ocsp: &[u8], now: rustls::pki_types::UnixTime) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let original = self.0.verify_server_cert(end, chain, name, ocsp, now);
        if original.is_ok() { return original; }
        for domain in ["telegram.org", "web.telegram.org"] {
            let alternate = rustls::pki_types::ServerName::try_from(domain).expect("fixed Telegram name");
            if let Ok(verified) = self.0.verify_server_cert(end, chain, &alternate, ocsp, now) { return Ok(verified); }
        }
        original
    }
    fn verify_tls12_signature(&self, message: &[u8], cert: &rustls::pki_types::CertificateDer<'_>, signature: &rustls::DigitallySignedStruct) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls12_signature(message, cert, signature)
    }
    fn verify_tls13_signature(&self, message: &[u8], cert: &rustls::pki_types::CertificateDer<'_>, signature: &rustls::DigitallySignedStruct) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.0.verify_tls13_signature(message, cert, signature)
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> { self.0.supported_verify_schemes() }
}

fn tls_config(telegram_front: bool) -> Arc<rustls::ClientConfig> {
    static STANDARD: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    static FRONT: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let cache = if telegram_front { &FRONT } else { &STANDARD };
    cache.get_or_init(|| {
        let roots = rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let builder = rustls::ClientConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions().expect("TLS versions");
        let config = if telegram_front {
            let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider).build().expect("public roots");
            builder.dangerous().with_custom_certificate_verifier(Arc::new(TelegramFrontVerifier(verifier))).with_no_client_auth()
        } else { builder.with_root_certificates(roots).with_no_client_auth() };
        Arc::new(config)
    }).clone()
}
async fn open_ws(route: &Route, tcp: EndpointStream, tls: bool) -> Result<Socket> {
    let mut request = format!(
        "{}://{}/apiws",
        if tls && route.sni == route.host {
            "wss"
        } else {
            "ws"
        },
        route.host
    )
    .into_client_request()
    .map_err(|e| e.to_string())?;
    request
        .headers_mut()
        .insert("Sec-WebSocket-Protocol", HeaderValue::from_static("binary"));
    if !tls {
        let (mut ws, _) =
            client_async_with_config(request, MaybeTlsStream::Plain(tcp), Some(ws_config()))
                .await
                .map_err(|e| format!("WS · {e}"))?;
        finish_ws_handshake(&mut ws);
        return Ok(ws);
    }
    let telegram_front = route.sni != route.host && route.sni.ends_with(".web.telegram.org") && route.host.ends_with(".web.telegram.org");
    let config = tls_config(telegram_front);
    let name = rustls::pki_types::ServerName::try_from(route.sni.clone()).map_err(|e| e.to_string())?;
    let tls = tokio_rustls::TlsConnector::from(config).connect(name, tcp).await
        .map_err(|e| format!("TLS SNI {} · {e}", route.sni))?;
    let (mut ws, _) = client_async_with_config(request, MaybeTlsStream::Rustls(tls), Some(ws_config())).await
        .map_err(|e| format!("WSS Host {} · {e}", route.host))?;
    finish_ws_handshake(&mut ws);
    Ok(ws)
}
fn format_addrs(addrs: &[SocketAddr]) -> String {
    addrs
        .iter()
        .map(|address| address.ip().to_string())
        .collect::<Vec<_>>()
        .join(",")
}
fn dc_label(dc: i16) -> String {
    format!(
        "DC{}{}",
        dc.unsigned_abs(),
        if dc < 0 { " медиа" } else { "" }
    )
}
async fn connect_ws_endpoint(route: Route, address: SocketAddr, tls: bool) -> Result<Socket> {
    let key = (route.host.clone(), route.sni.clone(), address);
    let prefer_split = split_hints().lock().unwrap().contains(&key);
    let mut failures = Vec::new();
    for (attempt, split) in [prefer_split, !prefer_split].into_iter().enumerate() {
        let _permit = endpoint_limit().acquire_owned().await.map_err(|_| "очередь подключений закрыта")?;
        let tcp = match timeout(TCP_CONNECT, TcpStream::connect(address)).await {
            Ok(Ok(tcp)) => tcp,
            Ok(Err(error)) => { failures.push(format!("{address} TCP: {error}")); break; }
            Err(_) => { failures.push(format!("{address} TCP: таймаут")); break; }
        };
        configure_upstream(&tcp);
        let result = timeout(WS_HANDSHAKE, open_ws(&route, EndpointStream::new(tcp, split), tls)).await;
        let error = match result {
            Ok(Ok(socket)) => {
                let mut hints = split_hints().lock().unwrap();
                if split { hints.insert(key); } else { hints.remove(&key); }
                return Ok(socket);
            }
            Ok(Err(error)) => error,
            Err(_) => format!("{}: таймаут рукопожатия", if tls { "TLS/WSS" } else { "WS" }),
        };
        let lower = error.to_ascii_lowercase();
        // Retry only transport-like failures. A real HTTP rejection or a certificate
        // validation failure remains a failure, even when splitting is enabled.
        let retry = lower.contains("таймаут") || lower.contains("timeout") || lower.contains("eof")
            || lower.contains("reset") || lower.contains("closed") || lower.contains("broken pipe");
        failures.push(format!("{address} {} · {error}", if split { "разделённое рукопожатие" } else { "обычное рукопожатие" }));
        if attempt != 0 || !retry { break; }
    }
    Err(failures.join("; "))
}

fn interleave_addresses(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut v6 = VecDeque::new();
    let mut v4 = VecDeque::new();
    for addr in addrs {
        let family = if addr.is_ipv6() { &mut v6 } else { &mut v4 };
        if !family.contains(&addr) { family.push_back(addr); }
    }
    let mut result = Vec::new();
    while !v6.is_empty() || !v4.is_empty() {
        if let Some(addr) = v6.pop_front() { result.push(addr); }
        if let Some(addr) = v4.pop_front() { result.push(addr); }
    }
    result
}

async fn race_ws_addresses(route: &Route, addrs: Vec<SocketAddr>, tls: bool) -> Result<Socket> {
    let mut addresses = interleave_addresses(addrs).into_iter();
    let mut jobs = JoinSet::new();
    for (index, address) in addresses.by_ref().take(2).enumerate() {
        let route = route.clone();
        jobs.spawn(async move {
            if index != 0 { tokio::time::sleep(Duration::from_millis(200)).await; }
            connect_ws_endpoint(route, address, tls).await
        });
    }
    let mut errors = Vec::new();
    while let Some(joined) = jobs.join_next().await {
        match joined {
            Ok(Ok(socket)) => { jobs.abort_all(); return Ok(socket); }
            Ok(Err(error)) => errors.push(error),
            Err(error) => errors.push(error.to_string()),
        }
        if let Some(address) = addresses.next() {
            jobs.spawn(connect_ws_endpoint(route.clone(), address, tls));
        }
    }
    Err(if errors.is_empty() { "нет адресов".into() } else { errors.join("; ") })
}

async fn open_cf_port(route: Route, addrs: Vec<SocketAddr>, port: u16) -> (u16, Result<Socket>) {
    let tls = CF_TLS_PORTS.contains(&port);
    let addrs = addrs.into_iter().map(|mut addr| { addr.set_port(port); addr }).collect();
    let result = race_ws_addresses(&route, addrs, tls).await;
    (port, result)
}

async fn open_cf_route(route: &Route, addrs: Vec<SocketAddr>) -> Result<Socket> {
    let cached = cf_ports().lock().unwrap().get(&route.host).copied();
    let mut ports = cf_port_order(cached).into_iter();
    let mut jobs = JoinSet::new();
    // Try several independent ports; never let a stalled, TCP-reachable endpoint monopolize the search.
    for (index, port) in ports.by_ref().take(3).enumerate() {
        let route = route.clone();
        let addrs = addrs.clone();
        jobs.spawn(async move {
            if index != 0 { tokio::time::sleep(Duration::from_millis(300 * index as u64)).await; }
            open_cf_port(route, addrs, port).await
        });
    }
    let mut failures = Vec::new();
    let deadline = tokio::time::Instant::now() + CF_ROUTE_BUDGET;
    loop {
        let joined = match timeout_at(deadline, jobs.join_next()).await {
            Ok(Some(joined)) => joined,
            Ok(None) => break,
            Err(_) => {
                jobs.abort_all();
                failures.push("достигнут предел времени проверки оставшихся портов".into());
                break;
            }
        };
        match joined {
            Ok((port, Ok(socket))) => {
                jobs.abort_all();
                remember_cf_port(&route.host, port);
                return Ok(socket);
            }
            Ok((port, Err(error))) => failures.push(format!("порт {port}: {error}")),
            Err(error) => failures.push(error.to_string()),
        }
        if let Some(port) = ports.next() {
            jobs.spawn(open_cf_port(route.clone(), addrs.clone(), port));
        }
    }
    Err(if failures.is_empty() { "нет маршрута Cloudflare".into() } else { failures.join(" | ") })
}

fn known_cf_addresses(host: &str) -> Vec<SocketAddr> {
    // Previously observed DNS answers for the two bundled reserve zones.
    let addresses: &[&str] = match cf_base(host) {
        Some("pclead.co.uk") => &["2606:4700:3036::ac43:9ba5", "104.21.80.254", "2606:4700:3035::6815:50fe", "172.67.155.165"],
        Some("offshor.co.uk") => &["2606:4700:3035::ac43:b169", "172.67.177.105", "2606:4700:3031::6815:2b5a", "104.21.43.90"],
        _ => &[],
    };
    addresses.iter().filter_map(|ip| ip.parse::<IpAddr>().ok()).map(|ip| SocketAddr::new(ip, 443)).collect()
}

fn parse_doh_answers(bytes: &[u8]) -> Vec<SocketAddr> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(bytes) else { return Vec::new(); };
    if value["Status"].as_i64() != Some(0) { return Vec::new(); }
    value["Answer"].as_array().into_iter().flatten().filter_map(|answer| {
        let ip = answer["data"].as_str()?.parse::<IpAddr>().ok()?;
        match (answer["type"].as_i64(), ip) {
            (Some(1), IpAddr::V4(ip)) if !ip.is_private() && !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() && !ip.is_link_local() => {}
            (Some(28), IpAddr::V6(ip)) if !ip.is_loopback() && !ip.is_unspecified() && !ip.is_multicast() && !ip.is_unique_local() && !ip.is_unicast_link_local() => {}
            _ => return None,
        }
        Some(SocketAddr::new(ip, 443))
    }).take(8).collect()
}

async fn doh_query(client: &reqwest::Client, host: &str, kind: &str, url: &str) -> Vec<SocketAddr> {
    let result = async {
        let mut response = client.get(url).header("Accept", "application/dns-json")
            .query(&[("name", host), ("type", kind)]).send().await.ok()?.error_for_status().ok()?;
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if bytes.len() + chunk.len() > 16384 { return None; }
            bytes.extend_from_slice(&chunk);
        }
        Some(parse_doh_answers(&bytes))
    }.await;
    result.unwrap_or_default()
}

async fn reserve_dns(host: &str) -> Vec<SocketAddr> {
    static LIMIT: OnceLock<Semaphore> = OnceLock::new();
    static CACHE: OnceLock<Mutex<HashMap<String, (tokio::time::Instant, Vec<SocketAddr>)>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Some((_, addrs)) = cache.lock().unwrap().get(host).filter(|(at, _)| at.elapsed() < Duration::from_secs(60)) {
        return addrs.clone();
    }
    let Ok(Ok(_permit)) = timeout(Duration::from_millis(800), LIMIT.get_or_init(|| Semaphore::new(4)).acquire()).await else { return known_cf_addresses(host); };
    let mut addrs = known_cf_addresses(host);
    let google = ["8.8.8.8:443", "[2001:4860:4860::8888]:443"].map(|s| s.parse().unwrap());
    let cloudflare = ["1.1.1.1:443", "[2606:4700:4700::1111]:443"].map(|s| s.parse().unwrap());
    if let Ok(client) = reqwest::Client::builder().timeout(Duration::from_secs(2))
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs("dns.google", &google)
        .resolve_to_addrs("cloudflare-dns.com", &cloudflare).build() {
        let (g4, g6, c4, c6) = tokio::join!(
            doh_query(&client, host, "A", "https://dns.google/resolve"),
            doh_query(&client, host, "AAAA", "https://dns.google/resolve"),
            doh_query(&client, host, "A", "https://cloudflare-dns.com/dns-query"),
            doh_query(&client, host, "AAAA", "https://cloudflare-dns.com/dns-query"),
        );
        for addr in g6.into_iter().chain(g4).chain(c6).chain(c4) {
            if !addrs.contains(&addr) { addrs.push(addr); }
        }
    }
    let mut cache = cache.lock().unwrap();
    if cache.len() >= 128 { cache.clear(); }
    cache.insert(host.to_owned(), (tokio::time::Instant::now(), addrs.clone()));
    addrs
}

async fn direct_ws_route(route: &Route, addrs: Vec<SocketAddr>) -> Result<Socket> {
    let plain = addrs.iter().map(|addr| SocketAddr::new(addr.ip(), 80)).collect();
    let secure = race_ws_addresses(route, addrs, true);
    let unencrypted = async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        race_ws_addresses(route, plain, false).await
    };
    tokio::pin!(secure, unencrypted);
    tokio::select! {
        result = &mut secure => match result { Ok(ws) => Ok(ws), Err(first) => unencrypted.await.map_err(|second| format!("{first}; WS:80: {second}")) },
        result = &mut unencrypted => match result { Ok(ws) => Ok(ws), Err(first) => secure.await.map_err(|second| format!("{second}; WS:80: {first}")) },
    }
}

async fn websocket_route(route: &Route) -> Result<Socket> {
    websocket_route_port(route, None).await
}

async fn websocket_route_port(route: &Route, cf_port: Option<u16>) -> Result<Socket> {
    let started = tokio::time::Instant::now();
    let addrs = match route.ip {
        Some(ip) => vec![SocketAddr::from((ip, 443))],
        None => match resolve_addrs(&route.host).await {
            Ok(addrs) => addrs,
            Err(error) if is_cf_host(&route.host) => {
                let addrs = reserve_dns(&route.host).await;
                if addrs.is_empty() { return Err(format!("{} · DNS/DoH · {error}", route.label())); }
                addrs
            }
            Err(error) => return Err(format!("{} · DNS · {error}", route.label())),
        },
    };
    let dns = format_addrs(&addrs);
    let cloudflare = is_cf_host(&route.host);
    let kind = if cloudflare { "Cloudflare" } else { "Telegram" };
    let budget = if cf_port.is_some() { Duration::from_secs(10) }
        else if cloudflare { CF_ROUTE_BUDGET + Duration::from_secs(1) }
        else { CONNECT + WS_HANDSHAKE + Duration::from_secs(8) };
    let attempt = async {
        if cloudflare {
            if let Some(port) = cf_port {
                let (_, result) = open_cf_port(route.clone(), addrs, port).await;
                if result.is_ok() { remember_cf_port(&route.host, port); }
                result.map_err(|error| format!("порт {port}: {error}"))
            } else { open_cf_route(route, addrs).await }
        } else { direct_ws_route(route, addrs).await }
    };
    match timeout(budget, attempt).await {
        Ok(Ok(socket)) => Ok(socket),
        Ok(Err(error)) => Err(format!("{kind} {} · DNS [{}] · {} мс · {error}", route.label(), dns, started.elapsed().as_millis())),
        Err(_) => Err(format!("{kind} {} · DNS [{}] · {}таймаут поиска {}с", route.label(), dns, cf_port.map_or(String::new(), |port| format!("порт {port} · ")), budget.as_secs())),
    }
}

fn candidate_routes(
    dc: i16,
    preferred: Option<Route>,
    extra_fronts: &[Ipv4Addr],
    hint_cf: Option<&str>,
    cf_bases: &[String],
) -> Vec<Route> {
    let id = dc.unsigned_abs();
    let mut candidates = Vec::new();
    if let Some(route) = preferred {
        candidates.push(route);
    }
    // Race a current Cloudflare host with the direct DC. The old built-in domains
    // remain fallbacks, but must not occupy the first attempts on a restricted mobile network.
    if let Some(base) = hint_cf { push_route(&mut candidates, &cf_host(dc, base), None); }
    let mut bases = cf_bases.iter();
    if let Some(base) = bases.next() { push_route(&mut candidates, &cf_host(dc, base), None); }
    for domain in ws_domains(dc) {
        push_route(&mut candidates, &domain, None);
        if let Some(base) = bases.next() { push_route(&mut candidates, &cf_host(dc, base), None); }
    }
    for base in bases.take(7) { push_route(&mut candidates, &cf_host(dc, base), None); }

    for domain in ws_domains(dc) {
        if shared_front(id) {
            // Connect to the DC2/DC4 address, including IPv6, but present SNI kws5.
            // The kws5 IPv6 frontend answers foreign Host with 302, so it is not used here.
            push_fronted(&mut candidates, &domain, None, fronting_sni());
            push_fronted(
                &mut candidates,
                &domain,
                Some(Ipv4Addr::new(149, 154, 170, 100)),
                fronting_sni(),
            );
            push_fronted(
                &mut candidates,
                &domain,
                Some(Ipv4Addr::new(149, 154, 170, 96)),
                fronting_sni(),
            );
        }
        // System DNS first: Happy Eyeballs can pick IPv6 when IPv4 Telegram fronts are dropped.
        push_route(&mut candidates, &domain, None);
        if shared_front(id) {
            push_route(
                &mut candidates,
                &domain,
                Some(Ipv4Addr::new(149, 154, 167, 220)),
            );
            push_route(
                &mut candidates,
                &domain,
                Some(Ipv4Addr::new(149, 154, 167, 99)),
            );
            // DC2/DC4 IPv4 is dropped on some networks. DC5 fronts still present
            // a valid *.web.telegram.org certificate for kws2/kws4 and accept /apiws.
            for ip in extra_fronts.iter().copied().chain(cross_fronts()) {
                push_route(&mut candidates, &domain, Some(ip));
            }
        }
        push_route(&mut candidates, &domain, Some(dc_front(id)));
        push_route(&mut candidates, &domain, Some(dc_ip(id)));
        if !shared_front(id) {
            for ip in extra_fronts.iter().copied().chain(cross_fronts()) {
                push_route(&mut candidates, &domain, Some(ip));
            }
        }
    }
    for base in cf_bases.iter().take(4) {
        push_fronted(&mut candidates, &cf_host(dc, base), None, base);
    }
    // Put the remaining rotating hosts after the primary routes and direct alternatives.
    for base in cf_bases.iter().skip(10) { push_route(&mut candidates, &cf_host(dc, base), None); }
    candidates
}
fn fallback_ips(dc: i16) -> Vec<Ipv4Addr> {
    let id = dc.unsigned_abs();
    let mut ips = Vec::new();
    if shared_front(id) {
        ips.push(Ipv4Addr::new(149, 154, 167, 220));
        ips.push(Ipv4Addr::new(149, 154, 167, 99));
    }
    ips.push(dc_front(id));
    ips.push(dc_ip(id));
    ips.dedup();
    ips
}
fn direct_tcp_addrs(dc: i16) -> Vec<SocketAddr> {
    let id = dc.unsigned_abs();
    let ipv6 = match id {
        1 => Some("2001:b28:f23d:f001::a"),
        2 => Some("2001:67c:4e8:f002::a"),
        3 => Some("2001:b28:f23d:f003::a"),
        4 => Some("2001:67c:4e8:f004::a"),
        5 => Some("2001:b28:f23f:f005::a"),
        _ => None,
    };
    let mut addrs = Vec::new();
    for port in [443, 80, 5222] {
        if let Some(ip) = ipv6 { addrs.push(SocketAddr::new(ip.parse().unwrap(), port)); }
        addrs.push(SocketAddr::from((dc_ip(id), port)));
    }
    addrs
}

async fn connect_fallback(dc: i16) -> Result<TcpStream> {
    let mut jobs = JoinSet::new();
    let mut targets = Vec::new();
    let direct = direct_tcp_addrs(dc);
    targets.extend(direct.iter().map(ToString::to_string));
    jobs.spawn(connect_addrs(direct));
    for ip in fallback_ips(dc).into_iter().filter(|ip| *ip != dc_ip(dc.unsigned_abs())) {
        targets.push(ip.to_string());
        jobs.spawn(async move { connect_ipv4(ip).await });
    }
    for domain in ws_domains(dc) {
        targets.push(domain.clone());
        jobs.spawn(async move { connect_domain(&domain).await });
    }
    let finished = timeout(CONNECT, async {
        let mut last_error = "нет ответа".to_owned();
        while let Some(result) = jobs.join_next().await {
            match result {
                Ok(Ok(tcp)) => return Ok(tcp),
                Ok(Err(error)) => last_error = error,
                Err(_) => {}
            }
        }
        Err(last_error)
    })
    .await;
    jobs.abort_all();
    match finished {
        Ok(Ok(tcp)) => Ok(tcp),
        Ok(Err(error)) => Err(format!(
            "резервный TCP {} · цели [{}] · {error}",
            dc_label(dc),
            targets.join(",")
        )),
        Err(_) => Err(format!(
            "таймаут резервного TCP {} · цели [{}] · {}с",
            dc_label(dc),
            targets.join(","),
            CONNECT.as_secs()
        )),
    }
}
fn remember_probe_success(dc: i16, route: &Route, stats: &Stats, peer: Option<SocketAddr>, split: bool) {
    if route.host.ends_with(".web.telegram.org") {
        if let Some(ip) = route.ip {
            stats.remember_front(ip);
        }
    }
    let confirmed = stats.confirmed.lock().unwrap().contains(&dc);
    let mut preferred = stats.preferred.lock().unwrap();
    let keep_saved = confirmed && preferred.get(&dc).is_some_and(|saved| saved != route);
    if !keep_saved {
        preferred.insert(dc, route.clone());
    }
    drop(preferred);
    stats
        .last_success
        .lock()
        .unwrap()
        .insert(dc, tokio::time::Instant::now());
    stats.persist_routes();
    stats.log(format!(
        "Проверка {}: WebSocket доступен · {} · {}{}",
        dc_label(dc),
        route.label(),
        peer.map_or_else(|| "адрес неизвестен".into(), |address| address.to_string()),
        if split { " · разделённое рукопожатие" } else { "" }
    ));
}
async fn probe_open(route: Route, limit: Arc<Semaphore>) -> (Route, Result<Socket>) {
    let result = async {
        let _permit = limit.acquire_owned().await.map_err(|_| "очередь проверки закрыта")?;
        websocket_route(&route).await
    }.await;
    (route, result)
}

async fn probe_batch(
    dc: i16,
    routes: Vec<Route>,
    stats: &Stats,
    mut jobs: JoinSet<(Route, Result<Socket>)>,
    saved: Option<&Route>,
) -> Result<(Route, Socket)> {
    let mut last_error = "нет маршрутов".to_owned();
    let limit = stats.probe_limit.get_or_init(|| Arc::new(Semaphore::new(1))).clone();
    for route in routes { jobs.spawn(probe_open(route, limit.clone())); }
    let mut best: Option<(Route, Socket, (u32, u8))> = None;
    let mut settle_until = None;
    loop {
        let joined = if let Some(deadline) = settle_until {
            match timeout_at(deadline, jobs.join_next()).await {
                Ok(value) => value,
                Err(_) => break,
            }
        } else {
            jobs.join_next().await
        };
        let Some(result) = joined else {
            break;
        };
        match result {
            Ok((route, Ok(socket))) => {
                if Some(&route) == saved {
                    jobs.abort_all();
                    return Ok((route, socket));
                }
                let rank = route_rank(&route, socket_rtt_us(&socket));
                if best
                    .as_ref()
                    .map(|(_, _, best_rank)| rank < *best_rank)
                    .unwrap_or(true)
                {
                    best = Some((route, socket, rank));
                }
                if settle_until.is_none() {
                    settle_until = Some(tokio::time::Instant::now() + ROUTE_SETTLE);
                }
            }
            Ok((route, Err(error))) => {
                if Some(&route) == saved {
                    stats.route_failed(dc, &route);
                }
                last_error = error;
                stats.candidate_failure(dc, &last_error);
            }
            Err(_) => {}
        }
    }
    jobs.abort_all();
    best.map(|(route, socket, _)| (route, socket))
        .ok_or(last_error)
}
fn finish_probe(dc: i16, route: Route, socket: Socket, stats: &Stats) {
    remember_probe_success(dc, &route, stats, socket.get_ref().get_ref().peer_addr().ok(), socket.get_ref().get_ref().split_handshake);
    stats.keep_warm(dc, route, socket);
}
async fn probe_dc(dc: i16, stats: Arc<Stats>) {
    let saved = stats.preferred.lock().unwrap().get(&dc).cloned();
    let mut saved_jobs = JoinSet::new();
    if let Some(route) = saved.clone() {
        stats.log(format!(
            "Проверка {}: сохранённый маршрут · {}",
            dc_label(dc),
            route.label()
        ));
        let limit = stats.probe_limit.get_or_init(|| Arc::new(Semaphore::new(1))).clone();
        saved_jobs.spawn(probe_open(route, limit));
        match timeout(SAVED_ROUTE_HEDGE, saved_jobs.join_next()).await {
            Ok(Some(Ok((route, Ok(socket))))) => {
                finish_probe(dc, route, socket, &stats);
                return;
            }
            Ok(Some(Ok((route, Err(error))))) => {
                stats.route_failed(dc, &route);
                stats.candidate_failure(dc, &format!("сохранённый маршрут не сработал · {error}"));
            }
            _ => {}
        }
    }
    // The saved connection continues while alternatives are prepared. A quick
    // successful saved route never starts the broader search.
    let hint = stats.known_cf_base();
    let mut routes = candidate_routes(dc, None, &stats.known_fronts(), hint.as_deref(), &stats.candidate_cf_bases());
    routes.retain(|route| Some(route) != saved.as_ref());
    let mut rest = routes.into_iter();
    let first = rest.by_ref().take(4).collect();
    let mut last_error = match probe_batch(dc, first, &stats, saved_jobs, saved.as_ref()).await {
        Ok((route, socket)) => { finish_probe(dc, route, socket, &stats); return; }
        Err(error) => error,
    };
    for chunk in rest.collect::<Vec<_>>().chunks(4) {
        match probe_batch(dc, chunk.to_vec(), &stats, JoinSet::new(), None).await {
            Ok((route, socket)) => { finish_probe(dc, route, socket, &stats); return; }
            Err(error) => last_error = error,
        }
    }
    stats.warning(format!(
        "Проверка {}: WSS недоступен ({last_error})",
        dc_label(dc)
    ));
}
async fn log_dns(stats: Arc<Stats>) {
    for domain in [
        "kws1.web.telegram.org",
        "kws2.web.telegram.org",
        "kws3.web.telegram.org",
        "kws4.web.telegram.org",
        "kws5.web.telegram.org",
        "kws2-1.web.telegram.org",
        "kws4-1.web.telegram.org",
    ] {
        match resolve_addrs(domain).await {
            Ok(addrs) => stats.log(format!("DNS {domain}: {}", format_addrs(&addrs))),
            Err(error) => stats.warning(format!("DNS {domain}: {error}")),
        }
    }
}
async fn refresh_cf_domains(stats: Arc<Stats>, path: PathBuf) {
    let result = async {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(6))
            .redirect(reqwest::redirect::Policy::none())
            .build().map_err(|error| error.to_string())?;
        let mut response = client.get(CF_LIST_URL).send().await.map_err(|error| error.to_string())?
            .error_for_status().map_err(|error| error.to_string())?;
        if response.content_length().is_some_and(|length| length > CF_LIST_MAX as u64) {
            return Err("список слишком большой".into());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|error| error.to_string())? {
            if bytes.len() + chunk.len() > CF_LIST_MAX { return Err("список слишком большой".into()); }
            bytes.extend_from_slice(&chunk);
        }
        let text = std::str::from_utf8(&bytes).map_err(|error| error.to_string())?;
        let fresh = parse_upstream_cf_domains(text);
        if fresh.is_empty() { return Err("пустой список".into()); }
        let count = fresh.len();
        *stats.cf_bases.lock().unwrap() = merge_cf_domains(fresh.clone());
        let parent = path.parent().ok_or("нет папки данных")?;
        let mut temporary = tempfile::NamedTempFile::new_in(parent).map_err(|error| error.to_string())?;
        temporary.write_all(fresh.join("\n").as_bytes()).map_err(|error| error.to_string())?;
        temporary.persist(&path).map_err(|error| error.to_string())?;
        Ok::<usize, String>(count)
    }.await;
    match result {
        Ok(count) => stats.log(format!("Обновлён список резервных доменов: {count}.")),
        Err(error) => stats.log(format!("Обновление доменов недоступно · используем сохранённые и встроенные · {error}")),
    }
}

async fn probe_routes(stats: Arc<Stats>) {
    let saved = stats.saved_route_count();
    if saved > 0 {
        stats.log(format!(
            "Загружены сохранённые маршруты: {saved}. Сначала проверяем их."
        ));
    } else {
        stats.log("Проверяем доступность маршрутов Telegram.");
    }
    let dns = (saved == 0).then(|| tokio::spawn(log_dns(stats.clone())));
    let mut jobs = JoinSet::new();
    let mut dcs = vec![2i16, 4, 1, 3, 5];
    let mut media: Vec<_> = stats
        .preferred
        .lock()
        .unwrap()
        .keys()
        .copied()
        .filter(|dc| *dc < 0 && matches!(dc.unsigned_abs(), 1..=5 | 203))
        .collect();
    media.sort_unstable();
    dcs.extend(media);
    for dc in dcs {
        let stats = stats.clone();
        jobs.spawn(async move {
            if timeout(Duration::from_secs(90), probe_dc(dc, stats.clone())).await.is_err() {
                stats.log(format!("{} · фоновая проверка завершена по времени; при запросе Telegram поиск продолжится.", dc_label(dc)));
            }
        });
    }
    while jobs.join_next().await.is_some() {}
    if let Some(dns) = dns {
        let _ = dns.await;
    }
}
async fn open_limited(route: Route, limit: Arc<Semaphore>) -> (Route, Result<Socket>) {
    let result = async {
        let _permit = limit.acquire_owned().await.map_err(|e| e.to_string())?;
        websocket_route(&route).await
    }
    .await;
    (route, result)
}

async fn accept_socket(
    dc: i16,
    header: [u8; 64],
    secret: &[u8; 16],
    stats: &Stats,
    route: Route,
    mut ws: Socket,
) -> Result<Option<(Socket, Route, Tunnel)>> {
    let tunnel = Tunnel::new(header, secret)?;
    if timeout(
        Duration::from_secs(2),
        ws.send(Message::Binary(tunnel.init.to_vec().into())),
    )
    .await
    .is_ok_and(|result| result.is_ok())
    {
        Ok(Some((ws, route, tunnel)))
    } else {
        let error = format!("{}: не удалось открыть WSS {}", dc_label(dc), route.label());
        stats.route_failed(dc, &route);
        stats.candidate_failure(dc, &error);
        Ok(None)
    }
}

async fn spawn_route_race(
    dc: i16,
    stats: &Stats,
    excluded: Option<&Route>,
    skip: Option<&Route>,
    limit: &Arc<Semaphore>,
    jobs: &mut JoinSet<(Route, Result<Socket>)>,
) {
    let hint = stats.known_cf_base();
    let mut candidates = candidate_routes(dc, None, &stats.known_fronts(), hint.as_deref(), &stats.candidate_cf_bases());
    candidates.retain(|route| Some(route) != excluded && Some(route) != skip);
    candidates.sort_by_key(|route| stats.upload_priority(dc, route));
    // Explore different reserve domains before spending the whole deadline on
    // all thirteen ports of a single unresponsive domain.
    let mut attempts = Vec::new();
    for route in &candidates {
        let port = if is_cf_host(&route.host) {
            Some(cf_ports().lock().unwrap().get(&route.host).copied().unwrap_or(443))
        } else { None };
        attempts.push((route.clone(), port));
    }
    for port in [8443, 80, 2053, 2083, 2087, 2096, 8080, 8880, 2052, 2082, 2086, 2095] {
        for route in candidates.iter().filter(|route| is_cf_host(&route.host) && route.sni == route.host).take(6) {
            let attempt = (route.clone(), Some(port));
            if !attempts.contains(&attempt) { attempts.push(attempt); }
        }
    }
    // Alternate primary and reserve ports early, while preserving preferred route ordering.
    let mut scheduled = Vec::new();
    for attempt in attempts.iter().take(6) { scheduled.push(attempt.clone()); }
    for port in [8443, 80, 2053] {
        for route in candidates.iter().filter(|route| is_cf_host(&route.host) && route.sni == route.host).take(2) {
            let attempt = (route.clone(), Some(port));
            if !scheduled.contains(&attempt) && attempts.contains(&attempt) { scheduled.push(attempt); }
        }
    }
    for attempt in attempts { if !scheduled.contains(&attempt) { scheduled.push(attempt); } }
    for (index, (route, port)) in scheduled.into_iter().enumerate() {
        let retry = stats
            .routes
            .lock()
            .unwrap()
            .get(&route)
            .is_some_and(|(_, until)| *until > tokio::time::Instant::now());
        let fast = is_cf_host(&route.host) || direct_telegram(&route);
        let delay = Duration::from_millis(if retry {
            3000 + (index as u64 * 200).min(800)
        } else if fast {
            (index as u64 * 100).min(1600)
        } else {
            1200 + (index as u64 * 50).min(400)
        });
        let limit = limit.clone();
        jobs.spawn(async move {
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            let result = async {
                let _permit = limit.acquire_owned().await.map_err(|error| error.to_string())?;
                websocket_route_port(&route, port).await
            }.await;
            (route, result)
        });
    }
}

async fn take_raced_socket(
    dc: i16,
    header: [u8; 64],
    secret: &[u8; 16],
    stats: &Stats,
    joined: Option<std::result::Result<(Route, Result<Socket>), tokio::task::JoinError>>,
    last_error: &mut String,
) -> Result<Option<(Socket, Route, Tunnel)>> {
    let Some(Ok((route, connection))) = joined else {
        return Ok(None);
    };
    match connection {
        Ok(ws) => accept_socket(dc, header, secret, stats, route, ws).await,
        Err(error) => {
            if error != "Очередь WSS" {
                *last_error = format!("{}: {error}", dc_label(dc));
                stats.route_failed(dc, &route);
                stats.candidate_failure(dc, &error);
            }
            Ok(None)
        }
    }
}

async fn select_media_ws(
    dc: i16,
    header: [u8; 64],
    secret: &[u8; 16],
    stats: &Stats,
    excluded: Option<&Route>,
    preferred: Option<Route>,
    limit: Arc<Semaphore>,
) -> Result<(Socket, Route, Tunnel)> {
    let id = dc.unsigned_abs();
    let mut jobs = JoinSet::new();
    if let Some(route) = preferred.clone() {
        let limit = limit.clone();
        jobs.spawn(async move { open_limited(route, limit).await });
    }
    let mut race_started = !preferred
        .as_ref()
        .is_some_and(|route| direct_telegram(route) || stats.confirmed_route(dc, route));
    if race_started {
        spawn_route_race(dc, stats, excluded, preferred.as_ref(), &limit, &mut jobs).await;
    }
    let hedge = tokio::time::sleep(Duration::from_millis(650));
    tokio::pin!(hedge);
    let mut last_error = format!("DC{id}: маршруты WSS недоступны");
    let deadline = tokio::time::Instant::now() + ROUTE_SELECTION_BUDGET;
    let mut best: Option<(Route, Socket, (u32, u8))> = None;
    let mut settle_until = None;
    loop {
        if tokio::time::Instant::now() >= deadline {
            break;
        }
        if !race_started && jobs.is_empty() {
            spawn_route_race(dc, stats, excluded, preferred.as_ref(), &limit, &mut jobs).await;
            race_started = true;
        }
        let wait_until = settle_until.unwrap_or(deadline).min(deadline);
        let joined = tokio::select! {
            _ = &mut hedge, if !race_started => {
                spawn_route_race(dc, stats, excluded, preferred.as_ref(), &limit, &mut jobs).await;
                race_started = true;
                continue;
            }
            result = timeout_at(wait_until, jobs.join_next()) => match result {
                Ok(Some(joined)) => joined,
                Ok(None) | Err(_) => break,
            }
        };
        match joined {
            Ok((route, Ok(socket))) => {
                let rtt = socket_rtt_us(&socket);
                if stats.confirmed_route(dc, &route)
                    || (direct_telegram(&route) && rtt <= FAST_ROUTE_RTT_US)
                {
                    if let Some(found) =
                        accept_socket(dc, header, secret, stats, route, socket).await?
                    {
                        jobs.abort_all();
                        return Ok(found);
                    }
                    last_error = format!("DC{id}: не удалось открыть прямой Telegram");
                    continue;
                }
                let rank = route_rank(&route, rtt);
                if best
                    .as_ref()
                    .map(|(_, _, best_rank)| rank < *best_rank)
                    .unwrap_or(true)
                {
                    best = Some((route, socket, rank));
                }
                if settle_until.is_none() {
                    settle_until = Some(tokio::time::Instant::now() + ROUTE_SETTLE);
                }
            }
            Ok((route, Err(error))) => {
                if error != "Очередь WSS" {
                    last_error = format!("{}: {error}", dc_label(dc));
                    stats.route_failed(dc, &route);
                    stats.candidate_failure(dc, &error);
                }
            }
            Err(_) => {}
        }
    }
    jobs.abort_all();
    let Some((route, socket, _)) = best else {
        return Err(last_error);
    };
    accept_socket(dc, header, secret, stats, route, socket)
        .await?
        .ok_or_else(|| format!("DC{id}: не удалось открыть выбранный маршрут"))
}

async fn select_ws(
    dc: i16,
    header: [u8; 64],
    secret: &[u8; 16],
    stats: &Stats,
    excluded: Option<&Route>,
) -> Result<(Socket, Route, Tunnel)> {
    // Only unused WebSockets are pooled. Every client still gets its own fresh
    // MTProto obfuscation header and stream ciphers.
    loop {
        let ready = stats
            .warm
            .lock()
            .unwrap()
            .get_mut(&dc)
            .and_then(|bucket| bucket.pop_front());
        let Some(mut ready) = ready else {
            break;
        };
        if ready.created.elapsed() < WARM_AGE
            && Some(&ready.route) != excluded
            && !(dc < 0
                && is_cf_host(&ready.route.host)
                && !stats.confirmed_route(dc, &ready.route))
            && ready.socket.next().now_or_never().is_none()
        {
            let tunnel = Tunnel::new(header, secret)?;
            if timeout(
                Duration::from_secs(2),
                ready
                    .socket
                    .send(Message::Binary(tunnel.init.to_vec().into())),
            )
            .await
            .is_ok_and(|result| result.is_ok())
            {
                return Ok((ready.socket, ready.route, tunnel));
            }
        }
    }
    let id = dc.unsigned_abs();
    let limit = stats
        .handshake_limit
        .get_or_init(|| Arc::new(Semaphore::new(12)))
        .clone();
    let preferred = stats
        .preferred_route(dc)
        .filter(|route| Some(route) != excluded);
    if dc < 0 {
        return select_media_ws(dc, header, secret, stats, excluded, preferred, limit).await;
    }
    if let Some(route) = preferred {
        let preferred_open = open_limited(route.clone(), limit.clone());
        tokio::pin!(preferred_open);
        let hedge = tokio::time::sleep(Duration::from_millis(900));
        tokio::pin!(hedge);
        let deadline = tokio::time::Instant::now() + ROUTE_SELECTION_BUDGET;
        let mut preferred_done = false;
        let mut backups_started = false;
        let mut backups = JoinSet::new();
        let deadline_timer = tokio::time::sleep_until(deadline);
        tokio::pin!(deadline_timer);
        let mut last_error = format!("DC{id}: сохранённый маршрут недоступен");
        loop {
            tokio::select! {
                (opened, result) = &mut preferred_open, if !preferred_done => {
                    preferred_done = true;
                    match result {
                        Ok(ws) => {
                            if let Some(found) = accept_socket(dc, header, secret, stats, opened, ws).await? {
                                backups.abort_all();
                                return Ok(found);
                            }
                        }
                        Err(error) => {
                            last_error = format!("{}: {error}", dc_label(dc));
                            stats.route_failed(dc, &route);
                            stats.candidate_failure(dc, &format!("сохранённый маршрут не сработал · {error}"));
                        }
                    }
                    if !backups_started {
                        backups_started = true;
                        spawn_route_race(dc, stats, excluded, Some(&route), &limit, &mut backups).await;
                    }
                }
                _ = &mut hedge, if !preferred_done && !backups_started => {
                    backups_started = true;
                    spawn_route_race(dc, stats, excluded, Some(&route), &limit, &mut backups).await;
                }
                _ = &mut deadline_timer => {
                    backups.abort_all();
                    return Err(format!("DC{id}: истёк срок выбора маршрута"));
                }
                joined = backups.join_next(), if !backups.is_empty() => {
                    if let Some(found) = take_raced_socket(dc, header, secret, stats, joined, &mut last_error).await? {
                        backups.abort_all();
                        return Ok(found);
                    }
                }
            }
            if preferred_done && backups.is_empty() {
                return Err(last_error);
            }
            if tokio::time::Instant::now() >= deadline {
                backups.abort_all();
                return Err(format!("DC{id}: истёк срок выбора маршрута"));
            }
        }
    }
    let mut routes = JoinSet::new();
    spawn_route_race(dc, stats, excluded, None, &limit, &mut routes).await;
    let mut last_error = format!("DC{id}: маршруты WSS недоступны");
    let result = timeout(ROUTE_SELECTION_BUDGET, async {
        while let Some(joined) = routes.join_next().await {
            if let Some(found) =
                take_raced_socket(dc, header, secret, stats, Some(joined), &mut last_error).await?
            {
                return Ok(found);
            }
        }
        Err(last_error.clone())
    })
    .await;
    routes.abort_all();
    result.map_err(|_| format!("DC{id}: истёк срок выбора маршрута · последний результат: {last_error}"))?
}
// Measure the complete path, including the relay behind a Cloudflare edge.
async fn measure_mtproto_latency(dc: i16, route: &Route) -> Result<Duration> {
    let port = if is_cf_host(&route.host) {
        Some(cf_ports().lock().unwrap().get(&route.host).copied().unwrap_or(443))
    } else { None };
    let mut ws = timeout(Duration::from_secs(8), websocket_route_port(route, port))
        .await.map_err(|_| "таймаут подключения для проверки задержки")??;
    let mut tunnel = Tunnel::probe(dc)?;
    ws.send(Message::Binary(tunnel.init.to_vec().into())).await.map_err(|e| e.to_string())?;
    let nonce: [u8; 16] = rand::random();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_err(|e| e.to_string())?;
    let msg_id = (((now.as_secs() << 32) | ((u64::from(now.subsec_nanos()) << 32) / 1_000_000_000)) & !3) as u64;
    let mut packet = Vec::new();
    packet.extend_from_slice(&40u32.to_le_bytes());
    packet.extend_from_slice(&[0; 8]);
    packet.extend_from_slice(&msg_id.to_le_bytes());
    packet.extend_from_slice(&20u32.to_le_bytes());
    packet.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
    packet.extend_from_slice(&nonce);
    tunnel.to_server.apply_keystream(&mut packet);
    let started = tokio::time::Instant::now();
    timeout(Duration::from_secs(4), async {
        ws.send(Message::Binary(packet.into())).await.map_err(|e| e.to_string())?;
        let mut reply = Vec::new();
        while let Some(frame) = ws.next().await {
            match frame.map_err(|e| e.to_string())? {
                Message::Binary(data) => {
                    let mut data = data.to_vec();
                    tunnel.from_server.apply_keystream(&mut data);
                    if reply.len() + data.len() > 4096 { return Err("слишком большой ответ MTProto".into()); }
                    reply.extend_from_slice(&data);
                    if reply.len() < 4 { continue; }
                    let size = u32::from_le_bytes(reply[..4].try_into().unwrap()) as usize;
                    if !(40..=4092).contains(&size) { return Err("некорректный ответ MTProto".into()); }
                    if reply.len() < size + 4 { continue; }
                    if reply[4..12] == [0; 8] && reply[24..28] == 0x05162463u32.to_le_bytes() && reply[28..44] == nonce {
                        return Ok(started.elapsed());
                    }
                    return Err("неподтверждённый ответ MTProto".into());
                }
                Message::Ping(payload) => { ws.send(Message::Pong(payload)).await.map_err(|e| e.to_string())?; }
                Message::Close(_) => break,
                _ => {}
            }
        }
        Err("соединение закрыто при проверке задержки".into())
    }).await.map_err(|_| "таймаут ответа Telegram при проверке задержки")?
}

fn latency_improved(current: [Duration; 2], candidate: [Duration; 2]) -> bool {
    let baseline = current[0].min(current[1]).as_millis();
    let alternative = candidate[0].max(candidate[1]).as_millis();
    baseline >= alternative + 40 && alternative * 100 <= baseline * 80
}

async fn latency_samples(dc: i16, route: &Route) -> Option<[Duration; 2]> {
    let first = measure_mtproto_latency(dc, route).await.ok()?;
    let second = measure_mtproto_latency(dc, route).await.ok()?;
    Some([first, second])
}

async fn audit_latency(dc: i16, current: Route, stats: Arc<Stats>) {
    let generation = stats.network_generation.load(Ordering::Relaxed);
    let Some(baseline) = latency_samples(dc, &current).await else { return; };
    let mut alternatives = candidate_routes(dc, None, &[], None, &stats.candidate_cf_bases());
    alternatives.retain(|route| route != &current && route.ip.is_none() && route.sni == route.host
        && (is_cf_host(&route.host) || direct_telegram(route)));
    let mut winner = None;
    for route in alternatives.into_iter().take(3) {
        if stats.network_generation.load(Ordering::Relaxed) != generation || !stats.confirmed_route(dc, &current) { return; }
        if let Some(samples) = latency_samples(dc, &route).await {
            if latency_improved(baseline, samples)
                && winner.as_ref().is_none_or(|(_, best): &(Route, Duration)| samples[0].max(samples[1]) < *best) {
                winner = Some((route, samples[0].max(samples[1])));
            }
        }
    }
    if stats.network_generation.load(Ordering::Relaxed) != generation { return; }
    let Some((route, measured)) = winner else {
        stats.log(format!("{} · задержка Telegram {}–{} мс · сохранён текущий маршрут",
            dc_label(dc), baseline[0].min(baseline[1]).as_millis(), baseline[0].max(baseline[1]).as_millis()));
        return;
    };
    {
        let mut preferred = stats.preferred.lock().unwrap();
        if preferred.get(&dc) != Some(&current) { return; }
        preferred.insert(dc, route.clone());
    }
    stats.warm.lock().unwrap().remove(&dc);
    stats.persist_routes();
    stats.log(format!("{} · выбран маршрут с меньшей задержкой Telegram: {} → {} мс · {}",
        dc_label(dc), baseline[0].min(baseline[1]).as_millis(), measured.as_millis(), route.label()));
}

async fn bridge_ws(
    local: &mut TcpStream,
    ws: Socket,
    tunnel: Tunnel,
    stats: &Stats,
    route: &Route,
    committed: &AtomicBool,
    received: &AtomicBool,
) -> Result<()> {
    let Tunnel {
        dc,
        tag,
        mut from_client,
        mut to_client,
        mut to_server,
        mut from_server,
        ..
    } = tunnel;
    let (mut local_read, mut local_write) = local.split();
    let upstream_socket = ws.get_ref().get_ref().as_raw_fd();
    let (mut ws_sink, mut ws_stream) = ws.split();
    let (first_tx, mut first_rx) = watch::channel(None::<tokio::time::Instant>);
    let (ctrl_tx, mut ctrl_rx) = tokio::sync::mpsc::channel::<Message>(8);
    let upload = async {
        let read_chunk = if dc < 0 { 512 * 1024 } else { 64 * 1024 };
        let mut pending = BytesMut::with_capacity(read_chunk);
        let mut sent = false;
        let mut sample_started = tokio::time::Instant::now();
        let mut previous_info = tcp_info(upstream_socket);
        let mut sampled_bytes = 0u64;
        loop {
            tokio::select! {
                ctrl = ctrl_rx.recv() => {
                    let Some(message) = ctrl else { return Ok(()); };
                    timeout(IO, ws_sink.send(message))
                        .await
                        .map_err(|_| "Таймаут служебного кадра WSS")?
                        .map_err(|e| e.to_string())?;
                }
                read=local_read.read_buf(&mut pending) => {
                    let Ok(count)=read else {return Ok(())};
                    if count==0 {return Ok(());}
                    stats.record_activity();
                    committed.store(true,Ordering::Relaxed);
                    let mut offset=pending.len()-count;
                    loop {
                        from_client.apply_keystream(&mut pending[offset..]);
                        // Each WebSocket frame contains one MTProto transport packet.
                        // split_to/freeze transfers the buffer without copying the payload.
                        let mut batch_bytes = 0u64;
                        while let Some(size)=match packet_length(tag,&pending) {Ok(size)=>size,Err(_)=>return Ok(())} {
                            let mut packet=pending.split_to(size);
                            to_server.apply_keystream(&mut packet);
                            timeout(IO,ws_sink.feed(Message::Binary(packet.freeze())))
                                .await.map_err(|_|"Таймаут записи WSS")?.map_err(|e|e.to_string())?;
                            batch_bytes += size as u64;
                        }
                        if batch_bytes > 0 {
                            timeout(IO,ws_sink.flush()).await.map_err(|_|"Таймаут отправки WSS")?.map_err(|e|e.to_string())?;
                            stats.uploaded.fetch_add(batch_bytes, Ordering::Relaxed);
                            sampled_bytes += batch_bytes;
                            if sample_started.elapsed() >= UPLOAD_SAMPLE && sampled_bytes >= UPLOAD_MIN_BYTES {
                                if let Some(current) = tcp_info(upstream_socket) {
                                    if received.load(Ordering::Relaxed) {
                                        if let Some(previous) = &previous_info {
                                            stats.observe_upload(dc, route, previous, &current, sample_started.elapsed());
                                        }
                                    }
                                    previous_info = Some(current);
                                } else {
                                    previous_info = None;
                                }
                                stats.recent_upload.lock().unwrap().insert(dc, tokio::time::Instant::now());
                                sample_started = tokio::time::Instant::now();
                                sampled_bytes = 0;
                            }
                            if !sent {
                                sent=true;
                                first_tx.send_replace(Some(tokio::time::Instant::now()+Duration::from_secs(20)));
                            }
                        }
                        pending.reserve(read_chunk);
                        match local_read.try_read_buf(&mut pending) {
                            Ok(0) => return Ok(()),
                            Ok(n) => offset = pending.len() - n,
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => return Ok(()),
                        }
                    }
                }
            }
        }
    };
    let download = async {
        let mut deadline = None;
        loop {
            tokio::select! {
                message=ws_stream.next() => {
                    let message=message.ok_or("WSS закрыт")?.map_err(|e|e.to_string())?;
                    match message {
                        Message::Binary(data)=>{
                            if !data.is_empty() { stats.record_activity(); }
                            committed.store(true,Ordering::Relaxed);
                            if !received.swap(true,Ordering::Relaxed) {
                                stats.route_succeeded(dc,route);
                                stats.limited_log(format!("wss:{dc}"),Level::Success,
                                    format!("DC{}{} · WSS: получен ответ Telegram",dc.unsigned_abs(),if dc<0 {" (медиа)"} else {""}));
                            }
                            deadline=None;
                            let mut data=data.try_into_mut().unwrap_or_else(|data|BytesMut::from(data.as_ref()));
                            from_server.apply_keystream(&mut data);
                            to_client.apply_keystream(&mut data);
                            if !timeout(IO,local_write.write_all(&data)).await.is_ok_and(|result|result.is_ok()) {return Ok(());}
                            stats.bytes.fetch_add(data.len() as u64,Ordering::Relaxed);
                        }
                        Message::Close(frame)=>{
                            let normal=frame.as_ref().is_some_and(|frame|matches!(frame.code,
                                tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Normal
                                | tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode::Away));
                            return if normal && received.load(Ordering::Relaxed) {Ok(())} else {Err("Удалённый сервер закрыл WSS".into())};
                        }
                        Message::Ping(payload) => {
                            let _ = ctrl_tx.try_send(Message::Pong(payload));
                        }
                        // Incoming Pong is ignored. Telegram's MTProto session owns keepalive;
                        // unsolicited WS Ping can reset its gateway.
                        _=>{}
                    }
                }
                changed=first_rx.changed(), if !received.load(Ordering::Relaxed) => {
                    if changed.is_err(){return Ok(());}
                    deadline=*first_rx.borrow_and_update();
                }
                _=async { if let Some(deadline)=deadline {tokio::time::sleep_until(deadline).await;} else {std::future::pending::<()>().await;} }=>{
                    return Err("Дата-центр не ответил на первый запрос".into());
                }
            }
        }
    };
    tokio::select! { result=upload=>result, result=download=>result }
}
async fn bridge_tcp(
    mut local: TcpStream,
    mut remote: TcpStream,
    mut tunnel: Tunnel,
    stats: &Stats,
) -> Result<()> {
    timeout(IO, remote.write_all(&tunnel.init))
        .await
        .map_err(|_| "Таймаут TCP init")?
        .map_err(|e| e.to_string())?;
    configure_upstream(&remote);
    let (mut lr, mut lw) = local.split();
    let (mut rr, mut rw) = remote.split();
    let mut up = vec![0; 256 * 1024];
    let mut down = vec![0; 65536];
    let upload = async {
        loop {
            let n = lr.read(&mut up).await?;
            if n == 0 {
                return Ok::<(), io::Error>(());
            }
            stats.record_activity();
            tunnel.from_client.apply_keystream(&mut up[..n]);
            tunnel.to_server.apply_keystream(&mut up[..n]);
            timeout(IO, rw.write_all(&up[..n])).await??;
            stats.uploaded.fetch_add(n as u64, Ordering::Relaxed);
        }
    };
    let download = async {
        loop {
            let n = rr.read(&mut down).await?;
            if n == 0 {
                return Ok::<(), io::Error>(());
            }
            stats.record_activity();
            tunnel.from_server.apply_keystream(&mut down[..n]);
            tunnel.to_client.apply_keystream(&mut down[..n]);
            timeout(IO, lw.write_all(&down[..n])).await??;
            stats.bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
    };
    tokio::select! { result = upload => result, result = download => result }
        .map_err(|e| e.to_string())
}
enum Upstream {
    Ws(Socket, Route, Tunnel),
    Tcp(TcpStream),
}

async fn select_upstream(
    dc: i16,
    header: [u8; 64],
    secret: &[u8; 16],
    stats: &Stats,
    excluded: Option<&Route>,
) -> Result<Upstream> {
    let (wake, ready) = tokio::sync::oneshot::channel::<()>();
    let fallback = async {
        tokio::select! {
            _=tokio::time::sleep(Duration::from_secs(3))=>{},
            _=ready=>{},
        }
        connect_fallback(dc).await
    };
    let selection = select_ws(dc, header, secret, stats, excluded);
    tokio::pin!(fallback, selection);
    let mut prepared = None;
    let ws = tokio::select! {
        result=&mut selection=>result,
        tcp=&mut fallback=>{prepared=Some(tcp);selection.await}
    };
    if let Ok((ws, route, tunnel)) = ws {
        return Ok(Upstream::Ws(ws, route, tunnel));
    }
    let ws_error = ws
        .err()
        .unwrap_or_else(|| format!("DC{}: WSS недоступен", dc.unsigned_abs()));
    let _ = wake.send(());
    let remote = match prepared {
        Some(result) => result,
        None => fallback.await,
    }
    .map_err(|error| format!("{ws_error}; {error}"))?;
    stats.limited_log(
        format!("tcp:{dc}"),
        Level::Info,
        format!(
            "{} · WSS недоступен, используется резервное TCP · {ws_error}",
            dc_label(dc)
        ),
    );
    Ok(Upstream::Tcp(remote))
}

async fn session(mut local: TcpStream, secret: [u8; 16], stats: Arc<Stats>) -> Result<()> {
    let _ = local.set_nodelay(true);
    let mut header = [0; 64];
    if !timeout(IO, local.read_exact(&mut header))
        .await
        .is_ok_and(|result| result.is_ok())
    {
        return Ok(());
    }
    let dc = match Tunnel::new(header, &secret) {
        Ok(tunnel) => tunnel.dc,
        Err(error) => {
            stats.limited_log(
                "handshake".into(),
                Level::Warning,
                format!("Локальный handshake отклонён: {error}. Удалите старые локальные прокси в Telegram и добавьте прокси заново из фикса."),
            );
            // Keep the rejection local and slow down a client's immediate retry loop.
            tokio::time::sleep(Duration::from_secs(1)).await;
            return Ok(());
        }
    };
    stats.client_handshakes.fetch_add(1, Ordering::Relaxed);
    stats.limited_log(
        format!("client:{dc}"),
        Level::Info,
        format!("Telegram открыл локальное соединение · {}", dc_label(dc)),
    );
    let mut excluded = None;
    loop {
        stats.connecting.fetch_add(1, Ordering::Relaxed);
        stats.record_activity();
        let pending = Connecting(stats.clone());
        let mut network = stats.network_events().subscribe();
        if !network.borrow().1 {
            let connected = timeout(Duration::from_secs(20), network.wait_for(|state| state.1)).await;
            if !matches!(connected, Ok(Ok(_))) { return Ok(()); }
        }
        let selected = select_upstream(dc, header, &secret, &stats, excluded.as_ref()).await;
        drop(pending);
        match selected? {
            Upstream::Ws(ws, route, tunnel) => {
                stats.active.fetch_add(1, Ordering::Relaxed);
                let _guard = Active(stats.clone());
                let committed = AtomicBool::new(false);
                let received = AtomicBool::new(false);
                let result = bridge_ws(&mut local, ws, tunnel, &stats, &route, &committed, &received).await;
                if let Err(error) = &result {
                    if received.load(Ordering::Relaxed) {
                        let repeated = stats.established_session_failed(dc, &route);
                        stats.limited_log(format!("session-reset:{dc}"), if repeated { Level::Warning } else { Level::Info },
                            format!("{} · соединение прервано ({error}); Telegram переподключится{}", dc_label(dc),
                                if repeated { " · повторные сбои, проверяем резервные маршруты" } else { "" }));
                        return Ok(());
                    }
                    stats.route_failed(dc, &route);
                    if !committed.load(Ordering::Relaxed) && excluded.is_none() {
                        // Only retry transparently before any application bytes
                        // were consumed or sent. Never replay encrypted messages.
                        excluded = Some(route);
                        stats.limited_log(
                            format!("retry:{dc}"),
                            Level::Info,
                            format!(
                                "DC{} · переключаем маршрут до передачи данных",
                                dc.unsigned_abs()
                            ),
                        );
                        continue;
                    }
                }
                return result;
            }
            Upstream::Tcp(remote) => {
                let tunnel = Tunnel::new(header, &secret)?;
                stats.active.fetch_add(1, Ordering::Relaxed);
                let _guard = Active(stats.clone());
                return bridge_tcp(local, remote, tunnel, &stats).await;
            }
        }
    }
}
pub async fn run(
    preferred_port: u16,
    secret: [u8; 16],
    mut stop: watch::Receiver<bool>,
    stats: Arc<Stats>,
    ready: std::sync::mpsc::Sender<Result<u16>>,
    data: PathBuf,
) {
    stats.log_limits.lock().unwrap().clear();
    stats.last_activity_ms.store(0, Ordering::Relaxed);
    stats.activity_notification_ms.store(0, Ordering::Relaxed);
    stats.load_routes(data.join("routes"));
    stats.load_cf_domains(&data.join("cfproxy-domains.txt"));
    let listener = match TcpListener::bind((Ipv4Addr::LOCALHOST, preferred_port)).await {
        Ok(listener) => Ok(listener),
        Err(_) => TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await,
    };
    let listener = match listener {
        Ok(v) => v,
        Err(e) => {
            let _ = ready.send(Err(e.to_string()));
            return;
        }
    };
    let port = listener.local_addr().unwrap().port();
    let _ = ready.send(Ok(port));
    stats.log(format!("Локальный MTProto · 127.0.0.1:{port}"));
    stats.log(format!("Резервные домены: {} · HTTPS-порты 443/8443/2053 и другие", stats.candidate_cf_bases().len()));
    let mut network_events = stats.network_events().subscribe();
    let mut online = network_events.borrow_and_update().1;
    let domain_cache = data.join("cfproxy-domains.txt");
    let (fresh_ready, wait_for_fresh) = tokio::sync::oneshot::channel();
    tokio::spawn({
        let stats = stats.clone();
        async move {
            if stats.network_events().borrow().1 && !stats.screen_off.load(Ordering::Relaxed) {
                refresh_cf_domains(stats.clone(), domain_cache.clone()).await;
            }
            let _ = fresh_ready.send(());
            loop {
                tokio::time::sleep(Duration::from_secs(15 * 60)).await;
                if stats.network_events().borrow().1 && !stats.screen_off.load(Ordering::Relaxed) {
                    refresh_cf_domains(stats.clone(), domain_cache.clone()).await;
                }
            }
        }
    });
    let mut probe_jobs = JoinSet::new();
    let mut probe_needed = true;
    if online && !stats.screen_off.load(Ordering::Relaxed) {
        stats.probing.store(true, Ordering::Relaxed);
        probe_needed = false;
        let stats = stats.clone();
        probe_jobs.spawn(async move {
            let _ = timeout(Duration::from_millis(1400), wait_for_fresh).await;
            probe_routes(stats).await;
        });
    }
    let limit = Arc::new(Semaphore::new(64));
    let mut sessions = JoinSet::new();
    let mut warm_jobs = JoinSet::new();
    let mut warming = HashSet::new();
    let mut warm_retry = HashMap::new();
    let mut warm_check = interval(Duration::from_secs(10));
    let mut latency_check = interval(Duration::from_secs(10));
    let mut latency_jobs = JoinSet::new();
    stats.latency_busy.store(false, Ordering::Relaxed);
    loop {
        tokio::select! {
            biased;
            _ = stop.changed() => break,
            changed = network_events.changed() => {
                if changed.is_err() { break; }
                online = network_events.borrow_and_update().1;
                // Old transport sockets belong to the previous default network.
                // Closing them lets Telegram resume with a fresh encrypted session.
                sessions.shutdown().await;
                warm_jobs.shutdown().await;
                latency_jobs.shutdown().await;
                probe_jobs.shutdown().await;
                warming.clear();
                warm_retry.clear();
                stats.warm.lock().unwrap().clear();
                stats.latency_busy.store(false, Ordering::Relaxed);
                stats.probing.store(false, Ordering::Relaxed);
                probe_needed = true;
            }
            _ = probe_jobs.join_next(), if !probe_jobs.is_empty() => {
                stats.probing.store(false, Ordering::Relaxed);
            }
            _ = sessions.join_next(), if !sessions.is_empty() => {},
            result = warm_jobs.join_next(), if !warm_jobs.is_empty() => {
                if let Some(Ok((dc, route, result))) = result {
                    warming.remove(&dc);
                    if let Ok(socket) = result {
                        warm_retry.remove(&dc);
                        if stats.preferred.lock().unwrap().get(&dc) == Some(&route) {
                            let target = stats.warm_target(dc);
                            let mut warm = stats.warm.lock().unwrap();
                            let bucket = warm.entry(dc).or_default();
                            bucket.push_back(WarmSocket { route, socket, created: tokio::time::Instant::now() });
                            while bucket.len() > target { bucket.pop_front(); }
                        }
                    } else {
                        warm_retry.insert(dc, tokio::time::Instant::now() + Duration::from_secs(20));
                    }
                }
            }
            result = latency_jobs.join_next(), if !latency_jobs.is_empty() => {
                let _ = result;
                stats.latency_busy.store(false, Ordering::Relaxed);
            }
            _ = latency_check.tick() => {
                if online && !stats.screen_off.load(Ordering::Relaxed)
                    && stats.active.load(Ordering::Relaxed) > 0 && !stats.probing.load(Ordering::Relaxed)
                    && !stats.latency_busy.load(Ordering::Relaxed) {
                    let candidates = stats.preferred.lock().unwrap().clone();
                    let checked = stats.latency_checked.lock().unwrap().clone();
                    let recent = stats.last_success.lock().unwrap().clone();
                    let candidate = candidates.into_iter().filter(|(dc, route)| *dc > 0 && stats.confirmed_route(*dc, route)
                        && recent.get(dc).is_some_and(|last| last.elapsed() < WARM_ACTIVITY)
                        && checked.get(dc).is_none_or(|last| last.elapsed() >= Duration::from_secs(300)))
                        .min_by_key(|(dc, _)| (*dc != 2, *dc));
                    if let Some((dc, route)) = candidate {
                        stats.latency_checked.lock().unwrap().insert(dc, tokio::time::Instant::now());
                        stats.latency_busy.store(true, Ordering::Relaxed);
                        let stats = stats.clone();
                        latency_jobs.spawn(async move { audit_latency(dc, route, stats).await; });
                    }
                }
            }
            _ = warm_check.tick() => {
                if !online || stats.screen_off.load(Ordering::Relaxed) {
                    if !warm_jobs.is_empty() { warm_jobs.shutdown().await; }
                    if !latency_jobs.is_empty() { latency_jobs.shutdown().await; stats.latency_busy.store(false, Ordering::Relaxed); }
                    if !probe_jobs.is_empty() {
                        probe_jobs.shutdown().await;
                        stats.probing.store(false, Ordering::Relaxed);
                        probe_needed = true;
                    }
                    warming.clear();
                    stats.warm.lock().unwrap().clear();
                    continue;
                }
                if probe_needed {
                    probe_needed = false;
                    stats.probing.store(true, Ordering::Relaxed);
                    let stats = stats.clone();
                    probe_jobs.spawn(async move { probe_routes(stats).await; });
                }
                let recent = stats.last_success.lock().unwrap().clone();
                let preferred = stats.preferred.lock().unwrap().clone();
                let mut warm = stats.warm.lock().unwrap();
                warm.retain(|dc, bucket| {
                    let target = stats.warm_target(*dc);
                    while bucket.len() > target { bucket.pop_front(); }
                    bucket.retain(|entry| entry.created.elapsed() < WARM_AGE
                        && preferred.get(dc) == Some(&entry.route)
                        && recent.get(dc).is_some_and(|last| last.elapsed() < WARM_ACTIVITY));
                    !bucket.is_empty()
                });
                let limit = stats.handshake_limit.get_or_init(|| Arc::new(Semaphore::new(12)));
                for (dc, route) in preferred {
                    let fresh = warm.get(&dc).map_or(0, |bucket| bucket.iter().filter(|entry| entry.created.elapsed() < WARM_REFRESH).count());
                    if fresh >= stats.warm_target(dc) || warming.contains(&dc)
                        || warm_retry.get(&dc).is_some_and(|until| *until > tokio::time::Instant::now())
                        || !recent.get(&dc).is_some_and(|last| last.elapsed() < WARM_ACTIVITY) {
                        continue;
                    }
                    // Reserve most handshake slots for actual client requests.
                    if warm_jobs.len() >= 4 || limit.available_permits() <= 8 { break; }
                    let Ok(permit) = limit.clone().try_acquire_owned() else { break; };
                    warming.insert(dc);
                    warm_jobs.spawn(async move {
                        let _permit = permit;
                        let result = websocket_route(&route).await;
                        (dc, route, result)
                    });
                }
            },
            connection = listener.accept() => match connection {
                Ok((socket,_)) => {
                    let Ok(permit)=limit.clone().try_acquire_owned() else {
                        drop(socket);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue
                    };
                    let stats=stats.clone();
                    stats.total.fetch_add(1, Ordering::Relaxed);
                    sessions.spawn(async move {
                        let _permit=permit;
                        if let Err(e)=session(socket,secret,stats.clone()).await {
                            stats.errors.fetch_add(1,Ordering::Relaxed);
                            stats.limited_log("disconnect".into(),Level::Warning,format!("Соединение завершено: {e}. Повторное подключение выполняет Telegram."));
                        }
                    });
                }
                Err(e) => { stats.log(format!("Ошибка приёма соединения: {e}")); tokio::time::sleep(Duration::from_millis(250)).await; }
            }
        }
    }
    probe_jobs.shutdown().await;
    latency_jobs.shutdown().await;
    stats.latency_busy.store(false, Ordering::Relaxed);
    warm_jobs.shutdown().await;
    stats.warm.lock().unwrap().clear();
    sessions.shutdown().await;
    stats.probing.store(false, Ordering::Relaxed);
    stats.log("Прокси остановлен.");
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Cipher;
    use ctr::cipher::KeyIvInit;
    use rand::{rngs::OsRng, RngCore};
    use sha2::{Digest, Sha256};
    #[test]
    fn rotating_cf_domains_are_classified_and_legacy_routes_remain_available() {
        let fresh = parse_cf_domains("new-example.com\nnew-example.com\nhttps://bad.example\nweb.telegram.org\nother-example.net\n");
        assert_eq!(fresh, ["new-example.com", "other-example.net"]);
        assert!(is_cf_host("kws2.new-example.com"));
        assert!(is_cf_host("kws2.pclead.co.uk"));
        assert!(!is_cf_host("kws2.web.telegram.org"));
        let bases = merge_cf_domains(fresh);
        assert_eq!(bases[0], "new-example.com");
        assert!(bases.iter().any(|base| base == "pclead.co.uk"));
        let routes = candidate_routes(2, None, &[], None, &bases);
        assert_eq!(routes[0].host, "kws2.new-example.com");
        assert!(routes.iter().any(|route| route.host == "kws2.other-example.net"));
    }

    #[test]
    fn upstream_domains_are_decoded_and_cache_is_idempotent() {
        let bases = parse_upstream_cf_domains(CF_LIST);
        assert_eq!(bases.len(), 20);
        assert_eq!(&bases[..2], ["pclead.co.uk", "offshor.co.uk"]);
        assert!(bases.iter().all(|base| base.ends_with(".co.uk")));
        assert_eq!(parse_upstream_cf_domains(&bases.join("\n")), bases);
        assert!(merge_cf_domains(Vec::new()).iter().all(|base| !base.ends_with(".com")));
    }

    #[test]
    fn reserve_dns_and_direct_ports_are_valid() {
        let records = br#"{"Status":0,"Answer":[{"type":1,"data":"104.21.80.254"},{"type":28,"data":"2606:4700:3036::ac43:9ba5"},{"type":1,"data":"127.0.0.1"}]}"#;
        assert_eq!(parse_doh_answers(records).len(), 2);
        assert_eq!(known_cf_addresses("kws2.pclead.co.uk").len(), 4);
        let addrs = direct_tcp_addrs(2);
        assert!(addrs.contains(&"[2001:67c:4e8:f002::a]:5222".parse().unwrap()));
        assert!(addrs.contains(&"149.154.167.51:80".parse().unwrap()));
    }

    #[test]
    fn alternate_cf_ports_survive_route_store_reload() {
        let mut ports = HashMap::new();
        ports.insert("kws2.new-example.com".to_owned(), 8443);
        ports.insert("kws3.new-example.com".to_owned(), 8080);
        let encoded = encode_route_store(&HashMap::new(), &[], &ports);
        assert_eq!(parse_route_store(&encoded).2, ports);
        assert!(CF_TLS_PORTS.contains(&8443));
        assert!(CF_TLS_PORTS.contains(&2053));
        assert!(!CF_TLS_PORTS.contains(&8080));
        assert!(cf_port_order(None).contains(&2096));
    }

    #[test]
    fn ipv6_and_ipv4_are_interleaved() {
        let a = "[::1]:443".parse().unwrap();
        let b = "[::2]:443".parse().unwrap();
        let c = "127.0.0.1:443".parse().unwrap();
        let d = "127.0.0.2:443".parse().unwrap();
        assert_eq!(interleave_addresses(vec![a, b, c, d, a]), vec![a, c, b, d]);
    }

    #[tokio::test]
    async fn stalled_websocket_handshake_does_not_hide_working_address() {
        let stalled = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let working = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let stalled_addr = stalled.local_addr().unwrap();
        let working_addr = working.local_addr().unwrap();
        let pending = tokio::spawn(async move {
            let (_stream, _) = stalled.accept().await.unwrap();
            std::future::pending::<()>().await;
        });
        let server = tokio::spawn(async move {
            let (stream, _) = working.accept().await.unwrap();
            let socket = tokio_tungstenite::accept_hdr_async(stream, |_: &tokio_tungstenite::tungstenite::handshake::server::Request, mut response: tokio_tungstenite::tungstenite::handshake::server::Response| {
                response.headers_mut().insert("Sec-WebSocket-Protocol", HeaderValue::from_static("binary"));
                Ok(response)
            }).await.unwrap();
            socket
        });
        let route = Route::new("kws2.example.com", None);
        let socket = timeout(Duration::from_secs(3), race_ws_addresses(&route, vec![stalled_addr, working_addr], false)).await.unwrap().unwrap();
        assert_eq!(socket.get_ref().get_ref().peer_addr().unwrap(), working_addr);
        pending.abort();
        let _ = server.await.unwrap();
    }

    #[tokio::test]
    async fn split_handshake_preserves_data_and_stops_after_handshake() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).await.unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        let mut transport = EndpointStream::new(tcp, true);
        let bytes = vec![0x5a; 192];
        let mut received = vec![0; bytes.len()];
        let started = tokio::time::Instant::now();
        let (written, read) = tokio::join!(transport.write_all(&bytes), peer.read_exact(&mut received));
        written.unwrap(); read.unwrap();
        assert_eq!(bytes, received);
        assert!(started.elapsed() >= Duration::from_millis(40));
        transport.finish_handshake();
        assert_eq!(transport.remaining, 0);
        assert!(transport.pause.is_none());
    }

    #[test]
    fn dc2_and_dc4_use_shared_websocket_front() {
        assert!(shared_front(2));
        assert!(shared_front(4));
        assert!(shared_front(203));
        assert!(!shared_front(1));
        assert!(!shared_front(5));
        assert!(fallback_ips(2).contains(&Ipv4Addr::new(149, 154, 167, 220)));
        assert!(!fallback_ips(5).contains(&Ipv4Addr::new(149, 154, 167, 220)));
        assert_eq!(ws_domains(-5)[0], "kws5-1.web.telegram.org");
        assert_eq!(ws_domains(2)[0], "kws2.web.telegram.org");
    }

    #[tokio::test]
    async fn candidate_routes_keep_dc5_off_dc2_front() {
        let routes = candidate_routes(5, None, &[], None, &merge_cf_domains(Vec::new()));
        assert!(!routes.is_empty());
        assert!(routes
            .iter()
            .all(|route| route.ip != Some(Ipv4Addr::new(149, 154, 167, 220))));
        let dc2 = candidate_routes(2, None, &[], None, &merge_cf_domains(Vec::new()));
        assert!(dc2
            .iter()
            .any(|route| route.ip == Some(Ipv4Addr::new(149, 154, 167, 220))));
        assert!(dc2
            .iter()
            .any(|route| route.host == "kws2.web.telegram.org" && route.ip.is_none()));
        assert!(dc2
            .iter()
            .any(|route| route.host == "kws2.pclead.co.uk" && route.ip.is_none()));
        assert!(routes
            .iter()
            .any(|route| route.host == "kws5.pclead.co.uk" && route.ip.is_none()));
        assert!(dc2.iter().any(|route| {
            route.host == "kws2.web.telegram.org" && route.sni == "kws5.web.telegram.org"
        }));
        assert!(dc2
            .iter()
            .any(|route| route.ip == Some(Ipv4Addr::new(149, 154, 170, 100))));
        assert!(routes
            .iter()
            .any(|route| route.host == "kws5.web.telegram.org" && route.ip.is_none()));
    }

    #[test]
    fn unsuccessful_candidates_are_informational_and_grouped_by_dc() {
        let stats = Stats::default();
        stats.candidate_failure(-2, "TLS -2146893048");
        stats.candidate_failure(-2, "другой маршрут недоступен");
        stats.candidate_failure(4, "таймаут");
        stats.warning("Все маршруты недоступны");
        let logs = stats.logs.lock().unwrap();
        assert_eq!(logs.len(), 3);
        assert!(matches!(logs[0].level, Level::Info));
        assert!(matches!(logs[1].level, Level::Info));
        assert!(matches!(logs[2].level, Level::Warning));
    }

    #[test]
    fn frequent_network_events_are_rate_limited() {
        let stats = Stats::default();
        for _ in 0..100 {
            stats.limited_log("wss:2".into(), Level::Success, "DC2 · WSS".into());
        }
        stats.log("Автозапуск Windows включён.");
        assert_eq!(stats.logs.lock().unwrap().len(), 2);
    }

    fn upload_sample(rate_mbps: u64, saturated: bool, sequence: u32) -> UploadSample {
        UploadSample {
            updated: tokio::time::Instant::now()
                - Duration::from_secs(60 - u64::from(sequence) * 3),
            rate_bps: rate_mbps * 1_000_000,
            saturated,
            active_connections: 4,
        }
    }

    #[test]
    fn single_fluctuation_does_not_remove_working_route() {
        let stats = Stats::default();
        let route = Route::new("current", None);
        stats.route_succeeded(2, &route);
        for (index, rate) in [42, 3, 42, 2, 45, 3].into_iter().enumerate() {
            stats.record_upload_sample(2, &route, upload_sample(rate, true, index as u32));
        }
        assert_eq!(stats.preferred_route(2), Some(route));
        assert!(stats.logs.lock().unwrap().is_empty());
    }

    #[test]
    fn switch_requires_sustained_measured_improvement_and_rejects_small_gain() {
        let stats = Stats::default();
        let current = Route::new("current", None);
        let candidate = Route::new("candidate", None);
        stats.route_succeeded(2, &current);
        for (i, rate) in [10, 11, 12].into_iter().enumerate() {
            stats.record_upload_sample(2, &current, upload_sample(rate, true, i as u32));
        }
        for (i, rate) in [12, 12, 13].into_iter().enumerate() {
            stats.record_upload_sample(2, &candidate, upload_sample(rate, true, i as u32));
        }
        assert_eq!(stats.preferred_route(2), Some(current.clone()));
        stats.route_succeeded(2, &candidate);
        assert_eq!(stats.preferred_route(2), Some(current.clone()));
        stats.record_upload_sample(2, &candidate, upload_sample(30, true, 3));
        assert_eq!(stats.preferred_route(2), Some(current.clone()));
        stats.record_upload_sample(2, &candidate, upload_sample(30, true, 4));
        stats.record_upload_sample(2, &candidate, upload_sample(30, true, 5));
        stats.record_upload_sample(2, &candidate, upload_sample(31, true, 6));
        assert_eq!(stats.preferred_route(2), Some(candidate.clone()));
        stats.route_succeeded(2, &current);
        assert_eq!(stats.preferred_route(2), Some(candidate));
        assert_eq!(
            stats
                .logs
                .lock()
                .unwrap()
                .iter()
                .filter(|entry| matches!(entry.level, Level::Success))
                .count(),
            1
        );
    }

    #[test]
    fn application_pacing_and_stale_or_other_dc_measurements_do_not_switch_route() {
        let stats = Stats::default();
        let current = Route::new("current", None);
        let candidate = Route::new("candidate", None);
        stats.route_succeeded(2, &current);
        for i in 0..3 {
            stats.record_upload_sample(2, &current, upload_sample(2, false, i));
            stats.record_upload_sample(2, &candidate, upload_sample(80, true, i));
        }
        assert_eq!(stats.preferred_route(2), Some(current.clone()));
        stats.upload_quality.lock().unwrap().clear();
        for i in 0..3 {
            stats.record_upload_sample(2, &current, upload_sample(5, true, i));
            stats.record_upload_sample(-2, &candidate, upload_sample(100, true, i));
            let mut stale = upload_sample(100, true, i);
            stale.updated = tokio::time::Instant::now()
                - WARM_ACTIVITY
                - Duration::from_secs(10 - u64::from(i) * 3);
            stats.record_upload_sample(2, &candidate, stale);
        }
        assert_eq!(stats.preferred_route(2), Some(current));
    }

    #[test]
    fn overlapping_samples_and_different_load_are_not_comparable() {
        let stats = Stats::default();
        let current = Route::new("current", None);
        let candidate = Route::new("candidate", None);
        stats.route_succeeded(2, &current);
        for i in 0..3 {
            stats.record_upload_sample(2, &current, upload_sample(5, true, i));
            let mut sample = upload_sample(90, true, i);
            sample.active_connections = 1;
            stats.record_upload_sample(2, &candidate, sample);
        }
        assert_eq!(stats.preferred_route(2), Some(current.clone()));
        for _ in 0..4 {
            stats.record_upload_sample(2, &candidate, upload_sample(100, true, 3));
        }
        assert_eq!(stats.preferred_route(2), Some(current));
    }

    #[tokio::test]
    async fn android_tcp_statistics_work() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut peer, _) = listener.accept().await.unwrap();
        configure_upstream(&client);
        let socket = client.as_raw_fd();
        let previous = tcp_info(socket).expect("TCP_INFO available on Android");
        let payload = vec![0x5a; 1024 * 1024];
        let mut sink = vec![0; payload.len()];
        let (sent, received) = tokio::join!(client.write_all(&payload), peer.read_exact(&mut sink));
        sent.unwrap();
        received.unwrap();
        assert_eq!(sink, payload);
        let current = tcp_info(socket).unwrap();
        assert!(current.bytes_sent.saturating_sub(previous.bytes_sent) >= payload.len() as u64);
    }

    #[test]
    fn saved_routes_roundtrip_and_reload() {
        let mut preferred = HashMap::new();
        preferred.insert(2, Route::new("kws2.pclead.co.uk", None));
        preferred.insert(
            -4,
            Route::fronted(
                "kws4.web.telegram.org",
                Some(Ipv4Addr::new(149, 154, 170, 100)),
                "kws5.web.telegram.org",
            ),
        );
        let fronts = vec![Ipv4Addr::new(149, 154, 170, 100)];
        let mut ports = HashMap::new();
        ports.insert("kws2.pclead.co.uk".into(), 80);
        let text = encode_route_store(&preferred, &fronts, &ports);
        let (loaded, loaded_fronts, loaded_ports) = parse_route_store(&text);
        assert_eq!(loaded, preferred);
        assert_eq!(loaded_fronts, fronts);
        assert_eq!(loaded_ports, ports);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("routes");
        write_route_store(&path, &preferred, &fronts, &ports).unwrap();
        let stats = Stats::default();
        stats.load_routes(path.clone());
        assert_eq!(stats.preferred.lock().unwrap().get(&2), preferred.get(&2));
        assert_eq!(stats.known_fronts(), fronts);
        assert_eq!(stats.known_cf_base().as_deref(), Some("pclead.co.uk"));
        assert_eq!(
            cf_ports().lock().unwrap().get("kws2.pclead.co.uk"),
            Some(&80)
        );
        stats.route_failed(2, preferred.get(&2).unwrap());
        let stats = Stats::default();
        stats.load_routes(path.clone());
        assert!(stats.preferred.lock().unwrap().get(&2).is_none());
        assert!(stats.preferred.lock().unwrap().get(&-4).is_some());
        stats.clear_saved_routes(&path).unwrap();
        assert!(stats.preferred.lock().unwrap().is_empty());
        assert!(!path.exists());
        let stats = Stats::default();
        stats.load_routes(path);
        assert!(stats.preferred.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn candidate_routes_try_saved_path_first() {
        let saved = Route::new("kws2.pclead.co.uk", None);
        let routes = candidate_routes(2, Some(saved.clone()), &[], Some("pclead.co.uk"), &merge_cf_domains(Vec::new()));
        assert_eq!(routes.first(), Some(&saved));
    }

    #[test]
    fn saved_cloudflare_port_is_tried_before_alternative() {
        assert_eq!(cf_port_order(Some(80))[0], 80);
        assert_eq!(cf_port_order(Some(8443))[0], 8443);
        assert_eq!(cf_port_order(None), CF_PORTS);
        assert_eq!(cf_port_order(Some(8443)).len(), CF_PORTS.len());
    }

    #[test]
    fn confirmed_media_route_is_specific_to_its_signed_dc() {
        let stats = Stats::default();
        let route = Route::new("kws2.pclead.co.uk", None);
        stats.route_succeeded(2, &route);
        assert!(!stats.confirmed_route(-2, &route));
        stats.route_succeeded(-2, &route);
        assert!(stats.confirmed_route(-2, &route));
    }

    #[test]
    fn activity_timestamp_only_advances_on_actual_io() {
        let stats = Stats::default();
        assert_eq!(stats.last_activity_ms.load(Ordering::Relaxed), 0);
        stats.record_activity();
        let initial = stats.last_activity_ms.load(Ordering::Relaxed);
        assert!(initial > 0);
        std::thread::sleep(Duration::from_millis(5));
        assert_eq!(stats.last_activity_ms.load(Ordering::Relaxed), initial);
        stats.record_activity();
        assert!(stats.last_activity_ms.load(Ordering::Relaxed) >= initial);
    }

    #[tokio::test]
    async fn network_events_preserve_online_state_and_signal_reconnection() {
        let stats = Stats::default();
        let mut events = stats.network_events().subscribe();
        stats.network_changed("нет сети".into(), false);
        events.changed().await.unwrap();
        assert_eq!(*events.borrow_and_update(), (1, false));
        stats.network_changed("Wi-Fi".into(), true);
        events.changed().await.unwrap();
        assert_eq!(*events.borrow_and_update(), (2, true));
    }

    #[test]
    fn latency_switch_requires_both_samples_to_be_faster() {
        let ms = Duration::from_millis;
        assert!(latency_improved([ms(500), ms(550)], [ms(250), ms(300)]));
        assert!(!latency_improved([ms(500), ms(550)], [ms(250), ms(480)]));
        assert!(!latency_improved([ms(70), ms(80)], [ms(45), ms(50)]));
    }

    #[test]
    fn established_route_survives_isolated_reset() {
        let stats = Stats::default();
        let route = Route::new("kws2.pclead.co.uk", None);
        stats.route_succeeded(2, &route);
        assert!(!stats.established_session_failed(2, &route));
        assert!(stats.confirmed_route(2, &route));
        assert!(!stats.established_session_failed(2, &route));
        assert!(stats.established_session_failed(2, &route));
        assert!(!stats.confirmed_route(2, &route));
    }

    #[test]
    fn confirmed_route_stays_until_it_fails() {
        let stats = Stats::default();
        let saved = Route::new("kws2.offshor.co.uk", None);
        let other = Route::new("kws2.pclead.co.uk", None);
        stats.route_succeeded(2, &saved);
        stats.route_succeeded(2, &other);
        assert_eq!(stats.preferred.lock().unwrap().get(&2), Some(&saved));
        let direct = Route::new("kws2.web.telegram.org", None);
        stats.route_succeeded(2, &direct);
        assert_eq!(stats.preferred.lock().unwrap().get(&2), Some(&saved));
        stats.route_failed(2, &saved);
        stats.route_succeeded(2, &other);
        assert_eq!(stats.preferred.lock().unwrap().get(&2), Some(&other));
        assert_eq!(stats.preferred_route(-2), Some(other));
    }

    #[test]
    fn route_backoff_increases_and_clears_after_real_response() {
        let stats = Stats::default();
        let route = Route::new("test", None);
        stats.route_succeeded(2, &route);
        stats.route_failed(2, &route);
        assert!(stats.preferred.lock().unwrap().get(&2).is_none());
        let first = stats.routes.lock().unwrap()[&route];
        stats.route_failed(2, &route);
        let second = stats.routes.lock().unwrap()[&route];
        assert_eq!(second.0, 2);
        assert!(second.1 > first.1);
        stats.route_succeeded(2, &route);
        assert!(!stats.routes.lock().unwrap().contains_key(&route));
    }

    #[tokio::test]
    async fn client_closing_before_reply_is_a_normal_disconnect() {
        let secret = [42; 16];
        let mut header = [7; 64];
        header[56..60].copy_from_slice(&[0xdd; 4]);
        header[60..62].copy_from_slice(&2i16.to_le_bytes());
        let mut outgoing = client_cipher(&header[8..56], &secret);
        let mut encrypted = header;
        outgoing.apply_keystream(&mut encrypted);
        header[56..].copy_from_slice(&encrypted[56..]);
        let tunnel = Tunnel::new(header, &secret).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut local, _) = listener.accept().await.unwrap();

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (mut ws, mut server) = tokio::join!(
            async {
                let stream = TcpStream::connect(address).await.unwrap();
                tokio_tungstenite::client_async(
                    "ws://localhost/apiws",
                    MaybeTlsStream::Plain(EndpointStream::new(stream, false)),
                )
                .await
                .unwrap()
                .0
            },
            async {
                let (socket, _) = listener.accept().await.unwrap();
                tokio_tungstenite::accept_async(socket).await.unwrap()
            }
        );
        ws.send(Message::Binary(tunnel.init.to_vec().into()))
            .await
            .unwrap();
        let stats = Stats::default();
        let route = Route::new("localhost", None);
        let committed = AtomicBool::new(false);
        let client_probe = async {
            assert!(matches!(
                server.next().await.unwrap().unwrap(),
                Message::Binary(_)
            ));
            let mut packet = vec![4, 0, 0, 0, 1, 2, 3, 4];
            outgoing.apply_keystream(&mut packet);
            client.write_all(&packet).await.unwrap();
            assert!(matches!(
                server.next().await.unwrap().unwrap(),
                Message::Binary(_)
            ));
            client.shutdown().await.unwrap();
            // The upstream is still open; only the application closed the TCP stream.
        };
        let (_, result) = timeout(Duration::from_secs(3), async {
            let received = AtomicBool::new(false);
            tokio::join!(
                client_probe,
                bridge_ws(&mut local, ws, tunnel, &stats, &route, &committed, &received)
            )
        })
        .await
        .unwrap();
        assert_eq!(result, Ok(()));
        assert!(committed.load(Ordering::Relaxed));
        assert!(stats.routes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn early_upstream_close_leaves_client_socket_reusable() {
        let secret = [42; 16];
        let mut header = [7; 64];
        header[56..60].copy_from_slice(&[0xdd; 4]);
        header[60..62].copy_from_slice(&2i16.to_le_bytes());
        let mut outgoing = client_cipher(&header[8..56], &secret);
        let mut encrypted = header;
        outgoing.apply_keystream(&mut encrypted);
        header[56..].copy_from_slice(&encrypted[56..]);
        let tunnel = Tunnel::new(header, &secret).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut local, _) = listener.accept().await.unwrap();

        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let (ws, mut server) = tokio::join!(
            async {
                let stream = TcpStream::connect(address).await.unwrap();
                tokio_tungstenite::client_async(
                    "ws://localhost/apiws",
                    MaybeTlsStream::Plain(EndpointStream::new(stream, false)),
                )
                .await
                .unwrap()
                .0
            },
            async {
                let (socket, _) = listener.accept().await.unwrap();
                tokio_tungstenite::accept_async(socket).await.unwrap()
            }
        );
        server.close(None).await.unwrap();
        let stats = Stats::default();
        let route = Route::new("localhost", None);
        let committed = AtomicBool::new(false);
        let result = timeout(
            Duration::from_secs(3),
            bridge_ws(&mut local, ws, tunnel, &stats, &route, &committed, &AtomicBool::new(false)),
        )
        .await
        .unwrap();
        assert!(result.is_err());
        assert!(!committed.load(Ordering::Relaxed));
        client.write_all(b"still connected").await.unwrap();
        let mut buffer = [0; 15];
        local.read_exact(&mut buffer).await.unwrap();
        assert_eq!(&buffer, b"still connected");
    }

    fn client_cipher(material: &[u8], secret: &[u8; 16]) -> Cipher {
        let mut digest = Sha256::new();
        digest.update(&material[..32]);
        digest.update(secret);
        let key: [u8; 32] = digest.finalize().into();
        Cipher::new(&key.into(), material[32..].into())
    }
    #[tokio::test]
    async fn large_bidirectional_transfer() {
        const PACKETS: usize = 32;
        const PAYLOAD: usize = 256 * 1024;
        let secret = [42; 16];
        let mut header = [7; 64];
        header[56..60].copy_from_slice(&[0xdd; 4]);
        header[60..62].copy_from_slice(&2i16.to_le_bytes());
        let mut client_out = client_cipher(&header[8..56], &secret);
        let mut reversed = header[8..56].to_vec();
        reversed.reverse();
        let mut client_in = client_cipher(&reversed, &secret);
        let mut encrypted = header;
        client_out.apply_keystream(&mut encrypted);
        header[56..].copy_from_slice(&encrypted[56..]);
        let tunnel = Tunnel::new(header, &secret).unwrap();

        let local_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let client = TcpStream::connect(local_listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut local, _) = local_listener.accept().await.unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let connector = async {
            let stream = TcpStream::connect(address).await.unwrap();
            tokio_tungstenite::client_async("ws://localhost/apiws", MaybeTlsStream::Plain(EndpointStream::new(stream, false)))
                .await
                .unwrap()
                .0
        };
        let acceptor = async {
            let (socket, _) = listener.accept().await.unwrap();
            tokio_tungstenite::accept_async(socket).await.unwrap()
        };
        let (mut ws, mut server) = tokio::join!(connector, acceptor);
        ws.send(Message::Binary(tunnel.init.to_vec().into()))
            .await
            .unwrap();
        let stats = Stats::default();
        let route = Route::new("localhost", None);
        let transfer = async {
            let (mut client_read, mut client_write) = client.into_split();
            let send = async {
                for _ in 0..PACKETS {
                    let mut packet = Vec::with_capacity(PAYLOAD + 4);
                    packet.extend_from_slice(&(PAYLOAD as u32).to_le_bytes());
                    packet.resize(PAYLOAD + 4, 0x5a);
                    client_out.apply_keystream(&mut packet);
                    client_write.write_all(&packet).await.unwrap();
                }
            };
            let receive = async {
                let mut packet = vec![0; PAYLOAD];
                for _ in 0..PACKETS {
                    client_read.read_exact(&mut packet).await.unwrap();
                    client_in.apply_keystream(&mut packet);
                    assert!(packet.iter().all(|v| *v == 0x6b));
                }
            };
            tokio::join!(send, receive);
        };
        let echo_server = async {
            let init = match server.next().await.unwrap().unwrap() {
                Message::Binary(init) => init,
                _ => panic!("missing MTProto init"),
            };
            let mut from_client = Cipher::new(init[8..40].into(), init[40..56].into());
            let mut discarded = [0; 64];
            from_client.apply_keystream(&mut discarded);
            let mut reversed = init[8..56].to_vec();
            reversed.reverse();
            let mut to_client = Cipher::new(reversed[..32].into(), reversed[32..].into());
            let (mut sink, mut stream) = server.split();
            let send = async {
                for _ in 0..PACKETS {
                    let mut packet = vec![0x6b; PAYLOAD];
                    to_client.apply_keystream(&mut packet);
                    sink.send(Message::Binary(packet.into())).await.unwrap();
                }
            };
            let receive = async {
                for _ in 0..PACKETS {
                    let packet = match stream.next().await.unwrap().unwrap() {
                        Message::Binary(packet) => packet,
                        _ => panic!("unexpected frame"),
                    };
                    let mut packet = packet.to_vec();
                    from_client.apply_keystream(&mut packet);
                    assert_eq!(&packet[..4], &(PAYLOAD as u32).to_le_bytes());
                    assert!(packet[4..].iter().all(|v| *v == 0x5a));
                }
            };
            tokio::join!(send, receive);
        };
        let begin = tokio::time::Instant::now();
        timeout(Duration::from_secs(30), async {
            let checked = async {
                tokio::join!(transfer, echo_server);
            };
            let committed = AtomicBool::new(false);
            let received = AtomicBool::new(false);
            let (_, outcome) = tokio::join!(
                checked,
                bridge_ws(&mut local, ws, tunnel, &stats, &route, &committed, &received)
            );
            println!("Bridge termination after both transfers: {outcome:?}");
        })
        .await
        .unwrap();
        println!(
            "8 MiB each direction, full duplex verification: {:?}",
            begin.elapsed()
        );
    }

    #[tokio::test]
    #[ignore = "requires direct Telegram connectivity"]
    async fn live_mtproto_roundtrip() {
        let secret = [42; 16];
        let (stop, rx) = watch::channel(false);
        let (ready, port) = std::sync::mpsc::channel();
        let stats = Arc::new(Stats::default());
        let task = tokio::spawn(run(
            0,
            secret,
            rx,
            stats.clone(),
            ready,
            std::env::temp_dir(),
        ));
        let port = tokio::task::spawn_blocking(move || port.recv_timeout(CONNECT))
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        for dc in [2i16, 2, 1, 3, 4, 5, -2] {
            let mut socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                .await
                .unwrap();
            let mut header = [0; 64];
            OsRng.fill_bytes(&mut header);
            header[56..60].copy_from_slice(&[0xdd; 4]);
            header[60..62].copy_from_slice(&dc.to_le_bytes());
            let mut outgoing = client_cipher(&header[8..56], &secret);
            let mut reversed = header[8..56].to_vec();
            reversed.reverse();
            let mut incoming = client_cipher(&reversed, &secret);
            let mut encrypted = header;
            outgoing.apply_keystream(&mut encrypted);
            header[56..].copy_from_slice(&encrypted[56..]);
            socket.write_all(&header).await.unwrap();
            let mut nonce = [0; 16];
            OsRng.fill_bytes(&mut nonce);
            let timestamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_secs()
                << 32;
            let mut packet = Vec::new();
            packet.extend_from_slice(&40u32.to_le_bytes());
            packet.extend_from_slice(&[0; 8]);
            packet.extend_from_slice(&timestamp.to_le_bytes());
            packet.extend_from_slice(&20u32.to_le_bytes());
            packet.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
            packet.extend_from_slice(&nonce);
            outgoing.apply_keystream(&mut packet);
            socket.write_all(&packet).await.unwrap();
            let mut length = [0; 4];
            timeout(Duration::from_secs(20), socket.read_exact(&mut length))
                .await
                .unwrap()
                .unwrap();
            incoming.apply_keystream(&mut length);
            let n = (u32::from_le_bytes(length) & 0x7fffffff) as usize;
            assert!((40..4096).contains(&n), "{n}");
            let mut reply = vec![0; n];
            timeout(IO, socket.read_exact(&mut reply))
                .await
                .unwrap()
                .unwrap();
            incoming.apply_keystream(&mut reply);
            assert_eq!(&reply[20..24], &0x05162463u32.to_le_bytes());
            assert_eq!(&reply[24..40], &nonce);
            println!("DC{dc}: MTProto resPQ received through the same local proxy listener");
            drop(socket);
        }
        let _ = stop.send(true);
        task.await.unwrap();
        println!("{:?}", stats.logs.lock().unwrap());
    }

    #[tokio::test]
    #[ignore = "requires direct Telegram connectivity"]
    async fn live_dc2_via_dc5_front() {
        let mut ws = websocket_route(&Route::fronted(
            "kws2.web.telegram.org",
            None,
            "kws5.web.telegram.org",
        ))
        .await
        .expect("DC2 address should accept kws2 Host with kws5 SNI");
        let secret = [42; 16];
        let mut header = [7; 64];
        header[56..60].copy_from_slice(&[0xdd; 4]);
        header[60..62].copy_from_slice(&2i16.to_le_bytes());
        let mut outgoing = client_cipher(&header[8..56], &secret);
        let mut encrypted = header;
        outgoing.apply_keystream(&mut encrypted);
        header[56..].copy_from_slice(&encrypted[56..]);
        let tunnel = Tunnel::new(header, &secret).unwrap();
        ws.send(Message::Binary(tunnel.init.to_vec().into()))
            .await
            .unwrap();
        let mut nonce = [0; 16];
        OsRng.fill_bytes(&mut nonce);
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            << 32;
        let mut packet = Vec::new();
        packet.extend_from_slice(&40u32.to_le_bytes());
        packet.extend_from_slice(&[0; 8]);
        packet.extend_from_slice(&timestamp.to_le_bytes());
        packet.extend_from_slice(&20u32.to_le_bytes());
        packet.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
        packet.extend_from_slice(&nonce);
        let mut relay = tunnel.to_server;
        relay.apply_keystream(&mut packet);
        ws.send(Message::Binary(packet.into())).await.unwrap();
        let reply = timeout(Duration::from_secs(10), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Message::Binary(data) = reply else {
            panic!("expected binary MTProto reply");
        };
        let mut data = data.to_vec();
        let mut from_server = tunnel.from_server;
        from_server.apply_keystream(&mut data);
        assert!(data.len() > 24, "{}", data.len());
        println!(
            "DC2 MTProto reply via 149.154.170.100: {} bytes",
            data.len()
        );
    }

    #[tokio::test]
    #[ignore = "requires direct Telegram connectivity"]
    async fn live_dc2_via_cloudflare_front() {
        let mut ws = websocket_route(&Route::new("kws2.pclead.co.uk", None))
            .await
            .expect("Cloudflare front should accept DC2 websocket");
        let secret = [42; 16];
        let mut header = [7; 64];
        header[56..60].copy_from_slice(&[0xdd; 4]);
        header[60..62].copy_from_slice(&2i16.to_le_bytes());
        let mut outgoing = client_cipher(&header[8..56], &secret);
        let mut encrypted = header;
        outgoing.apply_keystream(&mut encrypted);
        header[56..].copy_from_slice(&encrypted[56..]);
        let tunnel = Tunnel::new(header, &secret).unwrap();
        ws.send(Message::Binary(tunnel.init.to_vec().into()))
            .await
            .unwrap();
        let mut nonce = [0; 16];
        OsRng.fill_bytes(&mut nonce);
        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            << 32;
        let mut packet = Vec::new();
        packet.extend_from_slice(&40u32.to_le_bytes());
        packet.extend_from_slice(&[0; 8]);
        packet.extend_from_slice(&timestamp.to_le_bytes());
        packet.extend_from_slice(&20u32.to_le_bytes());
        packet.extend_from_slice(&0xbe7e8ef1u32.to_le_bytes());
        packet.extend_from_slice(&nonce);
        let mut relay = tunnel.to_server;
        relay.apply_keystream(&mut packet);
        ws.send(Message::Binary(packet.into())).await.unwrap();
        let reply = timeout(Duration::from_secs(10), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let Message::Binary(data) = reply else {
            panic!("expected binary MTProto reply");
        };
        let mut data = data.to_vec();
        let mut from_server = tunnel.from_server;
        from_server.apply_keystream(&mut data);
        assert!(data.len() > 24, "{}", data.len());
        println!("DC2 MTProto reply via Cloudflare: {} bytes", data.len());
    }
}
