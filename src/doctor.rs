use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use tokio::net::{TcpListener, TcpStream};
use tracing::info;

use crate::carrier::{split_bytes, BoxRx, BoxTx, Carrier};
use crate::config::Config;
use crate::deploy::{self, Pick, Side, Target};
use crate::noise::{Enc, Keys, Mode};

pub const PORT: u16 = 7900;
pub const CONTROL: &str = "rakhsh-doctor/2";

const HANDSHAKE_BUDGET: Duration = Duration::from_secs(6);
const DGRAM_BUDGET: Duration = Duration::from_secs(12);
const DGRAM_BURST: usize = 32;
const DGRAM_IDLE: Duration = Duration::from_secs(1);
const RECORD: usize = 16 * 1024;
const SETTLE: Duration = Duration::from_millis(400);
const PINGS: u32 = 10;
const PING_GAP: Duration = Duration::from_millis(50);
const PING_WAIT: Duration = Duration::from_secs(2);
const CONTROL_IDLE: Duration = Duration::from_secs(120);
const APPLY_BUDGET: Duration = Duration::from_secs(90);
const SETTLE_BUDGET: Duration = Duration::from_secs(75);
const RECOVER_BUDGET: Duration = Duration::from_secs(30);
const VERDICT_BUDGET: Duration = Duration::from_secs(150);
const RETRY: Duration = Duration::from_secs(3);
const PAGE_TRIPS: f64 = 6.0;
const PAGE_DOWN_MBIT: f64 = 32.0;
const PAGE_UP_MBIT: f64 = 4.0;

pub const STREAM_CARRIERS: &[&str] = &["tcp", "tls", "ws", "wss", "quic", "quicv2", "kcp"];
pub const RAW_CARRIERS: &[&str] = &["faketcp", "l2tcp", "icmp"];
pub const DATAGRAM_CARRIERS: &[&str] = &[
    "shabdiz-udp",
    "shabdiz-tcp",
    "shabdiz-gre",
    "shabdiz-gre6",
    "shabdiz-ipip",
    "shabdiz-6to4",
    "shabdiz-etherip",
    "shabdiz-l2tp",
    "shabdiz-mpls",
    "shabdiz-esp",
    "shabdiz-l2",
    "shabdiz-braid",
];

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub const PROTOCOLS: &[(u8, &str)] = &[
    (4, "IPv4-in-IPv4"),
    (41, "IPv6-in-IPv4"),
    (47, "GRE"),
    (50, "ESP"),
    (97, "ETHERIP"),
    (115, "L2TP"),
    (137, "MPLS-in-IP"),
];

#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub carrier: String,
    pub port: u16,
    pub reached: bool,
    pub handshook: bool,
    pub held: bool,
    pub up: f64,
    pub down: Option<f64>,
    pub rtts: Vec<f64>,
    pub pings: u32,
    pub note: String,
}

pub fn millis(m: f64) -> String {
    if m < 10.0 {
        format!("{m:.1} ms")
    } else {
        format!("{m:.0} ms")
    }
}

pub fn header() -> String {
    format!(
        "  {:<13} {:<13}{:>14}{:>14}{:>9}{:>9}{:>9}  note",
        "carrier", "state", "to entry", "to exit", "ping", "jitter", "page"
    )
}

impl Verdict {
    fn blank(carrier: &str) -> Verdict {
        Verdict {
            carrier: carrier.to_string(),
            port: 0,
            reached: false,
            handshook: false,
            held: false,
            up: 0.0,
            down: None,
            rtts: Vec::new(),
            pings: 0,
            note: String::new(),
        }
    }

    fn refused(carrier: &str, why: impl std::fmt::Display) -> Verdict {
        let mut v = Verdict::blank(carrier);
        v.note = why.to_string();
        v
    }

    pub fn usable(&self) -> bool {
        self.handshook && self.held
    }

    fn sorted(&self) -> Vec<f64> {
        let mut v = self.rtts.clone();
        v.sort_by(f64::total_cmp);
        v
    }

    pub fn ping(&self) -> Option<f64> {
        let v = self.sorted();
        (!v.is_empty()).then(|| v[v.len() / 2])
    }

    pub fn p90(&self) -> Option<f64> {
        let v = self.sorted();
        (!v.is_empty()).then(|| v[(v.len() * 9).div_ceil(10).saturating_sub(1)])
    }

    pub fn jitter(&self) -> Option<f64> {
        (self.rtts.len() >= 2).then(|| {
            self.rtts
                .windows(2)
                .map(|w| (w[1] - w[0]).abs())
                .sum::<f64>()
                / (self.rtts.len() - 1) as f64
        })
    }

    pub fn lost(&self) -> u32 {
        self.pings.saturating_sub(self.rtts.len() as u32)
    }

    pub fn toward(&self, entry_here: bool) -> (Option<f64>, Option<f64>) {
        if entry_here {
            (self.down, Some(self.up))
        } else {
            (Some(self.up), self.down)
        }
    }

    pub fn page(&self, entry_here: bool) -> Option<f64> {
        if !self.usable() {
            return None;
        }
        let (to_entry, to_exit) = self.toward(entry_here);
        let (to_entry, to_exit) = (to_entry?, to_exit?);
        if to_entry <= 0.0 || to_exit <= 0.0 {
            return None;
        }
        Some(PAGE_TRIPS * self.p90()? / 1000.0 + PAGE_DOWN_MBIT / to_entry + PAGE_UP_MBIT / to_exit)
    }

    pub fn state(&self) -> &'static str {
        if self.usable() {
            "ok"
        } else if self.handshook && (self.up > 0.0 || self.down.is_some_and(|d| d > 0.0)) {
            "one way"
        } else if self.handshook {
            "cut"
        } else if self.reached {
            "no handshake"
        } else {
            "unreachable"
        }
    }

    pub fn line(&self, entry_here: bool) -> String {
        let (to_entry, to_exit) = self.toward(entry_here);
        let mbit = |m: Option<f64>| match m {
            Some(m) if m > 0.0 => format!("{m:.1} Mbit/s"),
            Some(_) if self.handshook => "0".to_string(),
            _ => "-".to_string(),
        };
        let ms = |m: Option<f64>| m.map_or("-".to_string(), millis);
        let jitter = self
            .jitter()
            .map_or("-".to_string(), |j| format!("{j:.1} ms"));
        let page = self
            .page(entry_here)
            .map_or("-".to_string(), |p| format!("{p:.2} s"));
        let mut note = self.note.clone();
        if self.lost() > 0 && self.handshook && !self.rtts.is_empty() {
            let lost = format!("{} of {} pings unanswered", self.lost(), self.pings);
            note = if note.is_empty() {
                lost
            } else {
                format!("{lost}; {note}")
            };
        }
        format!(
            "  {:<13} {:<13}{:>14}{:>14}{:>9}{:>9}{:>9}  {}",
            self.carrier,
            self.state(),
            mbit(to_entry),
            mbit(to_exit),
            ms(self.ping()),
            jitter,
            page,
            note
        )
        .trim_end()
        .to_string()
    }
}

pub const CEILING: Duration = Duration::from_secs(300);

pub struct Plan {
    pub carriers: Vec<String>,
    pub ports: Vec<u16>,
    pub seconds: u64,
    pub protocols: bool,
}

fn port_class(carrier: &str) -> &'static str {
    if crate::dgram::is_datagram(carrier) || deploy::raw(carrier) {
        "raw"
    } else if matches!(carrier, "quic" | "quicv2" | "kcp") {
        "udp"
    } else {
        "tcp"
    }
}

impl Plan {
    pub fn new(
        only: &[String],
        seconds: u64,
        protocols: bool,
        control: u16,
        avoid: &[u16],
    ) -> Result<Plan> {
        let asked: Vec<(String, Option<u16>)> = if only.is_empty() {
            STREAM_CARRIERS
                .iter()
                .map(|s| (s.to_string(), None))
                .collect()
        } else {
            let mut v = Vec::new();
            for spec in only {
                let (name, port) = match spec.split_once(':') {
                    Some((n, p)) => (
                        n,
                        Some(p.parse::<u16>().ok().filter(|p| *p != 0).with_context(|| {
                            format!("--carrier {spec}: {p:?} is not a port number")
                        })?),
                    ),
                    None => (spec.as_str(), None),
                };
                if name == "spoof" {
                    bail!(
                        "spoof needs forged source addresses (spoof_src_ip, spoof_peer_src) that \
                         the doctor cannot choose for you; measure it with `rakhsh spoof-test`"
                    );
                }
                if !known(name) {
                    bail!("{name:?} is not a carrier rakhsh has");
                }
                v.push((name.to_string(), port));
            }
            v
        };
        let fixed: Vec<u16> = asked.iter().filter_map(|(_, p)| *p).collect();
        let mut carriers = Vec::new();
        let mut ports: Vec<u16> = Vec::new();
        let mut next = control;
        for (name, port) in asked {
            let port = match port {
                Some(p) => p,
                None => loop {
                    next = next
                        .checked_add(1)
                        .context("the control port leaves no room for the carriers above it")?;
                    if !avoid.contains(&next) && !fixed.contains(&next) && !ports.contains(&next) {
                        break next;
                    }
                },
            };
            if port == control {
                bail!("{name} cannot be measured on {port}: that is the control port");
            }
            if let Some(j) = carriers
                .iter()
                .zip(&ports)
                .position(|(c, p): (&String, &u16)| {
                    *p == port && port_class(c) == port_class(&name)
                })
            {
                bail!(
                    "{name} and {} would share {} port {port}; give each its own port",
                    carriers[j],
                    port_class(&name).to_uppercase()
                );
            }
            carriers.push(name);
            ports.push(port);
        }
        let plan = Plan {
            carriers,
            ports,
            seconds,
            protocols,
        };
        if plan.budget() > CEILING {
            bail!(
                "that plan would take about {}s; keep a run under {}s by lowering --seconds \
                 or naming fewer carriers",
                plan.budget().as_secs(),
                CEILING.as_secs()
            );
        }
        Ok(plan)
    }

    pub fn budget(&self) -> Duration {
        let one_way = Duration::from_secs(self.seconds);
        let pings = (PING_GAP + Duration::from_millis(100)) * PINGS;
        self.carriers
            .iter()
            .map(|c| {
                if crate::dgram::is_datagram(c) {
                    one_way + HANDSHAKE_BUDGET + SETTLE
                } else {
                    one_way * 2 + HANDSHAKE_BUDGET + SETTLE + pings
                }
            })
            .sum::<Duration>()
            + if self.protocols {
                Duration::from_secs(self.seconds.min(6)) + SETTLE
            } else {
                Duration::ZERO
            }
    }

    pub fn privileged(&self) -> Vec<&str> {
        self.carriers
            .iter()
            .filter(|c| needs_root(c))
            .map(|c| c.as_str())
            .collect()
    }
}

pub fn held_ports(cfg: &Config) -> Vec<u16> {
    cfg.tunnel_listen
        .iter()
        .chain(cfg.tunnel_connect.iter())
        .chain(cfg.link.iter().map(|l| &l.addr))
        .filter_map(|a| a.rsplit_once(':').and_then(|(_, p)| p.parse().ok()))
        .collect()
}

pub fn known(name: &str) -> bool {
    STREAM_CARRIERS.contains(&name)
        || RAW_CARRIERS.contains(&name)
        || DATAGRAM_CARRIERS.contains(&name)
}

pub fn needs_root(name: &str) -> bool {
    RAW_CARRIERS.contains(&name)
        || matches!(
            name,
            "shabdiz-gre"
                | "shabdiz-gre6"
                | "shabdiz-esp"
                | "shabdiz-ipip"
                | "shabdiz-6to4"
                | "shabdiz-etherip"
                | "shabdiz-l2tp"
                | "shabdiz-mpls"
                | "shabdiz-l2"
                | "shabdiz-braid"
        )
}

pub fn needs_public_address(name: &str) -> bool {
    matches!(
        name,
        "shabdiz-gre"
            | "shabdiz-gre6"
            | "shabdiz-esp"
            | "shabdiz-ipip"
            | "shabdiz-6to4"
            | "shabdiz-etherip"
            | "shabdiz-l2tp"
            | "shabdiz-mpls"
            | "shabdiz-braid"
    )
}

pub fn private_source(peer: &str) -> Option<Ipv4Addr> {
    let host = peer.rsplit_once(':').map_or(peer, |(h, _)| h);
    let addr: Ipv4Addr = host.parse().ok()?;
    if addr.is_private() || addr.is_loopback() {
        return None;
    }
    let sock = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.connect((addr, 9)).ok()?;
    match sock.local_addr().ok()? {
        std::net::SocketAddr::V4(a) if a.ip().is_private() => Some(*a.ip()),
        _ => None,
    }
}

fn probe_config(base: &Config, carrier: &str, port: u16, peer: Option<&str>) -> Config {
    let mut cfg = base.clone();
    cfg.carrier = Some(carrier.to_string());
    cfg.lanes = Some(1);
    cfg.link.clear();
    cfg.backup_connect.clear();
    cfg.forward.clear();
    cfg.inbound.clear();
    cfg.outbound.clear();
    cfg.dns = None;
    cfg.openvpn = None;
    cfg.tunnel_listen = Some(format!("0.0.0.0:{port}"));
    cfg.tunnel_connect = peer.map(|p| p.to_string());
    cfg
}

async fn lane(carrier: &Carrier, addr: &str) -> Result<(BoxTx, BoxRx)> {
    tokio::time::timeout(HANDSHAKE_BUDGET, carrier.dial(addr))
        .await
        .context("the carrier did not answer in time")?
}

async fn push(enc: &Enc, tx: &mut BoxTx, seconds: u64) -> Result<u64> {
    let payload = vec![0u8; RECORD];
    let until = Instant::now() + Duration::from_secs(seconds);
    let mut sent = 0u64;
    while Instant::now() < until {
        let mut rec = payload.clone();
        enc.seal_in_place(&mut rec);
        let n = rec.len() as u64;
        match tx.send(rec).await {
            Ok(()) => sent += n,
            Err(e) => bail!("the lane stopped carrying data after {sent} bytes: {e}"),
        }
    }
    tx.flush().await.ok();
    Ok(sent)
}

fn span(first: Option<Instant>, last: Option<Instant>) -> u64 {
    match (first, last) {
        (Some(a), Some(b)) => b.duration_since(a).as_micros() as u64,
        _ => 0,
    }
}

pub fn rate(bytes: u64, span_us: u64, seconds: u64) -> f64 {
    let secs = if span_us >= 500_000 {
        span_us as f64 / 1_000_000.0
    } else {
        seconds.max(1) as f64
    };
    bytes as f64 * 8.0 / secs / 1_000_000.0
}

async fn drain(enc: &Enc, rx: &mut BoxRx, seconds: u64) -> (u64, u64) {
    let until = Instant::now() + Duration::from_secs(seconds) + HANDSHAKE_BUDGET + SETTLE;
    let (mut got, mut first, mut last) = (0u64, None, None);
    while Instant::now() < until {
        let left = until.saturating_duration_since(Instant::now());
        match tokio::time::timeout(left, rx.recv()).await {
            Ok(Ok(rec)) => {
                let len = rec.len() as u64;
                if enc.open_bytes(rec).is_err() {
                    break;
                }
                got += len;
                let now = Instant::now();
                first.get_or_insert(now);
                last = Some(now);
            }
            _ => break,
        }
    }
    (got, span(first, last))
}

async fn answer(enc: &Enc, tx: &mut BoxTx, rx: &mut BoxRx, seconds: u64) -> (u64, u64) {
    let until = Instant::now()
        + (PING_WAIT + PING_GAP) * PINGS
        + Duration::from_secs(seconds)
        + HANDSHAKE_BUDGET;
    let (mut got, mut first, mut last) = (0u64, None, None);
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let rec = match tokio::time::timeout(left, rx.recv()).await {
            Ok(Ok(rec)) => rec,
            _ => break,
        };
        let len = rec.len() as u64;
        let Ok(plain) = enc.open_bytes(rec) else {
            break;
        };
        match plain.first() {
            Some(b'P') => {
                let mut echo = plain.to_vec();
                enc.seal_in_place(&mut echo);
                if tx.send(echo).await.is_err() || tx.flush().await.is_err() {
                    break;
                }
            }
            Some(b'T') => {
                push(enc, tx, seconds).await.ok();
                break;
            }
            _ => {
                got += len;
                let now = Instant::now();
                first.get_or_insert(now);
                last = Some(now);
            }
        }
    }
    (got, span(first, last))
}

async fn ping(enc: &Enc, tx: &mut BoxTx, rx: &mut BoxRx) -> Vec<f64> {
    let mut rtts = Vec::new();
    for i in 0..PINGS {
        let mut rec = vec![b'P'];
        rec.extend_from_slice(&i.to_be_bytes());
        let want = rec.clone();
        enc.seal_in_place(&mut rec);
        let sent = Instant::now();
        if tx.send(rec).await.is_err() || tx.flush().await.is_err() {
            break;
        }
        let until = sent + PING_WAIT;
        loop {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            match tokio::time::timeout(left, rx.recv()).await {
                Ok(Ok(r)) => match enc.open_bytes(r) {
                    Ok(p) if p[..] == want[..] => {
                        rtts.push(sent.elapsed().as_secs_f64() * 1000.0);
                        break;
                    }
                    Ok(_) => continue,
                    Err(_) => return rtts,
                },
                _ => break,
            }
        }
        tokio::time::sleep(PING_GAP).await;
    }
    rtts
}

async fn turn(enc: &Enc, tx: &mut BoxTx) -> Result<()> {
    let mut rec = vec![b'T'];
    enc.seal_in_place(&mut rec);
    tx.send(rec).await?;
    tx.flush().await?;
    Ok(())
}

async fn measure_dgram(base: &Config, carrier: &str, peer: &str, seconds: u64) -> Verdict {
    let mut cfg = probe_config(base, carrier, 0, Some(peer));
    cfg.peer_ip = peer.rsplit_once(':').map(|(host, _)| host.to_string());
    let handle = match tokio::time::timeout(DGRAM_BUDGET, crate::dgram::open(&cfg, true)).await {
        Ok(Ok((handle, _))) => handle,
        Ok(Err(e)) => return Verdict::refused(carrier, first_line(&format!("{e:#}"))),
        Err(_) => return Verdict::refused(carrier, "the carrier did not answer in time"),
    };
    let payload = vec![0u8; handle.payload_mtu().clamp(64, 1400)];
    let until = Instant::now() + Duration::from_secs(seconds);
    while Instant::now() < until && !handle.is_closed() {
        for _ in 0..DGRAM_BURST {
            handle.send(1, &payload);
        }
        tokio::task::yield_now().await;
    }
    let mut v = Verdict::blank(carrier);
    v.reached = true;
    v.handshook = true;
    v
}

async fn accept_dgram(
    base: &Config,
    carrier: &str,
    port: u16,
    seconds: u64,
    from: IpAddr,
) -> Result<u64> {
    let mut cfg = probe_config(base, carrier, port, None);
    cfg.peer_ip = Some(from.to_string());
    let (handle, _) = tokio::time::timeout(
        DGRAM_BUDGET + Duration::from_secs(seconds),
        crate::dgram::open(&cfg, false),
    )
    .await
    .context("the peer never completed a shabdiz handshake")??;
    let hard = Instant::now() + Duration::from_secs(seconds) + DGRAM_BUDGET;
    let mut got = 0u64;
    let mut batch = Vec::with_capacity(64);
    loop {
        let left = hard.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let wait = if got == 0 { left } else { DGRAM_IDLE.min(left) };
        match tokio::time::timeout(wait, handle.recv_batch(&mut batch, 64)).await {
            Ok(0) | Err(_) => break,
            Ok(_) => got += batch.iter().map(|(_, p)| p.len() as u64).sum::<u64>(),
        }
    }
    Ok(got)
}

pub async fn measure(base: &Config, carrier: &str, peer: &str, seconds: u64) -> Verdict {
    let mut v = measure_inner(base, carrier, peer, seconds).await;
    if !v.usable() && needs_public_address(carrier) {
        if let Some(local) = private_source(peer) {
            v.note = nat_note(local, &v.note);
        }
    }
    v
}

fn nat_note(local: Ipv4Addr, had: &str) -> String {
    let because = if had.is_empty() {
        String::new()
    } else {
        format!(" ({had})")
    };
    format!(
        "this host sends from {local}, a translated address{because}. On a home or mobile \
         connection that is the reason: with no ports to translate, the far end cannot address \
         one host behind a shared one. One address per host, as a cloud instance has, works."
    )
}

async fn measure_inner(base: &Config, carrier: &str, peer: &str, seconds: u64) -> Verdict {
    if crate::dgram::is_datagram(carrier) {
        return measure_dgram(base, carrier, peer, seconds).await;
    }
    let cfg = probe_config(base, carrier, 0, Some(peer));
    let built = match Carrier::from_cfg(&cfg) {
        Ok(c) => c,
        Err(e) => return Verdict::refused(carrier, e),
    };
    let keys = match Keys::from_cfg(&cfg) {
        Ok(k) => k,
        Err(e) => return Verdict::refused(carrier, e),
    };
    let peer_key = match cfg.peer_key() {
        Ok(k) => k,
        Err(e) => return Verdict::refused(carrier, e),
    };

    let (mut tx, mut rx) = match lane(&built, peer).await {
        Ok(v) => v,
        Err(e) => return Verdict::refused(carrier, first_line(&e.to_string())),
    };
    let mut v = Verdict::blank(carrier);
    v.reached = true;

    let enc = match tokio::time::timeout(
        HANDSHAKE_BUDGET,
        keys.connect_to(&peer_key, &mut *tx, &mut *rx),
    )
    .await
    {
        Ok(Ok(e)) => e,
        Ok(Err(e)) => {
            v.note = first_line(&e.to_string());
            return v;
        }
        Err(_) => {
            v.note = "reached the peer but the handshake never completed".into();
            return v;
        }
    };
    v.handshook = true;

    v.rtts = ping(&enc, &mut tx, &mut rx).await;
    v.pings = PINGS;
    if let Err(e) = push(&enc, &mut tx, seconds).await {
        v.note = first_line(&e.to_string());
        return v;
    }
    if let Err(e) = turn(&enc, &mut tx).await {
        v.note = format!("the lane closed before the far end could answer: {e}");
        return v;
    }
    let (got, span) = drain(&enc, &mut rx, seconds).await;
    v.down = Some(rate(got, span, seconds));
    v
}

fn first_line(s: &str) -> String {
    s.lines().next().unwrap_or(s).trim().to_string()
}

struct Control {
    tx: BoxTx,
    rx: BoxRx,
    enc: Enc,
}

impl Control {
    async fn send(&mut self, msg: &str) -> Result<()> {
        let mut rec = msg.as_bytes().to_vec();
        self.enc.seal_in_place(&mut rec);
        self.tx.send(rec).await?;
        self.tx.flush().await?;
        Ok(())
    }

    async fn recv(&mut self, wait: Duration) -> Result<String> {
        let rec = tokio::time::timeout(wait, self.rx.recv())
            .await
            .map_err(|_| anyhow!("the far end went quiet"))?
            .context("the control connection closed")?;
        let plain = self.enc.open_bytes(rec)?;
        Ok(String::from_utf8_lossy(&plain).into_owned())
    }
}

fn control_keys(base: &Config) -> Result<Keys> {
    let mut keys = Keys::from_cfg(base)?;
    keys.mode = Mode::Full;
    keys.resume = false;
    Ok(keys)
}

pub fn host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn control_listener(port: u16) -> Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let dual = (|| -> std::io::Result<std::net::TcpListener> {
        let s = Socket::new(Domain::IPV6, Type::STREAM, Some(Protocol::TCP))?;
        s.set_only_v6(false)?;
        s.set_reuse_address(true)?;
        s.bind(&std::net::SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port)).into())?;
        s.listen(16)?;
        Ok(s.into())
    })();
    let l = match dual {
        Ok(l) => l,
        Err(_) => std::net::TcpListener::bind(("0.0.0.0", port))
            .with_context(|| format!("binding the doctor control port {port}"))?,
    };
    l.set_nonblocking(true)?;
    Ok(TcpListener::from_std(l)?)
}

pub struct Serving {
    pub once: bool,
    pub deploy: Option<Target>,
}

pub async fn serve(base: &Config, port: u16, how: Serving) -> Result<()> {
    let listener = control_listener(port)?;
    info!(
        "doctor: waiting on tcp {port} for the other end of this pair to drive the tests{}",
        if how.deploy.is_some() {
            ", and allowing it to deploy what it measures"
        } else {
            ""
        }
    );
    loop {
        let (sock, from) = listener.accept().await.context("accepting a doctor peer")?;
        let ip = from.ip().to_canonical();
        let (admitted, done) = session(base, sock, ip, &how).await;
        if !admitted {
            info!("doctor: {from} does not hold this pair's key, so it was turned away");
            continue;
        }
        match &done {
            Ok(()) => info!("doctor: {ip} finished"),
            Err(e) => info!("doctor: the run from {ip} ended: {e:#}"),
        }
        if how.once {
            return done;
        }
    }
}

async fn session(
    base: &Config,
    sock: TcpStream,
    from: IpAddr,
    how: &Serving,
) -> (bool, Result<()>) {
    sock.set_nodelay(true).ok();
    let (mut tx, mut rx) = split_bytes(sock);
    let keys = match control_keys(base) {
        Ok(k) => k,
        Err(e) => return (false, Err(e)),
    };
    let enc = match tokio::time::timeout(HANDSHAKE_BUDGET, keys.accept(&mut *tx, &mut *rx)).await {
        Ok(Ok((enc, _))) => enc,
        _ => return (false, Ok(())),
    };
    let mut ctl = Control { tx, rx, enc };
    (true, converse(base, &mut ctl, from, how).await)
}

async fn converse(base: &Config, ctl: &mut Control, from: IpAddr, how: &Serving) -> Result<()> {
    ctl.send(&format!(
        "{CONTROL} deploy={}",
        if how.deploy.is_some() { "yes" } else { "no" }
    ))
    .await?;
    loop {
        let Ok(msg) = ctl.recv(CONTROL_IDLE).await else {
            break;
        };
        let (head, body) = msg.split_once('\n').unwrap_or((msg.as_str(), ""));
        let mut parts = head.split_whitespace();
        match parts.next() {
            Some("CARRIER") => {
                let name = parts.next().unwrap_or_default().to_string();
                let port: u16 = parts.next().unwrap_or("0").parse().unwrap_or(0);
                let seconds: u64 = parts.next().unwrap_or("5").parse().unwrap_or(5).min(60);
                let reply = match accept_one(base, &name, port, seconds, from).await {
                    Ok((bytes, span)) => format!("GOT {bytes} {span}"),
                    Err(e) => format!("FAILED {}", first_line(&e.to_string())),
                };
                ctl.send(&reply).await?;
            }
            Some("PROTOS") => {
                let seconds: u64 = parts.next().unwrap_or("4").parse().unwrap_or(4).min(10);
                let counts = watch_protocols(&base.token, seconds).await;
                let body = counts
                    .iter()
                    .map(|(n, seen, note)| {
                        if note.is_empty() {
                            format!("{n}={seen}")
                        } else {
                            format!("{n}=!{note}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                ctl.send(&format!("PROTOS {body}")).await?;
            }
            Some("DEPLOY") => far_deploy(base, ctl, from, how.deploy.as_ref(), body).await?,
            Some("DONE") | None => break,
            Some(other) => ctl.send(&format!("FAILED unknown request {other}")).await?,
        }
    }
    Ok(())
}

async fn far_deploy(
    base: &Config,
    ctl: &mut Control,
    from: IpAddr,
    target: Option<&Target>,
    body: &str,
) -> Result<()> {
    let Some(target) = target else {
        ctl.send("FAILED this end was started without --deploy, so its config stays as it is")
            .await?;
        return Ok(());
    };
    let far = from.to_string();
    let ready = (|| {
        if crate::links::dialing(base) {
            bail!("this end dials in the tunnel, so it is the one to run --peer");
        }
        let picks = deploy::decode(body)?;
        deploy::prepare(
            &target.path,
            &picks,
            &Side {
                dialing: false,
                far: &far,
                lanes: 0,
            },
        )
    })();
    let (text, next) = match ready {
        Ok(r) => r,
        Err(e) => {
            ctl.send(&format!("FAILED {}", first_line(&format!("{e:#}"))))
                .await?;
            return Ok(());
        }
    };
    let applied = match deploy::commit(target, &text) {
        Ok(a) => a,
        Err(e) => {
            ctl.send(&format!("FAILED {}", first_line(&format!("{e:#}"))))
                .await?;
            return Ok(());
        }
    };
    info!(
        "doctor: wrote {} and {}",
        target.path.display(),
        applied.describe()
    );
    ctl.send(&format!("APPLIED {}", applied.describe())).await?;
    let verdict = ctl.recv(VERDICT_BUDGET).await.unwrap_or_default();
    let keep = match verdict.trim() {
        "KEEP" => true,
        "ROLLBACK" => false,
        _ => !applied.managed() || deploy::settle(&next, SETTLE).await.is_ok(),
    };
    if keep {
        info!("doctor: kept the new config");
        ctl.send("KEPT").await.ok();
        return Ok(());
    }
    match deploy::rollback(&applied) {
        Ok(()) => {
            info!("doctor: went back to the earlier config");
            ctl.send("ROLLED BACK").await.ok();
            Ok(())
        }
        Err(e) => {
            ctl.send(&format!("FAILED {}", first_line(&format!("{e:#}"))))
                .await
                .ok();
            Err(e)
        }
    }
}

async fn accept_one(
    base: &Config,
    carrier: &str,
    port: u16,
    seconds: u64,
    from: IpAddr,
) -> Result<(u64, u64)> {
    if port == 0 || !known(carrier) || carrier == "spoof" {
        bail!("{carrier:?} on port {port} is not something this doctor measures");
    }
    if crate::dgram::is_datagram(carrier) {
        return Ok((accept_dgram(base, carrier, port, seconds, from).await?, 0));
    }
    let cfg = probe_config(base, carrier, port, None);
    let built = Carrier::from_cfg(&cfg).with_context(|| format!("building {carrier}"))?;
    let keys = Keys::from_cfg(&cfg)?;
    let any = if from.is_ipv6() { "[::]" } else { "0.0.0.0" };
    let bound = built
        .bind(&format!("{any}:{port}"))
        .await
        .with_context(|| format!("binding {carrier} on {port}"))?;

    let (mut tx, mut rx) = tokio::time::timeout(HANDSHAKE_BUDGET * 2, bound.accept())
        .await
        .context("no lane arrived")??;
    let (enc, _) = tokio::time::timeout(HANDSHAKE_BUDGET, keys.accept(&mut *tx, &mut *rx))
        .await
        .context("the lane never finished its handshake")??;
    Ok(answer(&enc, &mut tx, &mut rx, seconds).await)
}

pub struct Report {
    pub verdicts: Vec<Verdict>,
    pub protocols: Vec<(u8, String, usize, String)>,
    pub entry_here: bool,
}

impl Report {
    pub fn ordered(&self) -> Vec<&Verdict> {
        let page = |v: &Verdict| v.page(self.entry_here).unwrap_or(f64::MAX);
        let mut lanes: Vec<&Verdict> = self
            .verdicts
            .iter()
            .filter(|v| v.usable() && !crate::dgram::is_datagram(&v.carrier))
            .collect();
        lanes.sort_by(|a, b| page(a).total_cmp(&page(b)));
        let mut dgram: Vec<&Verdict> = self
            .verdicts
            .iter()
            .filter(|v| v.usable() && crate::dgram::is_datagram(&v.carrier))
            .collect();
        dgram.sort_by(|a, b| b.up.total_cmp(&a.up));
        lanes.extend(dgram);
        lanes
    }

    pub fn crossing(&self) -> Vec<String> {
        self.protocols
            .iter()
            .filter(|(_, _, seen, note)| *seen > 0 && note.is_empty())
            .map(|(n, name, _, _)| format!("{name} ({n})"))
            .collect()
    }

    pub fn picks(&self, base: &Config) -> Vec<Pick> {
        deploy::choose(
            self.ordered()
                .into_iter()
                .filter(|v| !crate::dgram::is_datagram(&v.carrier))
                .map(|v| (v.carrier.as_str(), v.port)),
            base,
        )
    }

    pub fn config(&self, base: &Config, peer: &str, dialing: bool) -> String {
        let good = self.ordered();
        if good.is_empty() {
            return String::from(
                "# No carrier completed a handshake and held it.\n\
                 # Nothing here would work: try other carriers, or other ports for those that use one.\n",
            );
        }
        let mut s = String::from(
            "# Measured on this path, best first: the primary opened a page fastest, and\n\
             # the rest are fallbacks in the same order, each on the port it was measured on.\n",
        );
        let crossing = self.crossing();
        if !crossing.is_empty() {
            s.push_str(&format!(
                "# IP protocols that also crossed: {}\n",
                crossing.join(", ")
            ));
        }
        s.push_str(&if dialing {
            "# This side dials, so each address is where to connect. The side that \
             accepts\n# needs the same carriers with its own bind addresses.\n"
                .to_string()
        } else {
            "# This side accepts lanes, so each address is where to bind. The side that \
             dials\n# needs the same carriers pointed at this host.\n"
                .to_string()
        });
        let picks = self.picks(base);
        let dgram: Vec<&str> = good
            .iter()
            .filter(|v| crate::dgram::is_datagram(&v.carrier))
            .map(|v| v.carrier.as_str())
            .collect();
        if !picks.is_empty() {
            let section = deploy::section(
                &picks,
                &Side {
                    dialing,
                    far: peer,
                    lanes: base.lanes.unwrap_or(4),
                },
            );
            s.push_str(&section.top);
            if !dgram.is_empty() {
                s.push_str(&format!(
                    "# Datagram carriers that also held: {}. One of them replaces the lanes \
                     and is set up by hand.\n",
                    dgram.join(", ")
                ));
            }
            s.push_str(&section.links);
            return s;
        }
        let carrier = dgram[0];
        s.push_str(&format!("carrier = \"{carrier}\"\n"));
        let addr = if dialing {
            host_port(peer, good[0].port)
        } else {
            format!("0.0.0.0:{}", good[0].port)
        };
        s.push_str(&format!(
            "{} = \"{addr}\"\n",
            if dialing {
                "tunnel_connect"
            } else {
                "tunnel_listen"
            }
        ));
        if matches!(carrier, "shabdiz-gre" | "shabdiz-esp" | "shabdiz-l2") {
            s.push_str(&format!(
                "peer_ip = \"{peer}\"\n# this carrier forges its own packets, so the far end \
                 needs peer_ip pointed back here\n"
            ));
        }
        s.push_str(
            "\n# A datagram carrier replaces the lane machinery: it reads no lanes and no\n\
             # [[link]]s, and carries exactly one udp forward. The one below is a\n\
             # placeholder, so change it to what this tunnel should carry.\n\
             # The carriers that also held, in measured order: ",
        );
        let rest: Vec<&str> = dgram.iter().skip(1).copied().collect();
        s.push_str(&if rest.is_empty() {
            "none.\n".to_string()
        } else {
            format!("{}.\n", rest.join(", "))
        });
        s.push_str(
            "\n[[forward]]\nlisten = \"0.0.0.0:1194\"\ntarget = \"127.0.0.1:1194\"\n\
             udp = true\n",
        );
        s
    }
}

fn finish(v: &mut Verdict) {
    if !v.handshook {
        return;
    }
    v.held = match v.down {
        Some(d) => v.up > 0.0 && d > 0.0,
        None => v.up > 0.0,
    };
    if !v.held && v.note.is_empty() {
        v.note = match (v.up > 0.0, v.down.is_some_and(|d| d > 0.0)) {
            (true, false) => "data crossed toward the far end only".into(),
            (false, true) => "data crossed toward this end only".into(),
            _ => "handshake completed, then no data arrived at the far end".into(),
        };
    }
}

pub struct Session {
    ctl: Control,
    host: String,
    pub deploy_ok: bool,
}

pub async fn connect(base: &Config, peer: &str, port: u16, wait: Duration) -> Result<Session> {
    let until = Instant::now() + wait;
    loop {
        match connect_once(base, peer, port).await {
            Ok(s) => return Ok(s),
            Err(e) if Instant::now() + RETRY < until => {
                info!("doctor: {e:#}; trying again");
                tokio::time::sleep(RETRY).await;
            }
            Err(e) => return Err(e),
        }
    }
}

async fn connect_once(base: &Config, peer: &str, port: u16) -> Result<Session> {
    let control = host_port(peer, port);
    let sock = tokio::time::timeout(HANDSHAKE_BUDGET, TcpStream::connect(&control))
        .await
        .map_err(|_| anyhow!("no answer from the doctor on {control}"))?
        .with_context(|| format!("reaching the doctor on {control}"))?;
    sock.set_nodelay(true).ok();
    let (mut tx, mut rx) = split_bytes(sock);
    let keys = control_keys(base)?;
    let peer_key = base.peer_key()?;
    let enc = tokio::time::timeout(
        HANDSHAKE_BUDGET,
        keys.connect_to(&peer_key, &mut *tx, &mut *rx),
    )
    .await
    .map_err(|_| {
        anyhow!(
            "{control} took the connection but never finished the handshake: it holds another \
             pair's key, or runs an older rakhsh"
        )
    })?
    .with_context(|| format!("{control} did not accept this pair's key"))?;
    let mut ctl = Control { tx, rx, enc };
    let hello = ctl.recv(HANDSHAKE_BUDGET).await?;
    let mut words = hello.split_whitespace();
    if words.next() != Some(CONTROL) {
        bail!(
            "{control} speaks {hello:?}, not {CONTROL}; run the same rakhsh version on both ends"
        );
    }
    let deploy_ok = words.any(|w| w == "deploy=yes");
    Ok(Session {
        ctl,
        host: peer.to_string(),
        deploy_ok,
    })
}

impl Session {
    pub async fn measure(&mut self, base: &Config, plan: &Plan) -> Result<Report> {
        let entry_here = base.role == "entry";
        let mut verdicts = Vec::new();
        for (carrier, &lane_port) in plan.carriers.iter().zip(&plan.ports) {
            self.ctl
                .send(&format!("CARRIER {carrier} {lane_port} {}", plan.seconds))
                .await?;
            tokio::time::sleep(SETTLE).await;

            let target = host_port(&self.host, lane_port);
            let mut v = measure(base, carrier, &target, plan.seconds).await;
            v.port = lane_port;

            let budget = Duration::from_secs(plan.seconds * 2)
                + (PING_WAIT + PING_GAP) * PINGS
                + HANDSHAKE_BUDGET * 4;
            let answer = self.ctl.recv(budget).await?;
            if let Some(rest) = answer.strip_prefix("GOT ") {
                let mut it = rest.split_whitespace();
                let got: u64 = it.next().and_then(|n| n.parse().ok()).unwrap_or(0);
                let span: u64 = it.next().and_then(|n| n.parse().ok()).unwrap_or(0);
                v.up = rate(got, span, plan.seconds);
            } else if let Some(why) = answer.strip_prefix("FAILED ") {
                if v.note.is_empty() {
                    v.note = format!("far end: {}", why.trim());
                }
            }
            finish(&mut v);
            println!("{}", v.line(entry_here));
            verdicts.push(v);
        }
        let protocols = match self.host.parse::<Ipv4Addr>() {
            Ok(ip) if plan.protocols => {
                println!();
                println!("  which IP protocol numbers cross this path");
                self.ctl
                    .send(&format!("PROTOS {}", plan.seconds.min(6)))
                    .await?;
                tokio::time::sleep(SETTLE).await;
                let sent = send_protocols(&base.token, ip).await;
                let answer = self.ctl.recv(Duration::from_secs(30)).await?;
                let counts = parse_protocol_counts(answer.strip_prefix("PROTOS ").unwrap_or(""));
                let mut rows = Vec::new();
                for (n, name, send_note) in sent {
                    let (seen, note) = counts
                        .iter()
                        .find(|(m, _, _)| *m == n)
                        .map_or((0, String::new()), |(_, s, note)| (*s, note.clone()));
                    let note = if !send_note.is_empty() {
                        send_note
                    } else {
                        note
                    };
                    let line = protocol_line(n, name, seen, &note);
                    println!("{line}");
                    rows.push((n, name.to_string(), seen, note));
                }
                rows
            }
            _ => Vec::new(),
        };
        Ok(Report {
            verdicts,
            protocols,
            entry_here,
        })
    }

    pub async fn deploy(&mut self, base: &Config, target: &Target, report: &Report) -> Result<()> {
        if !self.deploy_ok {
            bail!("the far end was started without --deploy, so nothing was changed");
        }
        let picks = report.picks(base);
        let (text, next) = deploy::prepare(
            &target.path,
            &picks,
            &Side {
                dialing: true,
                far: &self.host,
                lanes: base.lanes.unwrap_or(4),
            },
        )?;
        self.ctl
            .send(&format!("DEPLOY\n{}", deploy::encode(&picks)?))
            .await?;
        let answer = self.ctl.recv(APPLY_BUDGET).await?;
        if let Some(why) = answer.strip_prefix("FAILED ") {
            bail!("the far end did not take it ({why}); nothing was changed on either end");
        }
        println!(
            "  far end:  wrote its config and {}",
            answer.strip_prefix("APPLIED ").unwrap_or("")
        );
        let applied = match deploy::commit(target, &text) {
            Ok(a) => a,
            Err(e) => {
                self.ctl.send("ROLLBACK").await.ok();
                let back = self.ctl.recv(APPLY_BUDGET).await.unwrap_or_default();
                return Err(e.context(format!("writing this end's config (far end: {back})")));
            }
        };
        println!(
            "  this end: wrote {} and {}",
            target.path.display(),
            applied.describe()
        );
        if !applied.managed() {
            self.ctl.send("KEEP").await?;
            self.ctl.recv(APPLY_BUDGET).await.ok();
            println!("  both configs are written; start the tunnel on this end to use them");
            return Ok(());
        }
        match deploy::settle(&next, SETTLE_BUDGET).await {
            Ok(lanes) => {
                self.ctl.send("KEEP").await?;
                self.ctl.recv(APPLY_BUDGET).await.ok();
                println!(
                    "  the tunnel is up on the new carriers: {lanes} lane(s), primary {}",
                    picks[0].carrier
                );
                Ok(())
            }
            Err(e) => {
                self.ctl.send("ROLLBACK").await.ok();
                let far = self.ctl.recv(APPLY_BUDGET).await.unwrap_or_default();
                if let Err(back) = deploy::rollback(&applied) {
                    bail!(
                        "the tunnel did not come up on the new carriers ({e}), and going back \
                         failed here: {back:#}; the far end answered: {far}"
                    );
                }
                let again = match deploy::settle(base, RECOVER_BUDGET).await {
                    Ok(n) => format!("the earlier tunnel is back with {n} lane(s)"),
                    Err(_) => "the earlier tunnel has not come back yet, so read `rakhsh status`"
                        .to_string(),
                };
                bail!(
                    "the tunnel did not come up on the new carriers ({e}), so both ends went \
                     back to their earlier configs (far end: {far}); {again}"
                )
            }
        }
    }

    pub async fn finish(mut self) {
        self.ctl.send("DONE").await.ok();
    }
}

fn parse_protocol_counts(s: &str) -> Vec<(u8, usize, String)> {
    s.split(',')
        .filter_map(|kv| kv.split_once('='))
        .filter_map(|(n, v)| {
            let n: u8 = n.trim().parse().ok()?;
            match v.strip_prefix('!') {
                Some(note) => Some((n, 0, note.to_string())),
                None => Some((n, v.trim().parse().unwrap_or(0), String::new())),
            }
        })
        .collect()
}

const PROTO_MAGIC: usize = 8;
const PROTO_SHOTS: usize = 5;
const PROTO_BODY: usize = 64;

fn magic(token: &str) -> [u8; PROTO_MAGIC] {
    let full = blake3::derive_key("rakhsh doctor protocol probe", token.as_bytes());
    let mut m = [0u8; PROTO_MAGIC];
    m.copy_from_slice(&full[..PROTO_MAGIC]);
    m
}

#[cfg(target_os = "linux")]
fn raw_socket(proto: u8, timeout_ms: i64) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, proto as libc::c_int) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let owned = unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) };
    if timeout_ms > 0 {
        let tv = libc::timeval {
            tv_sec: (timeout_ms / 1000) as _,
            tv_usec: ((timeout_ms % 1000) * 1000) as _,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
    }
    Ok(owned)
}

#[cfg(target_os = "linux")]
fn send_protocol(proto: u8, peer: Ipv4Addr, body: &[u8]) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    let fd = raw_socket(proto, 0)?;
    let sa = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(peer.octets()),
        },
        sin_zero: [0; 8],
    };
    for _ in 0..PROTO_SHOTS {
        let r = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                body.as_ptr() as *const libc::c_void,
                body.len(),
                0,
                &sa as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn count_protocol(proto: u8, want: [u8; PROTO_MAGIC], until: Instant) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;
    let fd = raw_socket(proto, 250)?;
    let mut buf = vec![0u8; 2048];
    let mut seen = 0;
    while Instant::now() < until {
        let n = unsafe {
            libc::recv(
                fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n <= 0 {
            continue;
        }
        let d = &buf[..n as usize];
        let ihl = match d.first() {
            Some(b) if b >> 4 == 4 => ((b & 0x0f) as usize) * 4,
            _ => continue,
        };
        if d.len() >= ihl + PROTO_MAGIC && d[ihl..ihl + PROTO_MAGIC] == want {
            seen += 1;
        }
    }
    Ok(seen)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub fn protocol_body(token: &str) -> Vec<u8> {
    let mut body = magic(token).to_vec();
    body.resize(PROTO_BODY, 0);
    body
}

#[cfg(not(target_os = "linux"))]
pub async fn send_protocols(_token: &str, _peer: Ipv4Addr) -> Vec<(u8, &'static str, String)> {
    Vec::new()
}

#[cfg(target_os = "linux")]
pub async fn send_protocols(token: &str, peer: Ipv4Addr) -> Vec<(u8, &'static str, String)> {
    let body = protocol_body(token);
    let mut out = Vec::new();
    for (n, name) in PROTOCOLS {
        let note = match send_protocol(*n, peer, &body) {
            Ok(()) => String::new(),
            Err(e) if e.raw_os_error() == Some(libc::EPERM) => "needs CAP_NET_RAW".into(),
            Err(e) => first_line(&e.to_string()),
        };
        out.push((*n, *name, note));
    }
    out
}

#[cfg(not(target_os = "linux"))]
pub async fn watch_protocols(_token: &str, _seconds: u64) -> Vec<(u8, usize, String)> {
    Vec::new()
}

#[cfg(target_os = "linux")]
pub async fn watch_protocols(token: &str, seconds: u64) -> Vec<(u8, usize, String)> {
    let want = magic(token);
    let until = Instant::now() + Duration::from_secs(seconds);
    let mut handles = Vec::new();
    for (n, _) in PROTOCOLS {
        let n = *n;
        handles.push((
            n,
            tokio::task::spawn_blocking(move || count_protocol(n, want, until)),
        ));
    }
    let mut out = Vec::new();
    for (n, h) in handles {
        match h.await {
            Ok(Ok(seen)) => out.push((n, seen, String::new())),
            Ok(Err(e)) if e.raw_os_error() == Some(libc::EPERM) => {
                out.push((n, 0, "needs CAP_NET_RAW".into()))
            }
            Ok(Err(e)) => out.push((n, 0, first_line(&e.to_string()))),
            Err(e) => out.push((n, 0, first_line(&e.to_string()))),
        }
    }
    out
}

pub fn protocol_line(n: u8, name: &str, seen: usize, note: &str) -> String {
    let state = if !note.is_empty() {
        note.to_string()
    } else if seen == 0 {
        "blocked".to_string()
    } else if seen >= PROTO_SHOTS {
        format!("passes ({seen}/{PROTO_SHOTS})")
    } else {
        format!("partial ({seen}/{PROTO_SHOTS})")
    };
    format!("  protocol {n:<4} {name:<14} {state}")
}

pub fn parse_peer(s: &str, default: u16) -> Result<(String, u16)> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .context("an IPv6 peer with a port is written [address]:port")?;
        return match tail.strip_prefix(':') {
            Some(p) => Ok((
                host.to_string(),
                p.parse()
                    .with_context(|| format!("{p:?} is not a port number"))?,
            )),
            None if tail.is_empty() => Ok((host.to_string(), default)),
            None => bail!("{s:?} is not an address"),
        };
    }
    if s.parse::<std::net::Ipv6Addr>().is_ok() {
        return Ok((s.to_string(), default));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => {
            let port = p
                .parse()
                .with_context(|| format!("{p:?} is not a port number"))?;
            Ok((h.to_string(), port))
        }
        _ => Ok((s.to_string(), default)),
    }
}
