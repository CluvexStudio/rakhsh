use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::config::Config;

pub const TUNNEL_KEYS: &[&str] = &[
    "carrier",
    "tunnel_listen",
    "tunnel_connect",
    "lanes",
    "sni",
    "ws_path",
    "ws_credential",
    "peer_ip",
];

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Pick {
    pub carrier: String,
    pub port: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_credential: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Picks {
    #[serde(default)]
    pick: Vec<Pick>,
}

pub fn names_server(carrier: &str) -> bool {
    matches!(carrier, "tls" | "ws" | "wss" | "quic" | "quicv2")
}

pub fn websocket(carrier: &str) -> bool {
    matches!(carrier, "ws" | "wss")
}

pub fn raw(carrier: &str) -> bool {
    matches!(carrier, "faketcp" | "l2tcp" | "icmp")
}

pub fn token(n: usize) -> String {
    use ring::rand::SecureRandom;
    let mut b = vec![0u8; n];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .expect("the system random source");
    base64::prelude::BASE64_URL_SAFE_NO_PAD.encode(b)
}

pub fn choose<'a>(measured: impl IntoIterator<Item = (&'a str, u16)>, base: &Config) -> Vec<Pick> {
    measured
        .into_iter()
        .map(|(carrier, port)| Pick {
            carrier: carrier.to_string(),
            port,
            sni: names_server(carrier).then(|| base.sni.clone()).flatten(),
            ws_path: websocket(carrier).then(|| {
                base.ws_path
                    .clone()
                    .unwrap_or_else(|| format!("/{}", token(6)))
            }),
            ws_credential: websocket(carrier)
                .then(|| base.ws_credential.clone().unwrap_or_else(|| token(16))),
        })
        .collect()
}

fn plain(field: &str, v: &str) -> Result<()> {
    if v.is_empty() || v.len() > 255 || v.chars().any(|c| c.is_control()) {
        bail!("{field} {v:?} is not a value a config can hold");
    }
    Ok(())
}

pub fn encode(picks: &[Pick]) -> Result<String> {
    Ok(toml::to_string(&Picks {
        pick: picks.to_vec(),
    })?)
}

pub fn decode(text: &str) -> Result<Vec<Pick>> {
    let p: Picks = toml::from_str(text).context("reading the deploy plan")?;
    if p.pick.is_empty() {
        bail!("the deploy plan names no carrier");
    }
    for x in &p.pick {
        if !crate::doctor::known(&x.carrier)
            || crate::dgram::is_datagram(&x.carrier)
            || x.carrier == "spoof"
        {
            bail!("{:?} is not a lane carrier", x.carrier);
        }
        if x.port == 0 {
            bail!("{} came with no port", x.carrier);
        }
        for (field, v) in [
            ("sni", &x.sni),
            ("ws_path", &x.ws_path),
            ("ws_credential", &x.ws_credential),
        ] {
            if let Some(v) = v {
                plain(field, v)?;
            }
        }
    }
    Ok(p.pick)
}

pub struct Side<'a> {
    pub dialing: bool,
    pub far: &'a str,
    pub lanes: usize,
}

#[derive(Debug, Default, Clone, PartialEq)]
pub struct Section {
    pub top: String,
    pub links: String,
}

fn quote(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

pub fn section(picks: &[Pick], side: &Side) -> Section {
    let Some(first) = picks.first() else {
        return Section::default();
    };
    let far = side.far.trim_start_matches('[').trim_end_matches(']');
    let v6 = far.parse::<std::net::Ipv6Addr>().is_ok();
    let addr = |port: u16| match (side.dialing, v6) {
        (true, true) => format!("[{far}]:{port}"),
        (true, false) => format!("{far}:{port}"),
        (false, true) => format!("[::]:{port}"),
        (false, false) => format!("0.0.0.0:{port}"),
    };
    let extras = |p: &Pick| {
        let mut s = String::new();
        for (key, v) in [
            ("sni", &p.sni),
            ("ws_path", &p.ws_path),
            ("ws_credential", &p.ws_credential),
        ] {
            if let Some(v) = v {
                s.push_str(&format!("{key} = {}\n", quote(v)));
            }
        }
        s
    };
    let mut top = format!(
        "carrier = {}\n{} = {}\n",
        quote(&first.carrier),
        if side.dialing {
            "tunnel_connect"
        } else {
            "tunnel_listen"
        },
        quote(&addr(first.port))
    );
    if side.dialing {
        if raw(&first.carrier) {
            top.push_str(&format!("lanes = {}\n", crate::raw::RAW_LANES));
        } else {
            top.push_str(&format!("lanes = {}\n", side.lanes.max(1)));
        }
    }
    top.push_str(&extras(first));
    if picks.iter().any(|p| raw(&p.carrier)) && !far.is_empty() {
        top.push_str(&format!("peer_ip = {}\n", quote(far)));
    }
    let mut links = String::new();
    for p in &picks[1..] {
        links.push_str(&format!(
            "\n[[link]]\ncarrier = {}\naddr = {}\n{}",
            quote(&p.carrier),
            quote(&addr(p.port)),
            extras(p)
        ));
    }
    Section { top, links }
}

fn depth_change(line: &str) -> i32 {
    let mut d = 0;
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for c in line.chars() {
        match quote {
            Some(q) => {
                if escaped {
                    escaped = false;
                } else if c == '\\' && q == '"' {
                    escaped = true;
                } else if c == q {
                    quote = None;
                }
            }
            None => match c {
                '"' | '\'' => quote = Some(c),
                '#' => break,
                '[' => d += 1,
                ']' => d -= 1,
                _ => {}
            },
        }
    }
    d
}

fn key_of(line: &str) -> Option<&str> {
    let t = line.trim_start();
    if t.starts_with('#') || t.starts_with('[') {
        return None;
    }
    let (k, _) = t.split_once('=')?;
    Some(k.trim().trim_matches('"'))
}

fn is_link_header(line: &str) -> bool {
    let bare: String = line
        .split('#')
        .next()
        .unwrap_or("")
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    bare == "[[link]]"
}

pub fn merge(text: &str, s: &Section) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut top = true;
    let mut after_top: Option<usize> = None;
    let mut in_link = false;
    let mut held: Vec<String> = Vec::new();
    let mut depth = 0i32;
    let mut skipping = false;
    let place = |out: &mut Vec<String>, at: Option<usize>| {
        let at = at.map_or(0, |i| i + 1);
        let lines: Vec<String> = s.top.lines().map(String::from).collect();
        out.splice(at..at, lines);
    };
    for line in text.lines() {
        if depth > 0 {
            depth += depth_change(line);
            if !skipping && !in_link {
                out.push(line.to_string());
                if top && depth <= 0 {
                    after_top = Some(out.len() - 1);
                }
            }
            if depth <= 0 {
                depth = 0;
                skipping = false;
            }
            continue;
        }
        if line.trim_start().starts_with('[') {
            if in_link {
                out.append(&mut held);
            }
            if top {
                top = false;
                place(&mut out, after_top);
            }
            in_link = is_link_header(line);
            held.clear();
            if !in_link {
                out.push(line.to_string());
            }
            continue;
        }
        if in_link {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                held.push(line.to_string());
            } else {
                held.clear();
                depth = depth_change(line).max(0);
            }
            continue;
        }
        let change = depth_change(line);
        if top {
            if let Some(k) = key_of(line) {
                if TUNNEL_KEYS.contains(&k) {
                    if change > 0 {
                        depth = change;
                        skipping = true;
                    }
                    continue;
                }
                out.push(line.to_string());
                if change > 0 {
                    depth = change;
                } else {
                    after_top = Some(out.len() - 1);
                }
                continue;
            }
        } else if change > 0 {
            depth = change;
        }
        out.push(line.to_string());
    }
    if in_link {
        out.append(&mut held);
    }
    if top {
        place(&mut out, after_top);
    }
    out.dedup_by(|b, a| a.trim().is_empty() && b.trim().is_empty());
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    let mut merged = out.join("\n");
    merged.push('\n');
    merged.push_str(&s.links);
    merged
}

fn split_table(text: &str) -> Result<(toml::Table, toml::Table)> {
    let mut rest: toml::Table = toml::from_str(text)?;
    let mut tunnel = toml::Table::new();
    for k in TUNNEL_KEYS.iter().chain(["link"].iter()) {
        if let Some(v) = rest.remove(*k) {
            tunnel.insert(k.to_string(), v);
        }
    }
    Ok((tunnel, rest))
}

pub fn rewrite(text: &str, s: &Section) -> Result<String> {
    let merged = merge(text, s);
    let (_, before) = split_table(text).context("the current config does not parse")?;
    let (got, after) = split_table(&merged).context("the rewritten config does not parse")?;
    if before != after {
        bail!("rewriting the carrier settings would have changed other settings too, so nothing was written");
    }
    let (want, _) = split_table(&format!("{}{}", s.top, s.links))?;
    if want != got {
        bail!("the rewritten config does not hold the measured carriers, so nothing was written");
    }
    Ok(merged)
}

pub fn guard(cfg: &Config) -> Result<()> {
    if cfg.role == "node" {
        bail!("a node has no tunnel peer to deploy carriers to");
    }
    if !cfg.peers.is_empty() {
        bail!("this config holds [[peer]] identities; the doctor deploys one pair, so a fleet is changed with `rakhsh fleet`");
    }
    if !cfg.backup_connect.is_empty() {
        bail!("this config also dials backup_connect addresses on other hosts; the doctor deploys one pair, so edit it by hand");
    }
    if cfg
        .carrier
        .as_deref()
        .is_some_and(crate::dgram::is_datagram)
    {
        bail!("this tunnel runs a datagram carrier, which is set up by hand; the doctor deploys lane carriers");
    }
    Ok(())
}

pub fn prepare(path: &Path, picks: &[Pick], side: &Side) -> Result<(String, Config)> {
    if picks.is_empty() {
        bail!("no lane carrier held on this path, so there is nothing to deploy");
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("reading config {}", path.display()))?;
    let current = Config::parse(&text, path)?;
    guard(&current)?;
    let merged = rewrite(&text, &section(picks, side))?;
    let mut next = Config::parse(&merged, path)?;
    next.inspect_only = true;
    crate::entry::validate(&next).context("the rewritten config does not validate")?;
    next.inspect_only = false;
    Ok((merged, next))
}

pub struct Target {
    pub path: PathBuf,
    pub service: String,
}

#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub enum Service {
    Restarted(String),
    Started(String),
    Installed(String),
    Untouched(String),
}

pub struct Applied {
    pub path: PathBuf,
    pub backup: Option<PathBuf>,
    pub service: Service,
}

impl Applied {
    pub fn describe(&self) -> String {
        match &self.service {
            Service::Restarted(n) => format!("restarted {n}"),
            Service::Started(n) => format!("started {n}"),
            Service::Installed(n) => format!("installed and started {n}"),
            Service::Untouched(why) => why.clone(),
        }
    }

    pub fn managed(&self) -> bool {
        !matches!(self.service, Service::Untouched(_))
    }
}

fn backup_of(path: &Path) -> Result<Option<PathBuf>> {
    if !path.exists() {
        return Ok(None);
    }
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let b = PathBuf::from(format!("{}.bak-{stamp}", path.display()));
    std::fs::copy(path, &b).with_context(|| format!("keeping a copy as {}", b.display()))?;
    Ok(Some(b))
}

fn write_atomic(path: &Path, text: &str) -> Result<()> {
    let tmp = PathBuf::from(format!("{}.new", path.display()));
    std::fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

pub fn commit(target: &Target, text: &str) -> Result<Applied> {
    let backup = backup_of(&target.path)?;
    write_atomic(&target.path, text)?;
    match activate(&target.path, &target.service) {
        Ok(service) => Ok(Applied {
            path: target.path.clone(),
            backup,
            service,
        }),
        Err(e) => {
            if let Some(b) = &backup {
                std::fs::copy(b, &target.path).ok();
            }
            Err(e)
        }
    }
}

pub fn rollback(a: &Applied) -> Result<()> {
    if let Service::Installed(n) = &a.service {
        bail!("{n} was installed by this run, so there is no earlier tunnel to go back to");
    }
    let Some(b) = &a.backup else {
        bail!("there was no earlier config to go back to");
    };
    std::fs::copy(b, &a.path).with_context(|| format!("restoring {}", a.path.display()))?;
    match &a.service {
        Service::Restarted(n) => systemctl(&["restart", &format!("{n}.service")]),
        Service::Started(n) => systemctl(&["stop", &format!("{n}.service")]),
        _ => Ok(()),
    }
}

pub async fn settle(cfg: &Config, within: Duration) -> Result<usize> {
    let sock = crate::status::socket_path(cfg);
    let until = Instant::now() + within;
    loop {
        if let Ok(snap) = crate::status::query(&sock).await {
            if snap.lanes_up > 0 {
                return Ok(snap.lanes_up);
            }
        }
        if Instant::now() >= until {
            bail!("no lane came up within {}s", within.as_secs());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn systemctl(args: &[&str]) -> Result<()> {
    let st = std::process::Command::new("systemctl")
        .args(args)
        .status()
        .context("running systemctl")?;
    if !st.success() {
        bail!("systemctl {} failed", args.join(" "));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn activate(path: &Path, name: &str) -> Result<Service> {
    let unit = format!("{name}.service");
    let Ok(out) = std::process::Command::new("systemctl")
        .args([
            "show",
            &unit,
            "-p",
            "LoadState",
            "-p",
            "ActiveState",
            "-p",
            "ExecStart",
        ])
        .output()
    else {
        return Ok(Service::Untouched(
            "left the service alone: systemctl is not available here".into(),
        ));
    };
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let field = |k: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(k).and_then(|r| r.strip_prefix('=')))
            .unwrap_or("")
            .to_string()
    };
    let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if field("LoadState") == "not-found" {
        crate::cli::install_service(&abs, name)?;
        return Ok(Service::Installed(name.to_string()));
    }
    let exec = field("ExecStart");
    let ours = [abs.to_string_lossy(), path.to_string_lossy()]
        .iter()
        .any(|p| exec.contains(&format!(" {p} ")) || exec.contains(&format!(" {p};")));
    if !ours {
        return Ok(Service::Untouched(format!(
            "left {unit} alone: it runs another config"
        )));
    }
    let was = field("ActiveState");
    systemctl(&["restart", &unit])?;
    Ok(
        if matches!(was.as_str(), "active" | "activating" | "reloading") {
            Service::Restarted(name.to_string())
        } else {
            Service::Started(name.to_string())
        },
    )
}

#[cfg(not(target_os = "linux"))]
fn activate(_path: &Path, name: &str) -> Result<Service> {
    Ok(Service::Untouched(format!(
        "restart {name} to put it to use"
    )))
}
