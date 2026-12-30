use aes::cipher::{BlockDecrypt, KeyInit};
use aes::Aes128;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use byteorder::{ByteOrder, LittleEndian};
use ppcs::proto::*;
use ppcs::Session;
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

mod onvif;

const PPCS_PORT: u16 = 32108;
const DEFAULT_RTSP_PORT: u16 = 8554;
const DEFAULT_RTSP_PATH: &str = "/v360";
const DEFAULT_HTTP_PORT: u16 = 8080;
const DEFAULT_ONVIF_PORT: u16 = 8000;
const DEFAULT_STALE_TIMEOUT: u64 = 20;
const DEFAULT_DUMP_OUTPUT: &str = "output.h264";
const DEFAULT_CAMERA_IP: &str = "192.168.1.102";
const RTP_PAYLOAD_H264: u8 = 96;
const RTP_PAYLOAD_PCMA: u8 = 8;

// LED / light IOCTRL commands from ppcs.sdk.cmd.CMD in V360 Pro 7.3.0.
const IOCTRL_GET_LED_STATE_REQ: u32 = 1289;
const IOCTRL_GET_LED_STATE_RESP: u32 = 1290;
const IOCTRL_SET_LED_STATE_REQ: u32 = 1291;
const IOCTRL_SET_LED_STATE_RESP: u32 = 1292;
const IOTYPE_GET_WARN_LED_REQ: u32 = 33030;
const IOTYPE_GET_WARN_LED_RESP: u32 = 33031;
const IOTYPE_GET_DOUBLE_LIGHT_MODE_REQ: u32 = 33124;
const IOTYPE_GET_DOUBLE_LIGHT_MODE_RESP: u32 = 33125;
const IOTYPE_SET_DOUBLE_LIGHT_MODE_REQ: u32 = 33126;
const IOTYPE_SET_DOUBLE_LIGHT_MODE_RESP: u32 = 33127;
const IOTYPE_GET_WHITE_LIGHT_EN_REQ: u32 = 33256;
const IOTYPE_GET_WHITE_LIGHT_EN_RESP: u32 = 33257;
const IOTYPE_SET_WHITE_LIGHT_EN_REQ: u32 = 33254;
const IOTYPE_SET_WHITE_LIGHT_EN_RESP: u32 = 33255;
const IOTYPE_GET_PET_LED_REQ: u32 = 33180;
const IOTYPE_GET_PET_LED_RESP: u32 = 33181;
const IOTYPE_SET_PET_LED_REQ: u32 = 33182;
const IOTYPE_SET_PET_LED_RESP: u32 = 33183;
const IOTYPE_GET_ROAD_LAMP_HIGHLIGHT_REQ: u32 = 33188;
const IOTYPE_GET_ROAD_LAMP_HIGHLIGHT_RESP: u32 = 33189;
const IOTYPE_SET_ROAD_LAMP_HIGHLIGHT_REQ: u32 = 33190;
const IOTYPE_SET_ROAD_LAMP_HIGHLIGHT_RESP: u32 = 33191;
const IOTYPE_GET_ROAD_LAMP_LOWLIGHT_REQ: u32 = 33192;
const IOTYPE_GET_ROAD_LAMP_LOWLIGHT_RESP: u32 = 33193;
const IOTYPE_SET_ROAD_LAMP_LOWLIGHT_REQ: u32 = 33194;
const IOTYPE_SET_ROAD_LAMP_LOWLIGHT_RESP: u32 = 33195;
const IOTYPE_GET_ROAD_LAMP_TIME_REQ: u32 = 33184;
const IOTYPE_GET_ROAD_LAMP_TIME_RESP: u32 = 33185;
const IOTYPE_SET_ROAD_LAMP_TIME_REQ: u32 = 33186;
const IOTYPE_SET_ROAD_LAMP_TIME_RESP: u32 = 33187;

fn info(msg: impl AsRef<str>) {
    println!("[v360] {}", msg.as_ref());
}

fn next_rand_u32() -> u32 {
    static STATE: AtomicU64 = AtomicU64::new(0);
    let mut x = STATE.load(Ordering::Relaxed);
    if x == 0 {
        x = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x1234_5678_9abc_def0)
            | 1;
    }
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    STATE.store(x, Ordering::Relaxed);
    (x.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32
}

fn local_ip_for_remote(remote: IpAddr) -> Result<IpAddr> {
    let probe = std::net::UdpSocket::bind("0.0.0.0:0")?;
    probe.connect((remote, 80))?;
    Ok(probe.local_addr()?.ip())
}

// ---------------------------------------------------------------------------
// Minimal JSON config + CLI
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
struct Config {
    camera_ip: Option<String>,
    camera_port: Option<u16>,
    password: Option<String>,
    resolution: Option<u32>,
    host: Option<String>,
    port: Option<u16>,
    path: Option<String>,
    audio: Option<bool>,
    did: Option<String>,
    http_port: Option<u16>,
    onvif_port: Option<u16>,
    onvif_ip: Option<String>,
    stale_timeout: Option<u64>,
}

#[derive(Default)]
struct RawArgs {
    camera_ip: Option<String>,
    camera_port: Option<u16>,
    addr: Option<String>,
    password: Option<String>,
    resolution: Option<u32>,
    host: Option<String>,
    port: Option<u16>,
    path: Option<String>,
    http_port: Option<u16>,
    onvif_port: Option<u16>,
    onvif_ip: Option<String>,
    stale_timeout: Option<u64>,
    did: Option<String>,
    output: Option<String>,
    duration: Option<u64>,
    no_audio: bool,
    verbose: bool,
    config: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Rtsp,
    Dump,
}

struct Args {
    camera_ip: String,
    camera_port: u16,
    password: String,
    resolution: u32,
    host: String,
    port: u16,
    path: String,
    http_port: u16,
    onvif_port: u16,
    onvif_ip: Option<String>,
    stale_timeout: u64,
    did: String,
    output: String,
    duration: u64,
    audio: bool,
    verbose: bool,
}

fn next_val(it: &mut impl Iterator<Item = String>, flag: &str) -> Result<String> {
    it.next().ok_or_else(|| anyhow!("{} needs a value", flag))
}

fn print_help() {
    println!(
        "PC-only LAN PPCS -> RTSP bridge for V360 Pro / CloudBirds cameras (no GStreamer).\n\n\
         Subcommands:\n  \
           rtsp [options]          start RTSP server (default when subcommand omitted)\n  \
           dump [options]          dump raw H.264 to a file\n  \
           password <qr-base64>    decode a V360 Pro QR share code\n\n\
         Options:\n  \
           --camera-ip IP        camera IP (default from v360_rtsp.json or {DEFAULT_CAMERA_IP})\n  \
           -a, --addr IP[:PORT]  direct camera address (alias for camera IP/port)\n  \
           --camera-port PORT    PPCS UDP port (default {PPCS_PORT})\n  \
           -p, --password PASS   camera device password\n  \
           -r, --resolution N    video quality: 1 high, 2 medium, 3 low (default 1)\n  \
           -d, --did DID         device DID (reported by HTTP status)\n  \
           --key KEY             upstream PPCS init key compatibility option\n  \
           --host ADDR           RTSP bind address (default 0.0.0.0)\n  \
           --port PORT           RTSP port (default {DEFAULT_RTSP_PORT})\n  \
           --path PATH           RTSP path (default {DEFAULT_RTSP_PATH})\n  \
           --http-port PORT      HTTP API port (default {DEFAULT_HTTP_PORT}; 0 disables)\n  \
           --onvif-port PORT     ONVIF HTTP/WS-Discovery port (default {DEFAULT_ONVIF_PORT}; 0 disables)\n  \
           --onvif-ip IP         advertised ONVIF IP (default detected LAN IP)\n  \
           --stale-timeout SEC   reconnect after SEC of no camera data (default {DEFAULT_STALE_TIMEOUT}; 0 disables)\n  \
           -o, --output FILE     dump output file (default {DEFAULT_DUMP_OUTPUT})\n  \
           -t, --duration SEC    dump duration in seconds, 0 = unlimited\n  \
           --no-audio            serve video only\n  \
           --config FILE         JSON config path (default next to exe)\n  \
           --verbose             verbose logs\n  \
           --help                this help"
    );
}

fn parse_cli(mut it: impl Iterator<Item = String>) -> Result<RawArgs> {
    let mut raw = RawArgs::default();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--camera-ip" => raw.camera_ip = Some(next_val(&mut it, "--camera-ip")?),
            "--camera-port" => raw.camera_port = Some(next_val(&mut it, "--camera-port")?.parse().context("--camera-port")?),
            "-a" | "--addr" => raw.addr = Some(next_val(&mut it, "--addr")?),
            "-p" | "--password" => raw.password = Some(next_val(&mut it, "--password")?),
            "-r" | "--resolution" => raw.resolution = Some(next_val(&mut it, "--resolution")?.parse().context("--resolution")?),
            "--host" => raw.host = Some(next_val(&mut it, "--host")?),
            "--port" => raw.port = Some(next_val(&mut it, "--port")?.parse().context("--port")?),
            "--path" => raw.path = Some(next_val(&mut it, "--path")?),
            "--http-port" => raw.http_port = Some(next_val(&mut it, "--http-port")?.parse().context("--http-port")?),
            "--onvif-port" => raw.onvif_port = Some(next_val(&mut it, "--onvif-port")?.parse().context("--onvif-port")?),
            "--onvif-ip" => raw.onvif_ip = Some(next_val(&mut it, "--onvif-ip")?),
            "--stale-timeout" => raw.stale_timeout = Some(next_val(&mut it, "--stale-timeout")?.parse().context("--stale-timeout")?),
            "-d" | "--did" => raw.did = Some(next_val(&mut it, "--did")?),
            "-o" | "--output" => raw.output = Some(next_val(&mut it, "--output")?),
            "-t" | "--duration" => raw.duration = Some(next_val(&mut it, "--duration")?.parse().context("--duration")?),
            "--key" => {
                let _ = next_val(&mut it, "--key")?;
            }
            "--no-audio" => raw.no_audio = true,
            "--verbose" => raw.verbose = true,
            "--config" => raw.config = Some(next_val(&mut it, "--config")?),
            "--help" | "-h" => {
                print_help();
                std::process::exit(0);
            }
            other => bail!("unknown argument: {} (use --help)", other),
        }
    }
    Ok(raw)
}

fn resolve_args(argv: Vec<String>) -> Result<Args> {
    let raw = parse_cli(argv.into_iter())?;
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|p| p.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let config_path = if let Some(p) = raw.config.as_ref() {
        let pb = PathBuf::from(p);
        if !pb.is_file() {
            bail!("config file not found: {}", pb.display());
        }
        pb
    } else {
        exe_dir.join("v360_rtsp.json")
    };
    let cfg: Config = if config_path.is_file() {
        serde_json::from_str(&fs::read_to_string(&config_path).with_context(|| format!("read {}", config_path.display()))?)
            .with_context(|| format!("parse {}", config_path.display()))?
    } else {
        Config::default()
    };

    let mut camera_ip = raw.camera_ip.or(cfg.camera_ip).unwrap_or_else(|| DEFAULT_CAMERA_IP.to_string());
    let mut camera_port = raw.camera_port.or(cfg.camera_port).unwrap_or(PPCS_PORT);
    if let Some(addr) = raw.addr.as_ref() {
        let s = if addr.contains(':') { addr.clone() } else { format!("{}:{}", addr, PPCS_PORT) };
        let sa: SocketAddr = s.parse().with_context(|| format!("invalid --addr {}", s))?;
        camera_ip = sa.ip().to_string();
        camera_port = sa.port();
    }
    let password = raw
        .password
        .or(cfg.password)
        .or_else(|| std::env::var("V360_PASSWORD").ok())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("no camera password: pass --password or set it in v360_rtsp.json"))?;
    let resolution = raw.resolution.or(cfg.resolution).unwrap_or(1);
    if !(1..=3).contains(&resolution) {
        bail!("--resolution must be 1, 2, or 3");
    }
    let host = raw.host.or(cfg.host).unwrap_or_else(|| "0.0.0.0".to_string());
    let port = raw.port.or(cfg.port).unwrap_or(DEFAULT_RTSP_PORT);
    let path = raw.path.or(cfg.path).unwrap_or_else(|| DEFAULT_RTSP_PATH.to_string());
    let path = if path.starts_with('/') { path } else { format!("/{}", path) };
    let http_port = raw.http_port.or(cfg.http_port).unwrap_or(DEFAULT_HTTP_PORT);
    let onvif_port = raw.onvif_port.or(cfg.onvif_port).unwrap_or(DEFAULT_ONVIF_PORT);
    let onvif_ip = raw.onvif_ip.or(cfg.onvif_ip).filter(|s| !s.trim().is_empty());
    if let Some(ip) = onvif_ip.as_ref() {
        ip.parse::<IpAddr>()
            .with_context(|| format!("invalid --onvif-ip {}", ip))?;
    }
    let stale_timeout = raw
        .stale_timeout
        .or(cfg.stale_timeout)
        .unwrap_or(DEFAULT_STALE_TIMEOUT);
    if stale_timeout != 0 && stale_timeout < 5 {
        bail!("--stale-timeout must be 0 (disabled) or at least 5 seconds");
    }
    let did = raw.did.or(cfg.did).unwrap_or_default();
    let output = raw.output.unwrap_or_else(|| DEFAULT_DUMP_OUTPUT.to_string());
    let duration = raw.duration.unwrap_or(0);
    let audio = if raw.no_audio { false } else { cfg.audio.unwrap_or(true) };
    Ok(Args {
        camera_ip,
        camera_port,
        password,
        resolution,
        host,
        port,
        path,
        http_port,
        onvif_port,
        onvif_ip,
        stale_timeout,
        did,
        output,
        duration,
        audio,
        verbose: raw.verbose,
    })
}

// ---------------------------------------------------------------------------
// Stream hub: caches parameter sets, fans frames out to RTSP clients
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Kind {
    Video,
    Audio,
}

struct FrameData {
    kind: Kind,
    pts: u32,
    key: bool,
    data: Vec<u8>,
    nals: Vec<Vec<u8>>,
}

type Frame = Arc<FrameData>;

struct HubInner {
    clients: Vec<Arc<Client>>,
    sps: Option<Vec<u8>>,
    pps: Option<Vec<u8>>,
}

struct Hub {
    inner: Mutex<HubInner>,
    cv: Condvar,
    audio_enabled: bool,
    start_time: Instant,
    total_frames: AtomicU64,
    total_bytes: AtomicU64,
    resolution: Mutex<String>,
    video_started: AtomicBool,
}

impl Hub {
    fn new(audio_enabled: bool) -> Self {
        Self {
            inner: Mutex::new(HubInner { clients: Vec::new(), sps: None, pps: None }),
            cv: Condvar::new(),
            audio_enabled,
            start_time: Instant::now(),
            total_frames: AtomicU64::new(0),
            total_bytes: AtomicU64::new(0),
            resolution: Mutex::new(String::new()),
            video_started: AtomicBool::new(false),
        }
    }

    fn set_resolution(&self, resolution: String) {
        *self.resolution.lock().unwrap() = resolution;
    }

    pub(crate) fn resolution_dimensions(&self) -> (u32, u32) {
        let s = self.resolution.lock().unwrap();
        let mut parts = s.split('x');
        let w = parts.next().and_then(|v| v.parse::<u32>().ok()).unwrap_or(1280);
        let h = parts.next().and_then(|v| v.parse::<u32>().ok()).unwrap_or(720);
        if w == 0 || h == 0 { (1280, 720) } else { (w, h) }
    }

    fn record_video_frame(&self, bytes: usize, key: bool) {
        if key || self.video_started.load(Ordering::Relaxed) {
            self.video_started.store(true, Ordering::Relaxed);
            self.total_frames.fetch_add(1, Ordering::Relaxed);
            self.total_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        }
    }

    fn add_client(&self, c: Arc<Client>) {
        self.inner.lock().unwrap().clients.push(c);
    }

    fn remove_client(&self, c: &Arc<Client>) {
        self.inner.lock().unwrap().clients.retain(|x| !Arc::ptr_eq(x, c));
    }

    fn set_params(&self, sps: Option<Vec<u8>>, pps: Option<Vec<u8>>) {
        let mut g = self.inner.lock().unwrap();
        let mut changed = false;
        if let Some(s) = sps {
            g.sps = Some(s);
            changed = true;
        }
        if let Some(p) = pps {
            g.pps = Some(p);
            changed = true;
        }
        if changed && g.sps.is_some() && g.pps.is_some() {
            self.cv.notify_all();
        }
    }

    fn parameters(&self) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
        let g = self.inner.lock().unwrap();
        (g.sps.clone(), g.pps.clone())
    }

    fn wait_params(&self, timeout: Duration) -> Option<(Vec<u8>, Vec<u8>)> {
        let deadline = Instant::now() + timeout;
        let mut g = self.inner.lock().unwrap();
        loop {
            if let (Some(s), Some(p)) = (g.sps.as_ref(), g.pps.as_ref()) {
                return Some((s.clone(), p.clone()));
            }
            let now = Instant::now();
            if now >= deadline {
                return None;
            }
            let (ng, _res) = self.cv.wait_timeout(g, deadline - now).unwrap();
            g = ng;
        }
    }

    fn publish(&self, frame: Frame) {
        let clients = { self.inner.lock().unwrap().clients.clone() };
        for c in clients {
            c.enqueue(frame.clone());
        }
    }
}

// ---------------------------------------------------------------------------
// RTSP server / client
// ---------------------------------------------------------------------------

#[derive(Clone)]
enum TrackTransport {
    Tcp { rtp_ch: u8, rtcp_ch: u8 },
    Udp { socket: Arc<UdpSocket>, target: SocketAddr },
}

#[derive(Clone)]
struct TrackEntry {
    ssrc: u32,
    transport: TrackTransport,
}

#[derive(Clone)]
struct SenderTrack {
    ssrc: u32,
    seq: u16,
    transport: TrackTransport,
}

struct Client {
    id: String,
    addr: SocketAddr,
    local_ip: String,
    server_port: u16,
    path: String,
    writer: Mutex<TcpStream>,
    playing: AtomicBool,
    stop: AtomicBool,
    need_key: AtomicBool,
    sender_started: AtomicBool,
    tx: SyncSender<Frame>,
    rx: Mutex<Option<Receiver<Frame>>>,
    tracks: Mutex<HashMap<Kind, TrackEntry>>,
    hub: Arc<Hub>,
    verbose: bool,
}

struct RtspRequest {
    method: String,
    url: String,
    headers: HashMap<String, String>,
}

fn parse_two_u32(text: &str, key: &str) -> Option<(u32, u32)> {
    let lower = text.to_ascii_lowercase();
    let idx = lower.find(key)?;
    let rest = text[idx + key.len()..].trim_start_matches(|c: char| c == ' ' || c == '=' || c == ':');
    let first_str: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if first_str.is_empty() {
        return None;
    }
    let first = first_str.parse::<u32>().ok()?;
    let after = &rest[first_str.len()..];
    if let Some(after_dash) = after.strip_prefix('-') {
        let second_str: String = after_dash.chars().take_while(|c| c.is_ascii_digit()).collect();
        if !second_str.is_empty() {
            return Some((first, second_str.parse::<u32>().ok()?));
        }
    }
    Some((first, first + 1))
}

impl Client {
    fn new(
        stream: TcpStream,
        addr: SocketAddr,
        local_ip: String,
        server_port: u16,
        path: String,
        hub: Arc<Hub>,
        verbose: bool,
        rx: Receiver<Frame>,
        tx: SyncSender<Frame>,
    ) -> Arc<Self> {
        Arc::new(Self {
            id: format!("{:08x}", next_rand_u32()),
            addr,
            local_ip,
            server_port,
            path,
            writer: Mutex::new(stream),
            playing: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            need_key: AtomicBool::new(true),
            sender_started: AtomicBool::new(false),
            tx,
            rx: Mutex::new(Some(rx)),
            tracks: Mutex::new(HashMap::new()),
            hub,
            verbose,
        })
    }

    fn enqueue(&self, frame: Frame) {
        if !self.playing.load(Ordering::Relaxed) {
            return;
        }
        let _ = self.tx.try_send(frame);
    }

    fn send_response(&self, status: &str, cseq: &str, headers: &[(&str, String)], body: &[u8]) {
        let mut lines = vec![
            format!("RTSP/1.0 {}", status),
            format!("CSeq: {}", cseq),
            "Server: V360-RTSP-Rust/1.0".to_string(),
        ];
        for (k, v) in headers {
            lines.push(format!("{}: {}", k, v));
        }
        if !body.is_empty() {
            lines.push(format!("Content-Length: {}", body.len()));
        }
        let mut data = lines.join("\r\n").into_bytes();
        data.extend_from_slice(b"\r\n\r\n");
        data.extend_from_slice(body);
        let mut w = self.writer.lock().unwrap();
        if w.write_all(&data).is_err() {
            self.stop.store(true, Ordering::Relaxed);
        }
    }

    fn send_rtp(&self, tr: &TrackTransport, packet: &[u8]) -> bool {
        match tr {
            TrackTransport::Tcp { rtp_ch, .. } => {
                let mut framed = Vec::with_capacity(4 + packet.len());
                framed.push(b'$');
                framed.push(*rtp_ch);
                framed.extend_from_slice(&(packet.len() as u16).to_be_bytes());
                framed.extend_from_slice(packet);
                let mut w = self.writer.lock().unwrap();
                if w.write_all(&framed).is_err() {
                    self.stop.store(true, Ordering::Relaxed);
                    return false;
                }
                true
            }
            TrackTransport::Udp { socket, target } => {
                if let Err(e) = socket.send_to(packet, *target) {
                    if self.verbose {
                        eprintln!("[v360] send_rtp udp error for {}: {}", self.addr, e);
                    }
                    return false;
                }
                true
            }
        }
    }

    fn parse_track_kind(&self, url: &str) -> Kind {
        let u = url.to_ascii_lowercase();
        let trimmed = u.trim_end_matches('/');
        if u.contains("trackid=1") || u.contains("track1") || trimmed.ends_with("/1") {
            Kind::Audio
        } else {
            Kind::Video
        }
    }

    fn handle_setup(&self, url: &str, headers: &HashMap<String, String>, cseq: &str) -> Result<()> {
        let kind = self.parse_track_kind(url);
        if kind == Kind::Audio && !self.hub.audio_enabled {
            self.send_response("404 Not Found", cseq, &[], b"");
            return Ok(());
        }
        let transport = headers.get("transport").cloned().unwrap_or_default();
        if transport.is_empty() {
            self.send_response("461 Unsupported Transport", cseq, &[], b"");
            return Ok(());
        }
        let upper = transport.to_ascii_uppercase();
        let (entry, resp_transport) = if upper.contains("TCP") {
            let (want_rtp, want_rtcp) = match parse_two_u32(&transport, "interleaved") {
                Some((a, b)) => (a, b),
                None => {
                    if kind == Kind::Video {
                        (0, 1)
                    } else {
                        (2, 3)
                    }
                }
            };
            if want_rtp > 255 || want_rtcp > 255 {
                self.send_response("461 Unsupported Transport", cseq, &[], b"");
                return Ok(());
            }
            let mut used: Vec<u8> = Vec::new();
            {
                let tracks = self.tracks.lock().unwrap();
                for (k, e) in tracks.iter() {
                    if *k != kind {
                        if let TrackTransport::Tcp { rtp_ch, rtcp_ch } = &e.transport {
                            used.push(*rtp_ch);
                            used.push(*rtcp_ch);
                        }
                    }
                }
            }
            let (mut rtp_ch, mut rtcp_ch) = (want_rtp as u8, want_rtcp as u8);
            if used.contains(&rtp_ch) || used.contains(&rtcp_ch) || rtp_ch == rtcp_ch {
                let mut found = false;
                for cand in (0..30u8).step_by(2) {
                    if !used.contains(&cand) && !used.contains(&(cand + 1)) {
                        rtp_ch = cand;
                        rtcp_ch = cand + 1;
                        found = true;
                        break;
                    }
                }
                if !found {
                    self.send_response("461 Unsupported Transport", cseq, &[], b"");
                    return Ok(());
                }
            }
            let ssrc = next_rand_u32();
            (
                TrackEntry { ssrc, transport: TrackTransport::Tcp { rtp_ch, rtcp_ch } },
                format!("RTP/AVP/TCP;unicast;interleaved={}-{};ssrc={:08x}", rtp_ch, rtcp_ch, ssrc),
            )
        } else {
            let (cport, cport2) = match parse_two_u32(&transport, "client_port") {
                Some((a, b)) if a <= 65535 && b <= 65535 => (a as u16, b as u16),
                _ => {
                    self.send_response("461 Unsupported Transport", cseq, &[], b"");
                    return Ok(());
                }
            };
            let socket = UdpSocket::bind("0.0.0.0:0")?;
            let sport = socket.local_addr()?.port();
            let ssrc = next_rand_u32();
            let target = SocketAddr::new(self.addr.ip(), cport);
            (
                TrackEntry { ssrc, transport: TrackTransport::Udp { socket: Arc::new(socket), target } },
                format!(
                    "RTP/AVP;unicast;client_port={}-{};server_port={}-{};ssrc={:08x}",
                    cport,
                    cport2,
                    sport,
                    sport.wrapping_add(1),
                    ssrc
                ),
            )
        };
        self.tracks.lock().unwrap().insert(kind, entry);
        self.send_response(
            "200 OK",
            cseq,
            &[
                ("Session", format!("{};timeout=60", self.id)),
                ("Transport", resp_transport),
            ],
            b"",
        );
        Ok(())
    }

    fn build_sdp(&self, host: &str, sps: &[u8], pps: &[u8]) -> Vec<u8> {
        let prof = if sps.len() >= 4 {
            format!("{:02x}{:02x}{:02x}", sps[1], sps[2], sps[3])
        } else {
            "4d001f".to_string()
        };
        let b64 = base64::engine::general_purpose::STANDARD;
        let mut sdp = String::new();
        sdp.push_str("v=0\r\n");
        sdp.push_str(&format!("o=- 0 0 IN IP4 {}\r\n", host));
        sdp.push_str("s=V360 Pro Camera\r\n");
        sdp.push_str(&format!("c=IN IP4 {}\r\n", host));
        sdp.push_str("t=0 0\r\n");
        sdp.push_str("a=control:*\r\n");
        sdp.push_str("m=video 0 RTP/AVP 96\r\n");
        sdp.push_str("a=rtpmap:96 H264/90000\r\n");
        sdp.push_str(&format!(
            "a=fmtp:96 packetization-mode=1;profile-level-id={};sprop-parameter-sets={},{}\r\n",
            prof,
            b64.encode(sps),
            b64.encode(pps)
        ));
        sdp.push_str("a=control:trackID=0\r\n");
        if self.hub.audio_enabled {
            sdp.push_str("m=audio 0 RTP/AVP 8\r\n");
            sdp.push_str("a=rtpmap:8 PCMA/8000\r\n");
            sdp.push_str("a=control:trackID=1\r\n");
        }
        sdp.into_bytes()
    }

    fn handle_play(self: &Arc<Self>, cseq: &str) -> Result<()> {
        let is_empty = self.tracks.lock().unwrap().is_empty();
        if is_empty {
            self.send_response("455 Method Not Valid in This State", cseq, &[], b"");
            return Ok(());
        }
        self.need_key.store(true, Ordering::Relaxed);
        self.playing.store(false, Ordering::Relaxed);
        // Send PLAY response before any interleaved RTP bytes can be written.
        self.send_response("200 OK", cseq, &[("Session", self.id.clone())], b"");
        self.playing.store(true, Ordering::Relaxed);
        if !self.sender_started.swap(true, Ordering::Relaxed) {
            let rx = self.rx.lock().unwrap().take();
            if let Some(rx) = rx {
                let mut tracks: HashMap<Kind, SenderTrack> = HashMap::new();
                {
                    let g = self.tracks.lock().unwrap();
                    for (k, e) in g.iter() {
                        tracks.insert(
                            *k,
                            SenderTrack {
                                ssrc: e.ssrc,
                                seq: (next_rand_u32() & 0xFFFF) as u16,
                                transport: e.transport.clone(),
                            },
                        );
                    }
                }
                let client = self.clone();
                thread::spawn(move || sender_loop(client, rx, tracks));
            }
        }
        if self.verbose {
            info(format!("client {} PLAY", self.addr));
        }
        Ok(())
    }

    fn handle_request(self: &Arc<Self>, req: &RtspRequest) -> Result<bool> {
        let cseq = req.headers.get("cseq").cloned().unwrap_or_else(|| "0".to_string());
        if self.verbose {
            info(format!("RTSP {} {} from {}", req.method, req.url, self.addr));
        }
        match req.method.as_str() {
            "OPTIONS" => {
                self.send_response(
                    "200 OK",
                    &cseq,
                    &[(
                        "Public",
                        "OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, TEARDOWN, GET_PARAMETER, SET_PARAMETER".to_string(),
                    )],
                    b"",
                );
            }
            "DESCRIBE" => {
                let params = self.hub.wait_params(Duration::from_secs(6));
                if let Some((sps, pps)) = params {
                    let sdp = self.build_sdp(&self.local_ip, &sps, &pps);
                    let base = format!("rtsp://{}:{}{}/", self.local_ip, self.server_port, self.path);
                    self.send_response(
                        "200 OK",
                        &cseq,
                        &[
                            ("Content-Base", base),
                            ("Content-Type", "application/sdp".to_string()),
                        ],
                        &sdp,
                    );
                } else {
                    self.send_response("503 Service Unavailable", &cseq, &[], b"");
                }
            }
            "SETUP" => self.handle_setup(&req.url, &req.headers, &cseq)?,
            "PLAY" => self.handle_play(&cseq)?,
            "PAUSE" => {
                self.playing.store(false, Ordering::Relaxed);
                self.send_response("200 OK", &cseq, &[("Session", self.id.clone())], b"");
            }
            "TEARDOWN" => {
                self.send_response("200 OK", &cseq, &[("Session", self.id.clone())], b"");
                return Ok(false);
            }
            "GET_PARAMETER" | "SET_PARAMETER" => {
                self.send_response("200 OK", &cseq, &[("Session", self.id.clone())], b"");
            }
            _ => {
                self.send_response("501 Not Implemented", &cseq, &[], b"");
            }
        }
        Ok(true)
    }
}

fn read_request(reader: &mut BufReader<TcpStream>) -> Result<Option<RtspRequest>> {
    loop {
        let mut first = [0u8; 1];
        match reader.read_exact(&mut first) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        if first[0] == b'$' {
            let mut ext = [0u8; 3];
            reader.read_exact(&mut ext)?;
            let len = u16::from_be_bytes([ext[1], ext[2]]) as usize;
            let mut discard = vec![0u8; len];
            reader.read_exact(&mut discard)?;
            continue;
        }
        let mut line = vec![first[0]];
        reader.read_until(b'\n', &mut line)?;
        let text = String::from_utf8_lossy(&line).trim().to_string();
        if text.is_empty() {
            continue;
        }
        let mut parts = text.split_whitespace();
        let method = parts.next().unwrap_or("").to_ascii_uppercase();
        let url = parts.next().unwrap_or("").to_string();
        let mut headers = HashMap::new();
        loop {
            let mut hl = Vec::new();
            let n = reader.read_until(b'\n', &mut hl)?;
            if n == 0 {
                break;
            }
            let s = String::from_utf8_lossy(&hl);
            let s = s.trim();
            if s.is_empty() {
                break;
            }
            if let Some((k, v)) = s.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let cl = headers
            .get("content-length")
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        if cl > 0 {
            let mut body = vec![0u8; cl];
            reader.read_exact(&mut body)?;
        }
        return Ok(Some(RtspRequest { method, url, headers }));
    }
}

fn rtp_header(marker: bool, payload_type: u8, seq: u16, ts: u32, ssrc: u32) -> [u8; 12] {
    let mut h = [0u8; 12];
    h[0] = 0x80;
    h[1] = (if marker { 0x80 } else { 0 }) | (payload_type & 0x7F);
    h[2..4].copy_from_slice(&seq.to_be_bytes());
    h[4..8].copy_from_slice(&ts.to_be_bytes());
    h[8..12].copy_from_slice(&ssrc.to_be_bytes());
    h
}

fn send_h264_frame(
    client: &Arc<Client>,
    track: &mut SenderTrack,
    frame: &FrameData,
    params: (Option<Vec<u8>>, Option<Vec<u8>>),
) {
    let mut nals: Vec<Vec<u8>> = frame.nals.clone();
    if frame.key {
        let mut types = [false; 32];
        for n in &nals {
            if let Some(&b) = n.first() {
                types[(b & 0x1F) as usize] = true;
            }
        }
        if !types[7] {
            if let Some(sps) = params.0 {
                nals.insert(0, sps);
            }
        }
        if !types[8] {
            if let Some(pps) = params.1 {
                let first_is_sps = nals
                    .first()
                    .and_then(|n| n.first())
                    .map(|b| (b & 0x1F) == 7)
                    .unwrap_or(false);
                let idx = if first_is_sps { 1 } else { 0 };
                nals.insert(idx.min(nals.len()), pps);
            }
        }
    }
    let nals: Vec<Vec<u8>> = nals.into_iter().filter(|n| !n.is_empty()).collect();
    if nals.is_empty() {
        return;
    }
    let ts = if frame.pts != 0 {
        frame.pts.wrapping_mul(90)
    } else {
        (SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u32).unwrap_or(0)).wrapping_mul(90)
    };
    let total = nals.len();
    for (ni, nal) in nals.iter().enumerate() {
        let last_nal = ni + 1 == total;
        if nal.len() <= 1400 {
            let header = rtp_header(last_nal, RTP_PAYLOAD_H264, track.seq, ts, track.ssrc);
            track.seq = track.seq.wrapping_add(1);
            let mut pkt = Vec::with_capacity(12 + nal.len());
            pkt.extend_from_slice(&header);
            pkt.extend_from_slice(nal);
            if !client.send_rtp(&track.transport, &pkt) {
                return;
            }
        } else {
            let fu_indicator = (nal[0] & 0xE0) | 28;
            let nal_type = nal[0] & 0x1F;
            let body = &nal[1..];
            let mut off = 0usize;
            while off < body.len() {
                let end_off = (off + 1398).min(body.len());
                let chunk = &body[off..end_off];
                let start = off == 0;
                let end = end_off >= body.len();
                let fu_header = (if start { 0x80 } else { 0 }) | (if end { 0x40 } else { 0 }) | nal_type;
                let header = rtp_header(last_nal && end, RTP_PAYLOAD_H264, track.seq, ts, track.ssrc);
                track.seq = track.seq.wrapping_add(1);
                let mut pkt = Vec::with_capacity(12 + 2 + chunk.len());
                pkt.extend_from_slice(&header);
                pkt.push(fu_indicator);
                pkt.push(fu_header);
                pkt.extend_from_slice(chunk);
                if !client.send_rtp(&track.transport, &pkt) {
                    return;
                }
                off = end_off;
            }
        }
    }
}

fn send_pcma_frame(client: &Arc<Client>, track: &mut SenderTrack, frame: &FrameData) {
    let ts = if frame.pts != 0 {
        frame.pts.wrapping_mul(8)
    } else {
        (SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u32).unwrap_or(0)).wrapping_mul(8)
    };
    for chunk in frame.data.chunks(1400) {
        let header = rtp_header(false, RTP_PAYLOAD_PCMA, track.seq, ts, track.ssrc);
        track.seq = track.seq.wrapping_add(1);
        let mut pkt = Vec::with_capacity(12 + chunk.len());
        pkt.extend_from_slice(&header);
        pkt.extend_from_slice(chunk);
        if !client.send_rtp(&track.transport, &pkt) {
            return;
        }
    }
}

fn sender_loop(client: Arc<Client>, rx: Receiver<Frame>, mut tracks: HashMap<Kind, SenderTrack>) {
    let mut video = tracks.remove(&Kind::Video);
    let mut audio = tracks.remove(&Kind::Audio);
    while !client.stop.load(Ordering::Relaxed) {
        if !client.playing.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(50));
            continue;
        }
        match rx.recv_timeout(Duration::from_millis(500)) {
            Ok(frame) => match frame.kind {
                Kind::Video => {
                    if let Some(tr) = video.as_mut() {
                        if client.need_key.load(Ordering::Relaxed) {
                            if !frame.key {
                                continue;
                            }
                            client.need_key.store(false, Ordering::Relaxed);
                            if client.verbose {
                                info(format!(
                                    "client {} starting on keyframe pts={} len={}",
                                    client.addr, frame.pts, frame.data.len()
                                ));
                            }
                        }
                        let params = client.hub.parameters();
                        send_h264_frame(&client, tr, &frame, params);
                    }
                }
                Kind::Audio => {
                    if let Some(tr) = audio.as_mut() {
                        send_pcma_frame(&client, tr, &frame);
                    }
                }
            },
            Err(RecvTimeoutError::Timeout) => continue,
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
}

fn handle_client(
    stream: TcpStream,
    hub: Arc<Hub>,
    server_port: u16,
    path: String,
    verbose: bool,
) -> Result<()> {
    stream.set_nodelay(true).ok();
    let addr = stream.peer_addr()?;
    let local_ip = stream.local_addr()?.ip().to_string();
    let read_stream = stream.try_clone()?;
    let mut reader = BufReader::new(read_stream);
    let (tx, rx) = mpsc::sync_channel::<Frame>(512);
    let client = Client::new(stream, addr, local_ip, server_port, path, hub.clone(), verbose, rx, tx);
    hub.add_client(client.clone());
    if verbose {
        info(format!("client connected from {}", addr));
    }
    loop {
        match read_request(&mut reader) {
            Ok(Some(req)) => {
                let method = req.method.clone();
                let keep = match client.handle_request(&req) {
                    Ok(k) => k,
                    Err(e) => {
                        if verbose {
                            eprintln!("[v360] request error from {}: {}", addr, e);
                        }
                        false
                    }
                };
                if !keep || method == "TEARDOWN" {
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                if verbose {
                    eprintln!("[v360] read error from {}: {}", addr, e);
                }
                break;
            }
        }
    }
    client.stop.store(true, Ordering::Relaxed);
    client.playing.store(false, Ordering::Relaxed);
    hub.remove_client(&client);
    if verbose {
        info(format!("client {} disconnected", addr));
    }
    Ok(())
}

fn start_rtsp_server(
    hub: Arc<Hub>,
    host: &str,
    port: u16,
    path: &str,
    local_ip: &str,
    verbose: bool,
) -> Result<()> {
    let path = if path.starts_with('/') { path.to_string() } else { format!("/{}", path) };
    let listener = TcpListener::bind((host, port)).with_context(|| format!("bind RTSP {}:{}", host, port))?;
    info(format!(
        "RTSP server listening on rtsp://{}:{}{}",
        if host.is_empty() { "0.0.0.0" } else { host },
        port,
        path
    ));
    if host == "0.0.0.0" || host == "127.0.0.1" || host == "localhost" {
        info(format!("open on this PC: rtsp://127.0.0.1:{}{}", port, path));
    } else {
        info(format!("open on this PC: rtsp://{}:{}{}", host, port, path));
    }
    if (host == "0.0.0.0" || host == local_ip) && local_ip != "127.0.0.1" {
        info(format!("open on the LAN: rtsp://{}:{}{}", local_ip, port, path));
    }
    let path_clone = path.clone();
    thread::spawn(move || {
        for incoming in listener.incoming() {
            match incoming {
                Ok(stream) => {
                    let hub = hub.clone();
                    let path = path_clone.clone();
                    thread::spawn(move || {
                        if let Err(e) = handle_client(stream, hub, port, path, verbose) {
                            if verbose {
                                eprintln!("[v360] client error: {}", e);
                            }
                        }
                    });
                }
                Err(e) => {
                    if verbose {
                        eprintln!("[v360] accept error: {}", e);
                    }
                }
            }
        }
    });
    Ok(())
}

// ---------------------------------------------------------------------------
// PPCS live feed parsing
// ---------------------------------------------------------------------------

fn split_annexb(data: &[u8]) -> Vec<Vec<u8>> {
    let mut starts: Vec<(usize, usize)> = Vec::new();
    let mut i = 0usize;
    let n = data.len();
    while i + 3 < n {
        if data[i] == 0 && data[i + 1] == 0 {
            if data[i + 2] == 0 && data[i + 3] == 1 {
                starts.push((i, 4));
                i += 4;
                continue;
            }
            if i + 2 < n && data[i + 2] == 1 {
                starts.push((i, 3));
                i += 3;
                continue;
            }
        }
        i += 1;
    }
    let mut nals = Vec::new();
    for idx in 0..starts.len() {
        let (pos, sc) = starts[idx];
        let end = if idx + 1 < starts.len() { starts[idx + 1].0 } else { n };
        if pos + sc >= end {
            continue;
        }
        let mut nal = data[pos + sc..end].to_vec();
        while nal.last() == Some(&0) {
            nal.pop();
        }
        if !nal.is_empty() {
            nals.push(nal);
        }
    }
    nals
}

fn is_known_av_flag(f: u32) -> bool {
    f == AV_VIDEO_FLAG || f == AV_AUDIO_FLAG || f == AV_START_FLAG
}

struct ParsedAv {
    header: AvFrameHeader,
    payload: Vec<u8>,
}

fn parse_av_frames(data: &[u8], buf: &mut Vec<u8>) -> Vec<ParsedAv> {
    let mut out = Vec::new();
    buf.extend_from_slice(data);
    loop {
        if buf.len() < 32 {
            break;
        }
        let flag = LittleEndian::read_u32(&buf[0..4]);
        if !is_known_av_flag(flag) {
            let mut found: Option<usize> = None;
            if buf.len() >= 4 {
                for off in 1..=buf.len() - 4 {
                    let f = LittleEndian::read_u32(&buf[off..off + 4]);
                    if is_known_av_flag(f) {
                        found = Some(off);
                        break;
                    }
                }
            }
            if let Some(off) = found {
                buf.drain(..off);
                continue;
            }
            let drain_len = buf.len().saturating_sub(4);
            if drain_len > 0 {
                buf.drain(..drain_len);
            }
            break;
        }
        let header = match AvFrameHeader::parse(buf) {
            Some(h) => h,
            None => break,
        };
        let plen = header.payload_len as usize;
        if plen == 0 || plen > 512 * 1024 {
            buf.drain(..32);
            continue;
        }
        if buf.len() < 32 + plen {
            break;
        }
        let payload = buf[32..32 + plen].to_vec();
        buf.drain(..32 + plen);
        out.push(ParsedAv { header, payload });
    }
    if buf.len() > 256 * 1024 {
        info("AV buffer overflow; resyncing");
        buf.clear();
    }
    out
}

fn feed_live(data: &[u8], buf: &mut Vec<u8>, hub: &Arc<Hub>, warned_h265: &mut bool) {
    let frames = parse_av_frames(data, buf);
    for item in frames {
        let header = item.header;
        let payload = item.payload;
        if header.is_video() {
            if header.codec_id == CODEC_H264 {
                let nals = split_annexb(&payload);
                let mut sps: Option<Vec<u8>> = None;
                let mut pps: Option<Vec<u8>> = None;
                let mut has_idr = false;
                for nal in &nals {
                    if nal.is_empty() {
                        continue;
                    }
                    match nal[0] & 0x1F {
                        7 => sps = Some(nal.clone()),
                        8 => pps = Some(nal.clone()),
                        5 => has_idr = true,
                        _ => {}
                    }
                }
                if sps.is_some() || pps.is_some() {
                    hub.set_params(sps, pps);
                }
                let key = has_idr || header.frame_type == VFRAME_H264_I;
                hub.record_video_frame(payload.len(), key);
                hub.publish(Arc::new(FrameData {
                    kind: Kind::Video,
                    pts: header.pts,
                    key,
                    data: payload,
                    nals,
                }));
            } else if header.codec_id == CODEC_H265 && !*warned_h265 {
                *warned_h265 = true;
                info("camera selected H.265; this build only serves H.264. Try --resolution 1 or 2.");
            }
        } else if header.is_audio() && header.codec_id == CODEC_G711A && hub.audio_enabled {
            hub.publish(Arc::new(FrameData {
                kind: Kind::Audio,
                pts: header.pts,
                key: false,
                data: payload,
                nals: Vec::new(),
            }));
        }
    }
}

fn handle_cmd(data: &[u8], hub: &Arc<Hub>, pending: &Arc<PendingResponses>) {
    if let Some((cmd, payload)) = parse_ioctrl_cmd(data) {
        pending.resolve(cmd, payload.to_vec());
        match cmd {
            IOCTRL_DEV_LOGIN => {
                if let Some(&b) = payload.first() {
                    if b == 0 {
                        info("camera login OK");
                    } else {
                        info(format!("camera login FAILED (result={})", b));
                    }
                }
            }
            IOCTRL_LIVE_START_RESP => {
                if payload.len() >= 16 {
                    let codec = LittleEndian::read_u32(&payload[0..4]);
                    let w = LittleEndian::read_u32(&payload[4..8]);
                    let h = LittleEndian::read_u32(&payload[8..12]);
                    let acodec = LittleEndian::read_u32(&payload[12..16]);
                    let codec_name = if codec == CODEC_H264 {
                        "H.264"
                    } else if codec == CODEC_H265 {
                        "H.265"
                    } else {
                        "unknown"
                    };
                    if !(w == 0 && h == 0) {
                        hub.set_resolution(format!("{}x{}", w, h));
                    }
                    info(format!(
                        "camera stream: codec={} {}x{}{}",
                        codec_name,
                        w,
                        h,
                        if acodec == CODEC_G711A { ", G.711A audio" } else { "" }
                    ));
                }
            }
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Camera command request/response routing for HTTP control endpoints
// ---------------------------------------------------------------------------

#[derive(Default)]
pub(crate) struct SharedSession {
    inner: Mutex<Option<Arc<Session>>>,
}

impl SharedSession {
    fn new(session: Arc<Session>) -> Self {
        Self {
            inner: Mutex::new(Some(session)),
        }
    }

    pub(crate) fn current(&self) -> Option<Arc<Session>> {
        self.inner.lock().unwrap().clone()
    }

    fn set(&self, session: Arc<Session>) {
        *self.inner.lock().unwrap() = Some(session);
    }

    fn clear(&self) {
        *self.inner.lock().unwrap() = None;
    }
}

#[derive(Default)]
pub(crate) struct PendingResponses {
    waiters: Mutex<HashMap<u32, Vec<(u64, oneshot::Sender<Vec<u8>>)>>>,
    next_id: AtomicU64,
}

impl PendingResponses {
    fn register(&self, resp_cmd: u32) -> (u64, oneshot::Receiver<Vec<u8>>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.waiters
            .lock()
            .unwrap()
            .entry(resp_cmd)
            .or_default()
            .push((id, tx));
        (id, rx)
    }

    fn cancel(&self, resp_cmd: u32, id: u64) {
        let mut g = self.waiters.lock().unwrap();
        if let Some(v) = g.get_mut(&resp_cmd) {
            v.retain(|(w, _)| *w != id);
            if v.is_empty() {
                g.remove(&resp_cmd);
            }
        }
    }

    fn clear(&self) {
        self.waiters.lock().unwrap().clear();
    }

    fn resolve(&self, cmd: u32, payload: Vec<u8>) {
        let tx = {
            let mut g = self.waiters.lock().unwrap();
            let tx = g
                .get_mut(&cmd)
                .and_then(|v| if v.is_empty() { None } else { Some(v.remove(0).1) });
            let empty = g.get(&cmd).map(|v| v.is_empty()).unwrap_or(false);
            if empty {
                g.remove(&cmd);
            }
            tx
        };
        if let Some(tx) = tx {
            let _ = tx.send(payload);
        }
    }
}

pub(crate) async fn cam_request(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
    req_cmd: u32,
    payload: &[u8],
    resp_cmd: u32,
) -> Result<Vec<u8>> {
    let (id, rx) = pending.register(resp_cmd);
    if let Err(e) = session.send_cmd(req_cmd, payload).await {
        pending.cancel(resp_cmd, id);
        return Err(e).with_context(|| format!("send camera command 0x{:04x}", req_cmd));
    }
    match tokio::time::timeout(Duration::from_secs(3), rx).await {
        Ok(Ok(p)) => Ok(p),
        Ok(Err(_)) => bail!("camera response channel closed for 0x{:04x}", resp_cmd),
        Err(_) => {
            pending.cancel(resp_cmd, id);
            bail!("camera response timeout for 0x{:04x}", resp_cmd)
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct LightState {
    pub(crate) mode: u32,
    pub(crate) en_dim_light: u8,
    pub(crate) brightness: u8,
    pub(crate) support_dim_light: bool,
    pub(crate) dim_light_open: bool,
}

fn parse_light_state(p: &[u8]) -> Result<LightState> {
    if p.len() < 6 {
        bail!("short light state response ({} bytes)", p.len());
    }
    let mode = LittleEndian::read_u32(&p[0..4]);
    let en = p[4];
    let brightness = p[5];
    Ok(LightState {
        mode,
        en_dim_light: en,
        brightness,
        support_dim_light: (en & 0x80) != 0,
        dim_light_open: (en & 1) != 0,
    })
}

pub(crate) fn light_mode_name(mode: u32) -> &'static str {
    match mode {
        1 => "ir_black_white",
        2 => "color_white_light",
        3 => "ai_smart_light",
        4 => "ir_black_white_dim",
        5 => "off",
        20 => "smart_light_new",
        21 => "white_light_new",
        22 => "off_new",
        _ => "unknown",
    }
}

pub(crate) fn parse_light_mode(v: &serde_json::Value) -> Result<u32, String> {
    if let Some(n) = v.as_u64() {
        return u32::try_from(n).map_err(|_| "mode out of range".to_string());
    }
    if let Some(s) = v.as_str() {
        let lower = s.to_ascii_lowercase();
        let mode = match lower.as_str() {
            "ir" | "black_white" | "blackwhite" | "bw" | "night" => 1,
            "color" | "all_color" | "allcolor" | "white_light" | "white" => 2,
            "smart" | "ai" | "ai_light" | "auto" => 3,
            "ir_dim" | "black_white_dim" => 4,
            "off" | "close" => 5,
            "smart_new" | "smart2" | "ai2" => 20,
            "white_new" | "white2" | "white_light_new" => 21,
            "off_new" | "close_new" | "off2" => 22,
            _ => match s.parse::<u32>() {
                Ok(n) => n,
                Err(_) => return Err(format!("unknown light mode: {}", s)),
            },
        };
        return Ok(mode);
    }
    Err("mode must be an integer or string".to_string())
}

pub(crate) async fn get_light_state(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
) -> Result<LightState> {
    let p = cam_request(
        session,
        pending,
        IOTYPE_GET_DOUBLE_LIGHT_MODE_REQ,
        &[0u8; 4],
        IOTYPE_GET_DOUBLE_LIGHT_MODE_RESP,
    )
    .await?;
    parse_light_state(&p)
}

async fn set_double_light(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
    mode: u32,
    en_dim_light: u8,
    brightness: u8,
) -> Result<u32> {
    let mut payload = [0u8; 8];
    LittleEndian::write_u32(&mut payload[0..4], mode);
    payload[4] = en_dim_light;
    payload[5] = brightness;
    let p = cam_request(
        session,
        pending,
        IOTYPE_SET_DOUBLE_LIGHT_MODE_REQ,
        &payload,
        IOTYPE_SET_DOUBLE_LIGHT_MODE_RESP,
    )
    .await?;
    Ok(if p.len() >= 4 { LittleEndian::read_u32(&p[0..4]) } else { u32::MAX })
}

pub(crate) struct LightChange {
    pub(crate) mode: u32,
    pub(crate) brightness: Option<u8>,
    pub(crate) en_dim_light: Option<u8>,
    pub(crate) dim_light: Option<bool>,
}

pub(crate) struct LightApplyResult {
    pub(crate) mode: u32,
    pub(crate) en_dim_light: u8,
    pub(crate) brightness: u8,
    pub(crate) result: u32,
}

pub(crate) async fn apply_light_change(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
    change: LightChange,
) -> Result<LightApplyResult> {
    let need_current = change.brightness.is_none()
        || (change.en_dim_light.is_none() && change.dim_light.is_none());
    let current = if need_current {
        get_light_state(session, pending).await.ok()
    } else {
        None
    };
    let brightness = match change.brightness {
        Some(b) => b,
        None => {
            let cur = current.as_ref().map(|c| c.brightness).unwrap_or(0);
            if cur > 0 {
                cur
            } else if matches!(change.mode, 2 | 20 | 21) {
                100
            } else {
                0
            }
        }
    };
    let en_dim = if let Some(e) = change.en_dim_light {
        e
    } else if let Some(open) = change.dim_light {
        let support = current.as_ref().map(|c| c.support_dim_light).unwrap_or(false);
        if support {
            0x80 | if open { 1 } else { 0 }
        } else if open {
            1
        } else {
            0
        }
    } else if let Some(c) = current.as_ref() {
        if c.support_dim_light {
            0x80 | if c.dim_light_open { 1 } else { 0 }
        } else {
            c.en_dim_light
        }
    } else {
        0
    };
    let result = set_double_light(session, pending, change.mode, en_dim, brightness).await?;
    Ok(LightApplyResult {
        mode: change.mode,
        en_dim_light: en_dim,
        brightness,
        result,
    })
}

pub(crate) async fn get_led_state(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
) -> Result<u8> {
    let p = cam_request(
        session,
        pending,
        IOCTRL_GET_LED_STATE_REQ,
        &[0u8],
        IOCTRL_GET_LED_STATE_RESP,
    )
    .await?;
    Ok(p.first().copied().unwrap_or(0))
}

pub(crate) async fn set_led_state(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
    value: u8,
) -> Result<u8> {
    let p = cam_request(
        session,
        pending,
        IOCTRL_SET_LED_STATE_REQ,
        &[value],
        IOCTRL_SET_LED_STATE_RESP,
    )
    .await?;
    Ok(p.first().copied().unwrap_or(0))
}

pub(crate) async fn get_warn_led(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
) -> Result<(u32, u32)> {
    let p = cam_request(
        session,
        pending,
        IOTYPE_GET_WARN_LED_REQ,
        &[0u8; 4],
        IOTYPE_GET_WARN_LED_RESP,
    )
    .await?;
    if p.len() < 8 {
        bail!("short warn-led response ({} bytes)", p.len());
    }
    Ok((
        LittleEndian::read_u32(&p[0..4]),
        LittleEndian::read_u32(&p[4..8]),
    ))
}

// White-light / road-lamp schedules: 7 days, 12 packed bytes per day.
// Low nibble = even hour, high nibble = odd hour; each nibble is a 4-bit
// mask for 15-minute slots (bit 0 = :00-:15, bit 1 = :15-:30, ...).
pub(crate) type WeekSchedule = [[u8; 24]; 7];

pub(crate) struct ScheduleState {
    pub(crate) enabled: bool,
    pub(crate) weekdays: WeekSchedule,
}

pub(crate) fn unpack_schedule(raw: &[u8]) -> Result<WeekSchedule> {
    if raw.len() < 84 {
        bail!("short schedule ({} bytes)", raw.len());
    }
    let mut out = [[0u8; 24]; 7];
    for day in 0..7 {
        for i in 0..12 {
            let b = raw[day * 12 + i];
            out[day][i * 2] = b & 0x0f;
            out[day][i * 2 + 1] = (b >> 4) & 0x0f;
        }
    }
    Ok(out)
}

pub(crate) fn pack_schedule(days: &WeekSchedule) -> Result<[u8; 84]> {
    let mut out = [0u8; 84];
    for day in 0..7 {
        for i in 0..12 {
            let lo = days[day][i * 2];
            let hi = days[day][i * 2 + 1];
            if lo > 15 || hi > 15 {
                bail!("schedule half-hour values must be 0-15");
            }
            out[day * 12 + i] = (lo & 0x0f) | ((hi & 0x0f) << 4);
        }
    }
    Ok(out)
}

fn parse_schedule_response(p: &[u8], what: &str) -> Result<ScheduleState> {
    if p.len() < 92 {
        bail!("short {} response ({} bytes)", what, p.len());
    }
    let enabled = LittleEndian::read_u32(&p[84..88]) != 0;
    let result = LittleEndian::read_u32(&p[88..92]);
    if result != 0 {
        bail!("{} camera returned result {}", what, result);
    }
    Ok(ScheduleState {
        enabled,
        weekdays: unpack_schedule(&p[0..84])?,
    })
}

pub(crate) async fn get_white_light_schedule(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
) -> Result<ScheduleState> {
    let p = cam_request(
        session,
        pending,
        IOTYPE_GET_WHITE_LIGHT_EN_REQ,
        &[0u8; 4],
        IOTYPE_GET_WHITE_LIGHT_EN_RESP,
    )
    .await?;
    parse_schedule_response(&p, "white-light schedule")
}

pub(crate) async fn set_white_light_schedule(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
    days: &WeekSchedule,
    enabled: bool,
) -> Result<u32> {
    let packed = pack_schedule(days)?;
    let mut payload = [0u8; 88];
    payload[0..84].copy_from_slice(&packed);
    LittleEndian::write_u32(&mut payload[84..88], if enabled { 1 } else { 0 });
    let p = cam_request(
        session,
        pending,
        IOTYPE_SET_WHITE_LIGHT_EN_REQ,
        &payload,
        IOTYPE_SET_WHITE_LIGHT_EN_RESP,
    )
    .await?;
    Ok(if p.len() >= 4 { LittleEndian::read_u32(&p[0..4]) } else { u32::MAX })
}

pub(crate) async fn get_pet_led(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
) -> Result<u32> {
    let p = cam_request(
        session,
        pending,
        IOTYPE_GET_PET_LED_REQ,
        &[0u8; 4],
        IOTYPE_GET_PET_LED_RESP,
    )
    .await?;
    if p.len() < 4 {
        bail!("short pet-led response ({} bytes)", p.len());
    }
    Ok(LittleEndian::read_u32(&p[0..4]))
}

pub(crate) async fn set_pet_led(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
    state: u32,
) -> Result<u32> {
    let mut payload = [0u8; 4];
    LittleEndian::write_u32(&mut payload[0..4], state);
    let p = cam_request(
        session,
        pending,
        IOTYPE_SET_PET_LED_REQ,
        &payload,
        IOTYPE_SET_PET_LED_RESP,
    )
    .await?;
    if p.len() < 4 {
        bail!("short pet-led response ({} bytes)", p.len());
    }
    Ok(LittleEndian::read_u32(&p[0..4]))
}

pub(crate) async fn get_road_lamp_highlight(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
) -> Result<(u32, u8)> {
    let p = cam_request(
        session,
        pending,
        IOTYPE_GET_ROAD_LAMP_HIGHLIGHT_REQ,
        &[0u8; 4],
        IOTYPE_GET_ROAD_LAMP_HIGHLIGHT_RESP,
    )
    .await?;
    if p.len() < 5 {
        bail!("short road-lamp highlight response ({} bytes)", p.len());
    }
    Ok((LittleEndian::read_u32(&p[0..4]), p[4]))
}

pub(crate) async fn set_road_lamp_highlight(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
    mode: u32,
    brightness: u8,
) -> Result<u32> {
    let mut payload = [0u8; 5];
    LittleEndian::write_u32(&mut payload[0..4], mode);
    payload[4] = brightness;
    let p = cam_request(
        session,
        pending,
        IOTYPE_SET_ROAD_LAMP_HIGHLIGHT_REQ,
        &payload,
        IOTYPE_SET_ROAD_LAMP_HIGHLIGHT_RESP,
    )
    .await?;
    Ok(if p.len() >= 4 { LittleEndian::read_u32(&p[0..4]) } else { u32::MAX })
}

pub(crate) async fn get_road_lamp_lowlight(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
) -> Result<(u32, u8)> {
    let p = cam_request(
        session,
        pending,
        IOTYPE_GET_ROAD_LAMP_LOWLIGHT_REQ,
        &[0u8; 4],
        IOTYPE_GET_ROAD_LAMP_LOWLIGHT_RESP,
    )
    .await?;
    if p.len() < 5 {
        bail!("short road-lamp lowlight response ({} bytes)", p.len());
    }
    Ok((LittleEndian::read_u32(&p[0..4]), p[4]))
}

pub(crate) async fn set_road_lamp_lowlight(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
    mode: u32,
    brightness: u8,
) -> Result<u32> {
    let mut payload = [0u8; 5];
    LittleEndian::write_u32(&mut payload[0..4], mode);
    payload[4] = brightness;
    let p = cam_request(
        session,
        pending,
        IOTYPE_SET_ROAD_LAMP_LOWLIGHT_REQ,
        &payload,
        IOTYPE_SET_ROAD_LAMP_LOWLIGHT_RESP,
    )
    .await?;
    Ok(if p.len() >= 4 { LittleEndian::read_u32(&p[0..4]) } else { u32::MAX })
}

pub(crate) async fn get_road_lamp_schedule(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
) -> Result<ScheduleState> {
    let p = cam_request(
        session,
        pending,
        IOTYPE_GET_ROAD_LAMP_TIME_REQ,
        &[0u8; 4],
        IOTYPE_GET_ROAD_LAMP_TIME_RESP,
    )
    .await?;
    parse_schedule_response(&p, "road-lamp schedule")
}

pub(crate) async fn set_road_lamp_schedule(
    session: &Arc<Session>,
    pending: &Arc<PendingResponses>,
    days: &WeekSchedule,
) -> Result<u32> {
    let packed = pack_schedule(days)?;
    // The APK derives the enable flag from any full-hour slot (value 15).
    let enabled = days.iter().flatten().any(|v| *v == 15);
    let mut payload = [0u8; 88];
    payload[0..84].copy_from_slice(&packed);
    LittleEndian::write_u32(&mut payload[84..88], if enabled { 1 } else { 0 });
    let p = cam_request(
        session,
        pending,
        IOTYPE_SET_ROAD_LAMP_TIME_REQ,
        &payload,
        IOTYPE_SET_ROAD_LAMP_TIME_RESP,
    )
    .await?;
    Ok(if p.len() >= 4 { LittleEndian::read_u32(&p[0..4]) } else { u32::MAX })
}

// ---------------------------------------------------------------------------
// HTTP API (status, PTZ, video mode, LED, IR/white-light mode) - upstream + fork
// ---------------------------------------------------------------------------

fn default_speed() -> u8 {
    4
}

fn default_duration() -> u64 {
    500
}

#[derive(Deserialize)]
struct PtzMoveReq {
    direction: String,
    #[serde(default = "default_speed")]
    speed: u8,
    #[serde(default = "default_duration")]
    duration_ms: u64,
}

#[derive(Deserialize)]
struct PtzGotoReq {
    x: i16,
    y: i16,
}

#[derive(Deserialize)]
struct VideoModeReq {
    mode: String,
}

fn http_response(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        body.len(),
        body
    )
    .into_bytes()
}

fn http_error(status: &'static str, msg: impl Into<String>) -> (&'static str, String) {
    (status, serde_json::json!({ "ok": false, "error": msg.into() }).to_string())
}

fn http_ok() -> (&'static str, String) {
    ("200 OK", serde_json::json!({ "ok": true }).to_string())
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn parse_json_object(body: &[u8]) -> Result<serde_json::Map<String, serde_json::Value>, String> {
    let v: serde_json::Value =
        serde_json::from_slice(body).map_err(|e| format!("invalid JSON: {}", e))?;
    match v {
        serde_json::Value::Object(obj) => Ok(obj),
        _ => Err("body must be a JSON object".to_string()),
    }
}

fn json_bool(v: &serde_json::Value) -> Option<bool> {
    match v {
        serde_json::Value::Bool(b) => Some(*b),
        serde_json::Value::Number(n) => match n.as_u64() {
            Some(0) => Some(false),
            Some(1) => Some(true),
            _ => None,
        },
        _ => None,
    }
}

fn parse_week_schedule_value(v: &serde_json::Value) -> Result<WeekSchedule, String> {
    let days = v
        .get("weekdays")
        .and_then(|x| x.as_array())
        .ok_or_else(|| "missing weekdays array (7 days x 24 hours)".to_string())?;
    if days.len() != 7 {
        return Err("weekdays must contain 7 days".to_string());
    }
    let mut out = [[0u8; 24]; 7];
    for (d, day) in days.iter().enumerate() {
        let hours = day
            .as_array()
            .ok_or_else(|| format!("weekdays[{}] must be an array", d))?;
        if hours.len() != 24 {
            return Err(format!("weekdays[{}] must contain 24 hours", d));
        }
        for (h, hour) in hours.iter().enumerate() {
            let n = hour
                .as_u64()
                .ok_or_else(|| format!("weekdays[{}][{}] must be an integer 0-15", d, h))?;
            if n > 15 {
                return Err(format!("weekdays[{}][{}] must be 0-15", d, h));
            }
            out[d][h] = n as u8;
        }
    }
    Ok(out)
}

fn parse_percent(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
) -> Result<u8, String> {
    let n = obj
        .get(key)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| format!("{} must be an integer 0-100", key))?;
    if n > 100 {
        return Err(format!("{} must be 0-100", key));
    }
    Ok(n as u8)
}

async fn dispatch_http(
    method: &str,
    target: &str,
    body: &[u8],
    session: &Arc<Session>,
    hub: &Arc<Hub>,
    did: &str,
    pending: &Arc<PendingResponses>,
) -> (&'static str, String) {
    let path = target.split('?').next().unwrap_or(target);
    match (method, path) {
        ("GET", "/api/status") => {
            let uptime = hub.start_time.elapsed().as_secs();
            let frames = hub.total_frames.load(Ordering::Relaxed);
            let bytes = hub.total_bytes.load(Ordering::Relaxed);
            let fps = if uptime > 0 { frames as f64 / uptime as f64 } else { 0.0 };
            let bitrate_kbps = if uptime > 0 { bytes as f64 * 8.0 / uptime as f64 / 1000.0 } else { 0.0 };
            let resolution = hub.resolution.lock().unwrap().clone();
            let out = serde_json::json!({
                "did": did,
                "resolution": resolution,
                "uptime_secs": uptime,
                "total_frames": frames,
                "total_bytes": bytes,
                "fps": fps,
                "bitrate_kbps": bitrate_kbps,
            });
            ("200 OK", out.to_string())
        }
        ("POST", "/api/ptz/move") => {
            let req: PtzMoveReq = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return http_error("400 Bad Request", format!("invalid JSON: {}", e)),
            };
            let direction = match req.direction.to_ascii_lowercase().as_str() {
                "up" => PTZ_UP,
                "down" => PTZ_DOWN,
                "left" => PTZ_LEFT,
                "right" => PTZ_RIGHT,
                "left_up" | "leftup" => PTZ_LEFT_UP,
                "left_down" | "leftdown" => PTZ_LEFT_DOWN,
                "right_up" | "rightup" => PTZ_RIGHT_UP,
                "right_down" | "rightdown" => PTZ_RIGHT_DOWN,
                other => return http_error("400 Bad Request", format!("Unknown direction: {}", other)),
            };
            let speed = req.speed.clamp(1, 8);
            if let Err(e) = session.ptz_move(direction, speed).await {
                return http_error("500 Internal Server Error", e.to_string());
            }
            if req.duration_ms > 0 {
                tokio::time::sleep(Duration::from_millis(req.duration_ms)).await;
                let _ = session.ptz_move(PTZ_STOP, 0).await;
            }
            http_ok()
        }
        ("POST", "/api/ptz/stop") => {
            if let Err(e) = session.ptz_move(PTZ_STOP, 0).await {
                return http_error("500 Internal Server Error", e.to_string());
            }
            http_ok()
        }
        ("POST", "/api/ptz/home") => {
            if let Err(e) = session.ptz_home().await {
                return http_error("500 Internal Server Error", e.to_string());
            }
            http_ok()
        }
        ("POST", "/api/ptz/goto") => {
            let req: PtzGotoReq = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return http_error("400 Bad Request", format!("invalid JSON: {}", e)),
            };
            if let Err(e) = session.ptz_set_pos(0, req.x, req.y).await {
                return http_error("500 Internal Server Error", e.to_string());
            }
            http_ok()
        }
        ("POST", "/api/video/mode") => {
            let req: VideoModeReq = match serde_json::from_slice(body) {
                Ok(r) => r,
                Err(e) => return http_error("400 Bad Request", format!("invalid JSON: {}", e)),
            };
            let mode = match req.mode.to_ascii_lowercase().as_str() {
                "normal" | "0" => VIDEO_MODE_NORMAL,
                "flip" | "180" | "invert" | "3" => VIDEO_MODE_FLIP,
                other => return http_error("400 Bad Request", format!("Unknown mode: '{}'. Use: normal or flip", other)),
            };
            if let Err(e) = session.set_video_mode(mode).await {
                return http_error("500 Internal Server Error", e.to_string());
            }
            http_ok()
        }
        ("GET", "/api/led") => match get_led_state(session, pending).await {
            Ok(status) => (
                "200 OK",
                serde_json::json!({ "status": status, "on": status != 0 }).to_string(),
            ),
            Err(e) => http_error("502 Bad Gateway", e.to_string()),
        },
        ("POST", "/api/led") => {
            let v: serde_json::Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(e) => return http_error("400 Bad Request", format!("invalid JSON: {}", e)),
            };
            let obj = match v.as_object() {
                Some(o) => o,
                None => return http_error("400 Bad Request", "body must be a JSON object"),
            };
            let value: u8 = if let Some(st) = obj.get("status") {
                match st.as_u64() {
                    Some(0) => 0,
                    Some(1) => 1,
                    _ => return http_error("400 Bad Request", "status must be 0 or 1"),
                }
            } else if let Some(on) = obj.get("on") {
                match on.as_bool() {
                    Some(true) => 1,
                    Some(false) => 0,
                    None => return http_error("400 Bad Request", "on must be boolean"),
                }
            } else {
                return http_error("400 Bad Request", "provide on (boolean) or status (0/1)");
            };
            match cam_request(session, pending, IOCTRL_SET_LED_STATE_REQ, &[value], IOCTRL_SET_LED_STATE_RESP).await {
                Ok(p) => {
                    let status = p.first().copied().unwrap_or(0);
                    let out = serde_json::json!({ "ok": true, "status": status, "requested": value });
                    ("200 OK", out.to_string())
                }
                Err(e) => http_error("502 Bad Gateway", e.to_string()),
            }
        }
        ("GET", "/api/light") => match get_light_state(session, pending).await {
            Ok(st) => {
                let out = serde_json::json!({
                    "mode": st.mode,
                    "mode_name": light_mode_name(st.mode),
                    "en_dim_light": st.en_dim_light,
                    "support_dim_light": st.support_dim_light,
                    "dim_light_open": st.dim_light_open,
                    "brightness": st.brightness,
                });
                ("200 OK", out.to_string())
            }
            Err(e) => http_error("502 Bad Gateway", e.to_string()),
        },
        ("POST", "/api/light") => {
            let obj = match parse_json_object(body) {
                Ok(o) => o,
                Err(e) => return http_error("400 Bad Request", e),
            };
            let mode = match obj.get("mode") {
                Some(m) => match parse_light_mode(m) {
                    Ok(mode) => mode,
                    Err(e) => return http_error("400 Bad Request", e),
                },
                None => return http_error("400 Bad Request", "missing mode"),
            };
            let brightness = match obj.get("brightness") {
                Some(b) => match b.as_u64() {
                    Some(n) if n <= 100 => Some(n as u8),
                    _ => return http_error("400 Bad Request", "brightness must be 0-100"),
                },
                None => None,
            };
            let en_dim_light = match obj.get("en_dim_light") {
                Some(x) => match x.as_u64() {
                    Some(n) if n <= 255 => Some(n as u8),
                    _ => return http_error("400 Bad Request", "en_dim_light must be 0-255"),
                },
                None => None,
            };
            let dim_light = match obj.get("dim_light") {
                Some(x) => match x.as_bool() {
                    Some(b) => Some(b),
                    None => return http_error("400 Bad Request", "dim_light must be boolean"),
                },
                None => None,
            };
            match apply_light_change(
                session,
                pending,
                LightChange {
                    mode,
                    brightness,
                    en_dim_light,
                    dim_light,
                },
            )
            .await
            {
                Ok(r) => {
                    let out = serde_json::json!({
                        "ok": r.result == 0,
                        "result": r.result,
                        "mode": r.mode,
                        "mode_name": light_mode_name(r.mode),
                        "en_dim_light": r.en_dim_light,
                        "brightness": r.brightness,
                    });
                    ("200 OK", out.to_string())
                }
                Err(e) => http_error("502 Bad Gateway", e.to_string()),
            }
        }
        ("GET", "/api/white-light/schedule") => match get_white_light_schedule(session, pending).await {
            Ok(st) => (
                "200 OK",
                serde_json::json!({ "enabled": st.enabled, "weekdays": st.weekdays }).to_string(),
            ),
            Err(e) => http_error("502 Bad Gateway", e.to_string()),
        },
        ("POST", "/api/white-light/schedule") => {
            let obj = match parse_json_object(body) {
                Ok(o) => o,
                Err(e) => return http_error("400 Bad Request", e),
            };
            let v = serde_json::Value::Object(obj);
            let enabled = match v.get("enabled").and_then(json_bool) {
                Some(b) => b,
                None => return http_error("400 Bad Request", "missing enabled boolean"),
            };
            let days = match parse_week_schedule_value(&v) {
                Ok(d) => d,
                Err(e) => return http_error("400 Bad Request", e),
            };
            match set_white_light_schedule(session, pending, &days, enabled).await {
                Ok(result) => (
                    "200 OK",
                    serde_json::json!({
                        "ok": result == 0,
                        "result": result,
                        "enabled": enabled,
                        "weekdays": days,
                    })
                    .to_string(),
                ),
                Err(e) => http_error("502 Bad Gateway", e.to_string()),
            }
        }
        ("GET", "/api/pet-led") => match get_pet_led(session, pending).await {
            Ok(state) => (
                "200 OK",
                serde_json::json!({ "state": state, "on": state != 0 }).to_string(),
            ),
            Err(e) => http_error("502 Bad Gateway", e.to_string()),
        },
        ("POST", "/api/pet-led") => {
            let obj = match parse_json_object(body) {
                Ok(o) => o,
                Err(e) => return http_error("400 Bad Request", e),
            };
            let state: u32 = if let Some(st) = obj.get("state") {
                match st.as_u64() {
                    Some(0) => 0,
                    Some(1) => 1,
                    _ => return http_error("400 Bad Request", "state must be 0 or 1"),
                }
            } else if let Some(on) = obj.get("on") {
                match on.as_bool() {
                    Some(true) => 1,
                    Some(false) => 0,
                    None => return http_error("400 Bad Request", "on must be boolean"),
                }
            } else {
                return http_error("400 Bad Request", "provide on (boolean) or state (0/1)");
            };
            match set_pet_led(session, pending, state).await {
                Ok(actual) => (
                    "200 OK",
                    serde_json::json!({ "ok": true, "state": actual, "on": actual != 0 }).to_string(),
                ),
                Err(e) => http_error("502 Bad Gateway", e.to_string()),
            }
        }
        ("GET", "/api/road-lamp/highlight") => match get_road_lamp_highlight(session, pending).await {
            Ok((mode, brightness)) => (
                "200 OK",
                serde_json::json!({ "mode": mode, "brightness": brightness }).to_string(),
            ),
            Err(e) => http_error("502 Bad Gateway", e.to_string()),
        },
        ("POST", "/api/road-lamp/highlight") => {
            let obj = match parse_json_object(body) {
                Ok(o) => o,
                Err(e) => return http_error("400 Bad Request", e),
            };
            let mode = match obj.get("mode") {
                Some(serde_json::Value::String(s)) => match s.to_ascii_lowercase().as_str() {
                    "off" | "not_open" => 0,
                    "pass" | "motion" | "someone" | "someone_pass" => 1,
                    "always" | "always_on" | "on" => 2,
                    other => return http_error("400 Bad Request", format!("unknown mode: {}", other)),
                },
                Some(v) => match v.as_u64() {
                    Some(n) if n <= 2 => n as u32,
                    _ => return http_error("400 Bad Request", "mode must be 0, 1, or 2"),
                },
                None => return http_error("400 Bad Request", "missing mode"),
            };
            let brightness = match parse_percent(&obj, "brightness") {
                Ok(b) => b,
                Err(e) => return http_error("400 Bad Request", e),
            };
            match set_road_lamp_highlight(session, pending, mode, brightness).await {
                Ok(result) => (
                    "200 OK",
                    serde_json::json!({
                        "ok": result == 0,
                        "result": result,
                        "mode": mode,
                        "brightness": brightness,
                    })
                    .to_string(),
                ),
                Err(e) => http_error("502 Bad Gateway", e.to_string()),
            }
        }
        ("GET", "/api/road-lamp/lowlight") => match get_road_lamp_lowlight(session, pending).await {
            Ok((mode, brightness)) => (
                "200 OK",
                serde_json::json!({ "mode": mode, "brightness": brightness }).to_string(),
            ),
            Err(e) => http_error("502 Bad Gateway", e.to_string()),
        },
        ("POST", "/api/road-lamp/lowlight") => {
            let obj = match parse_json_object(body) {
                Ok(o) => o,
                Err(e) => return http_error("400 Bad Request", e),
            };
            let brightness = match parse_percent(&obj, "brightness") {
                Ok(b) => b,
                Err(e) => return http_error("400 Bad Request", e),
            };
            let mode = match obj.get("mode") {
                Some(v) => match v.as_u64() {
                    Some(n) if n <= u32::MAX as u64 => n as u32,
                    _ => return http_error("400 Bad Request", "mode must be a non-negative integer"),
                },
                None => 2,
            };
            match set_road_lamp_lowlight(session, pending, mode, brightness).await {
                Ok(result) => (
                    "200 OK",
                    serde_json::json!({
                        "ok": result == 0,
                        "result": result,
                        "mode": mode,
                        "brightness": brightness,
                    })
                    .to_string(),
                ),
                Err(e) => http_error("502 Bad Gateway", e.to_string()),
            }
        }
        ("GET", "/api/road-lamp/schedule") => match get_road_lamp_schedule(session, pending).await {
            Ok(st) => (
                "200 OK",
                serde_json::json!({ "enabled": st.enabled, "weekdays": st.weekdays }).to_string(),
            ),
            Err(e) => http_error("502 Bad Gateway", e.to_string()),
        },
        ("POST", "/api/road-lamp/schedule") => {
            let obj = match parse_json_object(body) {
                Ok(o) => o,
                Err(e) => return http_error("400 Bad Request", e),
            };
            let v = serde_json::Value::Object(obj);
            let days = match parse_week_schedule_value(&v) {
                Ok(d) => d,
                Err(e) => return http_error("400 Bad Request", e),
            };
            let enabled = days.iter().flatten().any(|x| *x == 15);
            match set_road_lamp_schedule(session, pending, &days).await {
                Ok(result) => (
                    "200 OK",
                    serde_json::json!({
                        "ok": result == 0,
                        "result": result,
                        "enabled": enabled,
                        "weekdays": days,
                    })
                    .to_string(),
                ),
                Err(e) => http_error("502 Bad Gateway", e.to_string()),
            }
        }
        ("GET", "/api/warn-led") => match get_warn_led(session, pending).await {
            Ok((open_switch, secs)) => (
                "200 OK",
                serde_json::json!({ "open_switch": open_switch, "secs": secs }).to_string(),
            ),
            Err(e) => http_error("502 Bad Gateway", e.to_string()),
        },
        _ => http_error("404 Not Found", "not found"),
    }
}

async fn handle_http(
    mut stream: tokio::net::TcpStream,
    shared: Arc<SharedSession>,
    hub: Arc<Hub>,
    did: String,
    pending: Arc<PendingResponses>,
) -> Result<()> {
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_subslice(&raw, b"\r\n\r\n") {
            break pos + 4;
        }
        if raw.len() > 65536 {
            bail!("HTTP headers too large");
        }
    };
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("").to_ascii_uppercase();
    let target = parts.next().unwrap_or("");
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    while raw.len() < header_end + content_len {
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&tmp[..n]);
    }
    let end = (header_end + content_len).min(raw.len());
    let body = &raw[header_end..end];
    let Some(session) = shared.current() else {
        let resp = http_response(
            "503 Service Unavailable",
            &serde_json::json!({ "ok": false, "error": "camera session disconnected; reconnecting" }).to_string(),
        );
        stream.write_all(&resp).await?;
        stream.flush().await?;
        return Ok(());
    };
    let (status, resp_body) = dispatch_http(&method, target, body, &session, &hub, &did, &pending).await;
    let resp = http_response(status, &resp_body);
    stream.write_all(&resp).await?;
    stream.flush().await?;
    Ok(())
}

async fn start_http_api(
    port: u16,
    shared: Arc<SharedSession>,
    hub: Arc<Hub>,
    did: String,
    pending: Arc<PendingResponses>,
) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port))
        .await
        .with_context(|| format!("bind HTTP 0.0.0.0:{}", port))?;
    info(format!("HTTP API server at http://0.0.0.0:{}/api/status", port));
    loop {
        let (stream, _) = listener.accept().await?;
        let shared = shared.clone();
        let hub = hub.clone();
        let did = did.clone();
        let pending = pending.clone();
        tokio::spawn(async move {
            let _ = handle_http(stream, shared, hub, did, pending).await;
        });
    }
}

// ---------------------------------------------------------------------------
// QR share-code password decoder
// ---------------------------------------------------------------------------

fn decode_qr_password(qr_b64: &str) -> Result<()> {
    const DATA_KEY: &[u8; 16] = b"iyy17m8d2ah9care";
    let ciphertext = base64::engine::general_purpose::STANDARD
        .decode(qr_b64.trim())
        .context("invalid base64 input")?;
    if ciphertext.len() % 16 != 0 {
        bail!(
            "Ciphertext length {} is not a multiple of 16 (AES block size)",
            ciphertext.len()
        );
    }
    let cipher = Aes128::new(DATA_KEY.into());
    let mut plaintext = ciphertext.clone();
    for block in plaintext.chunks_exact_mut(16) {
        cipher.decrypt_block(aes::Block::from_mut_slice(block));
    }
    let pad_len = *plaintext.last().unwrap_or(&0) as usize;
    if pad_len > 0 && pad_len <= 16 && pad_len <= plaintext.len() {
        plaintext.truncate(plaintext.len() - pad_len);
    }
    let json_str = String::from_utf8(plaintext).context("decrypted data is not valid UTF-8")?;
    let parsed: serde_json::Value =
        serde_json::from_str(&json_str).context("decrypted data is not valid JSON")?;
    if let Some(obj) = parsed.as_object() {
        println!("Decoded QR share info:");
        for (k, v) in obj {
            println!("  {}: {}", k, v);
        }
        if let Some(pwd) = obj.get("pwd") {
            println!(
                "\nDevice password: {}",
                pwd.as_str().map(|s| s.to_string()).unwrap_or_else(|| pwd.to_string())
            );
        }
        if let Some(did) = obj.get("did") {
            println!(
                "Device ID: {}",
                did.as_str().map(|s| s.to_string()).unwrap_or_else(|| did.to_string())
            );
        }
    } else {
        println!("{}", json_str);
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

#[tokio::main]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("[v360] fatal: {:#}", e);
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let mut argv: Vec<String> = std::env::args().skip(1).collect();
    if argv.first().map(|s| s == "password").unwrap_or(false) {
        if argv.len() < 2 {
            bail!("usage: v360_rtsp_native password <base64-qr-data>");
        }
        return decode_qr_password(&argv[1]);
    }
    let mode = if argv.first().map(|s| s == "dump").unwrap_or(false) {
        argv.remove(0);
        Mode::Dump
    } else if argv.first().map(|s| s == "rtsp").unwrap_or(false) {
        argv.remove(0);
        Mode::Rtsp
    } else {
        Mode::Rtsp
    };
    let args = resolve_args(argv)?;
    match mode {
        Mode::Rtsp => run_rtsp(args).await,
        Mode::Dump => run_dump(args).await,
    }
}

async fn connect_ppcs(args: &Args) -> Result<(Arc<Session>, IpAddr, String)> {
    let camera_ip: IpAddr = args
        .camera_ip
        .parse()
        .with_context(|| format!("invalid camera IP: {}", args.camera_ip))?;
    let camera_addr = SocketAddr::new(camera_ip, args.camera_port);
    let local_ip = local_ip_for_remote(camera_ip)?.to_string();
    info(format!(
        "connecting to camera {}:{} over LAN PPCS (no phone/ADB needed)",
        camera_ip, camera_addr.port()
    ));
    let session = Session::connect_direct(camera_addr, &args.did, b"")
        .await
        .context("PPCS connect failed (is the camera powered on and the phone app stopped?)")?;
    info(format!("PPCS LAN session established with {} (local {})", camera_ip, local_ip));
    session.login(&args.password).await.context("send PPCS login")?;
    tokio::time::sleep(Duration::from_millis(500)).await;
    session.start_live(args.resolution).await.context("send live start")?;
    Ok((Arc::new(session), camera_ip, local_ip))
}

async fn run_rtsp(args: Args) -> Result<()> {
    let (initial_session, _camera_ip, local_ip) = connect_ppcs(&args).await?;
    let shared = Arc::new(SharedSession::new(initial_session.clone()));
    let hub = Arc::new(Hub::new(args.audio));
    start_rtsp_server(
        hub.clone(),
        &args.host,
        args.port,
        &args.path,
        &local_ip,
        args.verbose,
    )?;
    let pending = Arc::new(PendingResponses::default());
    if args.http_port > 0 {
        let http_port = args.http_port;
        let http_shared = shared.clone();
        let http_hub = hub.clone();
        let http_did = args.did.clone();
        let http_pending = pending.clone();
        tokio::spawn(async move {
            if let Err(e) = start_http_api(http_port, http_shared, http_hub, http_did, http_pending).await {
                eprintln!("[v360] HTTP server error: {:#}", e);
            }
        });
    }
    if args.onvif_port > 0 {
        let onvif_cfg = onvif::OnvifConfig {
            port: args.onvif_port,
            advertise_ip: args
                .onvif_ip
                .clone()
                .unwrap_or_else(|| local_ip.clone()),
            local_ip: local_ip.clone(),
            rtsp_port: args.port,
            rtsp_path: args.path.clone(),
            audio: args.audio,
            did: args.did.clone(),
        };
        let onvif_shared = shared.clone();
        let onvif_hub = hub.clone();
        let onvif_pending = pending.clone();
        tokio::spawn(async move {
            if let Err(e) = onvif::start_onvif_server(
                onvif_shared,
                onvif_hub,
                onvif_pending,
                onvif_cfg,
            )
            .await
            {
                eprintln!("[v360] ONVIF server error: {:#}", e);
            }
        });
    }
    info("streaming. Press Ctrl+C to stop.");

    let mut session = initial_session;
    let mut reconnect_backoff = Duration::from_secs(1);
    let stale_after = Duration::from_secs(args.stale_timeout);
    loop {
        let mut video_buf: Vec<u8> = Vec::new();
        let mut last_data = Instant::now();
        let mut last_live_resend = Instant::now();
        let mut warned_h265 = false;
        let reason: String = loop {
            match tokio::time::timeout(Duration::from_secs(5), session.recv_data()).await {
                Ok(Ok((channel, data))) => {
                    last_data = Instant::now();
                    last_live_resend = Instant::now();
                    match channel {
                        CH_CMD => handle_cmd(&data, &hub, &pending),
                        CH_VIDEO => feed_live(&data, &mut video_buf, &hub, &mut warned_h265),
                        CH_AUDIO => {
                            if args.verbose {
                                info(format!("channel 3 data: {} bytes", data.len()));
                            }
                        }
                        _ => {}
                    }
                }
                Ok(Err(e)) => break format!("PPCS session ended: {}", e),
                Err(_) => {
                    let silent = last_data.elapsed();
                    if args.stale_timeout > 0 && silent >= stale_after {
                        break format!(
                            "no camera data for {}s; reconnecting PPCS session",
                            silent.as_secs()
                        );
                    }
                    if last_live_resend.elapsed() >= Duration::from_secs(5) {
                        info(format!(
                            "no camera data for {}s; resending live start",
                            silent.as_secs()
                        ));
                        if let Err(e) = session.start_live(args.resolution).await {
                            break format!(
                                "resend live start failed: {}; reconnecting PPCS session",
                                e
                            );
                        }
                        last_live_resend = Instant::now();
                    }
                }
            }
        };

        info(format!("{}; closing old PPCS session", reason));
        shared.clear();
        pending.clear();
        let _ = session.close().await;
        drop(session);

        loop {
            match connect_ppcs(&args).await {
                Ok((new_session, _camera_ip, new_local_ip)) => {
                    if new_local_ip != local_ip {
                        info(format!(
                            "local IP changed from {} to {} during reconnect",
                            local_ip, new_local_ip
                        ));
                    }
                    shared.set(new_session.clone());
                    session = new_session;
                    reconnect_backoff = Duration::from_secs(1);
                    info("PPCS reconnect succeeded; stream resumed");
                    break;
                }
                Err(e) => {
                    info(format!(
                        "PPCS reconnect failed: {}; retrying in {}s",
                        e,
                        reconnect_backoff.as_secs()
                    ));
                    tokio::time::sleep(reconnect_backoff).await;
                    reconnect_backoff = (reconnect_backoff * 2).min(Duration::from_secs(10));
                }
            }
        }
    }
}

async fn run_dump(args: Args) -> Result<()> {
    let (session, _camera_ip, _local_ip) = connect_ppcs(&args).await?;
    let mut file = fs::File::create(&args.output)
        .with_context(|| format!("create output file {}", args.output))?;
    info(format!("writing raw H.264 to {}", args.output));

    let start = Instant::now();
    let mut video_buf: Vec<u8> = Vec::new();
    let mut got_first_keyframe = false;
    let mut frames: u64 = 0;
    let mut bytes: u64 = 0;
    let mut last_data = Instant::now();
    let mut last_status = Instant::now();

    loop {
        if args.duration > 0 && start.elapsed() >= Duration::from_secs(args.duration) {
            info("Duration limit reached");
            break;
        }
        if last_status.elapsed() > Duration::from_secs(10) {
            info(format!(
                "[{}s] frames={}, bytes={} ({:.1} KB/s)",
                start.elapsed().as_secs(),
                frames,
                bytes,
                bytes as f64 / start.elapsed().as_secs().max(1) as f64 / 1024.0
            ));
            last_status = Instant::now();
        }
        match tokio::time::timeout(Duration::from_secs(5), session.recv_data()).await {
            Ok(Ok((channel, data))) => {
                last_data = Instant::now();
                match channel {
                    CH_CMD => {
                        if let Some((cmd, payload)) = parse_ioctrl_cmd(&data) {
                            if cmd == IOCTRL_DEV_LOGIN {
                                if let Some(&b) = payload.first() {
                                    if b == 0 {
                                        info("camera login OK");
                                    } else {
                                        bail!("camera login FAILED (result={})", b);
                                    }
                                }
                            } else if cmd == IOCTRL_LIVE_START_RESP && payload.len() >= 16 {
                                let codec = LittleEndian::read_u32(&payload[0..4]);
                                let w = LittleEndian::read_u32(&payload[4..8]);
                                let h = LittleEndian::read_u32(&payload[8..12]);
                                info(format!(
                                    "camera stream: codec={} {}x{}",
                                    if codec == CODEC_H264 { "H.264" } else if codec == CODEC_H265 { "H.265" } else { "unknown" },
                                    w,
                                    h
                                ));
                            }
                        }
                    }
                    CH_VIDEO => {
                        let parsed_frames = parse_av_frames(&data, &mut video_buf);
                        for item in parsed_frames {
                            if !item.header.is_video() {
                                continue;
                            }
                            if !got_first_keyframe {
                                if item.header.is_keyframe() {
                                    got_first_keyframe = true;
                                    info(format!(
                                        "First keyframe: codec={} type={} {} bytes",
                                        item.header.codec_id,
                                        item.header.frame_type,
                                        item.payload.len()
                                    ));
                                } else {
                                    continue;
                                }
                            }
                            file.write_all(&item.payload)?;
                            frames += 1;
                            bytes += item.payload.len() as u64;
                        }
                    }
                    _ => {}
                }
            }
            Ok(Err(e)) => {
                info(format!("PPCS session ended: {}", e));
                break;
            }
            Err(_) => {
                if last_data.elapsed() > Duration::from_secs(5) {
                    info("no camera data for 5s; resending live start");
                    session.start_live(args.resolution).await?;
                    last_data = Instant::now();
                }
            }
        }
    }
    file.flush()?;
    info(format!("Done: {} frames, {} bytes", frames, bytes));
    let _ = session.close().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_light_state_flags() {
        let mut payload = [0u8; 8];
        LittleEndian::write_u32(&mut payload[0..4], 1);
        payload[4] = 0x81;
        payload[5] = 50;
        let st = parse_light_state(&payload).unwrap();
        assert_eq!(st.mode, 1);
        assert_eq!(st.en_dim_light, 0x81);
        assert_eq!(st.brightness, 50);
        assert!(st.support_dim_light);
        assert!(st.dim_light_open);
        assert_eq!(light_mode_name(st.mode), "ir_black_white");
        assert!(parse_light_state(&[0u8; 5]).is_err());
    }

    #[test]
    fn parses_light_mode_names_and_numbers() {
        assert_eq!(parse_light_mode(&serde_json::json!("ir")).unwrap(), 1);
        assert_eq!(parse_light_mode(&serde_json::json!("color")).unwrap(), 2);
        assert_eq!(parse_light_mode(&serde_json::json!("ai")).unwrap(), 3);
        assert_eq!(parse_light_mode(&serde_json::json!("off")).unwrap(), 5);
        assert_eq!(parse_light_mode(&serde_json::json!("white_new")).unwrap(), 21);
        assert_eq!(parse_light_mode(&serde_json::json!(20)).unwrap(), 20);
        assert_eq!(parse_light_mode(&serde_json::json!("14")).unwrap(), 14);
        assert!(parse_light_mode(&serde_json::json!("bogus")).is_err());
        assert!(parse_light_mode(&serde_json::json!(-1)).is_err());
    }

    #[tokio::test]
    async fn cancelled_waiter_does_not_consume_response() {
        let pending = PendingResponses::default();
        let (stale_id, _stale_rx) = pending.register(1290);
        pending.cancel(1290, stale_id);
        let (_id, rx) = pending.register(1290);
        pending.resolve(1290, vec![1]);
        assert_eq!(rx.await.unwrap(), vec![1]);
        assert!(pending.waiters.lock().unwrap().get(&1290).is_none());
    }

    #[test]
    fn schedule_nibble_pack_roundtrip() {
        let mut days = [[0u8; 24]; 7];
        // 20:00-06:00 full 15-minute slots, matching the app default.
        for day in days.iter_mut() {
            for hour in (0..6).chain(20..24) {
                day[hour] = 0x0f;
            }
        }
        days[2][13] = 0x05; // 13:00-13:15 and 13:30-13:45
        let packed = pack_schedule(&days).unwrap();
        assert_eq!(packed[0], 0xff); // day 0, hours 0 and 1 both full
        assert_eq!(packed[2], 0xff); // day 0, hours 4 and 5 both full
        assert_eq!(packed[3], 0x00); // day 0, hours 6 and 7 off
        assert_eq!(packed[10], 0xff); // day 0, hours 20 and 21 both full
        assert_eq!(packed[11], 0xff); // day 0, hours 22 and 23 both full
        assert_eq!(packed[2 * 12 + 6], 0x50); // day 2, hour 12 off, hour 13 mask 5
        assert_eq!(unpack_schedule(&packed).unwrap(), days);
        assert!(pack_schedule(&[[16u8; 24]; 7]).is_err());
    }
}
