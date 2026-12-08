//! BlueZ side of the BLE bridge: serves one game connection at a time on an AF_UNIX
//! socket and does what its requests ask with bluer.

use std::collections::HashMap;
use std::os::fd::{FromRawFd, OwnedFd};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bluer::gatt::WriteOp;
use bluer::gatt::remote::{Characteristic, CharacteristicWriteRequest};
use bluer::{Adapter, AdapterEvent, AdapterProperty, Address, Device, DeviceEvent, DeviceProperty, Uuid};
use futures_util::StreamExt;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, UnixListener, UnixStream};
use tokio::sync::mpsc::{UnboundedSender, unbounded_channel};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};

use super::mgmt::{self, Mgmt};
use super::protocol::{Event, Request, ServiceSpec, advertisement_sections, parse_request};

const SLOW_INTERVAL: &str = "so connections use the preferred interval of the sensor";
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
/// BlueZ discovers all services before it reports them. A sensor that asks for a long
/// connection interval (an HRM-Pro Plus asks for 240 ms) needs more than 10 s for that;
/// the game itself gives up on a pair after about 50 s.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(45);
/// How long a TCP client has to send its token.
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
/// How often a running scan writes a debug summary.
const SCAN_SUMMARY: Duration = Duration::from_secs(10);

static DEBUG: AtomicBool = AtomicBool::new(false);

fn debug_on() -> bool {
    DEBUG.load(Ordering::Relaxed)
}

/// A `ble-bridge: debug` line on stderr with the local time, only with `debug`.
fn debug(text: impl AsRef<str>) {
    if !debug_on() {
        return;
    }
    let mut now = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: both pointers point to live, writable values of the right type.
    unsafe {
        libc::clock_gettime(libc::CLOCK_REALTIME, &mut now);
        libc::localtime_r(&now.tv_sec, &mut tm);
    }
    let millis = now.tv_nsec / 1_000_000;
    eprintln!(
        "ble-bridge: debug {:02}:{:02}:{:02}.{millis:03} {}",
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        text.as_ref()
    );
}

/// Short ids for base UUIDs ("180d"), else the full UUID.
fn uuid_text(uuid: &Uuid) -> String {
    let text = uuid.to_string();
    match text.strip_prefix("0000").and_then(|rest| rest.strip_suffix("-0000-1000-8000-00805f9b34fb")) {
        Some(short) => short.to_owned(),
        None => text,
    }
}

fn uuids_text<'a>(uuids: impl IntoIterator<Item = &'a Uuid>) -> String {
    let mut texts: Vec<String> = uuids.into_iter().map(uuid_text).collect();
    texts.sort();
    if texts.is_empty() { "none".to_owned() } else { texts.join(",") }
}

/// How `serve` runs.
#[derive(Default)]
pub struct Options<'a> {
    /// The name or the address of the adapter. Without it, the bridge uses hci0, or the first
    /// adapter when there is no hci0.
    pub adapter: Option<&'a str>,
    /// Write what the bridge does and why on stderr.
    pub debug: bool,
    /// A second way in for a Wine that refuses AF_UNIX sockets.
    pub tcp: Option<TcpFallback>,
}

/// A TCP listener on 127.0.0.1 and the token that a client must send as its first line,
/// `hello<TAB>token`, before its requests. Other local users can reach the port, but they do
/// not know the token.
pub struct TcpFallback {
    listener: std::net::TcpListener,
    token: String,
}

impl TcpFallback {
    /// `listener` must listen on a loopback address. `token` needs 16 characters or more.
    pub fn new(listener: std::net::TcpListener, token: String) -> Result<Self, String> {
        if token.len() < 16 || token.contains(['\t', '\n', '\r']) {
            return Err("the token is missing or too short".into());
        }
        let address = listener.local_addr().map_err(|e| format!("not a TCP listener: {e}"))?;
        if !address.ip().is_loopback() {
            return Err(format!("{address} is not a loopback address"));
        }
        Ok(TcpFallback { listener, token })
    }

    /// The listener that `launch` passed down as file descriptor `fd`.
    pub fn from_fd(fd: i32, token: String) -> Result<Self, String> {
        // SAFETY: fcntl only reads the flags of `fd`. An fd that is not open gives -1.
        if fd < 3 || unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1 {
            return Err(format!("file descriptor {fd} is not open"));
        }
        // SAFETY: `fd` is open, nothing else in this process owns it, and `Self::new` checks
        // that it is a TCP listener.
        let owned = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: as above; sets close-on-exec on our own fd.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        Self::new(std::net::TcpListener::from(owned), token)
    }
}

/// Whether the first line of a TCP client carries the token.
fn hello_matches(line: &str, token: &str) -> bool {
    let Some(sent) = line.trim_end_matches(['\r', '\n']).strip_prefix("hello\t") else {
        return false;
    };
    // Compare every byte, so the time does not tell how much of the token was right.
    sent.len() == token.len() && sent.bytes().zip(token.bytes()).fold(0u8, |diff, (a, b)| diff | (a ^ b)) == 0
}

/// Runs while process `parent` is this process's parent: `launch` passes its own PID,
/// which Wine keeps after the exec, so the bridge ends with the game. It serves one game at
/// a time, on the AF_UNIX `socket` or on the TCP fallback in `options`.
pub fn serve(socket: &Path, parent: u32, options: Options) -> Result<(), String> {
    let Options { adapter, debug: debug_lines, tcp } = options;
    DEBUG.store(debug_lines, Ordering::Relaxed);
    debug(format!("debug on, version {}, parent {parent}, socket {}", env!("CARGO_PKG_VERSION"), socket.display()));
    let mgmt = match mgmt::open() {
        Ok(fd) => Some(fd),
        Err(e) => {
            eprintln!("ble-bridge: cannot open the Bluetooth management socket ({e}), {SLOW_INTERVAL}");
            None
        }
    };
    if let Err(e) = mgmt::drop_capabilities() {
        eprintln!("ble-bridge: cannot drop capabilities: {e}");
    }
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())?;
    runtime.block_on(run(socket, parent, adapter, mgmt, tcp))
}

async fn run(
    socket: &Path, parent: u32, wanted: Option<&str>, mgmt: Option<OwnedFd>, tcp: Option<TcpFallback>,
) -> Result<(), String> {
    if std::os::unix::process::parent_id() != parent {
        eprintln!("ble-bridge: process {parent} is no longer the parent of the helper, so the helper stops");
        return Ok(());
    }
    if UnixStream::connect(socket).await.is_ok() {
        return Err(format!("another bridge serves {}", socket.display()));
    }
    let _ = std::fs::remove_file(socket);
    let listener = UnixListener::bind(socket).map_err(|e| format!("{}: {e}", socket.display()))?;
    eprintln!("ble-bridge: listening on {}", socket.display());
    let tcp = match tcp {
        None => None,
        Some(TcpFallback { listener, token }) => {
            let address = listener.local_addr().map_err(|e| e.to_string())?;
            listener.set_nonblocking(true).map_err(|e| format!("TCP listener: {e}"))?;
            let listener = TcpListener::from_std(listener).map_err(|e| format!("TCP listener: {e}"))?;
            eprintln!("ble-bridge: listening on {address} for a Wine without AF_UNIX sockets");
            Some((listener, token))
        }
    };
    let adapter = match find_adapter(wanted).await {
        Ok((adapter, address)) => {
            eprintln!("ble-bridge: using adapter {} ({address})", adapter.name());
            if debug_on() {
                debug_adapter(&adapter).await;
            }
            Some(adapter)
        }
        Err(e) => {
            eprintln!("ble-bridge: no Bluetooth adapter: {e}");
            None
        }
    };
    let mgmt = match (mgmt, &adapter) {
        (Some(fd), Some(adapter)) => match Mgmt::new(fd, adapter.name()) {
            Ok(mgmt) => Some(mgmt),
            Err(e) => {
                eprintln!("ble-bridge: Bluetooth management socket: {e}");
                None
            }
        },
        _ => None,
    };
    let mgmt = Arc::new(tokio::sync::Mutex::new(mgmt));
    let (parent_gone_tx, parent_gone) = watch::channel(false);
    tokio::spawn(async move {
        while std::os::unix::process::parent_id() == parent {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        parent_gone_tx.send_replace(true);
    });
    let mut gone = parent_gone.clone();
    loop {
        let tcp_accept = async {
            match &tcp {
                Some((listener, _)) => listener.accept().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            _ = gone.wait_for(|gone| *gone) => break,
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok((stream, _)) => stream,
                    Err(e) => {
                        debug(format!("accept on the socket: {e}"));
                        continue;
                    }
                };
                debug("the game connected on the AF_UNIX socket");
                let (read, write) = stream.into_split();
                serve_game(BufReader::new(read), write, adapter.clone(), mgmt.clone(), parent_gone.clone()).await;
                debug("the game disconnected, or its process is gone");
            }
            accepted = tcp_accept => {
                let (stream, peer) = match accepted {
                    Ok(accepted) => accepted,
                    Err(e) => {
                        debug(format!("accept on the TCP port: {e}"));
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let (read, write) = stream.into_split();
                let mut read = BufReader::new(read);
                let mut hello = String::new();
                let token = tcp.as_ref().map(|(_, token)| token.as_str()).unwrap_or_default();
                match tokio::time::timeout(HELLO_TIMEOUT, read.read_line(&mut hello)).await {
                    Ok(Ok(_)) if hello_matches(&hello, token) => {}
                    _ => {
                        eprintln!("ble-bridge: refused a TCP client from {peer} without the token");
                        continue;
                    }
                }
                debug(format!("the game connected on the TCP port, from {peer}"));
                serve_game(read, write, adapter.clone(), mgmt.clone(), parent_gone.clone()).await;
                debug("the game disconnected, or its process is gone");
            }
        }
    }
    let _ = std::fs::remove_file(socket);
    Ok(())
}

async fn find_adapter(wanted: Option<&str>) -> Result<(Adapter, Address), String> {
    let connect = async {
        let session = bluer::Session::new().await?;
        let mut adapters = Vec::new();
        for name in session.adapter_names().await? {
            let address = session.adapter(&name)?.address().await?;
            adapters.push((name, address));
        }
        Ok::<_, bluer::Error>((session, adapters))
    };
    let (session, adapters) = match tokio::time::timeout(Duration::from_secs(5), connect).await {
        Ok(found) => found.map_err(|e| e.to_string())?,
        Err(_) => return Err("BlueZ did not answer".into()),
    };
    let listed: Vec<String> = adapters.iter().map(|(name, address)| format!("{name} ({address})")).collect();
    debug(format!("BlueZ adapters: {}", if listed.is_empty() { "none".to_owned() } else { listed.join(", ") }));
    let (name, address) = choose_adapter(wanted, adapters)?;
    Ok((session.adapter(&name).map_err(|e| e.to_string())?, address))
}

/// The adapter properties that decide whether a scan can find anything.
async fn debug_adapter(adapter: &Adapter) {
    let show = |value: bluer::Result<bool>| match value {
        Ok(value) => value.to_string(),
        Err(e) => format!("unknown ({e})"),
    };
    debug(format!(
        "adapter {}: powered {}, discovering {}, pairable {}, discoverable {}",
        adapter.name(),
        show(adapter.is_powered().await),
        show(adapter.is_discovering().await),
        show(adapter.is_pairable().await),
        show(adapter.is_discoverable().await),
    ));
    let addresses = match adapter.device_addresses().await {
        Ok(addresses) => addresses,
        Err(e) => return debug(format!("adapter {}: device list: {e}", adapter.name())),
    };
    debug(format!("adapter {}: BlueZ knows {} devices", adapter.name(), addresses.len()));
    for address in addresses {
        let Ok(device) = adapter.device(address) else { continue };
        let name = device.name().await.ok().flatten().unwrap_or_default();
        let connected = device.is_connected().await.unwrap_or(false);
        let paired = device.is_paired().await.unwrap_or(false);
        let uuids = device.uuids().await.ok().flatten().unwrap_or_default();
        debug(format!(
            "  known device {address} {name:?}: connected {connected}, paired {paired}, services {}",
            uuids_text(&uuids)
        ));
    }
}

fn choose_adapter(wanted: Option<&str>, mut adapters: Vec<(String, Address)>) -> Result<(String, Address), String> {
    adapters.sort();
    let Some(wanted) = wanted else {
        let hci0 = adapters.iter().find(|(name, _)| name == "hci0");
        return hci0.or(adapters.first()).cloned().ok_or_else(|| "BlueZ has no adapter".to_owned());
    };
    let wanted_address = wanted.parse::<Address>().ok();
    if let Some(found) = adapters.iter().find(|(name, address)| name == wanted || Some(*address) == wanted_address) {
        return Ok(found.clone());
    }
    let present = if adapters.is_empty() {
        "none".to_owned()
    } else {
        adapters.iter().map(|(name, address)| format!("{name} ({address})")).collect::<Vec<_>>().join(", ")
    };
    Err(format!("{wanted} is not there, adapters: {present}"))
}

/// What the bridge knows while one game is connected. Locked only between awaits.
#[derive(Default)]
struct State {
    request: Vec<ServiceSpec>,
    names: HashMap<Address, String>,
    links: HashMap<Address, Link>,
    scan_wanted: bool,
    /// Debug only: the last verdict on each device, so a verdict is written once and again
    /// only when it changes.
    verdicts: HashMap<Address, String>,
}

struct Link {
    device: Device,
    name: String,
    /// Characteristics found at connect time, for writes.
    chars: Vec<(Uuid, Characteristic, WriteOp)>,
    connected: bool,
    cancel_on_drop: Vec<JoinHandle<()>>,
}

impl Drop for Link {
    fn drop(&mut self) {
        self.cancel_on_drop.iter().for_each(JoinHandle::abort);
    }
}

#[derive(Clone)]
struct Bridge {
    adapter: Adapter,
    state: Arc<Mutex<State>>,
    events: UnboundedSender<Event>,
    mgmt: Arc<tokio::sync::Mutex<Option<Mgmt>>>,
    scan_runs: Arc<watch::Sender<bool>>,
}

/// Returns when the game closes the socket or its process is gone, and only after it has
/// disconnected every device: BlueZ keeps a connection after the bridge ends, and a connected
/// sensor does not advertise, so the next game could not find it.
async fn serve_game(
    read: impl AsyncBufRead + Unpin, mut write: impl AsyncWrite + Unpin + Send + 'static, adapter: Option<Adapter>,
    mgmt: Arc<tokio::sync::Mutex<Option<Mgmt>>>, mut parent_gone: watch::Receiver<bool>,
) {
    let (events, mut queue) = unbounded_channel::<Event>();
    let writer = tokio::spawn(async move {
        while let Some(event) = queue.recv().await {
            // Advertisements have their own debug line in `report`, and values come many times
            // a second.
            if debug_on() && !matches!(event, Event::Advertisement { .. } | Event::Value { .. }) {
                debug(format!("to the game: {}", event.to_line().trim_end().replace('\t', " | ")));
            }
            if write.write_all(event.to_line().as_bytes()).await.is_err() {
                break;
            }
        }
    });
    let Some(adapter) = adapter else {
        let _ = events.send(Event::Log("Bluetooth helper: no Bluetooth adapter".into()));
        let _ = events.send(Event::Radio(false));
        tokio::select! {
            () = drain(read) => {}
            _ = parent_gone.wait_for(|gone| *gone) => {}
        }
        writer.abort();
        return;
    };
    let (scan_runs, scan_wake) = watch::channel(false);
    let bridge = Bridge { adapter, state: Arc::default(), events, mgmt, scan_runs: Arc::new(scan_runs) };
    let radio = tokio::spawn(bridge.clone().watch_radio());
    let scan = tokio::spawn(bridge.clone().scan(scan_wake));
    let mut lines = read.lines();
    loop {
        let line = tokio::select! {
            line = lines.next_line() => line,
            _ = parent_gone.wait_for(|gone| *gone) => break,
        };
        let line = match line {
            Ok(Some(line)) => line,
            Ok(None) => break,
            Err(e) => {
                debug(format!("read from the game: {e}"));
                break;
            }
        };
        debug(format!("from the game: {}", line.replace('\t', " | ")));
        match parse_request(&line) {
            Ok(Request::Scan(specs)) => {
                debug(format!("the game scans for services {}", uuids_text(specs.iter().map(|spec| &spec.uuid))));
                let mut state = bridge.state.lock().unwrap();
                state.request = specs;
                state.scan_wanted = true;
                bridge.sync_scan(&state);
            }
            Ok(Request::Stop) => {
                let mut state = bridge.state.lock().unwrap();
                state.scan_wanted = false;
                bridge.sync_scan(&state);
            }
            Ok(Request::Purge) => {
                let mut state = bridge.state.lock().unwrap();
                let State { names, links, .. } = &mut *state;
                names.retain(|address, _| links.contains_key(address));
            }
            Ok(Request::Pair(address)) => bridge.pair(address),
            Ok(Request::Unpair(address)) => bridge.unpair(address).await,
            Ok(Request::Write { address, characteristic, data }) => {
                drop(tokio::spawn(bridge.clone().write(address, characteristic, data)));
            }
            Err(e) => bridge.log(format!("Bluetooth helper: {e}")),
        }
    }
    scan.abort();
    radio.abort();
    let links: Vec<Link> = bridge.state.lock().unwrap().links.drain().map(|(_, link)| link).collect();
    futures_util::future::join_all(links.iter().map(|link| link.device.disconnect())).await;
    writer.abort();
}

async fn drain(read: impl AsyncBufRead + Unpin) {
    let mut lines = read.lines();
    while let Ok(Some(_)) = lines.next_line().await {}
}

impl Bridge {
    fn send(&self, event: Event) {
        let _ = self.events.send(event);
    }

    fn log(&self, text: String) {
        eprintln!("ble-bridge: {text}");
        self.send(Event::Log(text));
    }

    async fn watch_radio(self) {
        self.send(Event::Radio(self.adapter.is_powered().await.unwrap_or(false)));
        let Ok(events) = self.adapter.events().await else {
            return;
        };
        tokio::pin!(events);
        while let Some(event) = events.next().await {
            if let AdapterEvent::PropertyChanged(AdapterProperty::Powered(on)) = event {
                debug(format!("adapter powered {on}"));
                self.send(Event::Radio(on));
            }
        }
    }

    /// A running scan slows down a connection: in a test, the service discovery of a KICKR
    /// took 10 s in place of 2 s. So the scan pauses while a device connects.
    fn sync_scan(&self, state: &State) {
        let connecting = state.links.values().filter(|link| !link.connected).count();
        let run = state.scan_wanted && connecting == 0;
        if self.scan_runs.send_replace(run) != run {
            debug(format!(
                "scan {} (the game wants a scan: {}, devices connecting: {connecting})",
                if run { "on" } else { "off" },
                state.scan_wanted
            ));
        }
    }

    /// Never aborted during a BlueZ call: an abort in StartDiscovery leaves the discovery
    /// on, with no session that can stop it, and each later start fails with InProgress.
    async fn scan(self, mut runs: watch::Receiver<bool>) {
        while runs.wait_for(|run| *run).await.is_ok() {
            let Some(discovery) = self.start_discovery().await else {
                if runs.changed().await.is_err() {
                    return;
                }
                continue;
            };
            {
                tokio::pin!(discovery);
                // BlueZ removes a device it has not seen for a while and adds it again on its next
                // advertisement: the watcher of the removed device gets no more events.
                let mut watched = HashMap::new();
                let mut watchers = JoinSet::new();
                let mut summary = tokio::time::interval(SCAN_SUMMARY);
                summary.tick().await;
                let mut added = 0usize;
                loop {
                    // `Some(None)`: time for a debug summary. The summary runs outside the
                    // select, which still holds a guard of `runs` in its body.
                    let event = tokio::select! {
                        event = discovery.next() => event.map(Some),
                        _ = runs.wait_for(|run| !*run) => None,
                        _ = summary.tick(), if debug_on() => Some(None),
                    };
                    let event = match event {
                        None => break,
                        Some(None) => {
                            self.debug_scan_summary(watched.len(), added).await;
                            continue;
                        }
                        Some(Some(event)) => event,
                    };
                    match event {
                        AdapterEvent::DeviceAdded(address) if !watched.contains_key(&address) => {
                            added += 1;
                            debug(format!("BlueZ: device {address} added"));
                            watched.insert(address, watchers.spawn(self.clone().watch_advertisements(address)));
                        }
                        AdapterEvent::DeviceRemoved(address) => {
                            debug(format!("BlueZ: device {address} removed"));
                            if let Some(watcher) = watched.remove(&address) {
                                watcher.abort();
                            }
                        }
                        _ => {}
                    }
                }
                debug(format!("discovery ended, BlueZ added {added} devices during it"));
            }
            // BlueZ can end a discovery that the game still wants, for example when the adapter
            // turns off.
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    async fn start_discovery(&self) -> Option<impl futures_util::Stream<Item = AdapterEvent> + use<>> {
        let filter = bluer::DiscoveryFilter {
            transport: bluer::DiscoveryTransport::Le,
            duplicate_data: true,
            ..Default::default()
        };
        if let Err(e) = self.adapter.set_discovery_filter(filter).await {
            self.log(format!("Bluetooth helper: discovery filter: {e}"));
        }
        match self.adapter.discover_devices_with_changes().await {
            Ok(discovery) => {
                if debug_on() {
                    debug("discovery started");
                    debug_adapter(&self.adapter).await;
                }
                Some(discovery)
            }
            Err(e) => {
                self.log(format!("Bluetooth helper: cannot scan: {e}"));
                None
            }
        }
    }

    /// Debug only: whether the scan runs and what BlueZ has seen, so a silent scan shows.
    async fn debug_scan_summary(&self, watched: usize, added: usize) {
        let discovering = match self.adapter.is_discovering().await {
            Ok(on) => on.to_string(),
            Err(e) => format!("unknown ({e})"),
        };
        let (reported, wanted) = {
            let state = self.state.lock().unwrap();
            let reported = state.verdicts.values().filter(|verdict| verdict.starts_with("reported")).count();
            (reported, state.request.len())
        };
        debug(format!(
            "scan running: BlueZ discovering {discovering}, devices watched {watched}, added {added}, \
             reported to the game {reported}, requested services {wanted}"
        ));
    }

    /// Debug only: why `report` passed a device on or not. Written when the verdict, the name
    /// or the services change, not on every advertisement.
    async fn debug_verdict(&self, device: &Device, verdict: &str) {
        if !debug_on() {
            return;
        }
        let address = device.address();
        let name = device.name().await.ok().flatten();
        let rssi = device.rssi().await.ok().flatten();
        let uuids = device.uuids().await.ok().flatten().unwrap_or_default();
        let manufacturer: Vec<u16> =
            device.manufacturer_data().await.ok().flatten().unwrap_or_default().into_keys().collect();
        let key = format!("{verdict}: name {name:?}, services {}, manufacturer {manufacturer:04x?}", uuids_text(&uuids));
        if self.state.lock().unwrap().verdicts.insert(address, key.clone()).as_ref() == Some(&key) {
            return;
        }
        let rssi = rssi.map_or_else(|| "none".to_owned(), |rssi| rssi.to_string());
        debug(format!("device {address}, RSSI {rssi}, {key}"));
    }

    /// Reports the device now and again on every advertisement BlueZ passes on.
    async fn watch_advertisements(self, address: Address) {
        let Ok(device) = self.adapter.device(address) else {
            return;
        };
        self.report(&device).await;
        let Ok(events) = device.events().await else {
            return;
        };
        tokio::pin!(events);
        while let Some(DeviceEvent::PropertyChanged(property)) = events.next().await {
            if matches!(
                property,
                DeviceProperty::Rssi(_)
                    | DeviceProperty::Name(_)
                    | DeviceProperty::Uuids(_)
                    | DeviceProperty::ManufacturerData(_)
                    | DeviceProperty::ServiceData(_)
            ) {
                self.report(&device).await;
            }
        }
    }

    /// Like the original DLL: only named devices that advertise a requested service,
    /// never one that is connecting or connected.
    async fn report(&self, device: &Device) {
        let address = device.address();
        // No RSSI: BlueZ knows the device from its cache, but it did not advertise now.
        let Ok(Some(rssi)) = device.rssi().await else {
            return self.debug_verdict(device, "skipped, no RSSI (known to BlueZ, but not advertising now)").await;
        };
        let cached = self.state.lock().unwrap().names.get(&address).cloned();
        let name = match device.name().await.ok().flatten() {
            Some(name) if !name.is_empty() => name,
            _ => match cached {
                Some(name) => name,
                None => return self.debug_verdict(device, "skipped, no name (yet)").await,
            },
        };
        let uuids = device.uuids().await.ok().flatten().unwrap_or_default();
        let manufacturer: Vec<(u16, Vec<u8>)> =
            device.manufacturer_data().await.ok().flatten().unwrap_or_default().into_iter().collect();
        let service_data: Vec<(Uuid, Vec<u8>)> =
            device.service_data().await.ok().flatten().unwrap_or_default().into_iter().collect();
        let (services, first) = {
            let mut state = self.state.lock().unwrap();
            let first = state.names.insert(address, name.clone()).is_none();
            let services: Option<Vec<usize>> = (!state.links.contains_key(&address)).then(|| {
                state.request.iter().enumerate().filter(|(_, s)| uuids.contains(&s.uuid)).map(|(i, _)| i).collect()
            });
            (services, first)
        };
        let Some(services) = services else {
            return self.debug_verdict(device, "skipped, the game paired it").await;
        };
        if services.is_empty() {
            return self.debug_verdict(device, "skipped, advertises none of the requested services").await;
        }
        self.debug_verdict(device, &format!("reported to the game as {name:?} for request entries {services:?}")).await;
        if first {
            self.log(format!("Bluetooth helper: found {name}"));
        }
        let sections = advertisement_sections(&name, &manufacturer, &service_data);
        self.send(Event::Advertisement { address, rssi, services, sections, name });
    }

    fn pair(&self, address: Address) {
        let Ok(device) = self.adapter.device(address) else {
            return;
        };
        let mut state = self.state.lock().unwrap();
        let Some(name) = state.names.get(&address).cloned() else {
            drop(state);
            return self.log(format!("Bluetooth helper: pair {address}: never seen in a scan"));
        };
        if state.links.contains_key(&address) {
            return;
        }
        let connect = tokio::spawn(self.clone().connect_link(device.clone(), name.clone()));
        let link = Link { device, name, chars: vec![], connected: false, cancel_on_drop: vec![connect] };
        state.links.insert(address, link);
        self.sync_scan(&state);
    }

    async fn connect_link(self, device: Device, name: String) {
        let address = device.address();
        self.log(format!("Bluetooth helper: connecting {name}"));
        match self.connect(&device, &name).await {
            Ok(()) => {
                let watcher = tokio::spawn(self.clone().watch_connection(device));
                match self.state.lock().unwrap().links.get_mut(&address) {
                    Some(link) => link.cancel_on_drop.push(watcher),
                    None => watcher.abort(),
                }
            }
            Err(e) => {
                self.log(format!("Bluetooth helper: connect {name}: {e}"));
                let _ = device.disconnect().await;
                self.send(Event::Disconnected { address, unexpected: false, name });
                let mut state = self.state.lock().unwrap();
                let link = state.links.remove(&address);
                self.sync_scan(&state);
                drop(state);
                drop(link);
            }
        }
    }

    /// Connect, subscribe every requested characteristic that notifies or indicates,
    /// report the match, then read the readable ones, as the original DLL does.
    async fn connect(&self, device: &Device, name: &str) -> Result<(), String> {
        let address = device.address();
        self.ask_fast_interval(device, name).await;
        tokio::time::timeout(CONNECT_TIMEOUT, device.connect())
            .await
            .map_err(|_| "timeout".to_owned())?
            .map_err(|e| e.to_string())?;
        debug(format!("{name}: link connected, waiting for the service discovery"));
        let resolved = async {
            while !device.is_services_resolved().await.unwrap_or(false) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        };
        tokio::time::timeout(RESOLVE_TIMEOUT, resolved).await.map_err(|_| "services not resolved".to_owned())?;

        let request = self.state.lock().unwrap().request.clone();
        let services = device.services().await.map_err(|e| e.to_string())?;
        if debug_on() {
            let mut uuids = Vec::new();
            for service in &services {
                uuids.extend(service.uuid().await.ok());
            }
            debug(format!("{name}: services resolved: {}", uuids_text(&uuids)));
        }
        let mut matched = Vec::new();
        let mut chars = Vec::new();
        let mut tasks = Vec::new();
        let mut reads = Vec::new();
        for (i, spec) in request.iter().enumerate() {
            let mut service = None;
            for s in &services {
                if s.uuid().await.ok() == Some(spec.uuid) {
                    service = Some(s);
                    break;
                }
            }
            let Some(service) = service else { continue };
            let present = service.characteristics().await.map_err(|e| e.to_string())?;
            let mut by_uuid = Vec::new();
            for ch in present {
                if let Ok(uuid) = ch.uuid().await {
                    by_uuid.push((uuid, ch));
                }
            }
            let mut found = Vec::new();
            for (j, want) in spec.chars.iter().enumerate() {
                let Some((_, ch)) = by_uuid.iter().find(|(uuid, _)| uuid == want) else {
                    continue;
                };
                found.push(j);
                if chars.iter().any(|(uuid, _, _)| uuid == want) {
                    continue;
                }
                let flags = ch.flags().await.map_err(|e| e.to_string())?;
                let op = if flags.write_without_response { WriteOp::Command } else { WriteOp::Request };
                chars.push((*want, ch.clone(), op));
                if flags.notify || flags.indicate {
                    match ch.notify().await {
                        Ok(values) => {
                            let bridge = self.clone();
                            let (service, characteristic, name) = (spec.uuid, *want, name.to_owned());
                            tasks.push(tokio::spawn(async move {
                                tokio::pin!(values);
                                while let Some(data) = values.next().await {
                                    let name = name.clone();
                                    bridge.send(Event::Value { address, service, characteristic, data, name });
                                }
                            }));
                        }
                        Err(e) => self.log(format!("Bluetooth helper: subscribe {name} {want}: {e}")),
                    }
                }
                if flags.read {
                    reads.push((spec.uuid, *want, ch.clone()));
                }
            }
            debug(format!("{name}: request entry {i} ({}) matched characteristics {found:?}", uuid_text(&spec.uuid)));
            matched.push((i, found));
        }
        {
            let mut state = self.state.lock().unwrap();
            let Some(link) = state.links.get_mut(&address) else {
                tasks.iter().for_each(JoinHandle::abort);
                return Err("unpaired while connecting".into());
            };
            link.chars = chars;
            link.connected = true;
            link.cancel_on_drop.extend(tasks);
            self.sync_scan(&state);
        }
        self.send(Event::Connected { address, matched, name: name.to_owned() });
        self.log(format!("Bluetooth helper: connected {name}"));
        for (service, characteristic, ch) in reads {
            match ch.read().await {
                Ok(data) => self.send(Event::Value { address, service, characteristic, data, name: name.to_owned() }),
                Err(e) => self.log(format!("Bluetooth helper: read {name} {characteristic}: {e}")),
            }
        }
        Ok(())
    }

    /// Without this command, the kernel connects at the interval that the sensor prefers.
    /// bluetoothd loads that interval into the kernel after the first service discovery. At
    /// 180 ms, the discovery on a KICKR takes 17 s in place of 4 s. At 990 ms, the discovery
    /// on a cadence sensor takes 53 s.
    async fn ask_fast_interval(&self, device: &Device, name: &str) {
        let mut mgmt = self.mgmt.lock().await;
        let Some(socket) = mgmt.as_ref() else {
            return;
        };
        let address_type = match device.address_type().await {
            Ok(address_type) => address_type,
            Err(e) => return self.log(format!("Bluetooth helper: address type of {name}: {e}")),
        };
        match socket.load_connection_parameters(device.address(), address_type).await {
            Ok(()) => {}
            Err(mgmt::Error::PermissionDenied) => {
                self.log(format!("Bluetooth helper: no CAP_NET_ADMIN, {SLOW_INTERVAL}"));
                *mgmt = None;
            }
            Err(mgmt::Error::Other(e)) => self.log(format!("Bluetooth helper: connection interval for {name}: {e}")),
        }
    }

    async fn watch_connection(self, device: Device) {
        let address = device.address();
        if let Ok(events) = device.events().await {
            tokio::pin!(events);
            while let Some(event) = events.next().await {
                if let DeviceEvent::PropertyChanged(DeviceProperty::Connected(false)) = event {
                    break;
                }
            }
        }
        let link = self.state.lock().unwrap().links.remove(&address);
        if let Some(link) = link {
            self.log(format!("Bluetooth helper: disconnected {}", link.name));
            // Dropping the link aborts this task too; send first.
            self.send(Event::Disconnected { address, unexpected: true, name: link.name.clone() });
            drop(link);
        }
    }

    async fn unpair(&self, address: Address) {
        let link = {
            let mut state = self.state.lock().unwrap();
            let link = state.links.remove(&address);
            self.sync_scan(&state);
            link
        };
        let Some(link) = link else {
            return;
        };
        let (device, name) = (link.device.clone(), link.name.clone());
        drop(link);
        let _ = device.disconnect().await;
        self.send(Event::Disconnected { address, unexpected: false, name });
    }

    async fn write(self, address: Address, characteristic: Uuid, data: Vec<u8>) {
        let target = {
            let state = self.state.lock().unwrap();
            state.links.get(&address).and_then(|link| {
                let (_, ch, op) = link.chars.iter().find(|(uuid, _, _)| *uuid == characteristic)?;
                Some((ch.clone(), *op, link.name.clone()))
            })
        };
        let Some((ch, op_type, name)) = target else {
            return self.log(format!("Bluetooth helper: write to {address} {characteristic}: not connected"));
        };
        let request = CharacteristicWriteRequest { op_type, ..Default::default() };
        if let Err(e) = ch.write_ext(&data, &request).await {
            self.log(format!("Bluetooth helper: write {name} {characteristic}: {e}"));
        }
    }
}

#[cfg(test)]
mod tests {
    use bluer::Address;

    use super::{TcpFallback, choose_adapter, hello_matches};

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn only_the_exact_token_says_hello() {
        assert!(hello_matches(&format!("hello\t{TOKEN}\n"), TOKEN));
        assert!(hello_matches(&format!("hello\t{TOKEN}\r\n"), TOKEN));
        assert!(!hello_matches(&format!("hello\t{}\n", &TOKEN[1..]), TOKEN), "shorter");
        assert!(!hello_matches(&format!("hello\t{TOKEN}0\n"), TOKEN), "longer");
        assert!(!hello_matches(&format!("hello\t{}\n", TOKEN.replace('0', "1")), TOKEN), "other");
        assert!(!hello_matches(&format!("scan\t{TOKEN}\n"), TOKEN), "not a hello");
        assert!(!hello_matches("", TOKEN), "nothing");
    }

    #[test]
    fn a_tcp_fallback_needs_a_loopback_listener_and_a_long_token() {
        let loopback = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(TcpFallback::new(loopback(), TOKEN.into()).is_ok());
        assert!(TcpFallback::new(loopback(), "short".into()).is_err());
        assert!(TcpFallback::new(loopback(), format!("{TOKEN}\t")).is_err());
        if let Ok(any) = std::net::TcpListener::bind("0.0.0.0:0") {
            assert!(TcpFallback::new(any, TOKEN.into()).is_err());
        }
        assert!(TcpFallback::from_fd(987_654, TOKEN.into()).is_err(), "not open");
    }

    const HCI0: &str = "00:1A:7D:DA:71:12";
    const HCI1: &str = "00:1A:7D:DA:71:13";

    fn adapter(name: &str, address: &str) -> (String, Address) {
        (name.to_owned(), address.parse().unwrap())
    }

    #[test]
    fn without_a_wanted_adapter_hci0_wins() {
        let adapters = vec![adapter("hci1", HCI1), adapter("hci0", HCI0)];
        assert_eq!(choose_adapter(None, adapters), Ok(adapter("hci0", HCI0)));
    }

    #[test]
    fn without_a_wanted_adapter_and_without_hci0_the_first_sorted_name_wins() {
        let adapters = vec![adapter("hci2", HCI0), adapter("hci1", HCI1)];
        assert_eq!(choose_adapter(None, adapters), Ok(adapter("hci1", HCI1)));
    }

    #[test]
    fn a_wanted_name_that_is_there_wins() {
        let adapters = vec![adapter("hci0", HCI0), adapter("hci1", HCI1)];
        assert_eq!(choose_adapter(Some("hci1"), adapters), Ok(adapter("hci1", HCI1)));
    }

    #[test]
    fn a_wanted_address_that_is_there_wins() {
        let adapters = vec![adapter("hci0", HCI0), adapter("hci1", HCI1)];
        assert_eq!(choose_adapter(Some(HCI1), adapters), Ok(adapter("hci1", HCI1)));
    }

    #[test]
    fn a_wanted_address_in_lower_case_wins() {
        let adapters = vec![adapter("hci0", HCI0), adapter("hci1", HCI1)];
        assert_eq!(choose_adapter(Some("00:1a:7d:da:71:13"), adapters), Ok(adapter("hci1", HCI1)));
    }

    #[test]
    fn a_wanted_name_that_is_not_there_is_an_error_that_lists_all_adapters() {
        let adapters = vec![adapter("hci1", HCI1), adapter("hci0", HCI0)];
        let error = choose_adapter(Some("hci3"), adapters).unwrap_err();
        assert_eq!(error, "hci3 is not there, adapters: hci0 (00:1A:7D:DA:71:12), hci1 (00:1A:7D:DA:71:13)");
    }

    #[test]
    fn a_wanted_address_that_is_not_there_is_an_error_that_lists_all_adapters() {
        let adapters = vec![adapter("hci0", HCI0)];
        let error = choose_adapter(Some("00:11:22:33:44:55"), adapters).unwrap_err();
        assert_eq!(error, "00:11:22:33:44:55 is not there, adapters: hci0 (00:1A:7D:DA:71:12)");
    }

    #[test]
    fn no_adapters_is_an_error() {
        assert!(choose_adapter(None, Vec::new()).is_err());
        assert_eq!(choose_adapter(Some("hci0"), Vec::new()), Err("hci0 is not there, adapters: none".into()));
    }
}
