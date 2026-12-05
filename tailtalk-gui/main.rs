use std::path::{Path, PathBuf};
use std::sync::Arc;

#[cfg(any(ethertalk, feature = "tashtalk"))]
use std::rc::Rc;
#[cfg(feature = "tashtalk")]
use std::cell::RefCell;

use slint::SharedString;
#[cfg(feature = "tashtalk")]
use slint::Model as _;
use serde::{Deserialize, Serialize};
use tailtalk::ShutdownHandle;
use tracing_appender::non_blocking::WorkerGuard;
use tracing_subscriber::{EnvFilter, prelude::*};

slint::include_modules!();

#[cfg(ethertalk)]
mod bpf;
mod inktalk;
mod ipp_bridge;
mod lw_bridge;
mod network_explorer;

/// The running stack's protocol handles, published for the Network Explorer
/// window so it can talk to the network over the live stack rather than opening
/// a second one (which would fail to reclaim an in-use TashTalk serial port).
/// `None` whenever the server is stopped.
#[derive(Clone)]
pub struct ExplorerHandles {
    pub nbp: tailtalk::nbp::NbpHandle,
    pub ddp: tailtalk::ddp::DdpHandle,
    /// AEP echo, for the explorer's latency readings and ping tests.
    pub echo: tailtalk::echo::EchoHandle,
    /// Watches on this stack's own AppleTalk address, one per configured
    /// transport. The explorer uses these to drop NBP registrations that
    /// point back at us: our own AFP server and the built-in LaserWriter
    /// emulator, which answers the same `=:LaserWriter@*` lookup real printers
    /// do. Matching on address rather than name means a real device sharing one
    /// of our names is still listed, and any future self-advertised service is
    /// caught without extra bookkeeping. Watches (not plain values) because AARP
    /// can renumber the node after a conflict.
    pub local_addrs: Vec<tokio::sync::watch::Receiver<Option<tailtalk_packets::aarp::AppleTalkAddress>>>,
}

/// Shared slot holding [`ExplorerHandles`] while the stack is up. `std::sync::Mutex`
/// (not tokio's) because the Slint menu callback reads it on the UI thread.
type ExplorerHandleStore = Arc<std::sync::Mutex<Option<ExplorerHandles>>>;

// ── Persisted user configuration ──────────────────────────────────────────────

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
struct AppConfig {
    server_name: Option<String>,
    volume_name: Option<String>,
    volume_path: Option<String>,
    // Stored as the port path string so it survives device re-enumeration.
    tashtalk_port: Option<String>,
    ethernet_interface: Option<String>,
    pcap_enabled: bool,
    pcap_path: Option<String>,
    ipp_bridge_enabled: bool,
    lw_bridge_enabled: bool,
    laserwriter_enabled: bool,
    laserwriter_name: Option<String>,
    laserwriter_output_path: Option<String>,
    laserwriter_convert_pdf: bool,
    keep_awake_enabled: bool,
}

fn config_path() -> Option<PathBuf> {
    dirs::config_dir().map(|d| d.join("TailTalk").join("config.toml"))
}

fn load_config() -> AppConfig {
    let Some(path) = config_path() else { return AppConfig::default() };
    // A missing config file is normal on first launch; only parse failures are noteworthy.
    let Ok(s) = std::fs::read_to_string(&path) else { return AppConfig::default() };
    match toml::from_str(&s) {
        Ok(config) => config,
        Err(e) => {
            tracing::warn!("Ignoring malformed config {}: {e}", path.display());
            AppConfig::default()
        }
    }
}

fn save_config(config: &AppConfig) {
    let Some(path) = config_path() else { return };
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    match toml::to_string(config) {
        Ok(s) => {
            if let Err(e) = std::fs::write(&path, s) {
                tracing::warn!("Could not save config to {}: {e}", path.display());
            }
        }
        Err(e) => tracing::warn!("Could not serialize config: {e}"),
    }
}

// ── Commands sent from the UI thread to the tokio server task ─────────────────

struct LaserWriterConfig {
    name: String,
    output_path: PathBuf,
    convert_to_pdf: bool,
}

enum ServerCommand {
    Start {
        server_name: String,
        volume_name: String,
        #[cfg(ethertalk)]
        ethernet: Option<String>,
        #[cfg(feature = "tashtalk")]
        tashtalk: Option<String>,
        volume: PathBuf,
        pcap_path: Option<PathBuf>,
        ipp_bridge_enabled: bool,
        lw_bridge_enabled: bool,
        laserwriter: Box<Option<LaserWriterConfig>>,
    },
    Stop,
}

// ── Interface enumeration ─────────────────────────────────────────────────────

#[cfg(ethertalk)]
fn enumerate_ethernet() -> Vec<String> {
    let mut names = vec!["None".to_string()];
    if let Ok(ifaces) = if_addrs::get_if_addrs() {
        let mut seen = std::collections::HashSet::new();
        for iface in ifaces {
            if !iface.is_loopback() && seen.insert(iface.name.clone()) {
                names.push(iface.name);
            }
        }
    }
    names
}

#[cfg(feature = "tashtalk")]
const TASHTALK_USB_VID: u16 = 0x10c4;
#[cfg(feature = "tashtalk")]
const TASHTALK_USB_PID: u16 = 0xea60;

#[cfg(feature = "tashtalk")]
struct SerialDevice {
    label: String,
    path: String,
}

#[cfg(feature = "tashtalk")]
fn enumerate_serial() -> Vec<SerialDevice> {
    let mut devices = Vec::new();
    if let Ok(available) = serialport::available_ports() {
        for p in available {
            #[cfg(target_os = "macos")]
            if p.port_name.starts_with("/dev/tty.") {
                continue;
            }
            if let serialport::SerialPortType::UsbPort(ref info) = p.port_type
                && info.vid == TASHTALK_USB_VID
                && info.pid == TASHTALK_USB_PID
            {
                let product = info.product.as_deref().unwrap_or("TashTalk USB");
                devices.push(SerialDevice {
                    label: format!("{} - {}", product, p.port_name),
                    path: p.port_name,
                });
            }
        }
    }
    devices
}

// ── Logging ───────────────────────────────────────────────────────────────────

/// Set up tracing. Returns the worker guard (must be kept alive) and the log
/// directory, if logging to a file. On macOS and Linux when launched from a
/// terminal, both are None and output goes to stdout only.
fn init_logging() -> (Option<WorkerGuard>, Option<PathBuf>) {
    // Shared TTY check: if the user launched from a terminal, log to stdout.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    if std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        let filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new("info"));
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer())
            .init();
        return (None, None);
    }

    // Per-platform log directory.
    #[cfg(target_os = "macos")]
    let log_dir = dirs::home_dir()
        .map(|h| h.join("Library/Logs/TailTalk"))
        .unwrap_or_else(|| PathBuf::from("/tmp/TailTalk"));
    #[cfg(target_os = "linux")]
    let log_dir = dirs::data_local_dir()
        .map(|d| d.join("TailTalk"))
        .unwrap_or_else(|| PathBuf::from("/tmp/TailTalk"));
    #[cfg(target_os = "windows")]
    let log_dir = dirs::data_local_dir()
        .map(|d| d.join("TailTalk"))
        .unwrap_or_else(|| PathBuf::from("C:\\TailTalk"));

    // Shared file-logging setup for all known platforms.
    #[cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
    {
        let _ = std::fs::create_dir_all(&log_dir);
        prune_old_logs(&log_dir);
        let file_appender = tracing_appender::rolling::daily(&log_dir, "tailtalk.log");
        let (non_blocking, guard) = tracing_appender::non_blocking(file_appender);
        let filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new("info"));
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer().with_writer(non_blocking))
            .init();
        return (Some(guard), Some(log_dir));
    }

    #[allow(unreachable_code)]
    {
        let filter = EnvFilter::try_from_default_env()
            .unwrap_or_else(|_| EnvFilter::new("info"));
        tracing_subscriber::registry()
            .with(filter)
            .with(tracing_subscriber::fmt::layer())
            .init();
        (None, None)
    }
}

/// Delete rotated `tailtalk.log.*` files older than two weeks so the log
/// directory doesn't grow without bound.
fn prune_old_logs(dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let cutoff = std::time::SystemTime::now() - std::time::Duration::from_secs(14 * 24 * 3600);
    for entry in entries.flatten() {
        if !entry.file_name().to_string_lossy().starts_with("tailtalk.log") {
            continue;
        }
        if let Ok(meta) = entry.metadata()
            && let Ok(modified) = meta.modified()
            && modified < cutoff
        {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

fn open_in_file_manager(path: &Path) {
    #[cfg(target_os = "macos")]
    let _ = std::process::Command::new("open").arg(path).spawn();
    #[cfg(target_os = "linux")]
    let _ = std::process::Command::new("xdg-open").arg(path).spawn();
    #[cfg(target_os = "windows")]
    let _ = std::process::Command::new("explorer").arg(path).spawn();
}

// ── Entry point ───────────────────────────────────────────────────────────────

/// Slint asks winit for a transparent window unconditionally (it only backs that
/// out on Windows), and winit turns `transparent` into `NSWindow.setOpaque(false)`
/// plus a clear background colour. Through macOS 26 AppKit drew the title bar
/// material regardless; on macOS 27 the bar follows the window background, so it
/// disappears and the traffic lights are left floating over our content. Nothing
/// here wants a see-through window, so ask for an opaque one.
#[cfg(target_os = "macos")]
fn install_opaque_backend() -> anyhow::Result<()> {
    let backend = i_slint_backend_winit::Backend::builder()
        .with_window_attributes_hook(|attributes| attributes.with_transparent(false))
        .build()
        .map_err(|e| anyhow::anyhow!("winit backend: {e}"))?;
    slint::platform::set_platform(Box::new(backend))
        .map_err(|e| anyhow::anyhow!("setting the Slint platform: {e}"))?;
    Ok(())
}

fn main() -> anyhow::Result<()> {
    // Before any window exists, or the platform is already fixed.
    #[cfg(target_os = "macos")]
    install_opaque_backend()?;


    let (cmd_tx, cmd_rx) = tokio::sync::mpsc::channel::<ServerCommand>(4);
    // Shared handle used to shut the stack down when the window closes.
    let active_handle: Arc<tokio::sync::Mutex<Option<ShutdownHandle>>> =
        Arc::new(tokio::sync::Mutex::new(None));
    // Power assertion preventing idle system sleep while the stack is running
    // (the daemon's network sockets don't survive a full system sleep). Held
    // only while running; dropping it releases the assertion.
    let keep_awake: Arc<std::sync::Mutex<Option<keepawake::KeepAwake>>> =
        Arc::new(std::sync::Mutex::new(None));
    // Live NBP/DDP handles for the Printer Tool; populated while the stack runs.
    let explorer_handles: ExplorerHandleStore = Arc::new(std::sync::Mutex::new(None));

    let (_log_guard, log_dir) = init_logging();

    let rt = tokio::runtime::Runtime::new()?;
    let rt_handle = rt.handle().clone();

    let ui = AppWindow::new()?;

    // EtherTalk is only usable if libpcap can open a BPF device, which on macOS
    // means the ChmodBPF `access_bpf` group (or root). An interface picker we
    // know will fail at Start is worse than none, so it gives way to a note
    // explaining the fix.
    #[cfg(ethertalk)]
    let ethertalk_ready = bpf::capture_permitted();
    #[cfg(not(ethertalk))]
    let ethertalk_ready = false;
    if cfg!(ethertalk) && !ethertalk_ready {
        tracing::info!(
            "Hiding the Ethernet interface picker: this session is not in the access_bpf \
             group. Install Wireshark's ChmodBPF package, then log out and back in."
        );
    }

    // Inform the UI which transport sections to show
    ui.set_feature_ethertalk(ethertalk_ready);
    ui.set_ethertalk_needs_chmodbpf(cfg!(ethertalk) && !ethertalk_ready);
    ui.set_feature_tashtalk(cfg!(feature = "tashtalk"));

    #[cfg(ethertalk)]
    let ethernet_names = enumerate_ethernet();
    #[cfg(feature = "tashtalk")]
    let tashtalk_devices = Rc::new(RefCell::new(enumerate_serial()));

    #[cfg(ethertalk)]
    {
        let eth_model: slint::ModelRc<SharedString> = Rc::new(slint::VecModel::from(
            ethernet_names
                .iter()
                .map(|s| SharedString::from(s.as_str()))
                .collect::<Vec<_>>(),
        ))
        .into();
        ui.set_ethernet_interfaces(eth_model);
    }

    #[cfg(feature = "tashtalk")]
    let tash_model = {
        let entries: Vec<SharedString> = std::iter::once(SharedString::from("None"))
            .chain(
                tashtalk_devices
                    .borrow()
                    .iter()
                    .map(|d| SharedString::from(d.label.as_str())),
            )
            .collect();
        let model = Rc::new(slint::VecModel::from(entries));
        ui.set_tashtalk_ports(model.clone().into());
        model
    };

    // Default LaserWriter save location, used unless overridden by a saved config.
    ui.set_laserwriter_output_path(
        dirs::document_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("TailTalk Print Jobs")
            .to_string_lossy()
            .into_owned()
            .into(),
    );

    // Kept aside so a run without BPF access writes the saved interface back
    // untouched, rather than clearing a setting the user cannot currently see.
    #[cfg(ethertalk)]
    let saved_ethernet;

    // Restore previously saved settings
    {
        let config = load_config();
        #[cfg(ethertalk)]
        {
            saved_ethernet = config.ethernet_interface.clone();
        }
        if let Some(ref v) = config.server_name {
            ui.set_server_name(v.as_str().into());
        }
        if let Some(ref v) = config.volume_name {
            ui.set_volume_name(v.as_str().into());
        }
        if let Some(ref v) = config.volume_path {
            ui.set_volume_path(v.as_str().into());
        }
        #[cfg(ethertalk)]
        if ethertalk_ready
            && let Some(ref iface) = config.ethernet_interface
            && let Some(idx) = ethernet_names.iter().position(|n| n == iface)
        {
            ui.set_selected_ethernet(idx as i32);
        }
        #[cfg(feature = "tashtalk")]
        if let Some(ref port) = config.tashtalk_port {
            // index 0 is "None"; device entries start at 1
            if let Some(idx) = tashtalk_devices.borrow().iter().position(|d| &d.path == port) {
                ui.set_selected_tashtalk((idx + 1) as i32);
            }
        }
        ui.set_pcap_enabled(config.pcap_enabled);
        if let Some(ref path) = config.pcap_path {
            ui.set_pcap_path(path.as_str().into());
        }
        ui.set_ipp_bridge_enabled(config.ipp_bridge_enabled);
        ui.set_lw_bridge_enabled(config.lw_bridge_enabled);
        ui.set_laserwriter_enabled(config.laserwriter_enabled);
        if let Some(ref v) = config.laserwriter_name {
            ui.set_laserwriter_name(v.as_str().into());
        }
        if let Some(ref v) = config.laserwriter_output_path {
            ui.set_laserwriter_output_path(v.as_str().into());
        }
        ui.set_laserwriter_convert_pdf(config.laserwriter_convert_pdf);
        ui.set_keep_awake_enabled(config.keep_awake_enabled);
    }

    let ui_handle = ui.as_weak();
    rt_handle.spawn(server_loop(
        cmd_rx,
        ui_handle,
        active_handle.clone(),
        keep_awake.clone(),
        explorer_handles.clone(),
    ));

    // ── Network Explorer (File menu) ─────────────────────────────────────────────
    {
        // Holds the window alive past the callback that created it; also lets a
        // second invocation re-focus the existing window instead of opening another.
        let window_slot: Rc<RefCell<Option<NetworkExplorerWindow>>> = Rc::new(RefCell::new(None));
        let rt_handle = rt_handle.clone();
        let explorer_handles = explorer_handles.clone();
        ui.on_open_network_explorer(move || {
            network_explorer::open(&rt_handle, explorer_handles.clone(), window_slot.clone());
        });
    }

    let ui_weak = ui.as_weak();
    #[cfg(ethertalk)]
    let eth_names = ethernet_names.clone();
    #[cfg(feature = "tashtalk")]
    let tash_devices = tashtalk_devices.clone();

    ui.on_start_stop(move || {
        let Some(ui) = ui_weak.upgrade() else { return };

        if ui.get_running() {
            if cmd_tx.try_send(ServerCommand::Stop).is_err() {
                tracing::warn!("Server command queue full; ignoring Stop");
            }
        } else {
            // Without BPF access the picker was never shown, so there is no
            // selection to honour and EtherTalk stays out entirely.
            #[cfg(ethertalk)]
            let ethernet = ethertalk_ready
                .then(|| {
                    let eth_idx = ui.get_selected_ethernet() as usize;
                    eth_names
                        .get(eth_idx)
                        .filter(|s| s.as_str() != "None")
                        .cloned()
                })
                .flatten();

            #[cfg(feature = "tashtalk")]
            let tashtalk = {
                let tash_idx = ui.get_selected_tashtalk() as usize;
                // index 0 is "None"; devices start at 1
                tash_idx
                    .checked_sub(1)
                    .and_then(|i| tash_devices.borrow().get(i).map(|d| d.path.clone()))
            };

            #[allow(unused_mut)]
            let mut any_transport = false;
            #[cfg(ethertalk)]
            if ethernet.is_some() {
                any_transport = true;
            }
            #[cfg(feature = "tashtalk")]
            if tashtalk.is_some() {
                any_transport = true;
            }
            if !any_transport {
                show_error(ui_weak.clone(), "At least one transport must be selected.".to_string());
                return;
            }

            let volume = PathBuf::from(shellexpand::tilde(ui.get_volume_path().as_str()).as_ref());
            if volume.as_os_str().is_empty() {
                show_error(ui_weak.clone(), "No volume path selected.".to_string());
                return;
            }

            if ui.get_pcap_enabled() && ui.get_pcap_path().trim().is_empty() {
                show_error(
                    ui_weak.clone(),
                    "Packet capture is enabled but no capture file is selected.".to_string(),
                );
                return;
            }

            if ui.get_ipp_bridge_enabled() {
                if !ipp_bridge::gs_probe() {
                    show_error(
                        ui_weak.clone(),
                        ghostscript_missing_message("for the LaserWriter printing bridge"),
                    );
                    return;
                }
                #[cfg(target_os = "linux")]
                {
                    let ippeveps_ok = std::process::Command::new("ippeveps")
                        .stdout(std::process::Stdio::null())
                        // ippeveps exits with an error when no CONTENT_TYPE is set, but that
                        // still means it's present — check for spawn failure instead.
                        .stderr(std::process::Stdio::null())
                        .status()
                        .is_ok();
                    if !ippeveps_ok {
                        show_error(
                            ui_weak.clone(),
                            "ippeveps is required for the LaserWriter printing bridge on Linux but was not found.\n\
                            Please install it via \"sudo apt install cups-ipp-utils\".".to_string(),
                        );
                        return;
                    }
                }
            }

            if ui.get_lw_bridge_enabled() && !ipp_bridge::gs_probe() {
                show_error(
                    ui_weak.clone(),
                    ghostscript_missing_message("to print to network printers"),
                );
                return;
            }

            let laserwriter = if ui.get_laserwriter_enabled() {
                let name = ui.get_laserwriter_name().to_string();
                if name.trim().is_empty() {
                    show_error(ui_weak.clone(), "LaserWriter is enabled but no printer name is set.".to_string());
                    return;
                }
                let output_str = ui.get_laserwriter_output_path().to_string();
                if output_str.trim().is_empty() {
                    show_error(ui_weak.clone(), "LaserWriter is enabled but no folder to save jobs is selected.".to_string());
                    return;
                }
                let convert_to_pdf = ui.get_laserwriter_convert_pdf();
                if convert_to_pdf && !ipp_bridge::gs_probe() {
                    show_error(
                        ui_weak.clone(),
                        ghostscript_missing_message("to auto-convert LaserWriter jobs to PDF"),
                    );
                    return;
                }
                Some(LaserWriterConfig {
                    name,
                    output_path: PathBuf::from(shellexpand::tilde(&output_str).as_ref()),
                    convert_to_pdf,
                })
            } else {
                None
            };

            save_config(&AppConfig {
                server_name: Some(ui.get_server_name().to_string()),
                volume_name: Some(ui.get_volume_name().to_string()),
                volume_path: Some(ui.get_volume_path().to_string()),
                tashtalk_port: {
                    #[cfg(feature = "tashtalk")]
                    { tashtalk.clone() }
                    #[cfg(not(feature = "tashtalk"))]
                    { None }
                },
                ethernet_interface: {
                    #[cfg(ethertalk)]
                    { if ethertalk_ready { ethernet.clone() } else { saved_ethernet.clone() } }
                    #[cfg(not(ethertalk))]
                    { None }
                },
                pcap_enabled: ui.get_pcap_enabled(),
                pcap_path: {
                    let s = ui.get_pcap_path().to_string();
                    if s.is_empty() { None } else { Some(s) }
                },
                ipp_bridge_enabled: ui.get_ipp_bridge_enabled(),
                lw_bridge_enabled: ui.get_lw_bridge_enabled(),
                laserwriter_enabled: ui.get_laserwriter_enabled(),
                laserwriter_name: {
                    let s = ui.get_laserwriter_name().to_string();
                    if s.is_empty() { None } else { Some(s) }
                },
                laserwriter_output_path: {
                    let s = ui.get_laserwriter_output_path().to_string();
                    if s.is_empty() { None } else { Some(s) }
                },
                laserwriter_convert_pdf: ui.get_laserwriter_convert_pdf(),
                keep_awake_enabled: ui.get_keep_awake_enabled(),
            });

            let pcap_path: Option<PathBuf> = if ui.get_pcap_enabled() {
                let s = ui.get_pcap_path().to_string();
                if s.is_empty() { None } else { Some(PathBuf::from(shellexpand::tilde(&s).as_ref())) }
            } else {
                None
            };

            // Show "Starting…" and disable the button until the stack reports
            // ready (or fails); cleared in server_loop / run_server.
            ui.set_starting(true);
            let send_result = cmd_tx.try_send(ServerCommand::Start {
                server_name: ui.get_server_name().to_string(),
                volume_name: ui.get_volume_name().to_string(),
                #[cfg(ethertalk)]
                ethernet,
                #[cfg(feature = "tashtalk")]
                tashtalk,
                volume,
                pcap_path,
                ipp_bridge_enabled: ui.get_ipp_bridge_enabled(),
                lw_bridge_enabled: ui.get_lw_bridge_enabled(),
                laserwriter: Box::new(laserwriter),
            });
            if send_result.is_err() {
                tracing::warn!("Server command queue full; ignoring Start");
                ui.set_starting(false);
            }
        }
    });

    let ui_weak = ui.as_weak();
    let rt_handle_bv = rt_handle.clone();
    ui.on_browse_volume(move || {
        let ui_weak = ui_weak.clone();
        rt_handle_bv.spawn(async move {
            if let Some(handle) = rfd::AsyncFileDialog::new().pick_folder().await {
                let path_str: slint::SharedString =
                    handle.path().to_string_lossy().into_owned().into();
                slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_weak.upgrade() {
                        ui.set_volume_path(path_str);
                    }
                })
                .ok();
            }
        });
    });

    let ui_weak = ui.as_weak();
    let rt_handle_bp = rt_handle.clone();
    ui.on_browse_pcap(move || {
        let ui_weak = ui_weak.clone();
        rt_handle_bp.spawn(async move {
            if let Some(handle) = rfd::AsyncFileDialog::new()
                .add_filter("pcap capture", &["pcap"])
                .set_file_name("tailtalk_capture.pcap")
                .save_file()
                .await
            {
                let path_str: slint::SharedString =
                    handle.path().to_string_lossy().into_owned().into();
                slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_weak.upgrade() {
                        ui.set_pcap_path(path_str);
                    }
                })
                .ok();
            }
        });
    });

    let ui_weak = ui.as_weak();
    let rt_handle_blw = rt_handle.clone();
    ui.on_browse_laserwriter_output(move || {
        let ui_weak = ui_weak.clone();
        rt_handle_blw.spawn(async move {
            if let Some(handle) = rfd::AsyncFileDialog::new().pick_folder().await {
                let path_str: slint::SharedString =
                    handle.path().to_string_lossy().into_owned().into();
                slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_weak.upgrade() {
                        ui.set_laserwriter_output_path(path_str);
                    }
                })
                .ok();
            }
        });
    });

    // OSType codes are 4 single bytes, so reject non-ASCII input outright.
    ui.on_clamp_to_one(|s| {
        s.chars()
            .next()
            .filter(|c| c.is_ascii())
            .map_or(String::new(), |c| c.to_string())
            .into()
    });

    {
        let ui_weak = ui.as_weak();
        ui.on_open_log_dir(move || {
            if let Some(ref dir) = log_dir {
                open_in_file_manager(dir);
            } else if let Some(ui) = ui_weak.upgrade() {
                ui.set_info_message("Logging to stdout (launched from terminal).".into());
            }
        });
    }

    let ui_weak = ui.as_weak();
    let rt_handle_fi = rt_handle.clone();
    ui.on_inspect_finder_info(move || {
        let ui_weak = ui_weak.clone();
        let volume_path = ui_weak
            .upgrade()
            .map(|ui| ui.get_volume_path().to_string())
            .filter(|s| !s.is_empty())
            .map(|s| PathBuf::from(shellexpand::tilde(&s).as_ref()));
        rt_handle_fi.spawn(async move {
            let mut dialog = rfd::AsyncFileDialog::new().set_title("Choose a file to inspect");
            if let Some(ref dir) = volume_path {
                dialog = dialog.set_directory(dir);
            }
            let path = dialog.pick_file().await.map(|h| h.path().to_path_buf());

            let Some(path) = path else { return };

            let info = match tailtalk::afp::read_finder_info(&path).await {
                Ok(v) => v,
                Err(e) => {
                    let msg = format!("Could not read Finder Info: {e}");
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = ui_weak.upgrade() {
                            ui.set_error_message(msg.into());
                        }
                    })
                    .ok();
                    return;
                }
            };

            let type_chars = ostype_to_chars(&info.file_type);
            let creator_chars = ostype_to_chars(&info.creator);
            let path_str: SharedString = path.to_string_lossy().into_owned().into();

            slint::invoke_from_event_loop(move || {
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_finder_info_type_0(type_chars[0].clone());
                    ui.set_finder_info_type_1(type_chars[1].clone());
                    ui.set_finder_info_type_2(type_chars[2].clone());
                    ui.set_finder_info_type_3(type_chars[3].clone());
                    ui.set_finder_info_creator_0(creator_chars[0].clone());
                    ui.set_finder_info_creator_1(creator_chars[1].clone());
                    ui.set_finder_info_creator_2(creator_chars[2].clone());
                    ui.set_finder_info_creator_3(creator_chars[3].clone());
                    ui.set_finder_info_path(path_str);
                    ui.set_finder_info_visible(true);
                }
            })
            .ok();
        });
    });

    let ui_weak = ui.as_weak();
    let rt_handle_sfi = rt_handle.clone();
    ui.on_save_finder_info(move || {
        let Some(ui) = ui_weak.upgrade() else { return };
        let path = PathBuf::from(ui.get_finder_info_path().as_str());
        let type_str = format!(
            "{}{}{}{}",
            ui.get_finder_info_type_0(),
            ui.get_finder_info_type_1(),
            ui.get_finder_info_type_2(),
            ui.get_finder_info_type_3(),
        );
        let creator_str = format!(
            "{}{}{}{}",
            ui.get_finder_info_creator_0(),
            ui.get_finder_info_creator_1(),
            ui.get_finder_info_creator_2(),
            ui.get_finder_info_creator_3(),
        );
        let file_type = string_to_ostype(&type_str);
        let creator = string_to_ostype(&creator_str);
        let ui_weak = ui_weak.clone();

        rt_handle_sfi.spawn(async move {
            let mut info = tailtalk::afp::read_finder_info(&path).await.unwrap_or_default();
            info.file_type = file_type;
            info.creator = creator;
            let result = tailtalk::afp::write_finder_info(&path, &info).await;
            slint::invoke_from_event_loop(move || {
                let Some(ui) = ui_weak.upgrade() else { return };
                match result {
                    Ok(()) => ui.set_finder_info_visible(false),
                    Err(e) => ui.set_error_message(format!("Could not write Finder Info: {e}").into()),
                }
            })
            .ok();
        });
    });

    let ui_weak = ui.as_weak();
    let rt_handle_imp = rt_handle.clone();
    ui.on_import_files(move || {
        let ui_weak = ui_weak.clone();
        let rt_handle_imp = rt_handle_imp.clone();

        let volume_path = {
            let Some(ui) = ui_weak.upgrade() else { return };
            PathBuf::from(shellexpand::tilde(ui.get_volume_path().as_str()).as_ref())
        };

        if volume_path.as_os_str().is_empty() {
            show_error(ui_weak, "Please set a volume path before importing.".to_string());
            return;
        }

        rt_handle_imp.spawn(async move {
            let Some(handle) = rfd::AsyncFileDialog::new()
                .add_filter("StuffIt Archive", &["sit"])
                .add_filter("Floppy Disk Image", &["dsk", "img", "hfs", "image"])
                .add_filter("BinHex Archive", &["hqx"])
                .set_title("Import Archive/Disk Image")
                .pick_file()
                .await
            else {
                return;
            };
            let file_path = handle.path().to_path_buf();

            let ext = file_path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase());

            if ext.as_deref() == Some("hqx") {
                match extract_hqx(&file_path, &volume_path).await {
                    Ok(()) => show_info(
                        ui_weak,
                        "Imported file from BinHex archive successfully.".to_string(),
                    ),
                    Err(e) => show_error(ui_weak, e),
                }
            } else if ext.as_deref() == Some("sit") {
                {
                    let ui_weak = ui_weak.clone();
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = ui_weak.upgrade() {
                            ui.set_import_progress_value(0.0);
                            ui.set_import_progress_label("Starting…".into());
                            ui.set_import_progress_visible(true);
                        }
                    })
                    .ok();
                }

                let ui_progress = ui_weak.clone();
                let result = extract_sit(&file_path, &volume_path, move |done, total| {
                    let ui_weak = ui_progress.clone();
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = ui_weak.upgrade() {
                            ui.set_import_progress_value(done as f32 / total as f32);
                            ui.set_import_progress_label(format!("{done} of {total}").into());
                        }
                    })
                    .ok();
                })
                .await;

                match result {
                    Ok((count, skipped)) => {
                        let mut msg = format!("Extracted {count} file(s) from the archive successfully.");
                        if skipped > 0 {
                            msg.push_str(&format!(" {skipped} item(s) were skipped; see the log for details."));
                        }
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_weak.upgrade() {
                                ui.set_import_progress_visible(false);
                                ui.set_info_message(msg.into());
                            }
                        })
                        .ok();
                    }
                    Err(e) => {
                        slint::invoke_from_event_loop(move || {
                            if let Some(ui) = ui_weak.upgrade() {
                                ui.set_import_progress_visible(false);
                                ui.set_error_message(e.into());
                            }
                        })
                        .ok();
                    }
                }
            } else {
                match extract_hfs_image(&file_path, &volume_path).await {
                    Ok((count, skipped)) => {
                        let mut msg = format!("Imported {count} file(s) from the HFS image successfully.");
                        if skipped > 0 {
                            msg.push_str(&format!(" {skipped} item(s) were skipped; see the log for details."));
                        }
                        show_info(ui_weak, msg)
                    }
                    Err(e) => show_error(ui_weak, e),
                }
            }
        });
    });

    // Poll for serial device changes every 1.5 s so plug/unplug is reflected live.
    #[cfg(feature = "tashtalk")]
    let _serial_poll_timer = {
        let ui_weak = ui.as_weak();
        let poll_devices = tashtalk_devices.clone();
        let poll_model = tash_model.clone();
        let timer = slint::Timer::default();
        timer.start(
            slint::TimerMode::Repeated,
            std::time::Duration::from_millis(1500),
            move || {
                let new_devices = enumerate_serial();
                let mut current = poll_devices.borrow_mut();
                let changed = new_devices.len() != current.len()
                    || new_devices
                        .iter()
                        .zip(current.iter())
                        .any(|(a, b)| a.path != b.path);
                if !changed {
                    return;
                }
                // Remember which port was selected so we can re-select it.
                let selected_path = {
                    let Some(ui) = ui_weak.upgrade() else { return };
                    let idx = ui.get_selected_tashtalk() as usize;
                    idx.checked_sub(1)
                        .and_then(|i| current.get(i).map(|d| d.path.clone()))
                };
                *current = new_devices;
                // Rebuild model entries.
                while poll_model.row_count() > 1 {
                    poll_model.remove(poll_model.row_count() - 1);
                }
                for d in current.iter() {
                    poll_model.push(SharedString::from(d.label.as_str()));
                }
                // Restore selection by path, fall back to "None".
                let new_idx = selected_path
                    .and_then(|p| current.iter().position(|d| d.path == p))
                    .map(|i| (i + 1) as i32)
                    .unwrap_or(0);
                if let Some(ui) = ui_weak.upgrade() {
                    ui.set_selected_tashtalk(new_idx);
                }
            },
        );
        timer
    };

    ui.run()?;

    // Window closed — shut down any active stack so mDNS goodbye packets are sent.
    rt.block_on(async {
        if let Some(h) = active_handle.lock().await.take() {
            h.graceful_shutdown().await;
        }
    });
    keep_awake.lock().unwrap().take();

    Ok(())
}

// ── Server loop (runs on the background tokio thread) ─────────────────────────

async fn server_loop(
    mut cmd_rx: tokio::sync::mpsc::Receiver<ServerCommand>,
    ui_weak: slint::Weak<AppWindow>,
    active: Arc<tokio::sync::Mutex<Option<ShutdownHandle>>>,
    keep_awake: Arc<std::sync::Mutex<Option<keepawake::KeepAwake>>>,
    explorer_handles: ExplorerHandleStore,
) {
    let mut shutdown_handle: Option<ShutdownHandle> = None;

    while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
            ServerCommand::Start {
                server_name,
                volume_name,
                #[cfg(ethertalk)]
                ethernet,
                #[cfg(feature = "tashtalk")]
                tashtalk,
                volume,
                pcap_path,
                ipp_bridge_enabled,
                lw_bridge_enabled,
                laserwriter,
            } => {
                if let Some(h) = shutdown_handle.take() {
                    active.lock().await.take();
                    explorer_handles.lock().unwrap().take();
                    h.graceful_shutdown().await;
                    keep_awake.lock().unwrap().take();
                }

                let ui_w = ui_weak.clone();
                let (ready_tx, ready_rx) = tokio::sync::oneshot::channel::<(ShutdownHandle, ShutdownHandle)>();
                tokio::spawn(run_server(
                    server_name,
                    volume_name,
                    #[cfg(ethertalk)]
                    ethernet,
                    #[cfg(feature = "tashtalk")]
                    tashtalk,
                    volume,
                    pcap_path,
                    ipp_bridge_enabled,
                    lw_bridge_enabled,
                    *laserwriter,
                    ready_tx,
                    ui_w.clone(),
                    explorer_handles.clone(),
                ));

                // Wait for the stack to finish initialising (AARP probe etc.)
                // before flipping the UI to "Running".
                if let Ok((handle, extra)) = ready_rx.await {
                    *active.lock().await = Some(extra);
                    shutdown_handle = Some(handle);
                    let keep_awake = keep_awake.clone();
                    slint::invoke_from_event_loop(move || {
                        if let Some(ui) = ui_w.upgrade() {
                            ui.set_starting(false);
                            ui.set_running(true);
                            if ui.get_keep_awake_enabled() {
                                match keepawake::Builder::default()
                                    .idle(true)
                                    .reason("TailTalk AFP server is running")
                                    .app_name("TailTalk")
                                    .app_reverse_domain("com.tailtalk.app")
                                    .create()
                                {
                                    Ok(k) => *keep_awake.lock().unwrap() = Some(k),
                                    Err(e) => tracing::warn!("Could not enable keep-awake: {e}"),
                                }
                            }
                        }
                    })
                    .ok();
                }
                // If ready_rx errors the stack failed to build; run_server
                // already logged the error and reset the UI.
            }

            ServerCommand::Stop => {
                if let Some(h) = shutdown_handle.take() {
                    active.lock().await.take();
                    explorer_handles.lock().unwrap().take();
                    h.graceful_shutdown().await;
                }
                keep_awake.lock().unwrap().take();
                let ui_w = ui_weak.clone();
                slint::invoke_from_event_loop(move || {
                    if let Some(ui) = ui_w.upgrade() {
                        ui.set_starting(false);
                        ui.set_running(false);
                    }
                })
                .ok();
            }
        }
    }
}

// ── Helpers ───────────────────────────────────────────────────────────────────

fn ghostscript_missing_message(context: &str) -> String {
    #[cfg(target_os = "macos")]
    let hint = "Please install it via \"brew install ghostscript\".";
    #[cfg(target_os = "linux")]
    let hint = "Please install it via \"sudo apt install ghostscript\" or your distro's equivalent.";
    #[cfg(target_os = "windows")]
    let hint = "Please install it from https://www.ghostscript.com/releases/gsdnld.html and ensure gswin64c or gs is in your PATH.";
    format!("Ghostscript is required {context} but was not found.\n{hint}")
}

fn show_error(ui_weak: slint::Weak<AppWindow>, message: String) {
    slint::invoke_from_event_loop(move || {
        if let Some(ui) = ui_weak.upgrade() {
            ui.set_error_message(message.into());
        }
    })
    .ok();
}

fn show_info(ui_weak: slint::Weak<AppWindow>, message: String) {
    slint::invoke_from_event_loop(move || {
        if let Some(ui) = ui_weak.upgrade() {
            ui.set_info_message(message.into());
        }
    })
    .ok();
}

// ── OSType (4-byte Mac type/creator code) helpers ────────────────────────────

/// Split a 4-byte OSType into 4 individual SharedStrings for the per-character UI boxes.
fn ostype_to_chars(bytes: &[u8]) -> [SharedString; 4] {
    let s = ostype_to_string(bytes);
    let mut chars = s.chars();
    std::array::from_fn(|_| {
        chars.next().map_or(SharedString::default(), |c| c.to_string().into())
    })
}

/// Convert a 4-byte OSType to a displayable string, replacing non-graphic bytes with spaces.
fn ostype_to_string(bytes: &[u8]) -> String {
    if bytes.iter().all(|&b| b == 0) {
        return String::new();
    }
    bytes
        .iter()
        .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { ' ' })
        .collect()
}

/// Convert a user-supplied string to a 4-byte OSType, truncating or space-padding
/// as needed. One byte per character: non-ASCII characters become spaces rather
/// than contributing multiple UTF-8 bytes and shifting the rest of the code.
fn string_to_ostype(s: &str) -> [u8; 4] {
    let mut out = [b' '; 4];
    for (dst, src) in out.iter_mut().zip(s.chars()) {
        *dst = if src.is_ascii() { src as u8 } else { b' ' };
    }
    out
}

// ── Mac resource fork parsing ─────────────────────────────────────────────────

/// Parse a Mac resource fork and return every (resource_type, data) pair found.
///
/// The resource fork binary layout (Inside Macintosh, Files chapter):
///   [0..4]   offset to resource-data section from fork start
///   [4..8]   offset to resource map from fork start
///   [8..12]  length of resource-data section
///   [12..16] length of resource map
///
/// Resource map at `map_off`:
///   [24..26] offset to type list, relative to start of map
///   [28..30] number of resource types - 1  (0xFFFF → 0 types)
///
/// Type-list layout (at map_off + type_list_off):
///   [0..2]   num_types - 1 (duplicate of map[28..30])
///   then for each type, 8 bytes:
///     [0..4]  resource type (OSType)
///     [4..6]  num_resources - 1
///     [6..8]  offset of this type's reference list, from type-list start
///
/// Reference-list entries (12 bytes each):
///   [0..2]  resource ID
///   [2..4]  name-list offset (0xFFFF = no name)
///   [4]     attributes
///   [5..8]  3-byte big-endian offset into resource-data section
///   [8..12] reserved
///
#[derive(Debug, Clone)]
struct Resource {
    res_type: [u8; 4],
    id: i16,
    data: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
struct BndlMapping {
    local_id: u16,
    res_id: u16,
}

#[derive(Debug, Clone)]
struct BndlTypeArray {
    res_type: [u8; 4],
    mappings: Vec<BndlMapping>,
}

#[derive(Debug, Clone)]
struct Bndl {
    creator: [u8; 4],
    type_arrays: Vec<BndlTypeArray>,
}

#[derive(Debug, Clone, Copy)]
struct Fref {
    file_type: [u8; 4],
    local_icon_id: u16,
}

/// Parse a Mac resource fork, returning every resource it contains.
fn parse_resource_fork(fork: &[u8]) -> Vec<Resource> {
    let Some(b) = fork.get(0..4) else { return vec![] };
    let data_section_off = u32::from_be_bytes(b.try_into().unwrap()) as usize;
    let Some(b) = fork.get(4..8) else { return vec![] };
    let map_off = u32::from_be_bytes(b.try_into().unwrap()) as usize;
    let Some(b) = fork.get(map_off + 24..map_off + 26) else { return vec![] };
    let type_list_off_in_map = u16::from_be_bytes(b.try_into().unwrap()) as usize;
    let Some(b) = fork.get(map_off + 28..map_off + 30) else { return vec![] };
    let num_types_raw = u16::from_be_bytes(b.try_into().unwrap());
    if num_types_raw == 0xFFFF {
        return vec![];
    }
    let num_types = num_types_raw as usize + 1;

    let type_list_abs = map_off + type_list_off_in_map;
    let type_entries_abs = type_list_abs + 2;
    let mut out = Vec::new();

    for i in 0..num_types {
        let te = type_entries_abs + i * 8;
        let Some(entry) = fork.get(te..te + 8) else { break };
        let res_type: [u8; 4] = entry[0..4].try_into().unwrap();
        let count_raw = u16::from_be_bytes([entry[4], entry[5]]);
        if count_raw == 0xFFFF {
            continue;
        }
        let count = count_raw as usize + 1;
        let ref_list_abs = type_list_abs + u16::from_be_bytes([entry[6], entry[7]]) as usize;

        for j in 0..count {
            let re = ref_list_abs + j * 12;
            let Some(ref_entry) = fork.get(re..re + 12) else { break };
            let id = i16::from_be_bytes([ref_entry[0], ref_entry[1]]);
            let data_off = ((ref_entry[5] as u32) << 16)
                | ((ref_entry[6] as u32) << 8)
                | (ref_entry[7] as u32);
            let abs = data_section_off + data_off as usize;
            let Some(len_bytes) = fork.get(abs..abs + 4) else { continue };
            let res_len = u32::from_be_bytes(len_bytes.try_into().unwrap()) as usize;
            let start = abs + 4;
            let Some(data) = fork.get(start..start + res_len) else { continue };
            out.push(Resource { res_type, id, data: data.to_vec() });
        }
    }
    out
}

/// Parse a `'BNDL'` resource.
fn parse_bndl(data: &[u8]) -> Option<Bndl> {
    let creator: [u8; 4] = data.get(0..4)?.try_into().ok()?;
    // data[4..6] is the bundle version, always 0 — skip.
    let num_type_arrays =
        u16::from_be_bytes(data.get(6..8)?.try_into().ok()?) as usize + 1;

    let mut pos = 8;
    let mut type_arrays = Vec::new();

    for _ in 0..num_type_arrays {
        let Some(header) = data.get(pos..pos + 6) else { break };
        let res_type: [u8; 4] = header[0..4].try_into().unwrap();
        let num_entries = u16::from_be_bytes([header[4], header[5]]) as usize + 1;
        pos += 6;

        let mut mappings = Vec::new();
        for _ in 0..num_entries {
            let Some(e) = data.get(pos..pos + 4) else { break };
            mappings.push(BndlMapping {
                local_id: u16::from_be_bytes([e[0], e[1]]),
                res_id: u16::from_be_bytes([e[2], e[3]]),
            });
            pos += 4;
        }

        type_arrays.push(BndlTypeArray { res_type, mappings });
    }

    Some(Bndl { creator, type_arrays })
}

impl TryFrom<&[u8]> for Fref {
    type Error = ();
    fn try_from(data: &[u8]) -> Result<Self, ()> {
        (|| Some(Self {
            file_type: data.get(0..4)?.try_into().ok()?,
            local_icon_id: u16::from_be_bytes(data.get(4..6)?.try_into().ok()?),
        }))().ok_or(())
    }
}

/// AFP icon type byte used in FPAddIcon/FPGetIcon, keyed by Mac resource type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum AfpIconType {
    Icn32,  // ICN# — 32×32 1-bit icon + mask
    Ics16,  // ics# — 16×16 1-bit icon + mask
    Icl4,   // icl4 — 32×32 4-bit colour
    Ics4,   // ics4 — 16×16 4-bit colour
    Icl8,   // icl8 — 32×32 8-bit colour
    Ics8,   // ics8 — 16×16 8-bit colour
}

impl TryFrom<&[u8; 4]> for AfpIconType {
    type Error = ();
    fn try_from(res_type: &[u8; 4]) -> Result<Self, ()> {
        match res_type {
            b"ICN#" => Ok(Self::Icn32),
            b"ics#" => Ok(Self::Ics16),
            b"icl4" => Ok(Self::Icl4),
            b"ics4" => Ok(Self::Ics4),
            b"icl8" => Ok(Self::Icl8),
            b"ics8" => Ok(Self::Ics8),
            _ => Err(()),
        }
    }
}

impl From<AfpIconType> for u8 {
    fn from(t: AfpIconType) -> u8 {
        match t {
            AfpIconType::Icn32 => 1,
            AfpIconType::Ics16 => 2,
            AfpIconType::Icl4  => 3,
            AfpIconType::Ics4  => 4,
            AfpIconType::Icl8  => 5,
            AfpIconType::Ics8  => 6,
        }
    }
}

impl AfpIconType {
    fn res_type(self) -> [u8; 4] {
        match self {
            Self::Icn32 => *b"ICN#",
            Self::Ics16 => *b"ics#",
            Self::Icl4  => *b"icl4",
            Self::Ics4  => *b"ics4",
            Self::Icl8  => *b"icl8",
            Self::Ics8  => *b"ics8",
        }
    }
}

/// Extract just the creator code from a resource fork's `'BNDL'` resource,
/// without opening the database.  Returns `None` if no BNDL is present.
fn extract_bndl_creator(fork: &[u8]) -> Option<[u8; 4]> {
    parse_resource_fork(fork)
        .into_iter()
        .find(|r| &r.res_type == b"BNDL")
        .and_then(|r| parse_bndl(&r.data))
        .map(|b| b.creator)
}

/// Store the icon resources from an `"Icon\r"` resource fork in the desktop database.
///
/// `creator` should be the actual application creator code found via `'BNDL'`
/// in the same directory, so that `FPGetIcon` lookups match.
fn load_icon_rsrc_into_desktop_db(
    rsrc_fork: &[u8],
    creator: [u8; 4],
    volume_root: &Path,
) -> Result<(), String> {
    use tailtalk::afp::DesktopDatabase;

    let db = DesktopDatabase::new(volume_root, 0)
        .map_err(|e| format!("Failed to open desktop database: {e:?}"))?;

    let resources = parse_resource_fork(rsrc_fork);
    let mut stored = 0usize;

    for r in &resources {
        if let Ok(icon_type) = AfpIconType::try_from(&r.res_type) {
            db.add_icon(creator, *b"fold", icon_type.into(), &r.data)
                .map_err(|e| format!("Failed to store icon resource: {e:?}"))?;
            stored += 1;
        }
    }

    let creator_display: String = creator
        .iter()
        .map(|&b| if b.is_ascii_graphic() { b as char } else { '·' })
        .collect();
    tracing::info!(
        "Loaded {stored} icon resource(s) from Icon\\r into desktop database \
         (creator={creator_display:?} ({:#010x}))",
        u32::from_be_bytes(creator),
    );
    Ok(())
}

/// If the resource fork contains a `'BNDL'` resource, register the application
/// and all of its file-type icons in the desktop database.
///
/// Does nothing (returns `Ok(())`) when no `'BNDL'` is present so the caller
/// can unconditionally call this for every extracted file.
fn register_appl_from_resource_fork(
    rsrc_fork: &[u8],
    rel_path: &Path,
    volume_root: &Path,
) -> Result<(), String> {
    use std::collections::HashMap;
    use tailtalk::afp::DesktopDatabase;

    let resources = parse_resource_fork(rsrc_fork);

    // Find the 'BNDL' resource (ID 128 is canonical, but accept any).
    let bndl_data = match resources.iter().find(|r| &r.res_type == b"BNDL") {
        Some(r) => r.data.clone(),
        None => return Ok(()),
    };

    let Bndl { creator, type_arrays } = match parse_bndl(&bndl_data) {
        Some(v) => v,
        None => return Ok(()),
    };

    let db = DesktopDatabase::new(volume_root, 0)
        .map_err(|e| format!("Failed to open desktop database: {e:?}"))?;

    // Register the application itself.
    // directory_id=2 is the AFP volume root; path uses ':' as AFP path separator.
    let afp_path = rel_path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(":");
    db.add_appl(creator, 0, 2, &afp_path)
        .map_err(|e| format!("Failed to register APPL in desktop database: {e:?}"))?;

    // Build a flat resource lookup: (type, id) → &data
    let res_lookup: HashMap<([u8; 4], i16), &Vec<u8>> = resources
        .iter()
        .map(|r| ((r.res_type, r.id), &r.data))
        .collect();

    // Separate the BNDL arrays by role.
    // fref_entries: (local_id → FREF resource_id)
    // icon_entries: icon_res_type → (local_id → icon resource_id)
    let mut fref_entries: Vec<BndlMapping> = Vec::new();
    let mut icon_entries: HashMap<AfpIconType, HashMap<u16, u16>> = HashMap::new();

    for ta in &type_arrays {
        if &ta.res_type == b"FREF" {
            fref_entries = ta.mappings.clone();
        } else if let Ok(icon_type) = AfpIconType::try_from(&ta.res_type) {
            let by_local: HashMap<u16, u16> =
                ta.mappings.iter().map(|m| (m.local_id, m.res_id)).collect();
            icon_entries.insert(icon_type, by_local);
        }
    }

    // For each FREF entry: resolve the file type and its matching icon resources.
    let mut icons_stored = 0usize;
    for fref_mapping in &fref_entries {
        let Some(fref_data) = res_lookup.get(&(*b"FREF", fref_mapping.res_id as i16)) else {
            continue;
        };
        let Ok(Fref { file_type, local_icon_id }) = Fref::try_from(fref_data.as_slice()) else {
            continue;
        };

        for (icon_type, local_to_res) in &icon_entries {
            let Some(&icon_res_id) = local_to_res.get(&local_icon_id) else { continue };
            let Some(icon_data) = res_lookup.get(&(icon_type.res_type(), icon_res_id as i16))
            else {
                continue;
            };
            let _ = db.add_icon(creator, file_type, u8::from(*icon_type), icon_data);
            icons_stored += 1;
        }
    }

    let creator_display: String = creator
        .iter()
        .map(|&b| if b.is_ascii_graphic() { b as char } else { '·' })
        .collect();
    tracing::info!(
        "Registered APPL creator={creator_display:?} ({:#010x}) path={afp_path:?} \
         with {icons_stored} icon(s)",
        u32::from_be_bytes(creator),
    );
    Ok(())
}

// ── Archive extraction ────────────────────────────────────────────────────────

/// Keep only normal path components, dropping empty/`.`/`..`/root/prefix parts,
/// so archive-supplied names can never escape the destination directory.
fn sanitize_rel_path(p: &Path) -> PathBuf {
    p.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(n) => Some(n),
            _ => None,
        })
        .collect()
}

/// Write a resource fork to TailTalk's sidecar location
/// (`<volume_path>/.tailtalk/rsrc/<rel>`), creating parent directories as needed.
async fn write_rsrc_sidecar(
    volume_path: &Path,
    rel: &Path,
    rsrc_fork: &[u8],
) -> std::io::Result<()> {
    let rsrc_dest = volume_path.join(".tailtalk").join("rsrc").join(rel);
    if let Some(parent) = rsrc_dest.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    tokio::fs::write(&rsrc_dest, rsrc_fork).await
}

/// Extract a StuffIt archive into `volume_path`, placing resource fork sidecars
/// under `<volume_path>/.tailtalk/rsrc/<relative_path>` to match TailTalk's layout.
///
/// Entries that fail individually are skipped with a warning rather than
/// aborting the whole import. Returns `(files_extracted, entries_skipped)`.
async fn extract_sit(
    sit_path: &Path,
    volume_path: &Path,
    on_progress: impl Fn(usize, usize),
) -> Result<(usize, usize), String> {
    let bytes = tokio::fs::read(sit_path).await
        .map_err(|e| format!("Failed to read archive: {e}"))?;

    let archive = stuffit::SitArchive::parse(&bytes)
        .map_err(|e| format!("Failed to parse StuffIt archive: {e}"))?;

    // directory (relative) → creator code found via BNDL in that directory
    let mut dir_creators: std::collections::HashMap<PathBuf, [u8; 4]> =
        std::collections::HashMap::new();
    // Icon\r entries whose DB load is deferred until we have the creator map
    let mut deferred_icon_cr: Vec<(PathBuf, Vec<u8>)> = Vec::new();

    let mut file_count = 0usize;
    let mut skipped = 0usize;
    let total_entries = archive.entries.len();

    for (idx, entry) in archive.entries.iter().enumerate() {
        on_progress(idx, total_entries);
        let rel = sanitize_rel_path(Path::new(&entry.name));

        if rel.as_os_str().is_empty() {
            continue;
        }

        if entry.is_folder {
            if let Err(e) = tokio::fs::create_dir_all(volume_path.join(&rel)).await {
                tracing::warn!("Skipping folder '{}': {e}", rel.display());
                skipped += 1;
            }
            continue;
        }

        let (data_fork, rsrc_fork) = match entry.decompressed_forks() {
            Ok(forks) => forks,
            Err(e) => {
                tracing::warn!("Skipping '{}': failed to decompress: {e}", entry.name);
                skipped += 1;
                continue;
            }
        };

        // Icon\r (a folder's custom icon) is written to disk like any other
        // file; only on Windows is it aliased to a filesystem-safe name (its
        // raw carriage return isn't legal there). Its resource fork also gets
        // registered in the desktop database below for creator+type lookups.
        let is_icon_cr = rel.file_name().and_then(|n| n.to_str()) == Some(tailtalk::afp::ICON_CR_NAME);
        let on_disk_rel: PathBuf = if is_icon_cr {
            rel.parent().unwrap_or(Path::new("")).join(tailtalk::afp::icon_cr_on_disk_name())
        } else {
            rel.clone()
        };

        // Ensure parent directory exists in the volume.
        if let Some(parent) = on_disk_rel.parent()
            && !parent.as_os_str().is_empty()
            && let Err(e) = tokio::fs::create_dir_all(volume_path.join(parent)).await
        {
            tracing::warn!("Skipping '{}': failed to create parent: {e}", rel.display());
            skipped += 1;
            continue;
        }

        // Always create the data fork file, even when empty, so that AFP can
        // serve the resource fork sidecar for resource-only files (e.g. apps).
        let dest = volume_path.join(&on_disk_rel);
        if let Err(e) = tokio::fs::write(&dest, &data_fork).await {
            tracing::warn!("Skipping '{}': {e}", dest.display());
            skipped += 1;
            continue;
        }
        file_count += 1;

        // Preserve the Mac file type and creator from the archive so that AFP
        // reports correct FinderInfo (the Finder needs type=APPL to launch apps).
        let finder_info = tailtalk::afp::FinderInfo {
            file_type: entry.file_type,
            creator: entry.creator,
            ..Default::default()
        };
        if let Err(e) = tailtalk::afp::write_finder_info(&dest, &finder_info).await {
            tracing::warn!("Could not set FinderInfo for '{}': {e}", rel.display());
        }

        if !rsrc_fork.is_empty() {
            if let Err(e) = write_rsrc_sidecar(volume_path, &on_disk_rel, &rsrc_fork).await {
                tracing::warn!("Could not write resource fork for '{}': {e}", rel.display());
                continue;
            }

            if is_icon_cr {
                // Defer: we may not have seen the BNDL for this directory yet.
                let parent_dir = rel.parent().unwrap_or(Path::new("")).to_path_buf();
                deferred_icon_cr.push((parent_dir, rsrc_fork));
            } else {
                // Register application + icons if a BNDL is present; also
                // record the creator so Icon\r entries in the same dir can use it.
                if let Some(creator) = extract_bndl_creator(&rsrc_fork) {
                    let parent_dir = rel.parent().unwrap_or(Path::new("")).to_path_buf();
                    dir_creators.entry(parent_dir).or_insert(creator);
                }
                if let Err(e) =
                    register_appl_from_resource_fork(&rsrc_fork, &rel, volume_path)
                {
                    tracing::warn!("Could not register APPL for '{}': {e}", rel.display());
                }
            }
        }
    }

    // Process deferred Icon\r entries now that we have the full creator map.
    for (parent_dir, rsrc_fork) in &deferred_icon_cr {
        // Use the real creator from a BNDL in the same directory if available.
        let creator = dir_creators.get(parent_dir).copied().unwrap_or_else(|| {
            // Fallback: derive from the folder name (space-padded to 4 bytes).
            let folder_name = parent_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            string_to_ostype(folder_name)
        });
        if let Err(e) = load_icon_rsrc_into_desktop_db(rsrc_fork, creator, volume_path) {
            tracing::warn!("Could not load Icon\\r into desktop db: {e}");
        }
    }

    Ok((file_count, skipped))
}

// ── BinHex extraction ─────────────────────────────────────────────────────────

/// Extracts a BinHex 4.0 (.hqx) file into the volume. BinHex always wraps a
/// single file, so we just drop it straight into `volume_path` using whatever
/// name the archive says it should have. The resource fork (if any) goes into
/// the usual TailTalk sidecar location, and we write the type/creator to xattr
/// so the Mac sees the right Finder info.
async fn extract_hqx(hqx_path: &Path, volume_path: &Path) -> Result<(), String> {
    let bytes = tokio::fs::read(hqx_path).await
        .map_err(|e| format!("Failed to read BinHex archive: {e}"))?;

    let mut archive = binhex::Archive::try_from(std::io::Cursor::new(bytes))
        .map_err(|e| format!("Failed to parse BinHex archive: {e}"))?;

    let name = archive.name().to_string();
    let file_type: [u8; 4] = u32::from(archive.file_code()).to_be_bytes();
    let creator: [u8; 4] = u32::from(archive.creator_code()).to_be_bytes();

    let mut data_fork = Vec::with_capacity(archive.data_len());
    std::io::copy(
        &mut archive.data_fork().map_err(|e| format!("Failed to read data fork: {e}"))?,
        &mut data_fork,
    )
    .map_err(|e| format!("Failed to read data fork: {e}"))?;

    let mut rsrc_fork = Vec::with_capacity(archive.resource_len());
    std::io::copy(
        &mut archive.resource_fork().map_err(|e| format!("Failed to read resource fork: {e}"))?,
        &mut rsrc_fork,
    )
    .map_err(|e| format!("Failed to read resource fork: {e}"))?;

    let safe_name: PathBuf = name
        .split(['/', ':'])
        .filter(|c| !c.is_empty() && *c != "." && *c != "..")
        .collect();

    if safe_name.as_os_str().is_empty() {
        return Err("BinHex archive contains no usable file name".to_string());
    }

    let dest = volume_path.join(&safe_name);
    if let Some(parent) = dest.parent()
        && parent != volume_path
    {
        tokio::fs::create_dir_all(parent).await
            .map_err(|e| format!("Failed to create parent directory: {e}"))?;
    }

    tokio::fs::write(&dest, &data_fork).await
        .map_err(|e| format!("Failed to write '{}': {e}", dest.display()))?;

    let finder_info = tailtalk::afp::FinderInfo {
        file_type,
        creator,
        ..Default::default()
    };
    if let Err(e) = tailtalk::afp::write_finder_info(&dest, &finder_info).await {
        tracing::warn!("Could not set FinderInfo for '{}': {e}", dest.display());
    }

    if !rsrc_fork.is_empty() {
        write_rsrc_sidecar(volume_path, &safe_name, &rsrc_fork).await
            .map_err(|e| format!("Failed to write resource fork for '{}': {e}", dest.display()))?;

        if let Err(e) = register_appl_from_resource_fork(&rsrc_fork, &safe_name, volume_path) {
            tracing::warn!("Could not register APPL for '{}': {e}", dest.display());
        }
    }

    Ok(())
}

// ── HFS disk image extraction ─────────────────────────────────────────────────

/// Extract an HFS (classic, not HFS+) disk image into `volume_path`.
///
/// Resource forks are stored as TailTalk sidecars under
/// `<volume_path>/.tailtalk/rsrc/<relative_path>`, matching the StuffIt layout.
/// FinderInfo (type + creator) is preserved via xattr.
///
/// Files that fail individually are skipped with a warning rather than
/// aborting the whole import. Returns `(files_extracted, entries_skipped)`.
async fn extract_hfs_image(img_path: &Path, volume_path: &Path) -> Result<(usize, usize), String> {
    let img = tokio::fs::read(img_path).await
        .map_err(|e| format!("Failed to read disk image: {e}"))?;

    let vol = hfs_reader::HfsVolume::parse(&img)
        .map_err(|e| format!("Failed to parse HFS image: {e}"))?;

    // Place all extracted files inside a subdirectory named after the HFS volume.
    // Fall back to the image filename stem when the volume has no (usable) name.
    // Catalog names come straight from the image, so sanitize before touching disk.
    let vol_subdir: PathBuf = {
        let name = sanitize_rel_path(Path::new(&vol.volume_name));
        if name.as_os_str().is_empty() {
            img_path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "untitled".to_string())
                .into()
        } else {
            name
        }
    };
    let dest_root = volume_path.join(&vol_subdir);
    tokio::fs::create_dir_all(&dest_root).await
        .map_err(|e| format!("Failed to create destination directory '{}': {e}", dest_root.display()))?;

    // directory (relative to volume_path) → creator code found via BNDL in that directory
    let mut dir_creators: std::collections::HashMap<PathBuf, [u8; 4]> =
        std::collections::HashMap::new();
    let mut deferred_icon_cr: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    let mut file_count = 0usize;
    let mut skipped = 0usize;

    // Walk every file record in the catalog B-tree.
    for file in &vol.files {
        let rel = sanitize_rel_path(&file.rel_path);
        if rel.as_os_str().is_empty() {
            continue;
        }
        // AFP looks up sidecars as volume_path/.tailtalk/rsrc/<full_rel_from_volume_root>.
        // Since dest_root is volume_path/<vol_subdir>, the full path relative to volume_path is
        // <vol_subdir>/<rel>.
        let full_rel = vol_subdir.join(&rel);

        let data_fork = match vol.read_data_fork(file) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!("Skipping '{}': failed to read data fork: {e}", rel.display());
                skipped += 1;
                continue;
            }
        };
        let rsrc_fork = match vol.read_rsrc_fork(file) {
            Ok(d) => d,
            Err(e) => {
                tracing::warn!("Skipping '{}': failed to read resource fork: {e}", rel.display());
                skipped += 1;
                continue;
            }
        };

        // Icon\r is the classic Mac magic filename for a folder's custom icon;
        // see the matching comment in extract_sit for why it's aliased on disk
        // only on Windows, and also registered in the desktop database.
        let is_icon_cr = rel.file_name().and_then(|n| n.to_str()) == Some(tailtalk::afp::ICON_CR_NAME);
        let on_disk_rel: PathBuf = if is_icon_cr {
            rel.parent().unwrap_or(Path::new("")).join(tailtalk::afp::icon_cr_on_disk_name())
        } else {
            rel.clone()
        };
        let on_disk_full_rel: PathBuf = if is_icon_cr {
            full_rel.parent().unwrap_or(Path::new("")).join(tailtalk::afp::icon_cr_on_disk_name())
        } else {
            full_rel.clone()
        };

        // Ensure parent directory exists.
        if let Some(parent) = on_disk_rel.parent()
            && !parent.as_os_str().is_empty()
            && let Err(e) = tokio::fs::create_dir_all(dest_root.join(parent)).await
        {
            tracing::warn!("Skipping '{}': failed to create parent: {e}", rel.display());
            skipped += 1;
            continue;
        }

        let dest = dest_root.join(&on_disk_rel);
        if let Err(e) = tokio::fs::write(&dest, &data_fork).await {
            tracing::warn!("Skipping '{}': {e}", dest.display());
            skipped += 1;
            continue;
        }
        file_count += 1;

        let finder_info = tailtalk::afp::FinderInfo {
            file_type: file.file_type,
            creator: file.creator,
            ..Default::default()
        };
        if let Err(e) = tailtalk::afp::write_finder_info(&dest, &finder_info).await {
            tracing::warn!("Could not set FinderInfo for '{}': {e}", rel.display());
        }

        if !rsrc_fork.is_empty() {
            if let Err(e) = write_rsrc_sidecar(volume_path, &on_disk_full_rel, &rsrc_fork).await {
                tracing::warn!("Could not write resource fork for '{}': {e}", rel.display());
                continue;
            }

            if is_icon_cr {
                let parent_dir = full_rel.parent().unwrap_or(Path::new("")).to_path_buf();
                deferred_icon_cr.push((parent_dir, rsrc_fork));
            } else {
                if let Some(creator) = extract_bndl_creator(&rsrc_fork) {
                    let parent_dir = full_rel.parent().unwrap_or(Path::new("")).to_path_buf();
                    dir_creators.entry(parent_dir).or_insert(creator);
                }
                if let Err(e) = register_appl_from_resource_fork(&rsrc_fork, &full_rel, volume_path) {
                    tracing::warn!("Could not register APPL for '{}': {e}", rel.display());
                }
            }
        }
    }

    // Also create any directories that existed in the image but had no files.
    for dir in &vol.dirs {
        let rel = sanitize_rel_path(&dir.rel_path);
        if rel.as_os_str().is_empty() {
            continue;
        }
        if let Err(e) = tokio::fs::create_dir_all(dest_root.join(&rel)).await {
            tracing::warn!("Failed to create directory '{}': {e}", rel.display());
        }
    }

    // Process deferred Icon\r entries now that we have the full creator map.
    for (parent_dir, rsrc_fork) in &deferred_icon_cr {
        // Use the real creator from a BNDL in the same directory if available.
        let creator = dir_creators.get(parent_dir).copied().unwrap_or_else(|| {
            // Fallback: derive from the folder name (space-padded to 4 bytes).
            let folder_name = parent_dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("");
            string_to_ostype(folder_name)
        });
        if let Err(e) = load_icon_rsrc_into_desktop_db(rsrc_fork, creator, volume_path) {
            tracing::warn!("Could not load Icon\\r into desktop db: {e}");
        }
    }

    Ok((file_count, skipped))
}

// ── LaserWriter print sink ────────────────────────────────────────────────────


/// Saves each job as a numbered file, optionally converting PostScript to PDF
/// first. Falls back to saving the raw PostScript if conversion fails.
struct LaserWriterSink {
    dir: PathBuf,
    convert_to_pdf: bool,
    counter: std::sync::atomic::AtomicU32,
    laser_prep: lw_bridge::LaserPrep,
}

impl LaserWriterSink {
    fn new(dir: impl Into<PathBuf>, convert_to_pdf: bool) -> Self {
        Self {
            dir: dir.into(),
            convert_to_pdf,
            counter: std::sync::atomic::AtomicU32::new(0),
            laser_prep: lw_bridge::LaserPrep::new(),
        }
    }
}

impl tailtalk::pap::PrintSink for LaserWriterSink {
    fn receive_job(
        &self,
        job: tailtalk::pap::PrintJob,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send + '_>> {
        let dir = self.dir.clone();
        // These drivers download their PostScript dictionary as a job of its own
        // ahead of the document. It prints nothing, so stash it for the documents
        // that reference it rather than saving it as a job. Checked before the
        // counter moves so job numbers still count documents.
        if self.laser_prep.capture(job.connection, &job.data) {
            return Box::pin(std::future::ready(Ok(())));
        }
        let prep = self.laser_prep.for_job(job.connection, &job.data);
        let n = self.counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        let convert_to_pdf = self.convert_to_pdf;
        Box::pin(async move {
            use std::time::{SystemTime, UNIX_EPOCH};
            let ts = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            tokio::fs::create_dir_all(&dir).await?;

            if convert_to_pdf {
                match lw_bridge::gs_convert(&job.data, prep.as_deref(), "pdfwrite", &[]).await {
                    Ok(pdf) => {
                        let path = dir.join(format!("job_{n:04}_{ts}.pdf"));
                        tokio::fs::write(&path, &pdf).await?;
                        tracing::info!(
                            "LaserWriter: saved job {n} ({} bytes) → {}",
                            pdf.len(),
                            path.display()
                        );
                        return Ok(());
                    }
                    Err(e) => {
                        tracing::warn!(
                            "LaserWriter: PDF conversion failed for job {n}, saving raw PostScript instead: {e}"
                        );
                    }
                }
            }

            let path = dir.join(format!("job_{n:04}_{ts}.ps"));
            tokio::fs::write(&path, &job.data).await?;
            tracing::info!(
                "LaserWriter: saved job {n} ({} bytes) → {}",
                job.data.len(),
                path.display()
            );

            // The document does not carry the dictionary it uses, so on its own this
            // file renders as `/undefined in md`. Save the prologue beside it,
            // as its own file rather than glued in front: the prologue ends by
            // flushing the rest of its input when it decides it is not talking to a
            // real LaserWriter, which on one combined file takes the document with it.
            if let Some(prep) = &prep {
                let prep_path = dir.join(format!("job_{n:04}_{ts}.prolog.ps"));
                tokio::fs::write(&prep_path, prep).await?;
                tracing::info!(
                    "LaserWriter: job {n} needs its LaserPrep prologue, saved → {} \
                     (render with: gs {} {})",
                    prep_path.display(),
                    prep_path.display(),
                    path.display()
                );
            }
            Ok(())
        })
    }
}

// ── AFP server task ───────────────────────────────────────────────────────────

#[allow(clippy::too_many_arguments)]
async fn run_server(
    server_name: String,
    volume_name: String,
    #[cfg(ethertalk)] ethernet: Option<String>,
    #[cfg(feature = "tashtalk")] tashtalk: Option<String>,
    volume: PathBuf,
    pcap_path: Option<PathBuf>,
    ipp_bridge_enabled: bool,
    lw_bridge_enabled: bool,
    laserwriter: Option<LaserWriterConfig>,
    ready_tx: tokio::sync::oneshot::Sender<(ShutdownHandle, ShutdownHandle)>,
    ui_weak: slint::Weak<AppWindow>,
    explorer_handles: ExplorerHandleStore,
) {
    use tailtalk::{
        TalkStack,
        afp::AfpServerConfig,
    };

    let set_stopped = |ui_weak: slint::Weak<AppWindow>| {
        slint::invoke_from_event_loop(move || {
            if let Some(ui) = ui_weak.upgrade() {
                ui.set_starting(false);
                ui.set_running(false);
            }
        })
        .ok();
    };

    #[allow(unused_mut)]
    let mut stack_builder = TalkStack::builder();

    #[cfg(ethertalk)]
    if let Some(ref intf) = ethernet {
        stack_builder = stack_builder.ethernet(intf);
    }

    if let Some(path) = pcap_path {
        stack_builder = stack_builder.pcap_capture(path);
    }

    #[cfg(feature = "tashtalk")]
    if let Some(ref tty) = tashtalk {
        let features = tailtalk::TashTalkFeatures::new()
            .with_crc_calculation()
            .with_crc_checking();
        stack_builder = stack_builder.localtalk(tty).tashtalk_features(features);
    }

    let stack = match stack_builder.build().await {
        Ok(s) => s,
        Err(e) => {
            let is_perm = e.chain().any(|cause| {
                cause
                    .downcast_ref::<std::io::Error>()
                    .map(|io| io.kind() == std::io::ErrorKind::PermissionDenied)
                    .unwrap_or(false)
            });

            if is_perm {
                #[cfg(target_os = "linux")]
                {
                    if let Ok(exe) = std::env::current_exe() {
                        tracing::warn!(
                            "Permission denied — requesting CAP_NET_RAW via pkexec setcap..."
                        );
                        let result = tokio::process::Command::new("pkexec")
                            .args(["setcap", "cap_net_raw+eip"])
                            .arg(&exe)
                            .status()
                            .await;

                        match result {
                            Ok(s) if s.success() => {
                                tracing::info!("Capability granted — relaunching...");
                                std::process::Command::new(&exe).spawn().ok();
                                std::process::exit(0);
                            }
                            _ => {
                                let msg = format!(
                                    "Permission denied. Run manually:\nsudo setcap cap_net_raw+eip {}",
                                    exe.display()
                                );
                                tracing::error!("{msg}");
                                show_error(ui_weak.clone(), msg);
                            }
                        }
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    let msg = format!("Permission denied: {e}");
                    tracing::error!("{msg}");
                    show_error(ui_weak.clone(), msg);
                }
            } else {
                let msg = format!("Failed to start AppleTalk stack:\n{e}");
                tracing::error!("{msg}");
                show_error(ui_weak.clone(), msg);
            }

            set_stopped(ui_weak);
            return;
        }
    };

    let afp_config = AfpServerConfig {
        volume_path: volume,
        volume_name,
        server_name,
        ..AfpServerConfig::default()
    };

    if let Err(e) = stack.spawn_afp(Some(254), afp_config).await {
        let msg = format!("Failed to start AFP server:\n{e}");
        tracing::error!("{msg}");
        show_error(ui_weak.clone(), msg);
        stack.shutdown_handle().shutdown();
        set_stopped(ui_weak);
        return;
    }

    let bridged_names: lw_bridge::BridgedNames = Default::default();

    if ipp_bridge_enabled {
        match ipp_bridge::BridgeState::new(stack.nbp.clone(), stack.ddp.clone(), bridged_names.clone()) {
            Ok(bridge) => {
                tokio::spawn(bridge.run(stack.token()));
            }
            Err(e) => tracing::error!("IPP bridge: {e:#}"),
        }
    }

    if lw_bridge_enabled {
        tokio::spawn(lw_bridge::run(
            stack.nbp.clone(),
            stack.ddp.clone(),
            stack.token(),
            bridged_names.clone(),
        ));
    }

    if let Some(cfg) = laserwriter {
        use tailtalk::pap::{PaperSize, PrinterAttributes};

        // Ghostscript renders what we convert, so narrow the default 35 to the faces
        // it has. Without it we render nothing here (the job is archived as
        // PostScript for something else to print), so the default stands.
        let gs_fonts = lw_bridge::resident_fonts().await;

        let attrs = PrinterAttributes {
            product_name: cfg.name.clone(),
            color: true,
            resolutions_dpi: vec![600],
            paper_sizes: vec![PaperSize::Letter, PaperSize::A4],
            ..PrinterAttributes::default()
        };
        let attrs = if gs_fonts.is_empty() {
            attrs
        } else {
            PrinterAttributes { resident_fonts: gs_fonts, ..attrs }
        };

        let sink = LaserWriterSink::new(&cfg.output_path, cfg.convert_to_pdf);

        match stack.add_printer(&cfg.name, attrs, sink).await {
            Ok(mut server) => {
                tracing::info!(
                    "LaserWriter emulator advertising \"{}\"; jobs saved to {}",
                    cfg.name,
                    cfg.output_path.display()
                );
                // Ends when the stack shuts down (the listener socket closes).
                tokio::spawn(async move {
                    if let Err(e) = server.run().await {
                        tracing::warn!("LaserWriter emulator stopped: {e}");
                    }
                });
            }
            Err(e) => {
                let msg = format!("Failed to start LaserWriter emulator:\n{e}");
                tracing::error!("{msg}");
                show_error(ui_weak.clone(), msg);
                stack.shutdown_handle().shutdown();
                set_stopped(ui_weak);
                return;
            }
        }
    }

    #[cfg(any(ethertalk, feature = "tashtalk"))]
    {
        #[cfg(all(ethertalk, feature = "tashtalk"))]
        let transport_desc = match (&ethernet, &tashtalk) {
            (Some(eth), Some(tty)) => format!("{eth} + {tty}"),
            (Some(eth), None) => eth.clone(),
            (None, Some(tty)) => tty.clone(),
            (None, None) => unreachable!(),
        };
        #[cfg(all(ethertalk, not(feature = "tashtalk")))]
        let transport_desc = ethernet.as_deref().unwrap_or("(none)").to_string();
        #[cfg(all(not(ethertalk), feature = "tashtalk"))]
        let transport_desc = tashtalk.as_deref().unwrap_or("(none)").to_string();
        tracing::info!("AFP server running on {transport_desc}");
    }

    // Publish the live handles so the Network Explorer can drive the network
    // over this stack. Cleared below so the tool reports the server as stopped
    // rather than holding handles to a dead stack.
    *explorer_handles.lock().unwrap() = Some(ExplorerHandles {
        nbp: stack.nbp.clone(),
        ddp: stack.ddp.clone(),
        echo: stack.echo.clone(),
        local_addrs: [&stack.et_addressing, &stack.lt_addressing]
            .into_iter()
            .flatten()
            .filter_map(|h| h.addr_watch())
            .collect(),
    });

    // Signal the GUI that the stack is up; hand over two shutdown handles —
    // one for server_loop (Stop button), one held by main for window-close cleanup.
    let _ = ready_tx.send((stack.shutdown_handle(), stack.shutdown_handle()));

    // Block until shutdown() is called (e.g. the user clicks Stop).
    stack.wait_for_shutdown().await;

    explorer_handles.lock().unwrap().take();

    set_stopped(ui_weak);
}
