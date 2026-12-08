//! Bluetooth LE for the game under Wine. `launch` replaces the game's BleWin10Lib DLLs
//! with shim/blewin10lib.c, which sends the game's requests to this bridge over an
//! AF_UNIX socket; the bridge does the Bluetooth work with BlueZ.

mod bridge;
mod mgmt;
mod protocol;

pub use bridge::{Options, TcpFallback, serve};

/// The environment variable that switches on the debug lines of the bridge and the
/// debug log of the BleWin10Lib shim.
pub const DEBUG_ENV: &str = "ZWIFT_BLE_DEBUG";

/// The file next to the socket where the BleWin10Lib shim writes its debug log.
pub const DLL_LOG: &str = "zwift-bootstrap-ble-dll.log";

/// Whether `DEBUG_ENV` is set to something other than empty or `0`.
pub fn debug_requested() -> bool {
    std::env::var_os(DEBUG_ENV).is_some_and(|value| !value.is_empty() && value != "0")
}
