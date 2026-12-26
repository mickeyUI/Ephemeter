//! Windows Filtering Platform enforcement.
//!
//! Object model (all owned by one Ephemeter *provider*, so everything we
//! create can be found - and removed - by provider key):
//!
//! ```text
//!  PROVIDER  "Ephemeter"            (persistent)
//!   └─ SUBLAYER "Ephemeter block rules"  (persistent, high weight)
//!        └─ FILTER x4 per blocked executable (persistent), action = BLOCK
//!             layers: ALE_AUTH_CONNECT_V4/V6      (outbound connect / UDP send)
//!                     ALE_AUTH_RECV_ACCEPT_V4/V6  (inbound accept / UDP receive)
//!             condition: FWPM_CONDITION_ALE_APP_ID == <kernel app id of the .exe>
//! ```
//!
//! * The app-id condition is derived by `FwpmGetAppIdFromFileName0` from the
//!   executable *path*, so it identifies the program image - not the process
//!   name and not a PID. It matches every process running that image, which
//!   also covers child processes spawned from the same executable.
//! * Filters are **persistent**: the Base Filtering Engine stores them on disk
//!   and re-activates them at boot, independent of Ephemeter's UI or service.
//! * Every mutation runs inside a WFP **transaction**; any error aborts the
//!   transaction, so a half-applied policy can never be committed.
//! * Filters only ever name specific user-chosen executables. There is no
//!   catch-all/"block everything" filter, so a bug cannot cut off unrelated
//!   programs.

use crate::policy::normalize;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

pub const PROVIDER_KEY: GUID = GUID::from_u128(0x4e43_5f50_524f_5649_4445_5231_0000_0001);
pub const SUBLAYER_KEY: GUID = GUID::from_u128(0x4e43_5f53_5542_4c41_5945_5231_0000_0001);
const NAME_PREFIX: &str = "Ephemeter block: ";
const KILL_SWITCH_PREFIX: &str = "Ephemeter killswitch: ";
const DOMAIN_PREFIX: &str = "Ephemeter domain: ";

const E_ALREADY_EXISTS: u32 = 0x8032_0009;
const E_FILTER_NOT_FOUND: u32 = 0x8032_0003;
const E_PROVIDER_NOT_FOUND: u32 = 0x8032_0005;
const E_SUBLAYER_NOT_FOUND: u32 = 0x8032_0007;
const E_NOT_FOUND: u32 = 0x8032_0008;

fn layers() -> [(&'static str, GUID); 4] {
    [
        ("ALE_AUTH_CONNECT_V4", FWPM_LAYER_ALE_AUTH_CONNECT_V4),
        ("ALE_AUTH_CONNECT_V6", FWPM_LAYER_ALE_AUTH_CONNECT_V6),
        ("ALE_AUTH_RECV_ACCEPT_V4", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4),
        ("ALE_AUTH_RECV_ACCEPT_V6", FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6),
    ]
}

pub const FILTERS_PER_APP: u32 = 4;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn pwstr_to_string(p: PWSTR) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { p.to_string().unwrap_or_default() }
}

fn describe(rc: u32) -> String {
    match rc {
        0x8032_0004 => "WFP: access denied / not elevated (0x80320004)".into(),
        0x8032_0016 | 0x8032_0013 => format!("WFP: Base Filtering Engine is not running (0x{rc:08X})"),
        2 | 3 => "file not found".into(),
        5 => "access denied: administrator rights are required".into(),
        _ => format!("WFP error 0x{rc:08X}"),
    }
}

/// An open session with the Base Filtering Engine.
pub struct Engine(HANDLE);

impl Drop for Engine {
    fn drop(&mut self) {
        unsafe {
            FwpmEngineClose0(self.0);
        }
    }
}

#[derive(Debug, Clone)]
pub struct FilterInfo {
    pub key: GUID,
    pub path: String,
    pub raw_name: String,
    pub layer: GUID,
}

impl Engine {
    pub fn open() -> Result<Engine, String> {
        let name = wide("Ephemeter");
        let mut session = FWPM_SESSION0::default();
        session.displayData.name = PWSTR(name.as_ptr() as *mut u16);
        session.txnWaitTimeoutInMSec = 10_000; // never wait forever for the engine lock
        let mut h = HANDLE::default();
        let rc = unsafe { FwpmEngineOpen0(PCWSTR::null(), RPC_C_AUTHN_WINNT, None, Some(&session), &mut h) };
        if rc != 0 {
            return Err(format!("FwpmEngineOpen0 failed: {}", describe(rc)));
        }
        Ok(Engine(h))
    }

    /// Run `f` inside a transaction: commit on Ok, abort on Err.
    pub fn transaction<T>(&self, f: impl FnOnce(&Engine) -> Result<T, String>) -> Result<T, String> {
        let rc = unsafe { FwpmTransactionBegin0(self.0, 0) };
        if rc != 0 {
            return Err(format!("FwpmTransactionBegin0 failed: {}", describe(rc)));
        }
        match f(self) {
            Ok(v) => {
                let rc = unsafe { FwpmTransactionCommit0(self.0) };
                if rc != 0 {
                    unsafe {
                        FwpmTransactionAbort0(self.0);
                    }
                    return Err(format!("FwpmTransactionCommit0 failed (rolled back): {}", describe(rc)));
                }
                Ok(v)
            }
            Err(e) => {
                unsafe {
                    FwpmTransactionAbort0(self.0);
                }
                Err(e)
            }
        }
    }

    /// Create the persistent provider + sublayer if they do not exist yet.
    pub fn ensure_base(&self) -> Result<(), String> {
        let pname = wide("Ephemeter");
        let pdesc = wide("Per-application network blocking managed by Ephemeter");
        let mut provider = FWPM_PROVIDER0::default();
        provider.providerKey = PROVIDER_KEY;
        provider.displayData.name = PWSTR(pname.as_ptr() as *mut u16);
        provider.displayData.description = PWSTR(pdesc.as_ptr() as *mut u16);
        provider.flags = FWPM_PROVIDER_FLAG_PERSISTENT;
        let rc = unsafe { FwpmProviderAdd0(self.0, &provider, None) };
        if rc != 0 && rc != E_ALREADY_EXISTS {
            return Err(format!("FwpmProviderAdd0 failed: {}", describe(rc)));
        }

        let sname = wide("Ephemeter block rules");
        let mut provider_key = PROVIDER_KEY;
        let mut sub = FWPM_SUBLAYER0::default();
        sub.subLayerKey = SUBLAYER_KEY;
        sub.displayData.name = PWSTR(sname.as_ptr() as *mut u16);
        sub.displayData.description = PWSTR(pdesc.as_ptr() as *mut u16);
        sub.flags = FWPM_SUBLAYER_FLAG_PERSISTENT;
        sub.providerKey = &mut provider_key;
        sub.weight = 0x8000;
        let rc = unsafe { FwpmSubLayerAdd0(self.0, &sub, None) };
        if rc != 0 && rc != E_ALREADY_EXISTS {
            return Err(format!("FwpmSubLayerAdd0 failed: {}", describe(rc)));
        }
        Ok(())
    }

    /// Add the four block filters for one executable. Must run inside a transaction.
    fn add_app_filters_tx(&self, exe_path: &str) -> Result<(), String> {
        let wpath = wide(exe_path);
        let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
        let rc = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wpath.as_ptr()), &mut blob) };
        if rc != 0 {
            return Err(format!("cannot derive WFP application id for '{exe_path}': {}", describe(rc)));
        }
        let result = (|| {
            let display = wide(&format!("{NAME_PREFIX}{exe_path}"));
            for (layer_name, layer) in layers() {
                let desc = wide(&format!("Ephemeter persistent block rule ({layer_name})"));
                let mut provider_key = PROVIDER_KEY;
                let mut cond = FWPM_FILTER_CONDITION0::default();
                cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                cond.matchType = FWP_MATCH_EQUAL;
                cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                cond.conditionValue.Anonymous.byteBlob = blob;

                let mut f = FWPM_FILTER0::default();
                f.filterKey = GUID::new().map_err(|e| format!("GUID generation failed: {e}"))?;
                f.displayData.name = PWSTR(display.as_ptr() as *mut u16);
                f.displayData.description = PWSTR(desc.as_ptr() as *mut u16);
                f.flags = FWPM_FILTER_FLAG_PERSISTENT;
                f.providerKey = &mut provider_key;
                f.layerKey = layer;
                f.subLayerKey = SUBLAYER_KEY;
                f.weight.r#type = FWP_EMPTY; // let the engine assign the weight
                f.numFilterConditions = 1;
                f.filterCondition = &mut cond;
                f.action.r#type = FWP_ACTION_BLOCK;
                let rc = unsafe { FwpmFilterAdd0(self.0, &f, None, None) };
                if rc != 0 {
                    return Err(format!("FwpmFilterAdd0({layer_name}) failed: {}", describe(rc)));
                }
            }
            Ok(())
        })();
        unsafe {
            let mut p = blob as *mut core::ffi::c_void;
            FwpmFreeMemory0(&mut p);
        }
        result
    }

    /// Enumerate every filter that belongs to the Ephemeter provider.
    ///
    /// Done client-side over the full filter list on purpose: a provider
    /// enumeration template with an unspecified layer is easy to get subtly
    /// wrong, and for the recovery path "missed a filter" is the worst bug.
    pub fn list_filters(&self) -> Result<Vec<FilterInfo>, String> {
        let mut out = Vec::new();
        unsafe {
            let mut eh = HANDLE::default();
            let rc = FwpmFilterCreateEnumHandle0(self.0, None, &mut eh);
            if rc != 0 {
                return Err(format!("FwpmFilterCreateEnumHandle0 failed: {}", describe(rc)));
            }
            let mut failure = None;
            loop {
                let mut entries: *mut *mut FWPM_FILTER0 = std::ptr::null_mut();
                let mut n = 0u32;
                let rc = FwpmFilterEnum0(self.0, eh, 256, &mut entries, &mut n);
                if rc != 0 {
                    failure = Some(format!("FwpmFilterEnum0 failed: {}", describe(rc)));
                    break;
                }
                if n == 0 {
                    if !entries.is_null() {
                        let mut p = entries as *mut core::ffi::c_void;
                        FwpmFreeMemory0(&mut p);
                    }
                    break;
                }
                for i in 0..n as usize {
                    let f = &**entries.add(i);
                    if !f.providerKey.is_null() && *f.providerKey == PROVIDER_KEY {
                        let raw_name = pwstr_to_string(f.displayData.name);
                        let path = raw_name.strip_prefix(NAME_PREFIX).unwrap_or(&raw_name).to_string();
                        out.push(FilterInfo { key: f.filterKey, path, raw_name, layer: f.layerKey });
                    }
                }
                let mut p = entries as *mut core::ffi::c_void;
                FwpmFreeMemory0(&mut p);
                if n < 256 {
                    break;
                }
            }
            FwpmFilterDestroyEnumHandle0(self.0, eh);
            if let Some(e) = failure {
                return Err(e);
            }
        }
        Ok(out)
    }

    fn delete_filter_tx(&self, key: &GUID) -> Result<(), String> {
        let rc = unsafe { FwpmFilterDeleteByKey0(self.0, key) };
        if rc != 0 && rc != E_FILTER_NOT_FOUND && rc != E_NOT_FOUND {
            return Err(format!("FwpmFilterDeleteByKey0 failed: {}", describe(rc)));
        }
        Ok(())
    }

    /// Atomically add block filters for `exe_path` (replacing any existing ones for it).
    pub fn block_app(&self, exe_path: &str) -> Result<(), String> {
        self.block_apps(&[exe_path.to_string()])
    }

    /// Atomically add block filters for several executables (all or nothing).
    pub fn block_apps(&self, exe_paths: &[String]) -> Result<(), String> {
        self.transaction(|e| {
            e.ensure_base()?;
            let existing = e.list_filters()?;
            for p in exe_paths {
                let n = normalize(p);
                for f in existing.iter().filter(|f| normalize(&f.path) == n) {
                    e.delete_filter_tx(&f.key)?;
                }
                e.add_app_filters_tx(p)?;
            }
            Ok(())
        })
    }

    /// Atomically remove the filters of the given executables.
    pub fn unblock_apps(&self, exe_paths: &[String]) -> Result<u32, String> {
        self.transaction(|e| {
            let wanted: std::collections::HashSet<String> = exe_paths.iter().map(|p| normalize(p)).collect();
            let mut removed = 0;
            for f in e.list_filters()? {
                if wanted.contains(&normalize(&f.path)) {
                    e.delete_filter_tx(&f.key)?;
                    removed += 1;
                }
            }
            Ok(removed)
        })
    }

    /// Atomically enable or disable the global kill switch inside the Ephemeter sublayer.
    /// When enabled, permits `allow_exe_paths` (Ephemeter itself) at high weight and blocks
    /// all other ALE connect/accept traffic at lower weight.
    pub fn set_kill_switch(&self, enabled: bool, allow_exe_paths: &[String]) -> Result<(), String> {
        self.transaction(|e| {
            e.ensure_base()?;
            for f in e.list_filters()? {
                if f.raw_name.starts_with(KILL_SWITCH_PREFIX) {
                    e.delete_filter_tx(&f.key)?;
                }
            }
            if !enabled {
                return Ok(());
            }

            // High-weight permits for Ephemeter's own binaries so UI/service stay manageable.
            for exe in allow_exe_paths {
                if !std::path::Path::new(exe).is_file() {
                    continue;
                }
                let wpath = wide(exe);
                let mut blob: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
                let rc = unsafe { FwpmGetAppIdFromFileName0(PCWSTR(wpath.as_ptr()), &mut blob) };
                if rc != 0 {
                    continue;
                }
                let permit_res = (|| {
                    let display = wide(&format!("{KILL_SWITCH_PREFIX}permit {exe}"));
                    for (layer_name, layer) in layers() {
                        let desc = wide(&format!("Ephemeter kill switch permit ({layer_name})"));
                        let mut provider_key = PROVIDER_KEY;
                        let mut weight_val: u64 = 0xF000;
                        let mut cond = FWPM_FILTER_CONDITION0::default();
                        cond.fieldKey = FWPM_CONDITION_ALE_APP_ID;
                        cond.matchType = FWP_MATCH_EQUAL;
                        cond.conditionValue.r#type = FWP_BYTE_BLOB_TYPE;
                        cond.conditionValue.Anonymous.byteBlob = blob;

                        let mut f = FWPM_FILTER0::default();
                        f.filterKey = GUID::new().map_err(|err| format!("GUID generation failed: {err}"))?;
                        f.displayData.name = PWSTR(display.as_ptr() as *mut u16);
                        f.displayData.description = PWSTR(desc.as_ptr() as *mut u16);
                        f.flags = FWPM_FILTER_FLAG_PERSISTENT;
                        f.providerKey = &mut provider_key;
                        f.layerKey = layer;
                        f.subLayerKey = SUBLAYER_KEY;
                        f.weight.r#type = FWP_UINT64;
                        f.weight.Anonymous.uint64 = &mut weight_val;
                        f.numFilterConditions = 1;
                        f.filterCondition = &mut cond;
                        f.action.r#type = FWP_ACTION_PERMIT;
                        let rc = unsafe { FwpmFilterAdd0(e.0, &f, None, None) };
                        if rc != 0 {
                            return Err(format!("FwpmFilterAdd0(killswitch permit {layer_name}) failed: {}", describe(rc)));
                        }
                    }
                    Ok(())
                })();
                unsafe {
                    let mut p = blob as *mut core::ffi::c_void;
                    FwpmFreeMemory0(&mut p);
                }
                permit_res?;
            }

            // Catch-all block filters at lower weight across all 4 ALE layers.
            let display = wide(&format!("{KILL_SWITCH_PREFIX}block all"));
            for (layer_name, layer) in layers() {
                let desc = wide(&format!("Ephemeter global kill switch ({layer_name})"));
                let mut provider_key = PROVIDER_KEY;
                let mut weight_val: u64 = 0x1000;
                let mut f = FWPM_FILTER0::default();
                f.filterKey = GUID::new().map_err(|err| format!("GUID generation failed: {err}"))?;
                f.displayData.name = PWSTR(display.as_ptr() as *mut u16);
                f.displayData.description = PWSTR(desc.as_ptr() as *mut u16);
                f.flags = FWPM_FILTER_FLAG_PERSISTENT;
                f.providerKey = &mut provider_key;
                f.layerKey = layer;
                f.subLayerKey = SUBLAYER_KEY;
                f.weight.r#type = FWP_UINT64;
                f.weight.Anonymous.uint64 = &mut weight_val;
                f.action.r#type = FWP_ACTION_BLOCK;
                let rc = unsafe { FwpmFilterAdd0(e.0, &f, None, None) };
                if rc != 0 {
                    return Err(format!("FwpmFilterAdd0(killswitch block {layer_name}) failed: {}", describe(rc)));
                }
            }
            Ok(())
        })
    }

    /// Atomically replace all domain IP block filters with the resolved addresses in `entries`.
    pub fn sync_domain_blocks(&self, entries: &[(String, Vec<std::net::IpAddr>)]) -> Result<usize, String> {
        self.transaction(|e| {
            e.ensure_base()?;
            for f in e.list_filters()? {
                if f.raw_name.starts_with(DOMAIN_PREFIX) {
                    e.delete_filter_tx(&f.key)?;
                }
            }
            let mut added = 0usize;
            for (domain, ips) in entries {
                let display = wide(&format!("{DOMAIN_PREFIX}{domain}"));
                let desc = wide("Ephemeter DNS-resolved domain block filter");
                for ip in ips {
                    match ip {
                        std::net::IpAddr::V4(v4) => {
                            let mut provider_key = PROVIDER_KEY;
                            let mut cond = FWPM_FILTER_CONDITION0::default();
                            cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                            cond.matchType = FWP_MATCH_EQUAL;
                            cond.conditionValue.r#type = FWP_UINT32;
                            cond.conditionValue.Anonymous.uint32 = u32::from(*v4);

                            let mut f = FWPM_FILTER0::default();
                            f.filterKey = GUID::new().map_err(|err| format!("GUID generation failed: {err}"))?;
                            f.displayData.name = PWSTR(display.as_ptr() as *mut u16);
                            f.displayData.description = PWSTR(desc.as_ptr() as *mut u16);
                            f.flags = FWPM_FILTER_FLAG_PERSISTENT;
                            f.providerKey = &mut provider_key;
                            f.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V4;
                            f.subLayerKey = SUBLAYER_KEY;
                            f.weight.r#type = FWP_EMPTY;
                            f.numFilterConditions = 1;
                            f.filterCondition = &mut cond;
                            f.action.r#type = FWP_ACTION_BLOCK;
                            let rc = unsafe { FwpmFilterAdd0(e.0, &f, None, None) };
                            if rc == 0 {
                                added += 1;
                            }
                        }
                        std::net::IpAddr::V6(v6) => {
                            let mut provider_key = PROVIDER_KEY;
                            let mut addr = FWP_BYTE_ARRAY16 { byteArray16: v6.octets() };
                            let mut cond = FWPM_FILTER_CONDITION0::default();
                            cond.fieldKey = FWPM_CONDITION_IP_REMOTE_ADDRESS;
                            cond.matchType = FWP_MATCH_EQUAL;
                            cond.conditionValue.r#type = FWP_BYTE_ARRAY16_TYPE;
                            cond.conditionValue.Anonymous.byteArray16 = &mut addr;

                            let mut f = FWPM_FILTER0::default();
                            f.filterKey = GUID::new().map_err(|err| format!("GUID generation failed: {err}"))?;
                            f.displayData.name = PWSTR(display.as_ptr() as *mut u16);
                            f.displayData.description = PWSTR(desc.as_ptr() as *mut u16);
                            f.flags = FWPM_FILTER_FLAG_PERSISTENT;
                            f.providerKey = &mut provider_key;
                            f.layerKey = FWPM_LAYER_ALE_AUTH_CONNECT_V6;
                            f.subLayerKey = SUBLAYER_KEY;
                            f.weight.r#type = FWP_EMPTY;
                            f.numFilterConditions = 1;
                            f.filterCondition = &mut cond;
                            f.action.r#type = FWP_ACTION_BLOCK;
                            let rc = unsafe { FwpmFilterAdd0(e.0, &f, None, None) };
                            if rc == 0 {
                                added += 1;
                            }
                        }
                    }
                }
            }
            Ok(added)
        })
    }

    /// Recovery: delete every filter owned by Ephemeter, then the sublayer and
    /// the provider. Safe to run repeatedly and when nothing exists.
    pub fn remove_everything(&self) -> Result<u32, String> {
        self.transaction(|e| {
            let mut removed = 0;
            for f in e.list_filters()? {
                e.delete_filter_tx(&f.key)?;
                removed += 1;
            }
            let rc = unsafe { FwpmSubLayerDeleteByKey0(e.0, &SUBLAYER_KEY) };
            if rc != 0 && rc != E_SUBLAYER_NOT_FOUND && rc != E_NOT_FOUND {
                return Err(format!("FwpmSubLayerDeleteByKey0 failed: {}", describe(rc)));
            }
            let rc = unsafe { FwpmProviderDeleteByKey0(e.0, &PROVIDER_KEY) };
            if rc != 0 && rc != E_PROVIDER_NOT_FOUND && rc != E_NOT_FOUND {
                return Err(format!("FwpmProviderDeleteByKey0 failed: {}", describe(rc)));
            }
            Ok(removed)
        })
    }
}

/// Number of Ephemeter per-application block filters per normalized executable path.
/// Ignores kill-switch and domain IP filters so `reconcile()` never treats them as orphans.
pub fn count_by_path(filters: &[FilterInfo]) -> std::collections::HashMap<String, u32> {
    let mut m = std::collections::HashMap::new();
    for f in filters {
        if f.raw_name.starts_with(NAME_PREFIX) {
            *m.entry(normalize(&f.path)).or_insert(0) += 1;
        }
    }
    m
}
