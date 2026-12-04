use libloading::{Library, Symbol};
use owsap_catalog::{CheckCatalog, CheckDef};
use std::ffi::CStr;
use std::os::raw::c_char;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PluginError {
    #[error("load: {0}")]
    Load(String),
    #[error("json: {0}")]
    Json(#[from] serde_json::Error),
    #[error("{0}")]
    Msg(String),
}

pub type RegisterFn = unsafe extern "C" fn() -> *const c_char;

/// In-process plugin contract. Third-party `cdylib` plugins export
/// `owsap_plugin_register() -> *const c_char` (JSON `CheckCatalog`);
/// this trait mirrors that ABI for in-process Rust plugins.
pub trait CheckPlugin {
    fn id(&self) -> &str;
    fn version(&self) -> &str;
    fn checks(&self) -> Vec<CheckDef>;

    /// Namespaced check IDs (prefix PLG- when missing).
    fn namespaced_checks(&self) -> Vec<CheckDef> {
        self.checks()
            .into_iter()
            .map(|mut c| {
                if !c.id.starts_with("PLG-") {
                    c.id = format!("PLG-{}", c.id);
                }
                c
            })
            .collect()
    }
}

pub fn load_plugin_checks(path: &Path) -> Result<Vec<CheckDef>, PluginError> {
    unsafe {
        let lib = Library::new(path).map_err(|e| PluginError::Load(e.to_string()))?;
        let func: Symbol<RegisterFn> = lib
            .get(b"owsap_plugin_register")
            .map_err(|e| PluginError::Load(e.to_string()))?;
        let ptr = func();
        if ptr.is_null() {
            return Err(PluginError::Msg("plugin returned null".into()));
        }
        let cstr = CStr::from_ptr(ptr);
        let json = cstr.to_string_lossy();
        let cat: CheckCatalog = serde_json::from_str(&json)?;
        // Keep library alive for process lifetime by leaking (plugins stay loaded)
        std::mem::forget(lib);
        Ok(cat
            .checks
            .into_iter()
            .map(|mut c| {
                if !c.id.starts_with("PLG-") {
                    c.id = format!("PLG-{}", c.id);
                }
                c
            })
            .collect())
    }
}

/// Merge plugin checks into `base`, skipping unloadable plugins with a
/// warning (one broken plugin must not break the whole scan).
pub fn merge_plugins(base: &mut CheckCatalog, plugin_paths: &[impl AsRef<Path>]) {
    for p in plugin_paths {
        match load_plugin_checks(p.as_ref()) {
            Ok(defs) => {
                tracing::info!(path = %p.as_ref().display(), count = defs.len(), "plugin loaded");
                base.checks.extend(defs);
            }
            Err(e) => {
                tracing::warn!(path = %p.as_ref().display(), error = %e, "plugin load failed")
            }
        }
    }
}
