use std::ffi::CString;
use std::os::raw::c_char;

#[no_mangle]
pub extern "C" fn owsap_plugin_register() -> *const c_char {
    let json = r#"{
      "version":"1.0.0",
      "title":"Example plugin",
      "checks":[{
        "id":"EXAMPLE-HEADER",
        "name":"Example plugin header check",
        "summary":"Demonstrates plugin-provided check definition",
        "level":"L2",
        "mode":"passive",
        "top10":["A02"],
        "attack":["AC-06"],
        "wstg":["WSTG-CONF-02"],
        "confidence":"low",
        "kind":"header_present",
        "params":{"header":"x-owsap-example","severity":"info"}
      }]
    }"#;
    // Leak CString so pointer remains valid for caller
    CString::new(json).unwrap().into_raw()
}
