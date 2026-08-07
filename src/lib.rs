use std::{fmt, sync::RwLock, thread};

use crate::arguments::parse_parameters;
use crate::config::CONFIG;
use lazy_static::lazy_static;
use modules::{CcpBlocker, Misc};
use std::ffi::CStr;
use std::thread::sleep;
use std::time::Duration;
use std::{
    path::{Path, PathBuf},
};
use windows::core::s;
use windows::Win32::Foundation::BOOL;
use windows::Win32::Networking::WinHttp::WINHTTP_CURRENT_USER_IE_PROXY_CONFIG;
use windows::Win32::System::Console;
use windows::Win32::System::LibraryLoader::{GetModuleHandleA, GetProcAddress, LoadLibraryW};
use windows::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows::Win32::{Foundation::HINSTANCE, System::LibraryLoader::GetModuleFileNameA};
use std::sync::OnceLock;

mod interceptor;
mod marshal;
mod modules;
mod util;
mod config;
mod version;
mod arguments;
mod logging;

use crate::modules::{HoYoPass, Http, MhyContext, ModuleManager, Security};
use crate::version::{read_game_version, GameVersion};
use crate::logging::{setup_logging};


const UA_DLL_NAME: &str = "UserAssembly.dll";

// UnityPlayer imports this WinHTTP symbol directly from winhttp.dll during process load.
// Because this project builds a proxy winhttp.dll, we must export this symbol and forward
// it to the real system winhttp.dll, otherwise the game fails before our logic starts.
type WinHttpGetIEProxyConfigForCurrentUserFn = unsafe extern "system" fn(
    *mut WINHTTP_CURRENT_USER_IE_PROXY_CONFIG,
) -> BOOL;

static REAL_WINHTTP_GET_IE_PROXY_CONFIG: OnceLock<Option<WinHttpGetIEProxyConfigForCurrentUserFn>> =
    OnceLock::new();

unsafe fn resolve_real_winhttp_get_ie_proxy_config(
) -> Option<WinHttpGetIEProxyConfigForCurrentUserFn> {
    let func = REAL_WINHTTP_GET_IE_PROXY_CONFIG.get_or_init(|| {
        // Always load from System32 to avoid accidentally resolving back to the proxy DLL.
        let module = unsafe {
            LoadLibraryW(&windows::core::HSTRING::from(
                "C:\\Windows\\System32\\winhttp.dll",
            ))
        }
        .ok()?;

        let proc = unsafe { GetProcAddress(module, s!("WinHttpGetIEProxyConfigForCurrentUser")) }?;

        Some(unsafe { std::mem::transmute(proc) })
    });

    *func
}

#[no_mangle]
#[allow(non_snake_case)]
pub unsafe extern "system" fn WinHttpGetIEProxyConfigForCurrentUser(
    pProxyConfig: *mut WINHTTP_CURRENT_USER_IE_PROXY_CONFIG,
) -> BOOL {
    if let Some(real_fn) = unsafe { resolve_real_winhttp_get_ie_proxy_config() } {
        return unsafe { real_fn(pProxyConfig) };
    }

    // Fail gracefully if forwarding cannot be resolved.
    BOOL(0)
}

unsafe fn initConsole(){
    match Console::AllocConsole() {
        Err(error) => {
            if error.code().0 == 0x80070005u32 as i32 {
                println!("Console already unavailable/attached (0x80070005), continuing without allocating a new console.");
            } else {
                println!("Failed to initialize console: {}", error);
            }
        }
        value => return
    }
}

fn print_header(region: REGION, version: GameVersion){
    println!("Legacy Genshin Impact encryption patch\nMade by hartie95\nOriginally by xeondev\ngame version: {version}");
}

unsafe fn get_patch_dll_directory() -> Option<PathBuf> {
    // Resolve the loaded patch DLL module path directly, so checks do not depend on CWD.
    let patch_module = GetModuleHandleA(s!("winhttp.dll")).ok()?;
    let mut buffer = [0u8; 260];
    GetModuleFileNameA(patch_module, &mut buffer);

    let dll_path = CStr::from_ptr(buffer.as_ptr() as *const i8).to_str().ok()?;
    Path::new(dll_path).parent().map(|p| p.to_path_buf())
}

unsafe fn getRegionByExe() -> REGION{
    let mut buffer = [0u8; 260];
    GetModuleFileNameA(None, &mut buffer);
    let exe_path = CStr::from_ptr(buffer.as_ptr() as *const i8).to_str().unwrap();
    let exe_name = Path::new(exe_path).file_name().unwrap().to_str().unwrap();
    println!("Current executable name: {}", exe_name);

    if exe_name == "GenshinImpact.exe"{
        REGION::OS
    } else if exe_name == "YuanShen.exe" {
        REGION::CN
    } else {
        REGION::INVALID
    }
}
enum UAType{
    EXPORTED,
    TABLE_EXPORTED,
    INLINED,
    NONE
}
impl UAType {
    fn toString(&self)->&str{
        match *self {
            UAType::EXPORTED => "EXPORTED",
            UAType::TABLE_EXPORTED => "TABLE_EXPORTED",
            UAType::INLINED => "INLINED",
            UAType::NONE => "NONE",
        }
    }
}

#[cfg(debug_assertions)]
const LOG_LEVEL: tracing::Level = tracing::Level::DEBUG;
#[cfg(not(debug_assertions))]
const LOG_LEVEL: tracing::Level = tracing::Level::INFO;

impl std::fmt::Display for UAType {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:?}", match *self {
            UAType::EXPORTED => "EXPORTED",
            UAType::TABLE_EXPORTED => "TABLE_EXPORTED",
            UAType::INLINED => "INLINED",
            UAType::NONE => "NONE",
        } )
    }
}
impl std::fmt::Display for REGION {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{:?}", match *self {
            REGION::OS => "OS",
            REGION::CN => "CN",
            REGION::INVALID => "INVALID",
        } )
    }
}

unsafe fn thread_func(region: REGION, version: GameVersion) {
    initConsole();
    print_header(region, version);

    // Validate required files against the directory where the compiled patch DLL is located.
    let patch_dir = match get_patch_dll_directory() {
        Some(path) => path,
        None => {
            println!("Failed to resolve patch DLL directory.");
            println!("Initialization aborted before module setup.");
            return;
        }
    };

    let has_os_exe = patch_dir.join("GenshinImpact.exe").exists();
    let has_cn_exe = patch_dir.join("YuanShen.exe").exists();
    if !has_os_exe && !has_cn_exe {
        println!(
            "Missing game executable in DLL directory: expected GenshinImpact.exe or YuanShen.exe in {}",
            patch_dir.display()
        );
        println!("Initialization aborted because game executable was not found.");
        return;
    }

    // OLD LOGIC KEPT FOR REFERENCE ONLY (disabled by request):
    // ---------------------------------------------------------
    // parse_parameters();

    // New behavior: load all runtime settings from gi_winhttp_patch_config.txt.
    // If loading or validation fails, abort initialization immediately.
    if let Err(error) = parse_parameters(patch_dir.as_path()) {
        println!("Failed to load patch config: {error}");
        println!("Initialization aborted due to invalid or missing configuration.");
        return;
    }

    setup_logging();

    let mut module_manager = MODULE_MANAGER.write().unwrap();

    // Block query_security_file ASAP
    let _ = module_manager.enable(MhyContext::<CcpBlocker>::new(""), version);

    if !version.use_mhynot() {
        util::disable_memprotect_guard();
    }

    let mut buffer = [0u8; 260];
    GetModuleFileNameA(None, &mut buffer);
    let exe_path = CStr::from_ptr(buffer.as_ptr() as *const i8).to_str().unwrap();
    let exe_name = Path::new(exe_path).file_name().unwrap().to_str().unwrap();
    println!("Current executable name: {}", exe_name);

    if exe_name != "GenshinImpact.exe" && exe_name != "YuanShen.exe" {
        println!("Executable is not Genshin. Skipping initialization.");
        return;
    }



    println!("Initializing modules...");
    if let Err(e) = module_manager.enable(MhyContext::<HoYoPass>::new(&exe_name), version){
        println!("Error initializing hoyopass, if on 6.0+ this causes login problems: {}", e)
    };


    if version.has_ua() {
        println!("Waiting for ua");
        while !is_user_assembly_loaded() {
            sleep(Duration::from_millis(10));
        }
        sleep(Duration::from_secs(2));
    }

    let uaType = get_ua_type();
    println!("ua type {uaType}");

    let assembly_name = if version.has_ua() {UA_DLL_NAME} else {exe_name};

    if let Err(e) = module_manager.enable(MhyContext::<Security>::new(assembly_name), version) {
        println!("Error initializing security module: {}", e);
    }

    marshal::find();

    if CONFIG.usesRedirect {
        if let Err(e) = module_manager.enable(MhyContext::<Http>::new(assembly_name), version){
            println!("Error initializing https module, automatic redirects will not work, use a proxy instead: {}", e)
        };
    }
    let _ = module_manager.enable(MhyContext::<Misc>::new(&exe_name), version);

    println!("Successfully initialized!");
}


#[derive(Clone, Copy)]
enum REGION{
    CN,
    OS,
    INVALID
}

fn get_ua_type() -> UAType {
    if !is_user_assembly_loaded() {
        return UAType::NONE;
    }
    let uaHandle = unsafe { GetModuleHandleA(s!("UserAssembly.dll")) }.unwrap();

    let il2cpp_function_address = unsafe { GetProcAddress(uaHandle, s!("il2cpp_class_get_type")) };
    match il2cpp_function_address {
        Some(addr) => {
            return UAType::EXPORTED;
        }
        None => {
            println!("Export does not exist, 3.2+");
        }
    }
    let il2cpp_table_address = unsafe { GetProcAddress(uaHandle, s!("il2cpp_get_api_table")) };
    match il2cpp_table_address {
        Some(addr) => {
            return UAType::TABLE_EXPORTED;
        }
        None => {
            println!("table export does not exist, 4.3+(?)");
        }
    }

    return UAType::INLINED;
}


lazy_static! {
    static ref MODULE_MANAGER: RwLock<ModuleManager> = RwLock::new(ModuleManager::default());
}
fn is_user_assembly_loaded() -> bool {
    unsafe { GetModuleHandleA(s!("UserAssembly.dll")).is_ok() }
}

fn loadMhypnot(){
    if Path::new("libwinpthread-1.dll").exists() {
        let libwinpthread = unsafe { LoadLibraryW(&windows::core::HSTRING::from("libwinpthread-1.dll")) }.unwrap();
    }
    if Path::new("mhynot2.dll").exists() {
        let mhypnot = unsafe { LoadLibraryW(&windows::core::HSTRING::from("mhynot2.dll")) }.unwrap();
    }
}

#[no_mangle]
#[allow(non_snake_case)]
unsafe extern "system" fn DllMain(_: HINSTANCE, call_reason: u32, _: *mut ()) -> bool {
    if call_reason == DLL_PROCESS_ATTACH {
        let region = getRegionByExe();
        let version = read_game_version(region);
        match version {
            Ok(version) => {
                if version.use_mhynot(){
                    loadMhypnot();
                }
                thread::spawn(move || thread_func(region, version));
            }
            Err(error) => {
                initConsole();
                println!("failed to identify game region {region} or version: {error}");
            }
        }
    }

    true
}
