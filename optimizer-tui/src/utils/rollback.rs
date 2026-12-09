use crate::modules::os_detect::WindowsVersion;
use crate::utils::registry::{apply_registry, RegValueType, RegistryEntry};

/// Mandatory Safety Pre-check: removes the 24-hour System Restore throttle
/// and triggers a Restore Point directly via Windows' native `SRSetRestorePointW`
/// API (`srclient.dll`), avoiding PowerShell `-ExecutionPolicy Bypass` and WMIC.
pub fn create_restore_point(os: WindowsVersion, dry_run: bool) -> Result<String, String> {
    // Allow creating a restore point even if one was created in the last 24h.
    let freq_override = RegistryEntry {
        path: r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore",
        name: "SystemRestorePointCreationFrequency",
        value: "0",
        value_type: RegValueType::DWord,
    };
    let _ = apply_registry(&freq_override, dry_run);

    if dry_run || !cfg!(target_os = "windows") {
        return Ok(format!(
            "[SIMULADO] Punto de restauración 'OptimizerTUI_PreApply' creado ({})",
            os.label()
        ));
    }

    #[cfg(windows)]
    {
        create_restore_point_native("OptimizerTUI_PreApply")
    }

    #[cfg(not(windows))]
    {
        Ok("[SIMULADO] Punto de restauración".into())
    }
}

#[cfg(windows)]
fn create_restore_point_native(description: &str) -> Result<String, String> {
    use std::ffi::c_void;

    const BEGIN_SYSTEM_CHANGE: u32 = 100;
    const END_SYSTEM_CHANGE: u32 = 101;
    const MODIFY_SETTINGS: u32 = 12;
    const MAX_DESC_W: usize = 256;
    const ERROR_SUCCESS: u32 = 0;
    const ERROR_SERVICE_DISABLED: u32 = 1058;
    const ERROR_ACCESS_DENIED: u32 = 5;

    // SrRestorePtApi.h enforces 1-byte packing (#pragma pack(push, 1)).
    #[repr(C, packed(1))]
    struct RestorePointInfoW {
        dw_event_type: u32,
        dw_restore_pt_type: u32,
        ll_sequence_number: i64,
        sz_description: [u16; MAX_DESC_W],
    }

    #[repr(C, packed(1))]
    struct StateMgrStatus {
        n_status: u32,
        ll_sequence_number: i64,
    }

    type SrSetRestorePointWFn =
        unsafe extern "system" fn(*const RestorePointInfoW, *mut StateMgrStatus) -> i32;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lp_lib_file_name: *const u16) -> *mut c_void;
        fn GetProcAddress(h_module: *mut c_void, lp_proc_name: *const u8) -> *const c_void;
        fn FreeLibrary(h_lib_module: *mut c_void) -> i32;
    }

    let dll_name: Vec<u16> = "srclient.dll\0".encode_utf16().collect();
    let module = unsafe { LoadLibraryW(dll_name.as_ptr()) };
    if module.is_null() {
        return Err("No se encontró srclient.dll (Restaurar sistema no disponible).".into());
    }

    let proc_ptr = unsafe { GetProcAddress(module, b"SRSetRestorePointW\0".as_ptr()) };
    if proc_ptr.is_null() {
        unsafe { FreeLibrary(module) };
        return Err("SRSetRestorePointW no está disponible en este sistema.".into());
    }

    let sr_set: SrSetRestorePointWFn = unsafe { std::mem::transmute(proc_ptr) };

    let mut desc_buf = [0u16; MAX_DESC_W];
    for (i, unit) in description.encode_utf16().take(MAX_DESC_W - 1).enumerate() {
        desc_buf[i] = unit;
    }

    let mut info = RestorePointInfoW {
        dw_event_type: BEGIN_SYSTEM_CHANGE,
        dw_restore_pt_type: MODIFY_SETTINGS,
        ll_sequence_number: 0,
        sz_description: desc_buf,
    };
    let mut status = StateMgrStatus {
        n_status: 0,
        ll_sequence_number: 0,
    };

    let ok_begin = unsafe { sr_set(&info, &mut status) } != 0;
    let code = status.n_status;
    let seq = status.ll_sequence_number;

    if !ok_begin || code != ERROR_SUCCESS {
        unsafe { FreeLibrary(module) };
        let msg = match code {
            ERROR_SERVICE_DISABLED => {
                "La Protección del sistema está desactivada. Actívala en 'Crear un punto de restauración' > Configurar."
                    .to_string()
            }
            ERROR_ACCESS_DENIED => "Permiso denegado. Ejecuta el programa como administrador.".to_string(),
            other => format!("SRSetRestorePointW devolvió error {other}."),
        };
        return Err(msg);
    }

    // Commit the restore point.
    info.dw_event_type = END_SYSTEM_CHANGE;
    info.ll_sequence_number = seq;
    let ok_end = unsafe { sr_set(&info, &mut status) } != 0;
    let end_code = status.n_status;
    unsafe { FreeLibrary(module) };

    if ok_end && end_code == ERROR_SUCCESS {
        Ok(format!(
            "Punto de restauración creado (secuencia #{seq}, API nativa)"
        ))
    } else {
        Err(format!(
            "No se pudo cerrar el punto de restauración (código {end_code})."
        ))
    }
}
