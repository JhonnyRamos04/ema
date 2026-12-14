//! Windows 7 SP1 tweaks. Native tools only (reg.exe, sc.exe, schtasks.exe, dism.exe).

use super::{reg_dword, reg_sz, svc, task, Risk, Tweak};
use crate::utils::registry::{CommandAction, TweakAction};

const TLS12_CLIENT: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client";
const TLS12_SERVER: &str =
    r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Server";

pub fn catalog() -> Vec<Tweak> {
    vec![
        Tweak {
            id: "tls12",
            title: "Activar conexiones seguras modernas (TLS 1.2)",
            description: "Necesario para muchas páginas y servicios en línea en Windows 7. Activa TLS 1.2 para el sistema, WinHTTP y apps .NET. La parte de WinHTTP requiere tener instalada la actualización KB3140245.",
            risk: Risk::Safe,
            reversible: true,
            needs_restart: true,
            in_safe: true,
            in_recommended: true,
            in_low_end: true,
            actions: vec![
                reg_dword(TLS12_CLIENT, "Enabled", "1"),
                reg_dword(TLS12_CLIENT, "DisabledByDefault", "0"),
                reg_dword(TLS12_SERVER, "Enabled", "1"),
                reg_dword(TLS12_SERVER, "DisabledByDefault", "0"),
                // 0xA80 = TLS 1.0 + 1.1 + 1.2
                reg_dword(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp", "DefaultSecureProtocols", "2688"),
                reg_dword(r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp", "DefaultSecureProtocols", "2688"),
                reg_dword(r"HKLM\SOFTWARE\Microsoft\.NETFramework\v4.0.30319", "SchUseStrongCrypto", "1"),
                reg_dword(r"HKLM\SOFTWARE\Wow6432Node\Microsoft\.NETFramework\v4.0.30319", "SchUseStrongCrypto", "1"),
            ],
        },
        Tweak {
            id: "telemetry_w7",
            title: "Dejar de enviar datos de uso a Microsoft",
            description: "Desactiva el Programa de mejora de la experiencia del cliente y la telemetría agregada por actualizaciones posteriores de Windows 7.",
            risk: Risk::Safe,
            reversible: true,
            needs_restart: false,
            in_safe: true,
            in_recommended: true,
            in_low_end: true,
            actions: vec![
                reg_dword(r"HKLM\SOFTWARE\Microsoft\SQMClient\Windows", "CEIPEnable", "0"),
                reg_dword(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection", "AllowTelemetry", "0"),
                svc("DiagTrack", "disabled"),
                task(r"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator"),
                task(r"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip"),
                task(r"\Microsoft\Windows\Application Experience\AitAgent"),
                task(r"\Microsoft\Windows\Application Experience\ProgramDataUpdater"),
            ],
        },
        Tweak {
            id: "legacy_services",
            title: "Reducir servicios innecesarios en segundo plano",
            description: "Deshabilita el Registro remoto (también mejora la seguridad) y hace que el informe de errores se inicie solo cuando haga falta.",
            risk: Risk::Safe,
            reversible: true,
            needs_restart: false,
            in_safe: false,
            in_recommended: true,
            in_low_end: true,
            actions: vec![svc("RemoteRegistry", "disabled"), svc("WerSvc", "demand")],
        },
        Tweak {
            id: "visual_performance",
            title: "Efectos visuales más livianos para PCs modestas",
            description: "Ajusta los efectos visuales a 'mejor rendimiento' y desactiva Aero Peek y las animaciones de ventanas. Windows se verá más simple.",
            risk: Risk::Moderate,
            reversible: true,
            needs_restart: true,
            in_safe: false,
            in_recommended: false,
            in_low_end: true,
            actions: vec![
                reg_dword(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\VisualEffects", "VisualFXSetting", "2"),
                reg_sz(r"HKCU\Control Panel\Desktop\WindowMetrics", "MinAnimate", "0"),
                reg_dword(r"HKCU\Software\Microsoft\Windows\DWM", "EnableAeroPeek", "0"),
            ],
        },
        Tweak {
            id: "temp_files",
            title: "Borrar archivos temporales",
            description: "Elimina archivos temporales sobrantes de tu usuario y de Windows. Los que estén en uso se omiten.",
            risk: Risk::Safe,
            reversible: false,
            needs_restart: false,
            in_safe: true,
            in_recommended: true,
            in_low_end: true,
            actions: vec![TweakAction::CleanTempFiles],
        },
        Tweak {
            id: "winsxs_cleanup",
            title: "Liberar espacio de archivos viejos del Service Pack",
            description: "Elimina las copias de respaldo del Service Pack (WinSxS). Puede liberar varios GB. Puede tardar bastante y el Service Pack ya no se podrá desinstalar.",
            risk: Risk::Moderate,
            reversible: false,
            needs_restart: false,
            in_safe: false,
            in_recommended: false,
            in_low_end: false,
            actions: vec![TweakAction::Command(CommandAction {
                program: "dism.exe",
                args: &["/online", "/cleanup-image", "/spsuperseded", "/hidesp"],
                label: "Limpieza de WinSxS del Service Pack",
            })],
        },
    ]
}
