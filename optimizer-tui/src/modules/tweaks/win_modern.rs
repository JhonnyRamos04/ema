//! Windows 10 / 11 tweaks. Values adapted from APBOptimizer `config/tweaks.json`.

use super::{reg_dword, reg_sz, svc, task, Risk, Tweak};
use crate::utils::registry::TweakAction;

pub fn catalog(is_win11: bool) -> Vec<Tweak> {
    let mut list = vec![
        Tweak {
            id: "telemetry",
            title: "Dejar de enviar datos de uso a Microsoft",
            description: "Desactiva la telemetría, el ID de publicidad, la recopilación de lo que escribes o dictas y las encuestas de opinión. Deshabilita el servicio DiagTrack.",
            risk: Risk::Safe,
            reversible: true,
            needs_restart: false,
            in_safe: true,
            in_recommended: true,
            actions: vec![
                reg_dword(r"HKCU\Software\Microsoft\Windows\CurrentVersion\AdvertisingInfo", "Enabled", "0"),
                reg_dword(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Privacy", "TailoredExperiencesWithDiagnosticDataEnabled", "0"),
                reg_dword(r"HKCU\Software\Microsoft\Speech_OneCore\Settings\OnlineSpeechPrivacy", "HasAccepted", "0"),
                reg_dword(r"HKCU\Software\Microsoft\Input\TIPC", "Enabled", "0"),
                reg_dword(r"HKCU\Software\Microsoft\InputPersonalization", "RestrictImplicitInkCollection", "1"),
                reg_dword(r"HKCU\Software\Microsoft\InputPersonalization", "RestrictImplicitTextCollection", "1"),
                reg_dword(r"HKCU\Software\Microsoft\InputPersonalization\TrainedDataStore", "HarvestContacts", "0"),
                reg_dword(r"HKCU\Software\Microsoft\Personalization\Settings", "AcceptedPrivacyPolicy", "0"),
                reg_dword(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\DataCollection", "AllowTelemetry", "0"),
                reg_dword(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "Start_TrackProgs", "0"),
                reg_dword(r"HKCU\Software\Microsoft\Siuf\Rules", "NumberOfSIUFInPeriod", "0"),
                svc("DiagTrack", "disabled"),
            ],
        },
        Tweak {
            id: "telemetry_tasks",
            title: "Desactivar tareas de telemetría en segundo plano",
            description: "Deshabilita tareas programadas que recopilan datos de compatibilidad y uso en segundo plano (CEIP, Appraiser, ProgramDataUpdater).",
            risk: Risk::Safe,
            reversible: true,
            needs_restart: false,
            in_safe: true,
            in_recommended: true,
            actions: vec![
                task(r"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser"),
                task(r"\Microsoft\Windows\Application Experience\ProgramDataUpdater"),
                task(r"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator"),
                task(r"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip"),
                task(r"\Microsoft\Windows\Autochk\Proxy"),
                task(r"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector"),
            ],
        },
        Tweak {
            id: "consumer_features",
            title: "Evitar que se instalen apps promocionadas",
            description: "Impide que Windows instale por su cuenta apps sugeridas (juegos, redes sociales).",
            risk: Risk::Safe,
            reversible: true,
            needs_restart: false,
            in_safe: true,
            in_recommended: true,
            actions: vec![reg_dword(
                r"HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent",
                "DisableWindowsConsumerFeatures",
                "1",
            )],
        },
        if is_win11 {
            Tweak {
                id: "widgets_weather",
                title: "Desactivar Widgets y clima en la barra de tareas",
                description: "Desactiva el panel de Widgets y el clima en la barra de tareas mediante política del sistema y ajuste de usuario para que no reaparezca tras actualizaciones.",
                risk: Risk::Safe,
                reversible: true,
                needs_restart: true,
                in_safe: true,
                in_recommended: true,
                actions: vec![
                    reg_dword(
                        r"HKLM\SOFTWARE\Policies\Microsoft\Dsh",
                        "AllowNewsAndInterests",
                        "0",
                    ),
                    reg_dword(
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                        "TaskbarDa",
                        "0",
                    ),
                ],
            }
        } else {
            Tweak {
                id: "widgets_weather",
                title: "Desactivar Noticias e intereses (clima en la barra)",
                description: "Desactiva el widget de clima y noticias en la barra de tareas de Windows 10 mediante política del sistema y ajuste de usuario.",
                risk: Risk::Safe,
                reversible: true,
                needs_restart: true,
                in_safe: true,
                in_recommended: true,
                actions: vec![
                    reg_dword(
                        r"HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Feeds",
                        "EnableFeeds",
                        "0",
                    ),
                    reg_dword(
                        r"HKCU\Software\Microsoft\Windows\CurrentVersion\Feeds",
                        "ShellFeedsTaskbarViewMode",
                        "2",
                    ),
                ],
            }
        },
        Tweak {
            id: "activity_history",
            title: "No subir el historial de actividad",
            description: "Windows deja de publicar y subir la lista de cosas que haces. El historial del portapapeles sigue funcionando.",
            risk: Risk::Safe,
            reversible: true,
            needs_restart: false,
            in_safe: false,
            in_recommended: true,
            actions: vec![
                reg_dword(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System", "PublishUserActivities", "0"),
                reg_dword(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\System", "UploadUserActivities", "0"),
            ],
        },
        Tweak {
            id: "delivery_optimization",
            title: "No compartir actualizaciones con otras PCs",
            description: "Windows deja de usar tu internet para subir actualizaciones a otras computadoras. Las actualizaciones se siguen descargando normal.",
            risk: Risk::Safe,
            reversible: true,
            needs_restart: false,
            in_safe: true,
            in_recommended: true,
            actions: vec![reg_dword(
                r"HKLM\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization",
                "DODownloadMode",
                "0",
            )],
        },
        Tweak {
            id: "edge_background",
            title: "Evitar que Edge quede abierto en segundo plano",
            description: "Edge ya no queda corriendo en segundo plano ni se precarga al iniciar. Edge NO se desinstala.",
            risk: Risk::Safe,
            reversible: true,
            needs_restart: false,
            in_safe: false,
            in_recommended: true,
            actions: vec![
                reg_dword(r"HKLM\SOFTWARE\Policies\Microsoft\Edge", "BackgroundModeEnabled", "0"),
                reg_dword(r"HKLM\SOFTWARE\Policies\Microsoft\Edge", "StartupBoostEnabled", "0"),
            ],
        },
        Tweak {
            id: "game_dvr",
            title: "Desactivar la grabación de juegos (Game DVR)",
            description: "Libera recursos al jugar. Se pierde la grabación automática de clips de la Xbox Game Bar.",
            risk: Risk::Safe,
            reversible: true,
            needs_restart: false,
            in_safe: false,
            in_recommended: true,
            actions: vec![
                reg_dword(r"HKCU\System\GameConfigStore", "GameDVR_Enabled", "0"),
                reg_dword(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\GameDVR", "AllowGameDVR", "0"),
            ],
        },
        Tweak {
            id: "services_manual",
            title: "Iniciar servicios poco usados solo cuando hagan falta",
            description: "Los servicios de Mapas y Almacenamiento pasan a iniciarse bajo demanda en lugar de al arrancar.",
            risk: Risk::Safe,
            reversible: true,
            needs_restart: false,
            in_safe: false,
            in_recommended: true,
            actions: vec![svc("MapsBroker", "demand"), svc("StorSvc", "demand")],
        },
        Tweak {
            id: "wpbt",
            title: "Bloquear software del fabricante al arrancar (WPBT)",
            description: "Impide que el fabricante de la PC instale programas en silencio desde el firmware. Desmárcalo si usas el antirrobo del fabricante.",
            risk: Risk::Moderate,
            reversible: true,
            needs_restart: true,
            in_safe: false,
            in_recommended: true,
            actions: vec![reg_dword(
                r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager",
                "DisableWpbtExecution",
                "1",
            )],
        },
        Tweak {
            id: "location",
            title: "Desactivar la ubicación",
            description: "Las apps ya no pueden usar tu ubicación. Mapas y clima te pedirán la ciudad a mano.",
            risk: Risk::Moderate,
            reversible: true,
            needs_restart: false,
            in_safe: false,
            in_recommended: false,
            actions: vec![
                reg_sz(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location", "Value", "Deny"),
                reg_dword(r"HKLM\SYSTEM\Maps", "AutoUpdateEnabled", "0"),
                svc("lfsvc", "disabled"),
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
            actions: vec![TweakAction::CleanTempFiles],
        },
    ];

    if is_win11 {
        list.push(Tweak {
            id: "end_task_taskbar",
            title: "Agregar 'Finalizar tarea' al clic derecho de la barra",
            description: "Te permite cerrar un programa colgado con clic derecho sobre él en la barra de tareas.",
            risk: Risk::Safe,
            reversible: true,
            needs_restart: false,
            in_safe: false,
            in_recommended: true,
            actions: vec![reg_dword(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarDeveloperSettings",
                "TaskbarEndTask",
                "1",
            )],
        });
        list.push(Tweak {
            id: "windows_ai",
            title: "Desactivar funciones de IA de Windows",
            description: "Oculta la página de componentes de IA en Configuración y desactiva la IA del Bloc de notas.",
            risk: Risk::Moderate,
            reversible: true,
            needs_restart: false,
            in_safe: false,
            in_recommended: false,
            actions: vec![
                reg_sz(r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer", "SettingsPageVisibility", "hide:aicomponents"),
                reg_dword(r"HKLM\SOFTWARE\Policies\WindowsNotepad", "DisableAIFeatures", "1"),
            ],
        });
    }

    list
}
