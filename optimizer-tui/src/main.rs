mod app;
mod modules;
mod ui;
mod utils;

use app::App;
use modules::os_detect::{self, WindowsVersion};
use ratatui::crossterm::event::{self, Event, KeyEventKind};
use std::time::Duration;

const HELP: &str = "\
EMA — Optimizador y Asistente Universal de Windows (TUI)

USO:
    ema [OPCIONES]

OPCIONES:
    --dry-run              Simula todo, no cambia nada
    --simulate-os <SO>     Fuerza un perfil de SO: win7 | win10 | win11 (implica --dry-run)
    -h, --help             Muestra esta ayuda
";

struct Args {
    dry_run: bool,
    simulate_os: Option<WindowsVersion>,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args { dry_run: false, simulate_os: None };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--dry-run" => args.dry_run = true,
            "--simulate-os" => {
                let value = it.next().ok_or("--simulate-os necesita un valor (win7|win10|win11)")?;
                let os = WindowsVersion::from_cli_arg(&value)
                    .ok_or_else(|| format!("SO desconocido '{value}'. Usa win7, win10 o win11."))?;
                args.simulate_os = Some(os);
                args.dry_run = true;
            }
            "-h" | "--help" => {
                print!("{HELP}");
                std::process::exit(0);
            }
            other => return Err(format!("Opción desconocida '{other}'. Usa --help.")),
        }
    }
    Ok(args)
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    // Outside Windows there is nothing real to optimize: always simulate.
    let dry_run = args.dry_run || !cfg!(target_os = "windows");
    let os = os_detect::detect_os(args.simulate_os);
    let is_admin = os_detect::is_elevated();

    let mut app = App::new(os, is_admin, dry_run);

    // ratatui::init installs a panic hook that restores the terminal.
    let mut terminal = ratatui::init();
    let result = run(&mut terminal, &mut app);
    ratatui::restore();

    if let Err(e) = result {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

fn run(terminal: &mut ratatui::DefaultTerminal, app: &mut App) -> std::io::Result<()> {
    while !app.should_quit {
        app.poll_worker();
        terminal.draw(|f| ui::draw(f, app))?;

        if event::poll(Duration::from_millis(100))? {
            if let Event::Key(key) = event::read()? {
                // Windows reports both press and release; react only once.
                if key.kind == KeyEventKind::Press {
                    app.on_key(key);
                }
            }
        }
    }
    Ok(())
}
