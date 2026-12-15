mod core;
mod firewall;
mod gui;

use std::path::PathBuf;

const USAGE: &str = "\
zapret-gui — GUI-адаптер zapret для Linux

Запуск без аргументов открывает окно.

Служебные команды (вызываются GUI через pkexec/sudo):
  --apply <каталог>   запустить nfqws и правила nftables по conf.env
  --stop <каталог>    остановить nfqws и очистить nftables
  --tune <каталог>    перебрать стратегии и оставить рабочую
  --status            показать, запущен ли nfqws
";

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(String::as_str) {
        Some("--apply") | Some("--stop") | Some("--tune") => {
            let base = args
                .get(2)
                .map(PathBuf::from)
                .unwrap_or_else(core::base_dir);
            let result = match args[1].as_str() {
                "--apply" => core::run_apply(&base),
                "--stop" => core::run_stop(&base),
                _ => core::run_tune(&base),
            };
            match result {
                Ok(message) => println!("{message}"),
                Err(error) => {
                    eprintln!("{error}");
                    std::process::exit(1);
                }
            }
        }
        Some("--status") => println!(
            "{}",
            if core::nfqws_running() {
                "running"
            } else {
                "stopped"
            }
        ),
        Some("-h") | Some("--help") => print!("{USAGE}"),
        _ => {
            if let Err(error) = gui::run() {
                eprintln!("Не удалось открыть окно: {error}");
                std::process::exit(1);
            }
        }
    }
}
