//! Ядро: конфигурация, стратегии, запуск/остановка nfqws (порт service.sh + run.sh).

use crate::firewall;
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::Duration;

const GAME_FILTER_PORTS: &str = "1024-65535";
const GAME_FILTER_OFF_PORTS: &str = "12";
const CONF_FILE: &str = "conf.env";

#[derive(Clone, Debug, PartialEq)]
pub struct Config {
    pub interface: String,
    pub gamefiltertcp: bool,
    pub gamefilterudp: bool,
    pub strategy: String,
    pub firewall_backend: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            interface: "any".into(),
            gamefiltertcp: false,
            gamefilterudp: false,
            strategy: String::new(),
            firewall_backend: "auto".into(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Self {
        let mut cfg = Config::default();
        let Ok(text) = fs::read_to_string(path) else {
            return cfg;
        };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match key.trim() {
                "interface" => cfg.interface = value.into(),
                "gamefiltertcp" => cfg.gamefiltertcp = value == "true",
                "gamefilterudp" => cfg.gamefilterudp = value == "true",
                "strategy" => cfg.strategy = value.into(),
                "firewall_backend" => cfg.firewall_backend = value.into(),
                _ => {}
            }
        }
        cfg
    }

    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text =
            format!(
            "interface={}\ngamefiltertcp={}\ngamefilterudp={}\nstrategy={}\nfirewall_backend={}\n",
            self.interface, self.gamefiltertcp, self.gamefilterudp, self.strategy,
            self.firewall_backend
        );
        fs::write(path, text).map_err(|e| format!("Не удалось записать {}: {e}", path.display()))
    }
}

/// Ищет каталог проекта (где лежат nfqws и zapret-latest), начиная с cwd и каталога бинарника.
pub fn base_dir() -> PathBuf {
    if let Ok(dir) = env::var("ZAPRET_BASE_DIR") {
        let dir = PathBuf::from(dir);
        if dir.is_dir() {
            return dir;
        }
    }
    let mut starts = Vec::new();
    if let Ok(cwd) = env::current_dir() {
        starts.push(cwd);
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(parent) = exe.parent() {
            starts.push(parent.to_path_buf());
        }
    }
    for start in starts {
        for dir in start.ancestors().take(4) {
            if dir.join("nfqws").is_file() && dir.join("zapret-latest").is_dir() {
                return dir.to_path_buf();
            }
        }
    }
    env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

pub fn interfaces() -> Vec<String> {
    let mut list = vec!["any".to_string()];
    if let Ok(entries) = fs::read_dir("/sys/class/net") {
        let mut names: Vec<String> = entries
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .collect();
        names.sort();
        list.extend(names);
    }
    list
}

pub fn strategies(base: &Path) -> Vec<String> {
    let mut set = BTreeSet::new();
    let custom = base.join("custom-strategies");
    if let Ok(entries) = fs::read_dir(custom) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".bat") {
                set.insert(name);
            }
        }
    }
    let repo = base.join("zapret-latest");
    if let Ok(entries) = fs::read_dir(repo) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".bat")
                && (name.starts_with("general") || name.starts_with("discord"))
            {
                set.insert(name);
            }
        }
    }
    set.into_iter().collect()
}

pub fn strategy_path(base: &Path, strategy: &str) -> Option<PathBuf> {
    let custom = base.join("custom-strategies").join(strategy);
    if custom.is_file() {
        return Some(custom);
    }
    let repo = base.join("zapret-latest").join(strategy);
    if repo.is_file() {
        return Some(repo);
    }
    None
}

pub struct ParsedStrategy {
    pub tcp_ports: String,
    pub udp_ports: String,
    pub nfqws_args: Vec<String>,
}

/// Порт parse_bat_file из src/lib/common.sh.
pub fn parse_strategy(path: &Path, gf_tcp: bool, gf_udp: bool) -> Result<ParsedStrategy, String> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("Не удалось прочитать {}: {e}", path.display()))?;
    let mut content = raw.replace("\r\n", "\n").replace('\r', "");
    content = content
        .replace("%BIN%", "bin/")
        .replace("%LISTS%", "lists/");

    if gf_tcp || gf_udp {
        content = content.replace("%GameFilter%", GAME_FILTER_PORTS);
        content = content.replace(
            "%GameFilterTCP%",
            if gf_tcp {
                GAME_FILTER_PORTS
            } else {
                GAME_FILTER_OFF_PORTS
            },
        );
        content = content.replace(
            "%GameFilterUDP%",
            if gf_udp {
                GAME_FILTER_PORTS
            } else {
                GAME_FILTER_OFF_PORTS
            },
        );
    } else {
        for var in ["%GameFilter%", "%GameFilterTCP%", "%GameFilterUDP%"] {
            content = content
                .replace(&format!(",{var}"), "")
                .replace(&format!("{var},"), "");
        }
        // Оставшиеся одиночные плейсхолдеры (например, --filter-tcp=%GameFilterTCP%)
        // превращаются в пустые порты, и такие правила отбрасываются ниже.
        for var in ["%GameFilter%", "%GameFilterTCP%", "%GameFilterUDP%"] {
            content = content.replace(var, "");
        }
    }

    // Переносы строк в bat-файлах экранированы символом ^.
    content = content.replace("^\n", " ");

    let start = content
        .find("--wf-tcp=")
        .ok_or_else(|| format!("В {} не найден параметр --wf-tcp=", path.display()))?;

    let mut tcp_ports = None;
    let mut udp_ports = None;
    let mut tokens = Vec::new();
    for token in tokenize(&content[start..]) {
        let token = token.replace("=^!", "=!");
        if token == "^" {
            continue;
        }
        if let Some(value) = token.strip_prefix("--wf-tcp=") {
            if tcp_ports.replace(value.to_string()).is_some() {
                return Err("Найдено несколько --wf-tcp=".into());
            }
        } else if let Some(value) = token.strip_prefix("--wf-udp=") {
            if udp_ports.replace(value.to_string()).is_some() {
                return Err("Найдено несколько --wf-udp=".into());
            }
        } else {
            tokens.push(token);
        }
    }

    let tcp_ports = clean_ports(tcp_ports.ok_or("В стратегии не найден --wf-tcp=")?, "TCP")?;
    let udp_ports = clean_ports(udp_ports.ok_or("В стратегии не найден --wf-udp=")?, "UDP")?;

    // Правила, у которых после подстановки пустой список портов, nfqws не нужны.
    let mut groups: Vec<Vec<String>> = vec![Vec::new()];
    for token in tokens {
        if token == "--new" {
            groups.push(Vec::new());
        } else {
            groups.last_mut().expect("group").push(token);
        }
    }
    let mut nfqws_args = Vec::new();
    for group in groups {
        let Some(first) = group.first() else {
            continue;
        };
        let ports = first
            .strip_prefix("--filter-tcp=")
            .or_else(|| first.strip_prefix("--filter-udp="));
        if let Some(ports) = ports {
            if ports.trim().is_empty() {
                continue;
            }
        }
        if !nfqws_args.is_empty() {
            nfqws_args.push("--new".into());
        }
        nfqws_args.extend(group);
    }

    Ok(ParsedStrategy {
        tcp_ports,
        udp_ports,
        nfqws_args,
    })
}

fn clean_ports(raw: String, kind: &str) -> Result<String, String> {
    let ports = raw.trim().trim_end_matches(',');
    if ports.is_empty() {
        return Err(format!("Пустой список портов {kind}"));
    }
    if !ports
        .chars()
        .all(|c| c.is_ascii_digit() || c == ',' || c == '-')
    {
        return Err(format!("Некорректный список портов {kind}: {ports}"));
    }
    Ok(ports.to_string())
}

fn tokenize(text: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut started = false;
    for ch in text.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                started = true;
            }
            c if c.is_whitespace() && !quoted => {
                if started {
                    tokens.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            c => {
                current.push(c);
                started = true;
            }
        }
    }
    if started {
        tokens.push(current);
    }
    tokens
}

pub fn nfqws_running() -> bool {
    Command::new("pgrep")
        .args(["-x", "nfqws"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn stop_nfqws() {
    let _ = Command::new("pkill").args(["-x", "nfqws"]).output();
}

fn is_root() -> bool {
    Command::new("id")
        .arg("-u")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0")
        .unwrap_or(false)
}

fn in_path(binary: &str) -> bool {
    env::var_os("PATH")
        .map(|paths| env::split_paths(&paths).any(|dir| dir.join(binary).is_file()))
        .unwrap_or(false)
}

fn output_text(out: &std::process::Output) -> String {
    firewall::output_text(out)
}

/// Запускает дочерний процесс от root: напрямую, через sudo (с паролем из GUI),
/// pkexec или doas.
pub fn run_elevated(base: &Path, action: &str, password: Option<&str>) -> Result<String, String> {
    let exe = env::current_exe().map_err(|e| format!("Не удалось найти бинарник: {e}"))?;
    let password = password.filter(|p| !p.is_empty());

    let output = if is_root() {
        Command::new(&exe).arg(action).arg(base).output()
    } else if in_path("sudo") {
        let mut cmd = Command::new("sudo");
        if password.is_some() {
            cmd.args(["-S", "-p", ""]);
        } else {
            cmd.arg("-n");
        }
        cmd.arg(&exe).arg(action).arg(base);
        match password {
            Some(password) => run_with_stdin(cmd, &format!("{password}\n")),
            None => cmd.output(),
        }
    } else if in_path("pkexec") || in_path("doas") {
        let mut cmd = Command::new(if in_path("pkexec") { "pkexec" } else { "doas" });
        cmd.arg(&exe).arg(action).arg(base);
        cmd.output()
    } else {
        return Err("Не найден sudo, pkexec или doas".into());
    };

    let output = output.map_err(|e| format!("Не удалось выполнить команду: {e}"))?;
    let text = output_text(&output);
    if output.status.success() {
        Ok(text)
    } else if text.contains("a password is required") || text.contains("требуется указать пароль")
    {
        Err("Введите пароль администратора в поле «Пароль root».".into())
    } else if text.contains("Sorry, try again")
        || text.contains("incorrect password")
        || text.contains("неверный пароль")
    {
        Err(format!("Неверный пароль администратора.\n{text}"))
    } else if text.is_empty() {
        Err(format!(
            "Команда завершилась с кодом {:?}",
            output.status.code()
        ))
    } else {
        Err(text)
    }
}

fn run_with_stdin(mut cmd: Command, input: &str) -> std::io::Result<Output> {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes());
    }
    child.wait_with_output()
}

/// Привилегированная операция: остановить nfqws, очистить nftables, запустить стратегию.
pub fn run_apply(base: &Path) -> Result<String, String> {
    let config = Config::load(&base.join(CONF_FILE));
    validate_config(&config)?;
    apply_strategy(base, &config, &config.strategy)?;
    Ok(format!(
        "Запущено: {} (интерфейс: {})",
        config.strategy, config.interface
    ))
}

fn validate_config(config: &Config) -> Result<(), String> {
    if config.firewall_backend == "iptables" {
        return Err("Бэкенд iptables не поддерживается, выберите nftables или auto".into());
    }
    if config.strategy.is_empty() {
        return Err("Стратегия не выбрана".into());
    }
    if !firewall::is_available() {
        return Err("nft не установлен. Этот GUI работает только с nftables.".into());
    }
    if !config.interface.is_empty()
        && config.interface != "any"
        && !interfaces().iter().any(|i| i == &config.interface)
    {
        return Err(format!("Интерфейс {} не найден", config.interface));
    }
    Ok(())
}

fn apply_strategy(base: &Path, config: &Config, strategy: &str) -> Result<(), String> {
    let path =
        strategy_path(base, strategy).ok_or_else(|| format!("Стратегия {strategy} не найдена"))?;
    let parsed = parse_strategy(&path, config.gamefiltertcp, config.gamefilterudp)?;

    stop_nfqws();
    firewall::clear();
    firewall::setup(&parsed.tcp_ports, &parsed.udp_ports, &config.interface)?;
    start_nfqws(base, &parsed)
}

fn start_nfqws(base: &Path, parsed: &ParsedStrategy) -> Result<(), String> {
    let nfqws = base.join("nfqws");
    if !nfqws.is_file() {
        firewall::clear();
        return Err(format!("Не найден {}", nfqws.display()));
    }
    let out = Command::new(&nfqws)
        .current_dir(base.join("zapret-latest"))
        .arg("--daemon")
        .arg(format!("--dpi-desync-fwmark={}", firewall::NFT_MARK))
        .arg(format!("--qnum={}", firewall::NFT_QUEUE_NUM))
        .args(&parsed.nfqws_args)
        .output()
        .map_err(|e| format!("Не удалось запустить nfqws: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        firewall::clear();
        Err(output_text(&out))
    }
}

fn write_progress(path: &Path, lines: &[String]) {
    let _ = fs::write(path, format!("{}\n", lines.join("\n")));
}

fn first_line(text: &str) -> &str {
    text.lines().next().unwrap_or("ошибка")
}

fn curl(url: &str) -> Command {
    let mut cmd = Command::new("curl");
    cmd.args([
        "-s",
        "--tlsv1.3",
        "--connect-timeout",
        "3",
        "--max-time",
        "3",
    ])
    .arg(url);
    for var in [
        "http_proxy",
        "https_proxy",
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "all_proxy",
        "ALL_PROXY",
    ] {
        cmd.env_remove(var);
    }
    cmd
}

fn http_code(url: &str, output: Option<&Path>) -> Result<String, String> {
    let mut cmd = curl(url);
    if let Some(path) = output {
        cmd.arg("-o").arg(path);
    } else {
        cmd.args(["-o", "/dev/null"]);
    }
    cmd.args(["-w", "%{http_code}"]);
    let out = cmd
        .output()
        .map_err(|e| format!("Не удалось запустить curl: {e}"))?;
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Повторяет проверку из auto_tune_youtube.sh: главная YouTube + CDN googlevideo.
fn check_youtube() -> Result<(), String> {
    let tmp = std::env::temp_dir().join(format!("zapret-yt-{}.html", std::process::id()));
    let result = (|| {
        let code = http_code("https://www.youtube.com", Some(&tmp))?;
        let body = fs::read_to_string(&tmp).unwrap_or_default();
        let ok = (code.starts_with('2') || code.starts_with('3'))
            && body.to_lowercase().contains("youtube");
        if !ok {
            return Err(format!("YouTube: HTTP {code}"));
        }
        let cdn = http_code("https://redirector.googlevideo.com", None)?;
        if cdn.is_empty() || cdn == "000" {
            return Err("CDN googlevideo недоступен".into());
        }
        Ok(())
    })();
    let _ = fs::remove_file(&tmp);
    result
}

/// Привилегированная операция: перебрать стратегии и оставить первую рабочую.
pub fn run_tune(base: &Path) -> Result<String, String> {
    let config = Config::load(&base.join(CONF_FILE));
    if !firewall::is_available() {
        return Err("nft не установлен. Этот GUI работает только с nftables.".into());
    }
    if !in_path("curl") {
        return Err("Не установлен curl — он нужен для проверки YouTube.".into());
    }
    let list = strategies(base);
    if list.is_empty() {
        return Err("Стратегии не найдены. Скачайте зависимости.".into());
    }

    let progress_path = base.join("auto_tune_progress.txt");
    let winner_path = base.join("auto_tune_winner.txt");
    let cancel_path = base.join("auto_tune_cancel");
    let _ = fs::remove_file(&winner_path);

    let mut lines = Vec::new();
    stop_nfqws();
    firewall::clear();
    if check_youtube().is_ok() {
        lines.push("YouTube уже доступен без zapret — подбор не нужен.".into());
        write_progress(&progress_path, &lines);
        return Ok(lines[0].clone());
    }

    let mut working = Vec::new();
    let mut cancelled = false;
    for (index, strategy) in list.iter().enumerate() {
        if cancel_path.exists() {
            cancelled = true;
            lines.push("Подбор отменён.".into());
            break;
        }
        lines.push(format!("[{}/{}] {strategy}", index + 1, list.len()));
        write_progress(&progress_path, &lines);

        let result = apply_strategy(base, &config, strategy).and_then(|_| {
            std::thread::sleep(Duration::from_secs(2));
            check_youtube()
        });
        stop_nfqws();
        firewall::clear();

        match result {
            Ok(()) => {
                lines.push("  ✓ работает".into());
                working.push(strategy.clone());
            }
            Err(error) => lines.push(format!("  ✗ {}", first_line(&error))),
        }
        write_progress(&progress_path, &lines);
    }
    let _ = fs::remove_file(&cancel_path);

    if cancelled {
        write_progress(&progress_path, &lines);
        return Ok("Подбор отменён.".into());
    }

    let Some(winner) = working.first() else {
        lines.push("Ни одна стратегия не подошла.".into());
        write_progress(&progress_path, &lines);
        return Err("Ни одна стратегия не подошла. Попробуйте обновить стратегии.".into());
    };

    lines.push(format!("Запускаю {winner}"));
    write_progress(&progress_path, &lines);
    apply_strategy(base, &config, winner)?;
    fs::write(&winner_path, winner).map_err(|e| format!("Не удалось сохранить результат: {e}"))?;
    lines.push("Готово.".into());
    write_progress(&progress_path, &lines);

    Ok(format!(
        "Работают: {}\nОставлена запущенной: {winner}",
        working.join(", ")
    ))
}

/// Привилегированная операция: остановить nfqws и очистить nftables.
pub fn run_stop(_base: &Path) -> Result<String, String> {
    stop_nfqws();
    firewall::clear();
    Ok("nfqws остановлен, правила nftables очищены".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write_strategy(name: &str, body: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!("zapret-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        fs::write(&path, body).unwrap();
        path
    }

    const BAT: &str = "@echo off\r\n\
start winws.exe --wf-tcp=80,443,%GameFilterTCP% --wf-udp=443,%GameFilterUDP% ^\r\n\
--filter-udp=443 --dpi-desync=fake --new ^\r\n\
--filter-tcp=80,443 --dpi-desync=multisplit --dpi-desync-fake-tls=^! --new ^\r\n\
--filter-tcp=%GameFilterTCP% --dpi-desync=multisplit --new ^\r\n\
--filter-udp=%GameFilterUDP% --dpi-desync=fake --new\r\n";

    #[test]
    fn parses_bat_without_gamefilter() {
        let path = write_strategy("general_test.bat", BAT);
        let parsed = parse_strategy(&path, false, false).unwrap();
        assert_eq!(parsed.tcp_ports, "80,443");
        assert_eq!(parsed.udp_ports, "443");
        assert!(parsed
            .nfqws_args
            .contains(&"--dpi-desync-fake-tls=!".to_string()));
        // правила с пустыми портами отброшены
        assert!(!parsed.nfqws_args.iter().any(|a| a == "--filter-tcp="));
        assert_eq!(
            parsed.nfqws_args.iter().filter(|a| *a == "--new").count(),
            1
        );
    }

    #[test]
    fn parses_bat_with_gamefilter() {
        let path = write_strategy("general_gf.bat", BAT);
        let parsed = parse_strategy(&path, true, false).unwrap();
        assert_eq!(parsed.tcp_ports, "80,443,1024-65535");
        assert_eq!(parsed.udp_ports, "443,12");
        assert!(parsed.nfqws_args.contains(&"--filter-udp=12".to_string()));
    }

    #[test]
    fn parses_real_general_bat() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("zapret-latest")
            .join("general.bat");
        if !path.is_file() {
            return;
        }
        for (tcp, udp) in [(false, false), (true, true)] {
            let parsed = parse_strategy(&path, tcp, udp).unwrap();
            assert!(parsed.nfqws_args.iter().all(|a| !a.contains('%')));
            assert!(parsed.nfqws_args.iter().all(|a| !a.starts_with("--wf-")));
            assert!(parsed.nfqws_args.iter().any(|a| a == "--filter-udp=443"));
        }
    }

    #[test]
    fn parsed_args_accepted_by_nfqws() {
        let base = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let nfqws = base.join("nfqws");
        if !nfqws.is_file() {
            return;
        }
        for file in ["general.bat", "general_fake_tls_auto.bat"] {
            let path = base.join("zapret-latest").join(file);
            if !path.is_file() {
                continue;
            }
            for (tcp, udp) in [(false, false), (true, true)] {
                let parsed = parse_strategy(&path, tcp, udp).unwrap();
                let out = Command::new(&nfqws)
                    .current_dir(base.join("zapret-latest"))
                    .arg("--dry-run")
                    .arg("--qnum=220")
                    .args(&parsed.nfqws_args)
                    .output()
                    .unwrap();
                assert!(
                    out.status.success(),
                    "nfqws отклонил аргументы {file}: {}",
                    String::from_utf8_lossy(&out.stderr)
                );
            }
        }
    }

    #[test]
    fn config_roundtrip() {
        let dir = env::temp_dir().join(format!("zapret-cfg-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("conf.env");
        let cfg = Config {
            interface: "eth0".into(),
            gamefiltertcp: true,
            gamefilterudp: false,
            strategy: "general.bat".into(),
            firewall_backend: "auto".into(),
        };
        cfg.save(&path).unwrap();
        assert_eq!(Config::load(&path), cfg);
    }
}
