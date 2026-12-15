//! nftables-бэкенд (порт src/firewall-backends/00-nftables.sh).

use std::io::Write;
use std::process::{Command, Output, Stdio};

pub const NFT_FAMILY: &str = "inet";
pub const NFT_TABLE_NAME: &str = "zapretunix";
pub const NFT_CHAIN: &str = "post";
pub const NFT_CHAIN_PRE: &str = "pre";
pub const NFT_QUEUE_NUM: u32 = 220;
pub const NFT_MARK: &str = "0x40000000";
pub const NFT_RULE_COMMENT: &str = "Added by zapret script";

fn nft_script(script: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Не удалось запустить nft: {e}"))?;
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(script.as_bytes())
        .map_err(|e| format!("nft stdin: {e}"))?;
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(output_text(&out))
    }
}

pub fn output_text(out: &Output) -> String {
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    text.trim().to_string()
}

/// Удаляет таблицу zapretunix. Ошибка игнорируется: таблицы может не быть.
pub fn clear() {
    let _ = Command::new("nft")
        .args(["delete", "table", NFT_FAMILY, NFT_TABLE_NAME])
        .output();
}

pub fn is_available() -> bool {
    Command::new("nft")
        .arg("--version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

fn interface_clause(keyword: &str, interface: &str) -> Result<String, String> {
    if interface.is_empty() || interface == "any" {
        return Ok(String::new());
    }
    if !interface
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | ':' | '-'))
    {
        return Err(format!("Некорректное имя интерфейса: {interface}"));
    }
    Ok(format!("{keyword} \"{interface}\" "))
}

fn check_ports(ports: &str, kind: &str) -> Result<(), String> {
    if ports.is_empty()
        || !ports
            .chars()
            .all(|c| c.is_ascii_digit() || c == ',' || c == '-')
    {
        return Err(format!("Некорректный список портов {kind}: {ports}"));
    }
    Ok(())
}

pub fn setup(tcp_ports: &str, udp_ports: &str, interface: &str) -> Result<(), String> {
    check_ports(tcp_ports, "TCP")?;
    check_ports(udp_ports, "UDP")?;
    let oif = interface_clause("oifname", interface)?;
    let iif = interface_clause("iifname", interface)?;

    let table = format!("{NFT_FAMILY} {NFT_TABLE_NAME}");
    let mut s = String::new();
    s.push_str(&format!("add table {table}\n"));
    s.push_str(&format!(
        "add chain {table} {NFT_CHAIN} {{ type filter hook postrouting priority mangle; }}\n"
    ));
    s.push_str(&format!(
        "add chain {table} {NFT_CHAIN_PRE} {{ type filter hook prerouting priority filter; }}\n"
    ));
    s.push_str(&format!(
        "add rule {table} {NFT_CHAIN} {oif}meta mark and {NFT_MARK} == 0 tcp dport {{ {tcp_ports} }} \
         ct original packets 1-6 queue num {NFT_QUEUE_NUM} bypass comment \"{NFT_RULE_COMMENT}\"\n"
    ));
    s.push_str(&format!(
        "add rule {table} {NFT_CHAIN} {oif}meta mark and {NFT_MARK} == 0 udp dport {{ {udp_ports} }} \
         ct original packets 1-6 queue num {NFT_QUEUE_NUM} bypass comment \"{NFT_RULE_COMMENT}\"\n"
    ));
    s.push_str(&format!(
        "add rule {table} {NFT_CHAIN_PRE} {iif}tcp sport {{ {tcp_ports} }} \
         ct reply packets 1-3 queue num {NFT_QUEUE_NUM} bypass comment \"{NFT_RULE_COMMENT}\"\n"
    ));

    clear();
    nft_script(&s)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_interface_has_no_clause() {
        assert_eq!(interface_clause("oifname", "any").unwrap(), "");
    }

    #[test]
    fn interface_is_quoted() {
        assert_eq!(
            interface_clause("oifname", "enp0s3").unwrap(),
            "oifname \"enp0s3\" "
        );
    }

    #[test]
    fn bad_interface_rejected() {
        assert!(interface_clause("oifname", "eth0; rm -rf /").is_err());
    }

    #[test]
    fn ports_are_validated() {
        assert!(check_ports("80,443", "TCP").is_ok());
        assert!(check_ports("", "TCP").is_err());
        assert!(check_ports("80;drop", "TCP").is_err());
    }
}
