use crate::colors::{Colorize, colors_enabled};
use crate::parser::Parser;
use std::fmt::Display;
use std::time::Duration;

#[derive(Default)]
pub struct PingStats {
    attempts: usize,
    successes: usize,
    min_us: Option<u64>,
    max_us: u64,
    sum_us: u64,
}

impl PingStats {
    pub fn record(&mut self, success: bool, rtt: Option<u64>) {
        self.attempts = self.attempts.saturating_add(1);
        if success {
            self.successes += 1;
        }
        if let Some(us) = rtt {
            self.min_us = Some(self.min_us.map_or(us, |m| m.min(us)));
            self.max_us = self.max_us.max(us);
            self.sum_us = self.sum_us.saturating_add(us);
        }
    }

    pub const fn attempts(&self) -> usize {
        self.attempts
    }

    pub const fn successes(&self) -> usize {
        self.successes
    }
}

pub fn line_prefix(minimal: bool) -> String {
    match (minimal, crate::logfile::timestamp()) {
        (true, None) => String::new(),
        (true, Some(stamp)) => format!("{stamp} "),
        (false, None) => format!("{} ", "[MEOWPING]".prefix()),
        (false, Some(stamp)) => format!("{} {stamp} ", "[MEOWPING]".prefix()),
    }
}

pub fn format_with_prefix(minimal: bool, message: &str) -> String {
    format!("{}{message}", line_prefix(minimal))
}

pub fn print_with_prefix(minimal: bool, message: &str) {
    println!("{}", format_with_prefix(minimal, message));
}

pub fn print_resolution_failure(host: &str, minimal: bool) {
    let message = format!("DNS Lookup of domain failed: Invalid host or URL: {host}");
    print_with_prefix(minimal, &message);
}

pub fn micros(duration: Duration) -> u64 {
    duration
        .as_secs()
        .saturating_mul(1_000_000)
        .saturating_add(u64::from(duration.subsec_micros()))
}

fn hundredths(value: u64, suffix: &str) -> String {
    format!("{}.{:02}{suffix}", value / 100, value % 100)
}

pub fn format_ms(micros: u64) -> String {
    hundredths(micros.saturating_add(5) / 10, "ms")
}

pub fn print_statistics(protocol: &str, stats: &PingStats) {
    let count = stats.attempts();
    let successes = stats.successes();
    let failed = count.saturating_sub(successes);

    let samples = u64::try_from(successes).unwrap_or(u64::MAX).max(1);
    let min_time = stats.min_us.unwrap_or(0);
    let avg_time = stats.sum_us / samples;

    let total = u64::try_from(count).unwrap_or(u64::MAX).max(1);
    let failures = u64::try_from(failed).unwrap_or(u64::MAX);
    let loss = (failures.saturating_mul(10_000).saturating_add(total / 2)) / total;

    println!("\n{protocol} Ping statistics:");
    println!(
        "\tAttempted = {}, Successes = {}, Failures = {} ({} loss)",
        count.to_string().highlight(),
        successes.to_string().highlight(),
        failed.to_string().highlight(),
        hundredths(loss, "%").highlight()
    );
    println!("Approximate round trip times:");
    println!(
        "\tMinimum = {}, Maximum = {}, Average = {}",
        format_ms(min_time).highlight(),
        format_ms(stats.max_us).highlight(),
        format_ms(avg_time).highlight()
    );
}

pub const TIME_COLUMN_WIDTH: usize = 9;

pub fn color_time(micros: u64) -> String {
    color_time_padded(micros, 0)
}

pub fn color_time_padded(micros: u64, width: usize) -> String {
    let msg = format!("{:>width$}", format_ms(micros));
    match micros {
        t if t >= 250_000 => msg.warning(),
        t if t >= 100_000 => msg.caution(),
        _ => msg.success(),
    }
}

pub fn print_help() {
    let name = env!("CARGO_PKG_NAME");
    let version = env!("CARGO_PKG_VERSION").highlight();
    println!(
        "{name} {version} - A flexible ping utility Tool written in Rust, that is focused on being size efficient and fast."
    );
    println!(
        "\n{}: {} <destination> [options]",
        "Usage".highlight(),
        name
    );
    println!("\n{}:", "Options".highlight());
    println!("    -h, --help                Prints the Help Menu");
    println!("    -V, --version             Prints the version");
    println!(
        "    -p, --port <port(s)>      Port to probe (default: ICMP). Accepts a single port, a comma list (53,80,443), or a range (20-25)"
    );
    println!(
        "    -t, --timeout <timeout>   Set the timeout for each connection attempt in milliseconds (default: 1000ms, minimum: 1ms)"
    );
    println!(
        "    -c, --count <count>       Set the number of connection attempts (default: 65535)"
    );
    println!("    -m, --minimal             Changes the Prints to be more Minimal");
    println!("    -s, --http                Check if the destination URL is online via HTTP/S");
    println!("    -u, --udp                 Probe a UDP port instead of using TCP (requires -p)");
    println!(
        "    -d, --dns                 DNS ping: time A record lookups for the destination (resolver: dns_server in config, default 1.1.1.1)"
    );
    println!("    -a, --no-asn              Disable ASN/organization lookups (use static data)");
    println!("    -T, --timestamp           Prefix every result line with the local date and time");
    println!("    -l, --log <file>          Also append the output to a log file (without colors)");
    println!(
        "    -r, --rdns                Show the reverse DNS (PTR) name of the host for TCP/UDP (resolver: dns_server in config)"
    );
    println!("        --no-update-check     Skip the daily check for a newer release on GitHub");
    println!(
        "    -C, --config [path]       Load settings from a config file (default: meowping.conf next to the executable)"
    );
    println!(
        "        --init-config [path]  Write a starter config file and exit (default: meowping.conf next to the executable)"
    );

    println!("\n{}", "Examples:".highlight());

    println!("\n  {}:", "Single Host Ping".caution());
    println!("    {name} google.com");
    println!("    {name} 8.8.8.8 -c 10");
    println!("    {name} 2606:4700:4700::1111");

    println!("\n  {}:", "TCP Port Check".caution());
    println!("    {name} example.com -p 443");
    println!("    {name} 192.168.1.1 -p 22 -t 2000");

    println!("\n  {}:", "UDP Port Probe".caution());
    println!("    {name} 1.1.1.1 -p 53 -u");
    println!("    {name} time.google.com -p 123 -u -c 3");

    println!("\n  {}:", "Multi-Port Probe".caution());
    println!("    {name} 1.1.1.1 -p 53,80,443");
    println!("    {name} example.com -p 22,80,443,8080");
    println!("    {name} 192.168.1.1 -p 20-25");
    println!("    {name} 1.1.1.1 -p 53,80,443 -u");
    println!("    {name} 192.168.1.0/28 -p 80,443");

    println!("\n  {}:", "DNS Ping".caution());
    println!("    {name} google.com -d");
    println!("    {name} google.com,cloudflare.com -d -c 5");

    println!("\n  {}:", "HTTP/HTTPS Check".caution());
    println!("    {name} https://example.com -s");
    println!("    {name} example.com -s -c 5");

    println!("\n  {}:", "Multi-Ping (Multiple Destinations)".caution());
    println!("    {name} google.com,cloudflare.com,1.1.1.1 -c 2");
    println!("    {name} \"8.8.8.8,1.1.1.1,9.9.9.9\" -c 10");

    println!("\n  {}:", "Subnet Scanning".caution());
    println!("    {name} 192.168.1.0/24");
    println!("    {name} 10.0.0.0/28 -c 3");
    println!("    {name} 192.168.1.0/24 -p 80");
    println!("    {name} 2001:db8::/120");
    println!("    {name} fe80::/112 -p 22");

    println!("\n{}:", "IPv6 Support".highlight());
    println!("    MeowPing supports IPv6 addresses for all connection types (ICMP, TCP, HTTP)");
    println!("    IPv6 subnet scanning is supported up to /112 prefix length");

    println!("\n{}:", "Notes".highlight());
    println!(
        "    • Subnet scans continuously re-probe and live-update host statuses (Ctrl+C to stop) unless -c is specified"
    );
    println!("    • Multi-ping supports mixing hostnames and IP addresses");
    println!("    • ICMP may require elevated privileges on some systems");
    println!(
        "    • UDP probes need no privileges: a response means open, 'Port Unreachable' means closed, and silence is reported as open|filtered"
    );
}

pub fn print_welcome() {
    let version_format = format!("v.{}", env!("CARGO_PKG_VERSION"));
    let name = env!("CARGO_PKG_NAME");
    let hyperlink = HyperLink::new(name, "https://github.com/entytaiment25/meowping")
        .map_or_else(|_| name.to_string(), |link| link.to_string());
    let message = format!(
        "
    ／l、
  （ﾟ､ ｡ ７      welcome to {hyperlink}!
    l  ~ヽ       {version_format}
    じしf_,)ノ
"
    )
    .prefix();
    println!("{message}");
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HyperLink {
    text: String,
    link: String,
}

impl HyperLink {
    pub fn new(text: impl AsRef<str>, link: impl AsRef<str>) -> Result<Self, String> {
        let text = text.as_ref().to_owned();
        let parsed_url = Parser::parse(link.as_ref()).map_err(|_| "Invalid URL".to_string())?;
        let reconstructed_url = format!(
            "{}://{}{}",
            parsed_url.scheme, parsed_url.host, parsed_url.path
        );

        Ok(Self {
            text,
            link: reconstructed_url,
        })
    }
}

impl Display for HyperLink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { text, link } = self;
        if !colors_enabled() {
            return write!(f, "{text}");
        }
        write!(f, "\x1b]8;;{link}\x1b\\{text}\x1b]8;;\x1b\\")
    }
}
