use crate::colors::Colorize;
use crate::output::{PingStats, color_time, format_with_prefix, micros, print_statistics};
use crate::parser::{Extracted, Parser};
use std::error::Error;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::thread::sleep;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_DNS_SERVER: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(1, 1, 1, 1), 53));

const fn rcode_name(rcode: u8) -> &'static str {
    match rcode {
        0 => "NOERROR",
        1 => "FORMERR",
        2 => "SERVFAIL",
        3 => "NXDOMAIN",
        4 => "NOTIMP",
        5 => "REFUSED",
        _ => "UNKNOWN",
    }
}

const QTYPE_A: u16 = 1;
const QTYPE_PTR: u16 = 12;

fn build_query(id: u16, domain: &str) -> Option<Vec<u8>> {
    build_query_typed(id, domain, QTYPE_A)
}

fn build_query_typed(id: u16, domain: &str, qtype: u16) -> Option<Vec<u8>> {
    let mut buf = Vec::with_capacity(12 + domain.len() + 6);
    buf.extend_from_slice(&id.to_be_bytes());
    buf.extend_from_slice(&[0x01, 0x00]); // flags: recursion desired
    buf.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    buf.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
    buf.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
    buf.extend_from_slice(&[0x00, 0x00]); // ARCOUNT

    for label in domain.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        buf.push(u8::try_from(label.len()).ok()?);
        buf.extend_from_slice(label.as_bytes());
    }
    buf.push(0x00);
    buf.extend_from_slice(&qtype.to_be_bytes());
    buf.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN

    Some(buf)
}

struct DnsAnswer {
    rcode: u8,
    ancount: u16,
}

const fn parse_response(buf: &[u8], expected_id: u16) -> Option<DnsAnswer> {
    if buf.len() < 12 {
        return None;
    }
    if u16::from_be_bytes([buf[0], buf[1]]) != expected_id {
        return None;
    }
    let flags = u16::from_be_bytes([buf[2], buf[3]]);
    if flags >> 15 != 1 {
        return None;
    }
    Some(DnsAnswer {
        rcode: buf[3] & 0x0F,
        ancount: u16::from_be_bytes([buf[6], buf[7]]),
    })
}

enum DnsOutcome {
    Resolved { rtt: Duration, ancount: u16 },
    Negative { rtt: Duration, rcode: u8 },
    NoResponse,
}

fn exchange(
    query: &[u8],
    timeout: Duration,
    dns_server: SocketAddr,
) -> Option<(Vec<u8>, Duration)> {
    let bind_addr = if dns_server.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = UdpSocket::bind(bind_addr).ok()?;
    sock.connect(dns_server).ok()?;
    sock.set_read_timeout(Some(timeout)).ok()?;

    let start = Instant::now();
    sock.send(query).ok()?;

    let mut buf = [0u8; 512];
    let n = sock.recv(&mut buf).ok()?;
    Some((buf[..n].to_vec(), start.elapsed()))
}

fn dns_probe_once(query: &[u8], id: u16, timeout: Duration, dns_server: SocketAddr) -> DnsOutcome {
    let Some((buf, rtt)) = exchange(query, timeout, dns_server) else {
        return DnsOutcome::NoResponse;
    };

    match parse_response(&buf, id) {
        Some(answer) if answer.rcode == 0 => DnsOutcome::Resolved {
            rtt,
            ancount: answer.ancount,
        },
        Some(answer) => DnsOutcome::Negative {
            rtt,
            rcode: answer.rcode,
        },
        None => DnsOutcome::NoResponse,
    }
}

fn ptr_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let mut name = String::with_capacity(72);
            for byte in v6.octets().iter().rev() {
                let _ = write!(name, "{:x}.{:x}.", byte & 0x0F, byte >> 4);
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}

fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *buf.get(pos)?;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(pos + 2);
        }
        pos += 1 + usize::from(len);
    }
}

fn read_name(buf: &[u8], mut pos: usize) -> Option<String> {
    let mut name = String::new();
    let mut jumps = 0;
    loop {
        let len = *buf.get(pos)?;
        if len == 0 {
            break;
        }
        if len & 0xC0 == 0xC0 {
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            pos = usize::from(u16::from_be_bytes([len & 0x3F, *buf.get(pos + 1)?]));
            continue;
        }
        let label = buf.get(pos + 1..pos + 1 + usize::from(len))?;
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(std::str::from_utf8(label).ok()?);
        pos += 1 + usize::from(len);
    }
    (!name.is_empty()).then_some(name)
}

fn parse_ptr_response(buf: &[u8], expected_id: u16) -> Option<String> {
    let answer = parse_response(buf, expected_id)?;
    if answer.rcode != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_name(buf, pos)? + 4;
    }
    for _ in 0..answer.ancount {
        pos = skip_name(buf, pos)?;
        let header = buf.get(pos..pos + 10)?;
        let rtype = u16::from_be_bytes([header[0], header[1]]);
        let rdlen = usize::from(u16::from_be_bytes([header[8], header[9]]));
        pos += 10;
        if rtype == QTYPE_PTR {
            return read_name(buf, pos);
        }
        pos += rdlen;
    }
    None
}

pub fn reverse_lookup(ip: IpAddr, timeout: Duration, dns_server: SocketAddr) -> Option<String> {
    let private = match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local(),
    };
    if private || ip.is_loopback() || ip.is_unspecified() {
        return None;
    }
    let id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0x5A5A, |d| {
            u16::try_from(d.subsec_nanos() & 0xFFFF).unwrap_or(0x5A5A)
        });
    let query = build_query_typed(id, &ptr_name(ip), QTYPE_PTR)?;
    let (buf, _) = exchange(&query, timeout, dns_server)?;
    parse_ptr_response(&buf, id)
}

fn format_dns_status(
    domain: &str,
    outcome: &DnsOutcome,
    minimal: bool,
    dns_server: SocketAddr,
) -> String {
    let resolver = dns_server.ip().to_string();

    let body = match outcome {
        DnsOutcome::Resolved { rtt, ancount } => {
            let time_colored = color_time(micros(*rtt));
            format!(
                "{} : {} protocol=DNS domain={} rcode={} answers={}",
                resolver.success(),
                time_colored,
                domain.success(),
                "NOERROR".success(),
                ancount
            )
        }
        DnsOutcome::Negative { rtt, rcode } => {
            let time_colored = color_time(micros(*rtt));
            format!(
                "{} : {} protocol=DNS domain={} rcode={}",
                resolver.warning(),
                time_colored,
                domain.warning(),
                rcode_name(*rcode).warning()
            )
        }
        DnsOutcome::NoResponse => {
            format!(
                "{} timed out: protocol=DNS domain={}",
                resolver.error(),
                domain.error()
            )
        }
    };

    format_with_prefix(minimal, &body)
}

pub fn perform_dns(
    destination: &str,
    timeout: u64,
    count: usize,
    minimal: bool,
    dns_server: SocketAddr,
) -> Result<(), Box<dyn Error>> {
    let domain = match Parser::extract_url(destination) {
        Extracted::Success(host) => host,
        Extracted::Error => {
            let message =
                format!("DNS Lookup of domain failed: Invalid host or URL: {destination}");
            println!("{}", format_with_prefix(minimal, &message));
            return Ok(());
        }
    };

    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0xABCD, |d| {
            u16::try_from(d.subsec_nanos() & 0xFFFF).unwrap_or(0xABCD)
        });
    let timeout_dur = Duration::from_millis(timeout);

    let mut stats = PingStats::default();
    let mut id = seed;

    for attempt_idx in 0..count {
        let Some(query) = build_query(id, &domain) else {
            return Err(format!("Invalid domain for DNS query: {domain}").into());
        };

        let outcome = dns_probe_once(&query, id, timeout_dur, dns_server);
        let is_success = matches!(outcome, DnsOutcome::Resolved { .. });
        let entry = format_dns_status(&domain, &outcome, minimal, dns_server);
        println!("{entry}");

        stats.record(
            is_success,
            match outcome {
                DnsOutcome::Resolved { rtt, .. } | DnsOutcome::Negative { rtt, .. } => {
                    Some(micros(rtt))
                }
                DnsOutcome::NoResponse => None,
            },
        );

        if attempt_idx + 1 != count {
            sleep(Duration::from_secs(1));
        }
        id = id.wrapping_add(1);
    }

    print_statistics("DNS", &stats);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptr_names_are_reversed() {
        assert_eq!(
            ptr_name("107.149.201.1".parse().unwrap()),
            "1.201.149.107.in-addr.arpa"
        );
        assert_eq!(
            ptr_name("2001:db8::1".parse().unwrap()),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa"
        );
    }

    #[test]
    fn parses_compressed_ptr_answer() {
        let id = 0x1234;
        let mut buf = build_query_typed(id, "1.1.1.1.in-addr.arpa", QTYPE_PTR).unwrap();
        buf[2] = 0x81;
        buf[3] = 0x80;
        buf[7] = 1;
        buf.extend_from_slice(&[0xC0, 0x0C, 0x00, 0x0C, 0x00, 0x01, 0, 0, 0x0E, 0x10]);
        let rdata: &[u8] = b"\x03one\x03one\x03one\x03one\x00";
        buf.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
        buf.extend_from_slice(rdata);
        assert_eq!(
            parse_ptr_response(&buf, id).as_deref(),
            Some("one.one.one.one")
        );
    }

    #[test]
    fn nxdomain_yields_nothing() {
        let id = 7;
        let mut buf = build_query_typed(id, "1.0.0.10.in-addr.arpa", QTYPE_PTR).unwrap();
        buf[2] = 0x81;
        buf[3] = 0x83;
        assert_eq!(parse_ptr_response(&buf, id), None);
    }
}
