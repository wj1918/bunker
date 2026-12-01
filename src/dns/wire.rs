//! Minimal DNS wire format parser (RFC 1035).
//!
//! This module provides a lightweight DNS parser to replace hickory-proto,
//! reducing binary size by ~200KB while maintaining all necessary functionality.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

// DNS wire format constants
const HEADER_SIZE: usize = 12;
const FLAG_QR: u16 = 0x8000; // Query/Response flag
const FLAG_RD: u16 = 0x0100; // Recursion desired
const FLAG_CD: u16 = 0x0010; // Checking disabled
const FLAG_RCODE_MASK: u16 = 0x000F; // Response code mask
const OPCODE_SHIFT: u16 = 11;
const TYPE_OPT: u16 = 41;
/// UDP payload size Bunker advertises in an OPT record it writes itself: the
/// size recommended to avoid IP fragmentation (DNS Flag Day 2020).
pub const EDNS_UDP_SIZE: u16 = 1232;

fn opcode(flags: u16) -> u8 {
    ((flags >> OPCODE_SHIFT) & 0x0f) as u8
}

// RFC 1035: Maximum hostname length is 253 characters
const MAX_HOSTNAME_LEN: usize = 253;
// RFC 1035: Maximum label length is 63 characters
const MAX_LABEL_LEN: usize = 63;

// DNS record type values (RFC 1035 + extensions)
const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;
const TYPE_ANY: u16 = 255;
const TYPE_AXFR: u16 = 252;
const TYPE_IXFR: u16 = 251;
const TYPE_MX: u16 = 15;
const TYPE_TXT: u16 = 16;
const TYPE_PTR: u16 = 12;
const TYPE_CNAME: u16 = 5;
const TYPE_NS: u16 = 2;
const TYPE_SOA: u16 = 6;

/// DNS response codes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseCode {
    NoError = 0,
    FormErr = 1,
    ServFail = 2,
    NxDomain = 3,
    NotImp = 4,
    Refused = 5,
}

impl ResponseCode {
    /// Create from raw 4-bit value
    pub fn from_u16(value: u16) -> Self {
        match value & FLAG_RCODE_MASK {
            0 => ResponseCode::NoError,
            1 => ResponseCode::FormErr,
            2 => ResponseCode::ServFail,
            3 => ResponseCode::NxDomain,
            4 => ResponseCode::NotImp,
            5 => ResponseCode::Refused,
            _ => ResponseCode::ServFail, // Treat unknown as server failure
        }
    }
}

/// DNS record types we care about
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(clippy::upper_case_acronyms)]
pub enum RecordType {
    A,
    AAAA,
    ANY,
    AXFR,
    IXFR,
    MX,
    TXT,
    PTR,
    CNAME,
    NS,
    SOA,
    Other(u16),
}

impl RecordType {
    /// Create from raw type value
    pub fn from_u16(value: u16) -> Self {
        match value {
            TYPE_A => RecordType::A,
            TYPE_AAAA => RecordType::AAAA,
            TYPE_ANY => RecordType::ANY,
            TYPE_AXFR => RecordType::AXFR,
            TYPE_IXFR => RecordType::IXFR,
            TYPE_MX => RecordType::MX,
            TYPE_TXT => RecordType::TXT,
            TYPE_PTR => RecordType::PTR,
            TYPE_CNAME => RecordType::CNAME,
            TYPE_NS => RecordType::NS,
            TYPE_SOA => RecordType::SOA,
            other => RecordType::Other(other),
        }
    }

    /// Convert to raw type value
    #[allow(dead_code)]
    pub fn to_u16(self) -> u16 {
        match self {
            RecordType::A => TYPE_A,
            RecordType::AAAA => TYPE_AAAA,
            RecordType::ANY => TYPE_ANY,
            RecordType::AXFR => TYPE_AXFR,
            RecordType::IXFR => TYPE_IXFR,
            RecordType::MX => TYPE_MX,
            RecordType::TXT => TYPE_TXT,
            RecordType::PTR => TYPE_PTR,
            RecordType::CNAME => TYPE_CNAME,
            RecordType::NS => TYPE_NS,
            RecordType::SOA => TYPE_SOA,
            RecordType::Other(v) => v,
        }
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordType::A => write!(f, "A"),
            RecordType::AAAA => write!(f, "AAAA"),
            RecordType::ANY => write!(f, "ANY"),
            RecordType::AXFR => write!(f, "AXFR"),
            RecordType::IXFR => write!(f, "IXFR"),
            RecordType::MX => write!(f, "MX"),
            RecordType::TXT => write!(f, "TXT"),
            RecordType::PTR => write!(f, "PTR"),
            RecordType::CNAME => write!(f, "CNAME"),
            RecordType::NS => write!(f, "NS"),
            RecordType::SOA => write!(f, "SOA"),
            RecordType::Other(v) => write!(f, "TYPE{}", v),
        }
    }
}

/// Parsed DNS query (read-only view into bytes)
#[derive(Debug)]
pub struct DnsQuery {
    id: u16,
    flags: u16,
    qdcount: u16,
    qname: String,
    qtype: RecordType,
    qname_end: usize, // Position after QNAME+QTYPE+QCLASS
}

impl DnsQuery {
    /// Parse a DNS query from raw bytes
    pub fn parse(buf: &[u8]) -> Result<DnsQuery, &'static str> {
        if buf.len() < HEADER_SIZE {
            return Err("Packet too short for DNS header");
        }

        // Parse header
        let id = u16::from_be_bytes([buf[0], buf[1]]);
        let flags = u16::from_be_bytes([buf[2], buf[3]]);
        let qdcount = u16::from_be_bytes([buf[4], buf[5]]);

        // Check this is a query (QR bit = 0)
        if flags & FLAG_QR != 0 {
            return Err("Not a query (QR bit set)");
        }

        // Must have at least one question
        if qdcount == 0 {
            return Err("No question section in query");
        }

        // Parse the first question
        let (qname, qname_end_pos) = parse_name(buf, HEADER_SIZE)?;

        // Need at least 4 more bytes for QTYPE and QCLASS
        if buf.len() < qname_end_pos + 4 {
            return Err("Packet too short for question");
        }

        let qtype_raw = u16::from_be_bytes([buf[qname_end_pos], buf[qname_end_pos + 1]]);
        let qtype = RecordType::from_u16(qtype_raw);

        // Skip QCLASS (2 bytes) to get the end position
        let qname_end = qname_end_pos + 4;

        Ok(DnsQuery {
            id,
            flags,
            qdcount,
            qname,
            qtype,
            qname_end,
        })
    }

    /// Get query ID
    pub fn id(&self) -> u16 {
        self.id
    }

    /// The OPCODE: 0 for a standard query. Others (NOTIFY, UPDATE, ...) are
    /// not lookups at all.
    pub fn opcode(&self) -> u8 {
        opcode(self.flags)
    }

    /// QDCOUNT. In practice exactly one question is ever asked (RFC 9619).
    pub fn question_count(&self) -> u16 {
        self.qdcount
    }

    /// The CD (checking disabled) bit: the client wants answers whether or
    /// not they validate.
    pub fn checking_disabled(&self) -> bool {
        self.flags & FLAG_CD != 0
    }

    /// Get query name (domain)
    pub fn name(&self) -> &str {
        &self.qname
    }

    /// Get query type
    pub fn query_type(&self) -> RecordType {
        self.qtype
    }

    /// Byte offset just past the QNAME+QTYPE+QCLASS of the question section.
    /// Useful for slicing the question bytes (`HEADER_SIZE..qname_end()`) so
    /// callers can compare a query's question to a response's question without
    /// re-parsing — needed by the upstream-response anti-spoofing checks.
    pub fn qname_end(&self) -> usize {
        self.qname_end
    }

    /// Check if query type should be blocked
    #[allow(dead_code)]
    pub fn is_blocked_type(&self, block_any: bool, block_xfer: bool) -> bool {
        if block_any && self.qtype == RecordType::ANY {
            return true;
        }
        if block_xfer && (self.qtype == RecordType::AXFR || self.qtype == RecordType::IXFR) {
            return true;
        }
        false
    }
}

/// Parsed DNS response (for caching and validation)
#[derive(Debug)]
pub struct DnsResponse<'a> {
    buf: &'a [u8],
    id: u16,
    rcode: ResponseCode,
    ancount: u16,
}

impl<'a> DnsResponse<'a> {
    /// Parse a DNS response from raw bytes
    pub fn parse(buf: &'a [u8]) -> Result<DnsResponse<'a>, &'static str> {
        if buf.len() < HEADER_SIZE {
            return Err("Packet too short for DNS header");
        }

        let id = u16::from_be_bytes([buf[0], buf[1]]);
        let flags = u16::from_be_bytes([buf[2], buf[3]]);
        let ancount = u16::from_be_bytes([buf[6], buf[7]]);

        // Check this is a response (QR bit = 1)
        if flags & FLAG_QR == 0 {
            return Err("Not a response (QR bit not set)");
        }

        let rcode = ResponseCode::from_u16(flags);

        Ok(DnsResponse {
            buf,
            id,
            rcode,
            ancount,
        })
    }

    /// Get response ID
    pub fn id(&self) -> u16 {
        self.id
    }

    /// Get response code
    pub fn response_code(&self) -> ResponseCode {
        self.rcode
    }

    /// Get answer count
    pub fn answer_count(&self) -> u16 {
        self.ancount
    }

    /// Find minimum TTL in answer section (for caching)
    pub fn min_ttl(&self) -> u32 {
        // Skip header
        let mut pos = HEADER_SIZE;
        let buf = self.buf;

        // Get counts
        let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
        let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;

        if ancount == 0 {
            return 60; // Default TTL if no answers
        }

        // Skip question section
        for _ in 0..qdcount {
            if let Some(new_pos) = skip_name(buf, pos) {
                pos = new_pos + 4; // Skip QTYPE and QCLASS
            } else {
                return 60;
            }
        }

        // Find min TTL in answer section
        let mut min_ttl: u32 = u32::MAX;

        for _ in 0..ancount {
            // Skip name
            if let Some(new_pos) = skip_name(buf, pos) {
                pos = new_pos;
            } else {
                break;
            }

            // Need at least 10 bytes: TYPE(2) + CLASS(2) + TTL(4) + RDLENGTH(2)
            if pos + 10 > buf.len() {
                break;
            }

            // Skip TYPE (2) and CLASS (2), read TTL (4)
            let ttl = u32::from_be_bytes([buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]]);
            min_ttl = min_ttl.min(ttl);

            // Read RDLENGTH and skip RDATA
            let rdlength = u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]) as usize;
            pos = pos + 10 + rdlength;

            if pos > buf.len() {
                break;
            }
        }

        if min_ttl == u32::MAX {
            60 // Default if we couldn't parse any TTLs
        } else {
            min_ttl
        }
    }
}

/// Lower every record TTL in a response to at most `max` seconds: the answer,
/// authority and additional sections, except OPT pseudo-records, whose TTL
/// field holds EDNS flags rather than a time. Stops quietly at anything it
/// cannot walk, leaving the rest unchanged.
pub fn cap_ttls(buf: &mut [u8], max: u32) {
    const TYPE_OPT: u16 = 41;
    if buf.len() < HEADER_SIZE {
        return;
    }
    let count = |i: usize| usize::from(u16::from_be_bytes([buf[i], buf[i + 1]]));
    let qdcount = count(4);
    let records = count(6) + count(8) + count(10);
    let mut pos = HEADER_SIZE;
    for _ in 0..qdcount {
        match skip_name(buf, pos) {
            Some(end) => pos = end + 4,
            None => return,
        }
    }
    for _ in 0..records {
        let Some(end) = skip_name(buf, pos) else {
            return;
        };
        pos = end;
        if pos + 10 > buf.len() {
            return;
        }
        let rtype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        if rtype != TYPE_OPT {
            let ttl_at = pos + 4..pos + 8;
            let ttl = u32::from_be_bytes(buf[ttl_at.clone()].try_into().unwrap());
            buf[ttl_at].copy_from_slice(&ttl.min(max).to_be_bytes());
        }
        let rdlength = usize::from(u16::from_be_bytes([buf[pos + 8], buf[pos + 9]]));
        pos += 10 + rdlength;
    }
}

/// Extract IP addresses of `qtype` (A or AAAA) from a DNS response's answer
/// section. Returns an empty Vec for malformed responses, mismatched record
/// types, or wrong RDLENGTH. CNAMEs and other RRs in the answer section are
/// skipped silently.
pub fn extract_ips(response: &[u8], qtype: RecordType) -> Vec<IpAddr> {
    if response.len() < HEADER_SIZE {
        return Vec::new();
    }

    let qdcount = u16::from_be_bytes([response[4], response[5]]) as usize;
    let ancount = u16::from_be_bytes([response[6], response[7]]) as usize;

    let mut pos = HEADER_SIZE;

    // Skip question section(s)
    for _ in 0..qdcount {
        match skip_name(response, pos) {
            Some(p) if p + 4 <= response.len() => pos = p + 4, // +4 for QTYPE+QCLASS
            _ => return Vec::new(),
        }
    }

    let target_type = qtype.to_u16();
    let mut ips = Vec::with_capacity(ancount);

    for _ in 0..ancount {
        let name_end = match skip_name(response, pos) {
            Some(p) => p,
            None => break,
        };
        // Need TYPE(2)+CLASS(2)+TTL(4)+RDLENGTH(2) = 10 bytes
        if name_end + 10 > response.len() {
            break;
        }
        let rtype = u16::from_be_bytes([response[name_end], response[name_end + 1]]);
        let rdlength =
            u16::from_be_bytes([response[name_end + 8], response[name_end + 9]]) as usize;
        let rdata_start = name_end + 10;
        if rdata_start + rdlength > response.len() {
            break;
        }

        if rtype == target_type {
            match (qtype, rdlength) {
                (RecordType::A, 4) => {
                    let octets = [
                        response[rdata_start],
                        response[rdata_start + 1],
                        response[rdata_start + 2],
                        response[rdata_start + 3],
                    ];
                    ips.push(IpAddr::V4(Ipv4Addr::from(octets)));
                }
                (RecordType::AAAA, 16) => {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&response[rdata_start..rdata_start + 16]);
                    ips.push(IpAddr::V6(Ipv6Addr::from(octets)));
                }
                _ => {} // mismatched RDLENGTH for the type, skip
            }
        }

        pos = rdata_start + rdlength;
    }

    ips
}

/// True if `msg` has the TC (truncated) bit set: the sender could not fit the
/// whole answer in a UDP datagram and the full one must be fetched over TCP.
pub fn is_truncated(msg: &[u8]) -> bool {
    msg.len() >= HEADER_SIZE && msg[2] & 0x02 != 0
}

/// Where each resource record of `msg` lies: its section (0 answer,
/// 1 authority, 2 additional), the offset of its TYPE field (just past its
/// owner name), and its start and end. `None` if the message cannot be
/// walked to the end of its records.
struct Record {
    section: u8,
    start: usize,
    fixed: usize,
    end: usize,
}

fn records(msg: &[u8]) -> Option<Vec<Record>> {
    if msg.len() < HEADER_SIZE {
        return None;
    }
    let count = |i: usize| usize::from(u16::from_be_bytes([msg[i], msg[i + 1]]));
    let mut pos = HEADER_SIZE;
    for _ in 0..count(4) {
        pos = skip_name(msg, pos)?.checked_add(4)?;
    }
    let sections = [count(6), count(8), count(10)];
    let mut out = Vec::with_capacity(sections.iter().sum());
    for (section, &n) in sections.iter().enumerate() {
        for _ in 0..n {
            let fixed = skip_name(msg, pos)?;
            let rdlength = msg.get(fixed + 8..fixed + 10)?;
            let end = fixed + 10 + usize::from(u16::from_be_bytes([rdlength[0], rdlength[1]]));
            if end > msg.len() {
                return None;
            }
            out.push(Record {
                section: section as u8,
                start: pos,
                fixed,
                end,
            });
            pos = end;
        }
    }
    Some(out)
}

fn field_u16(msg: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([msg[at], msg[at + 1]])
}

fn field_u32(msg: &[u8], at: usize) -> u32 {
    u32::from_be_bytes([msg[at], msg[at + 1], msg[at + 2], msg[at + 3]])
}

/// The EDNS OPT record of `msg`, if it has one in its additional section.
fn opt_record(msg: &[u8]) -> Option<Record> {
    records(msg)?
        .into_iter()
        .find(|r| r.section == 2 && field_u16(msg, r.fixed) == TYPE_OPT)
}

/// The extended RCODE bits an OPT record adds to the header's four (RFC 6891
/// §6.1.3); 0 without OPT.
pub fn extended_rcode(msg: &[u8]) -> u8 {
    opt_record(msg).map_or(0, |opt| msg[opt.fixed + 4])
}

/// Whether the sender set the DO bit (it wants DNSSEC records) in an OPT.
pub fn dnssec_ok(msg: &[u8]) -> bool {
    opt_record(msg).is_some_and(|opt| msg[opt.fixed + 6] & 0x80 != 0)
}

/// The negative-caching TTL of an NXDOMAIN or NODATA answer (RFC 2308 §5):
/// the lower of the TTL of the SOA record in its authority section and that
/// SOA's MINIMUM field. `None` without such a record.
pub fn negative_ttl(msg: &[u8]) -> Option<u32> {
    records(msg)?
        .into_iter()
        .filter(|r| r.section == 1 && field_u16(msg, r.fixed) == TYPE_SOA)
        // MINIMUM is the last of the SOA's fields.
        .filter(|r| r.end - (r.fixed + 10) >= 22)
        .map(|r| field_u32(msg, r.fixed + 4).min(field_u32(msg, r.end - 4)))
        .next()
}

/// Classic DNS-over-UDP payload limit, for a client that does not say otherwise.
const PLAIN_UDP_LIMIT: usize = 512;

/// The largest UDP response the sender of `query` says it can take: the size
/// advertised in its EDNS0 OPT record (RFC 6891), or 512 bytes without one.
pub fn udp_payload_limit(query: &[u8]) -> usize {
    fn advertised(query: &[u8]) -> Option<usize> {
        if query.len() < HEADER_SIZE {
            return None;
        }
        let count = |i: usize| u16::from_be_bytes([query[i], query[i + 1]]) as usize;
        let (qd, an, ns, ar) = (count(4), count(6), count(8), count(10));
        let mut pos = HEADER_SIZE;
        for _ in 0..qd {
            pos = skip_name(query, pos)?.checked_add(4)?;
        }
        for index in 0..an + ns + ar {
            let fixed = skip_name(query, pos)?;
            let field = |at: usize| {
                let bytes = query.get(fixed + at..fixed + at + 2)?;
                Some(u16::from_be_bytes([bytes[0], bytes[1]]))
            };
            const TYPE_OPT: u16 = 41;
            if index >= an + ns && field(0)? == TYPE_OPT {
                // For OPT the CLASS field carries the UDP payload size.
                return Some(field(2)? as usize);
            }
            pos = fixed.checked_add(10)?.checked_add(field(8)? as usize)?;
        }
        None
    }
    advertised(query)
        .unwrap_or(PLAIN_UDP_LIMIT)
        .max(PLAIN_UDP_LIMIT)
}

/// Make `response` safe to send to the UDP client that sent `query`.
///
/// A response within the client's limit is returned unchanged. A larger one —
/// typically a cached answer first fetched for a client with a bigger limit,
/// or over TCP — is replaced by an empty answer with the TC bit set, which
/// tells the client to ask again over TCP. Sending it as it is would either
/// be cut off by the client's buffer or fail outright.
#[cfg(test)]
pub fn fit_for_udp(query: &[u8], response: Vec<u8>) -> Vec<u8> {
    fit_within(response, udp_payload_limit(query))
}

/// `response` if it is at most `limit` bytes, or else the empty, truncated
/// answer described at `fit_for_udp`.
pub fn fit_within(response: Vec<u8>, limit: usize) -> Vec<u8> {
    if response.len() <= limit || response.len() < HEADER_SIZE {
        return response;
    }
    let question_count = u16::from_be_bytes([response[4], response[5]]) as usize;
    let mut end = Some(HEADER_SIZE);
    for _ in 0..question_count {
        end = end
            .and_then(|pos| skip_name(&response, pos))
            .and_then(|pos| pos.checked_add(4))
            .filter(|&pos| pos <= response.len());
    }
    let mut out = match end {
        Some(end) => response[..end].to_vec(),
        // Unparseable question: header only, declaring no question.
        None => {
            let mut header = response[..HEADER_SIZE].to_vec();
            header[4..6].fill(0);
            header
        }
    };
    out[2] |= 0x02; // TC
    out[6..12].fill(0); // no answer, authority or additional records
    out
}

/// Whether `buf` holds at least a DNS header with the QR bit set, i.e. is a
/// response rather than a query.
pub fn is_response(buf: &[u8]) -> bool {
    buf.len() >= HEADER_SIZE && u16::from_be_bytes([buf[2], buf[3]]) & FLAG_QR != 0
}

/// The first question of `msg`, written out in full (no compression
/// pointer, which is the only sensible form for the first name in a
/// message): where its name ends, then its QTYPE and QCLASS. `None` if the
/// message has no question or it is not in that form.
pub fn first_question(msg: &[u8]) -> Option<(usize, u16, u16)> {
    if msg.len() < HEADER_SIZE || u16::from_be_bytes([msg[4], msg[5]]) == 0 {
        return None;
    }
    let mut pos = HEADER_SIZE;
    loop {
        let len = usize::from(*msg.get(pos)?);
        if len == 0 {
            break;
        }
        if len > MAX_LABEL_LEN {
            return None; // a pointer, or a reserved label type
        }
        pos += 1 + len;
        if pos - HEADER_SIZE > MAX_HOSTNAME_LEN {
            return None;
        }
    }
    let name_end = pos + 1;
    let fixed = msg.get(name_end..name_end + 4)?;
    Some((
        name_end,
        u16::from_be_bytes([fixed[0], fixed[1]]),
        u16::from_be_bytes([fixed[2], fixed[3]]),
    ))
}

/// A stored answer (from the cache, or fetched for another client asking
/// the same question) made into the answer to `query`, so that nothing of
/// the client it was first fetched for carries over:
///
/// - its transaction ID;
/// - its question as the client spelled it. Names match without regard to
///   letter case, so the stored one may be spelled differently, and a client
///   that varies the case of its queries (as resolvers do, to make forged
///   answers harder) rejects an answer that does not echo its own;
/// - the RD and CD flags the client sent;
/// - an EDNS OPT record of Bunker's own if the client sent one, none if it
///   did not, instead of whatever OPT (options, DO bit, payload size) came
///   with the stored answer.
pub fn answer_for(query: &[u8], stored: &[u8]) -> Vec<u8> {
    let mut out = stored.to_vec();
    if out.len() < HEADER_SIZE || query.len() < HEADER_SIZE {
        return out;
    }
    out[..2].copy_from_slice(&query[..2]);
    let echoed = FLAG_RD | FLAG_CD;
    let flags = (field_u16(&out, 2) & !echoed) | (field_u16(query, 2) & echoed);
    out[2..4].copy_from_slice(&flags.to_be_bytes());

    if let Some(opt) = opt_record(&out) {
        out.drain(opt.start..opt.end);
        let arcount = field_u16(&out, 10).saturating_sub(1);
        out[10..12].copy_from_slice(&arcount.to_be_bytes());
    }
    if let Some(theirs) = opt_record(query) {
        let do_bit = query[theirs.fixed + 6] & 0x80;
        out.push(0); // owner: the root
        out.extend_from_slice(&TYPE_OPT.to_be_bytes());
        out.extend_from_slice(&EDNS_UDP_SIZE.to_be_bytes());
        out.extend_from_slice(&[0, 0, do_bit, 0]); // ext. RCODE, version, flags
        out.extend_from_slice(&[0, 0]); // no options
        let arcount = field_u16(&out, 10).saturating_add(1);
        out[10..12].copy_from_slice(&arcount.to_be_bytes());
    }
    if let (Some((q_end, ..)), Some((s_end, ..))) = (first_question(query), first_question(&out)) {
        if q_end == s_end
            && query[HEADER_SIZE..q_end].eq_ignore_ascii_case(&out[HEADER_SIZE..s_end])
        {
            out[HEADER_SIZE..s_end].copy_from_slice(&query[HEADER_SIZE..q_end]);
        }
    }
    out
}

/// Create an error response from a query
///
/// Takes the original query bytes and returns a response with the specified error code.
///
/// Returns `None` for a message that is already a response (QR=1): answering
/// a response is how two DNS speakers — or one, given a forged source address
/// that is its own — end up replying to each other forever.
pub fn create_error_response(query_buf: &[u8], rcode: ResponseCode) -> Option<Vec<u8>> {
    if query_buf.len() < HEADER_SIZE || is_response(query_buf) {
        return None;
    }

    let mut response = query_buf.to_vec();

    // Set QR bit (response) and RCODE
    let mut flags = u16::from_be_bytes([response[2], response[3]]);
    flags |= FLAG_QR; // Set QR bit (this is a response)
    flags = (flags & !FLAG_RCODE_MASK) | (rcode as u16); // Set RCODE

    response[2] = (flags >> 8) as u8;
    response[3] = flags as u8;

    // Clear answer, authority, and additional counts
    response[6] = 0;
    response[7] = 0;
    response[8] = 0;
    response[9] = 0;
    response[10] = 0;
    response[11] = 0;

    Some(response)
}

/// Parse a DNS name from the buffer, handling compression pointers
fn parse_name(buf: &[u8], start: usize) -> Result<(String, usize), &'static str> {
    let mut name_parts = Vec::new();
    let mut pos = start;
    let mut followed_pointer = false;
    let mut end_pos = 0;
    let mut total_len: usize = 0; // Track total hostname length

    loop {
        if pos >= buf.len() {
            return Err("Name extends beyond packet");
        }

        let len = buf[pos] as usize;

        if len == 0 {
            // End of name
            if !followed_pointer {
                end_pos = pos + 1;
            }
            break;
        }

        // Check for compression pointer (top 2 bits = 11)
        if len & 0xC0 == 0xC0 {
            if pos + 1 >= buf.len() {
                return Err("Compression pointer extends beyond packet");
            }
            if !followed_pointer {
                end_pos = pos + 2;
            }
            // Follow the pointer
            let offset = ((len & 0x3F) << 8) | (buf[pos + 1] as usize);
            if offset >= pos {
                return Err("Forward compression pointer (loop protection)");
            }
            pos = offset;
            followed_pointer = true;
            continue;
        }

        // RFC 1035: Label length must not exceed 63 octets
        if len > MAX_LABEL_LEN {
            return Err("Label exceeds maximum length (63)");
        }

        // Regular label
        pos += 1;
        if pos + len > buf.len() {
            return Err("Label extends beyond packet");
        }

        // Track total length (label + dot separator)
        total_len += len + 1; // +1 for the dot
        if total_len > MAX_HOSTNAME_LEN {
            return Err("Hostname exceeds maximum length (253)");
        }

        // Convert label to string
        let label = std::str::from_utf8(&buf[pos..pos + len])
            .map_err(|_| "Invalid UTF-8 in label")?
            .to_string();
        name_parts.push(label);
        pos += len;
    }

    let name = if name_parts.is_empty() {
        ".".to_string()
    } else {
        name_parts.join(".") + "."
    };

    Ok((name, end_pos))
}

/// Skip over a DNS name (for traversing answer section)
fn skip_name(buf: &[u8], start: usize) -> Option<usize> {
    let mut pos = start;

    loop {
        if pos >= buf.len() {
            return None;
        }

        let len = buf[pos] as usize;

        if len == 0 {
            // End of name
            return Some(pos + 1);
        }

        // Check for compression pointer
        if len & 0xC0 == 0xC0 {
            // Pointer is 2 bytes, name ends here
            return Some(pos + 2);
        }

        // Regular label - skip it
        pos += 1 + len;
    }
}

// ==================== DNS packet builder ====================

/// Builder helpers for constructing DNS wire-format packets.
///
/// `try_build_query` is used by `DnsClient::Upstream` to construct outbound
/// A and AAAA queries. `build_response_with_ips` is used by
/// `OsResolverHandler` and `os_resolve`'s cache layer to synthesize
/// responses from `getaddrinfo` output.
pub mod builder {
    use super::*;

    /// Build a DNS query packet for a name that is known to be valid (tests).
    #[cfg(test)]
    pub fn build_query(domain: &str, qtype: RecordType, id: u16) -> Vec<u8> {
        try_build_query(domain, qtype, id).expect("a valid test name")
    }

    /// Build a DNS query packet, or `None` when `domain` cannot be written as
    /// a DNS name (see `encode_host`).
    pub fn try_build_query(domain: &str, qtype: RecordType, id: u16) -> Option<Vec<u8>> {
        let name = encode_host(domain)?;
        let mut buf = Vec::with_capacity(HEADER_SIZE + name.len() + 4);

        // Header
        buf.extend_from_slice(&id.to_be_bytes()); // ID
        buf.extend_from_slice(&[0x01, 0x00]); // Flags: RD=1 (recursion desired)
        buf.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
        buf.extend_from_slice(&[0x00, 0x00]); // ANCOUNT = 0
        buf.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
        buf.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0

        // Question section - QNAME
        buf.extend_from_slice(&name);

        // QTYPE
        buf.extend_from_slice(&qtype.to_u16().to_be_bytes());
        // QCLASS = IN (1)
        buf.extend_from_slice(&[0x00, 0x01]);

        Some(buf)
    }

    /// Build a DNS response packet from a query, populating the answer
    /// section with multiple A or AAAA records (matching `qtype`).
    ///
    /// IPs whose family doesn't match `qtype` are silently filtered, so a
    /// caller can pass the raw output of getaddrinfo (mixed v4+v6) without
    /// pre-filtering. If no IPs match, the response is a valid `NoError`
    /// with `ANCOUNT=0` ("no data" — the name exists, just no records of
    /// this type).
    ///
    /// The question section is copied verbatim from `query`, and answer
    /// records use a compression pointer (`0xc00c`) back to the question
    /// name — same on-wire shape a real DNS server produces.
    ///
    /// `ttl` is the TTL written into each answer record. Callers should
    /// generally pass `cache.min_ttl_seconds` for synthesized responses
    /// so downstream caches (the client's, bunker's own) align.
    pub fn build_response_with_ips(
        query: &[u8],
        ips: &[IpAddr],
        qtype: RecordType,
        ttl: u32,
    ) -> Vec<u8> {
        if query.len() < HEADER_SIZE {
            return Vec::new();
        }

        // Find end of question section so we can copy it verbatim.
        let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
        let mut pos = HEADER_SIZE;
        for _ in 0..qdcount {
            match skip_name(query, pos) {
                Some(p) if p + 4 <= query.len() => pos = p + 4,
                _ => return Vec::new(), // malformed question
            }
        }
        let question_end = pos;

        // Filter IPs by qtype family (A→V4, AAAA→V6) and count matches.
        let matching: Vec<&IpAddr> = ips
            .iter()
            .filter(|ip| {
                matches!(
                    (qtype, ip),
                    (RecordType::A, IpAddr::V4(_)) | (RecordType::AAAA, IpAddr::V6(_))
                )
            })
            .collect();
        let ancount = matching.len() as u16;

        // Pre-size: header + question + per-answer (12-byte fixed + 4 or 16 RDATA)
        let per_answer_rdata = if qtype == RecordType::A { 4 } else { 16 };
        let mut response =
            Vec::with_capacity(question_end + matching.len() * (12 + per_answer_rdata));

        // Header: copy query header, rewrite flags + counts
        response.extend_from_slice(&query[0..HEADER_SIZE]);
        // Flags: QR=1, AA=0, TC=0, RD=1, RA=1, Z=0, RCODE=0
        response[2] = 0x81;
        response[3] = 0x80;
        // ANCOUNT (overwrite)
        response[6..8].copy_from_slice(&ancount.to_be_bytes());
        // NSCOUNT, ARCOUNT both 0
        response[8..12].copy_from_slice(&[0, 0, 0, 0]);

        // Copy question section verbatim
        response.extend_from_slice(&query[HEADER_SIZE..question_end]);

        // Append answer records. Each uses the compression pointer 0xc00c
        // back to the question name at offset 12.
        let qtype_bytes = qtype.to_u16().to_be_bytes();
        let rdlength_bytes = (per_answer_rdata as u16).to_be_bytes();
        for ip in matching {
            response.push(0xc0);
            response.push(0x0c);
            response.extend_from_slice(&qtype_bytes); // TYPE
            response.extend_from_slice(&[0x00, 0x01]); // CLASS = IN
            response.extend_from_slice(&ttl.to_be_bytes()); // TTL
            response.extend_from_slice(&rdlength_bytes); // RDLENGTH
            match ip {
                IpAddr::V4(v4) => response.extend_from_slice(&v4.octets()),
                IpAddr::V6(v6) => response.extend_from_slice(&v6.octets()),
            }
        }

        response
    }

    /// Build a DNS response packet with one A record (legacy single-record
    /// helper, used by tests for the existing anti-spoofing test surface).
    #[cfg(test)]
    pub fn build_response(
        domain: &str,
        ip: &str,
        id: u16,
        ttl: u32,
        rcode: ResponseCode,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(128);

        // Header
        buf.extend_from_slice(&id.to_be_bytes()); // ID
        buf.extend_from_slice(&[0x81, rcode as u8]); // Flags: QR=1, RD=1, RA=1, RCODE
        buf.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
        let ancount: u16 = if rcode == ResponseCode::NoError { 1 } else { 0 };
        buf.extend_from_slice(&ancount.to_be_bytes()); // ANCOUNT
        buf.extend_from_slice(&[0x00, 0x00]); // NSCOUNT = 0
        buf.extend_from_slice(&[0x00, 0x00]); // ARCOUNT = 0

        // Question section
        encode_name(&mut buf, domain);
        buf.extend_from_slice(&RecordType::A.to_u16().to_be_bytes()); // QTYPE = A
        buf.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN

        // Answer section (only if success)
        if rcode == ResponseCode::NoError {
            encode_name(&mut buf, domain);
            buf.extend_from_slice(&RecordType::A.to_u16().to_be_bytes()); // TYPE = A
            buf.extend_from_slice(&[0x00, 0x01]); // CLASS = IN
            buf.extend_from_slice(&ttl.to_be_bytes()); // TTL
            buf.extend_from_slice(&[0x00, 0x04]); // RDLENGTH = 4

            // RDATA - IPv4 address
            let parts: Vec<u8> = ip
                .split('.')
                .map(|s| s.parse::<u8>().unwrap_or(0))
                .collect();
            if parts.len() == 4 {
                buf.extend_from_slice(&parts);
            } else {
                buf.extend_from_slice(&[0, 0, 0, 0]);
            }
        }

        buf
    }

    /// Encode a domain name in DNS wire format (tests; the name must be valid).
    #[cfg(test)]
    fn encode_name(buf: &mut Vec<u8>, domain: &str) {
        buf.extend_from_slice(&encode_host(domain).expect("a valid test name"));
    }
}

/// `host` as a DNS name in wire format (length-prefixed labels, then a zero
/// byte), or `None` if it cannot be one: an empty label (`a..b`, `.a`), a
/// label over 63 bytes, or a name over 253. One trailing dot is allowed, and
/// `.` alone is the root.
///
/// Writing a longer label anyway would put its length in the top bits of the
/// length byte, where they mean "compression pointer": the query would ask
/// for some other name, or be malformed.
pub fn encode_host(host: &str) -> Option<Vec<u8>> {
    let host = host.strip_suffix('.').unwrap_or(host);
    let mut out = Vec::with_capacity(host.len() + 2);
    if !host.is_empty() {
        for label in host.split('.') {
            if label.is_empty() || label.len() > MAX_LABEL_LEN {
                return None;
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    // The same count `parse_name` limits: each label plus its dot.
    if out.len() > MAX_HOSTNAME_LEN {
        return None;
    }
    out.push(0);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_query() {
        let query = builder::build_query("example.com", RecordType::A, 0x1234);
        let parsed = DnsQuery::parse(&query).unwrap();

        assert_eq!(parsed.id(), 0x1234);
        assert_eq!(parsed.name(), "example.com.");
        assert_eq!(parsed.query_type(), RecordType::A);
    }

    #[test]
    fn test_parse_any_query() {
        let query = builder::build_query("test.org", RecordType::ANY, 0xABCD);
        let parsed = DnsQuery::parse(&query).unwrap();

        assert_eq!(parsed.query_type(), RecordType::ANY);
        assert!(parsed.is_blocked_type(true, false));
        assert!(!parsed.is_blocked_type(false, true));
    }

    #[test]
    fn test_parse_axfr_query() {
        let query = builder::build_query("zone.example", RecordType::AXFR, 0x5678);
        let parsed = DnsQuery::parse(&query).unwrap();

        assert_eq!(parsed.query_type(), RecordType::AXFR);
        assert!(parsed.is_blocked_type(false, true));
        assert!(!parsed.is_blocked_type(true, false));
    }

    #[test]
    fn test_parse_ixfr_query() {
        let query = builder::build_query("zone.example", RecordType::IXFR, 0x9ABC);
        let parsed = DnsQuery::parse(&query).unwrap();

        assert_eq!(parsed.query_type(), RecordType::IXFR);
        assert!(parsed.is_blocked_type(false, true));
    }

    #[test]
    fn test_parse_too_short() {
        let short = vec![0u8; 5];
        assert!(DnsQuery::parse(&short).is_err());
    }

    #[test]
    fn test_parse_response() {
        let response = builder::build_response(
            "example.com",
            "93.184.216.34",
            0x1234,
            300,
            ResponseCode::NoError,
        );
        let parsed = DnsResponse::parse(&response).unwrap();

        assert_eq!(parsed.id(), 0x1234);
        assert_eq!(parsed.response_code(), ResponseCode::NoError);
        assert_eq!(parsed.answer_count(), 1);
    }

    #[test]
    fn test_response_min_ttl() {
        let response =
            builder::build_response("example.com", "1.2.3.4", 0x1234, 600, ResponseCode::NoError);
        let parsed = DnsResponse::parse(&response).unwrap();

        assert_eq!(parsed.min_ttl(), 600);
    }

    #[test]
    fn test_create_error_response_refused() {
        let query = builder::build_query("example.com", RecordType::A, 0x5678);
        let response = create_error_response(&query, ResponseCode::Refused).unwrap();

        let parsed = DnsResponse::parse(&response).unwrap();
        assert_eq!(parsed.id(), 0x5678);
        assert_eq!(parsed.response_code(), ResponseCode::Refused);
        assert_eq!(parsed.answer_count(), 0);
    }

    #[test]
    fn test_create_error_response_servfail() {
        let query = builder::build_query("example.com", RecordType::A, 0xBEEF);
        let response = create_error_response(&query, ResponseCode::ServFail).unwrap();

        let parsed = DnsResponse::parse(&response).unwrap();
        assert_eq!(parsed.response_code(), ResponseCode::ServFail);
    }

    #[test]
    fn a_response_is_never_answered_with_an_error() {
        let query = builder::build_query("example.com", RecordType::A, 0xBEEF);
        let reply = create_error_response(&query, ResponseCode::ServFail).unwrap();
        assert!(!is_response(&query));
        assert!(is_response(&reply));
        // Answering the reply would start a reply loop.
        assert!(create_error_response(&reply, ResponseCode::ServFail).is_none());
        assert!(create_error_response(&reply, ResponseCode::Refused).is_none());
    }

    #[test]
    fn test_create_error_response_invalid() {
        let short = vec![0u8; 5];
        assert!(create_error_response(&short, ResponseCode::Refused).is_none());
    }

    #[test]
    fn test_record_type_display() {
        assert_eq!(format!("{}", RecordType::A), "A");
        assert_eq!(format!("{}", RecordType::AAAA), "AAAA");
        assert_eq!(format!("{}", RecordType::MX), "MX");
        assert_eq!(format!("{}", RecordType::Other(99)), "TYPE99");
    }

    #[test]
    fn test_record_type_roundtrip() {
        for rt in [
            RecordType::A,
            RecordType::AAAA,
            RecordType::ANY,
            RecordType::AXFR,
            RecordType::IXFR,
            RecordType::MX,
            RecordType::TXT,
            RecordType::PTR,
            RecordType::CNAME,
        ] {
            assert_eq!(RecordType::from_u16(rt.to_u16()), rt);
        }
    }

    #[test]
    fn test_parse_response_is_not_query() {
        let query = builder::build_query("example.com", RecordType::A, 0x1234);
        assert!(DnsResponse::parse(&query).is_err());
    }

    #[test]
    fn test_query_no_question_section() {
        // Build a packet with QDCOUNT = 0
        let mut buf = vec![0u8; 12];
        buf[0] = 0x12;
        buf[1] = 0x34; // ID
        buf[2] = 0x00;
        buf[3] = 0x00; // Flags (query)
        buf[4] = 0x00;
        buf[5] = 0x00; // QDCOUNT = 0

        assert!(DnsQuery::parse(&buf).is_err());
    }

    #[test]
    fn test_subdomain_query() {
        let query = builder::build_query("sub.domain.example.com", RecordType::A, 0x1111);
        let parsed = DnsQuery::parse(&query).unwrap();

        assert_eq!(parsed.name(), "sub.domain.example.com.");
    }

    #[test]
    fn test_root_query() {
        // Query for "." (root)
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x00, 0x01]); // ID = 1
        buf.extend_from_slice(&[0x00, 0x00]); // Flags
        buf.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
        buf.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
        buf.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
        buf.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
        buf.push(0); // Root name (just terminator)
        buf.extend_from_slice(&[0x00, 0x01]); // QTYPE = A
        buf.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN

        let parsed = DnsQuery::parse(&buf).unwrap();
        assert_eq!(parsed.name(), ".");
    }

    #[test]
    fn test_hostname_too_long() {
        // Build a query with hostname > 253 characters
        // Each label is 63 chars (max), need 4+ labels to exceed 253
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x12, 0x34]); // ID
        buf.extend_from_slice(&[0x00, 0x00]); // Flags (query)
        buf.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
        buf.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
        buf.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
        buf.extend_from_slice(&[0x00, 0x00]); // ARCOUNT

        // Add 5 labels of 63 chars each = 315 chars (exceeds 253)
        for _ in 0..5 {
            buf.push(63); // Label length
            buf.extend_from_slice(&[b'a'; 63]); // 63 'a' characters
        }
        buf.push(0); // End of name
        buf.extend_from_slice(&[0x00, 0x01]); // QTYPE = A
        buf.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN

        let result = DnsQuery::parse(&buf);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Hostname exceeds maximum length (253)");
    }

    #[test]
    fn test_label_too_long() {
        // Build a query with a single label > 63 characters
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x12, 0x34]); // ID
        buf.extend_from_slice(&[0x00, 0x00]); // Flags (query)
        buf.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
        buf.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
        buf.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
        buf.extend_from_slice(&[0x00, 0x00]); // ARCOUNT

        // Label with 64 chars (exceeds 63 max)
        buf.push(64); // Label length (invalid)
        buf.extend_from_slice(&[b'x'; 64]);
        buf.push(0); // End of name
        buf.extend_from_slice(&[0x00, 0x01]); // QTYPE = A
        buf.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN

        let result = DnsQuery::parse(&buf);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), "Label exceeds maximum length (63)");
    }

    #[test]
    fn test_hostname_at_max_length() {
        // Build a query with hostname exactly at 253 characters
        // Each label adds: len + 1 (for the dot)
        // 3 labels of 63 chars: (63+1)*3 = 192
        // 1 label of 60 chars: 60+1 = 61
        // Total: 192 + 61 = 253
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x12, 0x34]); // ID
        buf.extend_from_slice(&[0x00, 0x00]); // Flags (query)
        buf.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
        buf.extend_from_slice(&[0x00, 0x00]); // ANCOUNT
        buf.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
        buf.extend_from_slice(&[0x00, 0x00]); // ARCOUNT

        // 3 labels of 63 chars each = 192 chars with dots
        for _ in 0..3 {
            buf.push(63);
            buf.extend_from_slice(&[b'a'; 63]);
        }
        // 1 label of 60 chars = 61 chars with dot (total: 253)
        buf.push(60);
        buf.extend_from_slice(&[b'b'; 60]);
        buf.push(0); // End of name
        buf.extend_from_slice(&[0x00, 0x01]); // QTYPE = A
        buf.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN

        let result = DnsQuery::parse(&buf);
        assert!(result.is_ok(), "253-char hostname should be valid");
    }

    /// Regression: a label over 63 bytes was written with its length in the
    /// pointer bits of the length byte, and over-long names went out as well.
    #[test]
    fn names_that_are_not_valid_dns_names_are_not_encoded() {
        let label63 = "a".repeat(63);
        let label64 = "a".repeat(64);
        assert!(encode_host(&format!("{label63}.example")).is_some());
        assert!(encode_host(&format!("{label64}.example")).is_none());
        assert!(builder::try_build_query(&label64, RecordType::A, 1).is_none());

        // 253 counted as `parse_name` counts it (each label and its dot).
        let at_limit = format!("{l}.{l}.{l}.{}", "b".repeat(60), l = label63);
        let over = format!("{at_limit}c");
        let query = builder::try_build_query(&at_limit, RecordType::A, 1).unwrap();
        assert!(DnsQuery::parse(&query).is_ok());
        assert!(encode_host(&over).is_none());

        for bad in ["a..b", ".a", "a.b..", ".."] {
            assert!(encode_host(bad).is_none(), "{bad:?}");
        }
        assert_eq!(encode_host("."), Some(vec![0]));
        assert_eq!(encode_host("a.b."), encode_host("a.b"));
        assert_eq!(encode_host("a.b").unwrap(), b"\x01a\x01b\x00");
    }

    /// A stored answer is given the asking client's ID and its spelling of
    /// the name: a client that varies letter case rejects any other echo.
    #[test]
    fn answer_for_echoes_the_clients_id_and_spelling() {
        let stored = builder::build_response(
            "www.example.com",
            "192.0.2.1",
            0x1111,
            60,
            ResponseCode::NoError,
        );
        let query = builder::build_query("wWw.ExAmple.COM", RecordType::A, 0x2222);
        let answer = answer_for(&query, &stored);
        assert_eq!(&answer[..2], &[0x22, 0x22]);
        assert_eq!(DnsQuery::parse(&query).unwrap().qname_end(), {
            let (end, ..) = first_question(&answer).unwrap();
            end + 4
        });
        assert_eq!(&answer[12..query.len()], &query[12..]);
        assert_eq!(&answer[query.len()..], &stored[query.len()..]);

        // Another name entirely: only the ID is changed.
        let other = builder::build_query("other.example", RecordType::A, 0x3333);
        let answer = answer_for(&other, &stored);
        assert_eq!(&answer[2..], &stored[2..]);
    }

    /// Regression: an answer cached for one client was served to the next
    /// with the first client's CD flag and EDNS record (options, DO bit).
    #[test]
    fn answer_for_rebuilds_flags_and_edns_for_each_client() {
        // Stored: fetched with CD and an OPT carrying DO and an option.
        let mut stored =
            builder::build_response("a.example", "192.0.2.1", 1, 60, ResponseCode::NoError);
        stored[3] |= 0x10; // CD
        stored[11] = 1;
        stored.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 4, 0, 10, 0, 0]);
        let records_end = stored.len() - 15;

        // A plain client: no CD, no OPT.
        let plain = builder::build_query("a.example", RecordType::A, 2);
        let mut no_rd = plain.clone();
        no_rd[2] &= !0x01;
        let answer = answer_for(&no_rd, &stored);
        assert_eq!(answer[3] & 0x10, 0, "CD as the client sent it");
        assert_eq!(answer[2] & 0x01, 0, "RD as the client sent it");
        assert_eq!(field_u16(&answer, 10), 0, "no OPT for a client without one");
        assert_eq!(answer.len(), records_end);
        assert_eq!(extract_ips(&answer, RecordType::A).len(), 1);

        // A client with its own OPT (no DO): gets Bunker's OPT, not the stored one.
        let mut edns = plain.clone();
        edns[11] = 1;
        edns.extend_from_slice(&[0, 0, 41, 0x02, 0x00, 0, 0, 0, 0, 0, 0]);
        let answer = answer_for(&edns, &stored);
        assert_eq!(field_u16(&answer, 10), 1);
        assert_eq!(
            &answer[records_end..],
            &[0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0],
            "size 1232, no DO bit, no options"
        );
        assert_eq!(udp_payload_limit(&answer), usize::from(EDNS_UDP_SIZE));
        // With DO set by the client, DO is echoed.
        let do_at = edns.len() - 4;
        edns[do_at] = 0x80;
        let answer = answer_for(&edns, &stored);
        assert_eq!(answer[answer.len() - 4], 0x80);
    }

    #[test]
    fn negative_ttl_and_extended_rcode() {
        let query = builder::build_query("missing.example", RecordType::A, 1);
        let mut reply = create_error_response(&query, ResponseCode::NxDomain).unwrap();
        assert_eq!(negative_ttl(&reply), None);
        reply[9] = 1;
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 1, 44, 0, 22, 0, 0]);
        reply.extend_from_slice(&[0; 16]);
        reply.extend_from_slice(&60u32.to_be_bytes());
        assert_eq!(negative_ttl(&reply), Some(60));
        assert_eq!(extended_rcode(&reply), 0);
        reply[11] = 1;
        reply.extend_from_slice(&[0, 0, 41, 4, 208, 1, 0, 0, 0, 0, 0]);
        assert_eq!(extended_rcode(&reply), 1);
        assert_eq!(negative_ttl(&reply), Some(60));
    }

    #[test]
    fn first_question_needs_a_name_written_out() {
        let query = builder::build_query("a.example", RecordType::AAAA, 1);
        assert_eq!(first_question(&query), Some((query.len() - 4, 28, 1)));
        let mut pointer = query[..12].to_vec();
        pointer.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1]);
        assert_eq!(first_question(&pointer), None);
        let mut no_question = query.clone();
        no_question[5] = 0;
        assert_eq!(first_question(&no_question), None);
        assert_eq!(first_question(&query[..query.len() - 1]), None);
    }

    #[test]
    fn query_header_fields() {
        let mut query = builder::build_query("example.com", RecordType::A, 1);
        let parsed = DnsQuery::parse(&query).unwrap();
        assert_eq!(
            (parsed.opcode(), parsed.question_count()),
            (0, 1),
            "standard query, one question"
        );
        query[2] |= 5 << 3; // UPDATE
        let parsed = DnsQuery::parse(&query).unwrap();
        assert_eq!(parsed.opcode(), 5);
    }

    // ==================== extract_ips ====================

    #[test]
    fn extract_ips_single_a() {
        let resp = builder::build_response(
            "example.com",
            "93.184.216.34",
            0x1234,
            300,
            ResponseCode::NoError,
        );
        let ips = extract_ips(&resp, RecordType::A);
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    }

    #[test]
    fn extract_ips_wrong_qtype_returns_empty() {
        // Response is for A but we ask for AAAA.
        let resp =
            builder::build_response("example.com", "1.2.3.4", 0x1234, 300, ResponseCode::NoError);
        let ips = extract_ips(&resp, RecordType::AAAA);
        assert!(ips.is_empty());
    }

    #[test]
    fn extract_ips_from_build_response_with_ips_round_trip_v4() {
        let query = builder::build_query("example.com", RecordType::A, 0xAA55);
        let v4s = vec![
            IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
            IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
        ];
        let resp = builder::build_response_with_ips(&query, &v4s, RecordType::A, 300);
        let extracted = extract_ips(&resp, RecordType::A);
        assert_eq!(extracted, v4s);
    }

    #[test]
    fn extract_ips_from_build_response_with_ips_round_trip_v6() {
        let query = builder::build_query("example.com", RecordType::AAAA, 0xBEEF);
        let v6s = vec![
            IpAddr::V6("2606:4700:4700::1111".parse().unwrap()),
            IpAddr::V6("2001:4860:4860::8888".parse().unwrap()),
        ];
        let resp = builder::build_response_with_ips(&query, &v6s, RecordType::AAAA, 60);
        let extracted = extract_ips(&resp, RecordType::AAAA);
        assert_eq!(extracted, v6s);
    }

    #[test]
    fn extract_ips_empty_for_truncated_response() {
        // Response with bogus ANCOUNT (10) but no actual answer bytes.
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x12, 0x34]); // ID
        buf.extend_from_slice(&[0x81, 0x80]); // Flags
        buf.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
        buf.extend_from_slice(&[0x00, 0x0A]); // ANCOUNT = 10 (lies)
        buf.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
        buf.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
                                              // Question section
        buf.push(7);
        buf.extend_from_slice(b"example");
        buf.push(3);
        buf.extend_from_slice(b"com");
        buf.push(0);
        buf.extend_from_slice(&[0x00, 0x01]); // QTYPE
        buf.extend_from_slice(&[0x00, 0x01]); // QCLASS
                                              // No answer bytes — extract_ips should break safely.

        let ips = extract_ips(&buf, RecordType::A);
        assert!(ips.is_empty());
    }

    #[test]
    fn extract_ips_skips_wrong_rdlength() {
        // Craft a response whose A record has RDLENGTH = 8 (impossible for A,
        // which is 4 bytes). extract_ips should skip it, not crash.
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0xDE, 0xAD]); // ID
        buf.extend_from_slice(&[0x81, 0x80]); // Flags
        buf.extend_from_slice(&[0x00, 0x01]); // QDCOUNT
        buf.extend_from_slice(&[0x00, 0x01]); // ANCOUNT
        buf.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
        buf.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
                                              // Question
        buf.push(1);
        buf.push(b'a');
        buf.push(0);
        buf.extend_from_slice(&[0x00, 0x01]); // QTYPE = A
        buf.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN
                                              // Answer: pointer to name, A, IN, TTL=60, RDLENGTH=8 (wrong!), 8 bytes of garbage
        buf.extend_from_slice(&[0xc0, 0x0c]); // name pointer
        buf.extend_from_slice(&[0x00, 0x01]); // TYPE = A
        buf.extend_from_slice(&[0x00, 0x01]); // CLASS = IN
        buf.extend_from_slice(&[0, 0, 0, 60]); // TTL
        buf.extend_from_slice(&[0x00, 0x08]); // RDLENGTH = 8 (BOGUS for A)
        buf.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]); // RDATA

        let ips = extract_ips(&buf, RecordType::A);
        assert!(
            ips.is_empty(),
            "should skip A record with non-4-byte RDLENGTH"
        );
    }

    // ==================== build_response_with_ips ====================

    #[test]
    fn build_response_with_ips_no_data_when_family_mismatch() {
        // Pass a v6 IP into an A query — response should be NoError with 0 answers.
        let query = builder::build_query("example.com", RecordType::A, 0x1111);
        let mixed = vec![IpAddr::V6("::1".parse().unwrap())];
        let resp = builder::build_response_with_ips(&query, &mixed, RecordType::A, 60);

        let parsed = DnsResponse::parse(&resp).unwrap();
        assert_eq!(parsed.response_code(), ResponseCode::NoError);
        assert_eq!(parsed.answer_count(), 0);
        assert!(extract_ips(&resp, RecordType::A).is_empty());
    }

    #[test]
    fn build_response_with_ips_preserves_query_id() {
        let query = builder::build_query("example.com", RecordType::A, 0xCAFE);
        let ips = vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))];
        let resp = builder::build_response_with_ips(&query, &ips, RecordType::A, 60);

        let parsed = DnsResponse::parse(&resp).unwrap();
        assert_eq!(parsed.id(), 0xCAFE);
    }

    #[test]
    fn build_response_with_ips_filters_mixed_family() {
        let query = builder::build_query("example.com", RecordType::A, 0x2222);
        let mixed = vec![
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            IpAddr::V6("::1".parse().unwrap()),
            IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8)),
            IpAddr::V6("fe80::1".parse().unwrap()),
        ];
        let resp = builder::build_response_with_ips(&query, &mixed, RecordType::A, 60);
        let extracted = extract_ips(&resp, RecordType::A);
        assert_eq!(
            extracted,
            vec![
                IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
                IpAddr::V4(Ipv4Addr::new(5, 6, 7, 8)),
            ]
        );
    }

    #[test]
    fn build_response_with_ips_empty_input() {
        let query = builder::build_query("example.com", RecordType::A, 0x3333);
        let resp = builder::build_response_with_ips(&query, &[], RecordType::A, 60);
        let parsed = DnsResponse::parse(&resp).unwrap();
        assert_eq!(parsed.answer_count(), 0);
        assert_eq!(parsed.response_code(), ResponseCode::NoError);
    }

    #[test]
    fn build_response_with_ips_too_short_query_returns_empty() {
        let resp = builder::build_response_with_ips(&[0, 1, 2], &[], RecordType::A, 60);
        assert!(resp.is_empty());
    }

    #[test]
    fn test_response_no_answers_default_ttl() {
        // Build a response with ANCOUNT = 0
        let mut buf = Vec::new();
        buf.extend_from_slice(&[0x12, 0x34]); // ID
        buf.extend_from_slice(&[0x81, 0x00]); // Flags: QR=1, RCODE=0
        buf.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
        buf.extend_from_slice(&[0x00, 0x00]); // ANCOUNT = 0
        buf.extend_from_slice(&[0x00, 0x00]); // NSCOUNT
        buf.extend_from_slice(&[0x00, 0x00]); // ARCOUNT
                                              // Question section
        buf.push(7);
        buf.extend_from_slice(b"example");
        buf.push(3);
        buf.extend_from_slice(b"com");
        buf.push(0);
        buf.extend_from_slice(&[0x00, 0x01]); // QTYPE
        buf.extend_from_slice(&[0x00, 0x01]); // QCLASS

        let parsed = DnsResponse::parse(&buf).unwrap();
        assert_eq!(parsed.answer_count(), 0);
        assert_eq!(parsed.min_ttl(), 60); // Default when no answers
    }

    // ---------- UDP size limits and truncation ----------

    /// A query for `name` with an EDNS0 OPT record advertising `size`.
    fn query_with_edns(name: &str, size: u16) -> Vec<u8> {
        let mut q = builder::build_query(name, RecordType::A, 0x4242);
        q[11] = 1; // ARCOUNT = 1
        q.push(0); // root name
        q.extend_from_slice(&41u16.to_be_bytes()); // TYPE = OPT
        q.extend_from_slice(&size.to_be_bytes()); // CLASS = UDP payload size
        q.extend_from_slice(&[0, 0, 0, 0]); // extended RCODE + flags
        q.extend_from_slice(&[0, 0]); // RDLENGTH
        q
    }

    fn response_with_addresses(query: &[u8], count: u8) -> Vec<u8> {
        let ips: Vec<IpAddr> = (0..count)
            .map(|i| IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)))
            .collect();
        builder::build_response_with_ips(query, &ips, RecordType::A, 60)
    }

    #[test]
    fn udp_payload_limit_comes_from_edns_or_defaults_to_512() {
        let plain = builder::build_query("example.com", RecordType::A, 1);
        assert_eq!(udp_payload_limit(&plain), 512);
        assert_eq!(
            udp_payload_limit(&query_with_edns("example.com", 1232)),
            1232
        );
        assert_eq!(
            udp_payload_limit(&query_with_edns("example.com", 4096)),
            4096
        );
        // A client may not advertise less than the classic limit.
        assert_eq!(udp_payload_limit(&query_with_edns("example.com", 100)), 512);
        // Garbage and truncated input never panic and never go below the default.
        assert_eq!(udp_payload_limit(&[]), 512);
        let edns = query_with_edns("example.com", 4096);
        for cut in 0..edns.len() {
            // Either the size was already readable or the default applies.
            let limit = udp_payload_limit(&edns[..cut]);
            assert!(limit == 512 || limit == 4096, "cut at {cut}: {limit}");
        }
    }

    /// Regression: a cached answer larger than a UDP client's limit was sent
    /// to it whole.
    #[test]
    fn oversized_answer_is_replaced_by_a_truncated_one_for_udp() {
        let plain = builder::build_query("example.com", RecordType::A, 0x4242);
        let small = response_with_addresses(&plain, 3);
        assert!(!is_truncated(&small));
        assert_eq!(fit_for_udp(&plain, small.clone()), small, "fits: unchanged");

        let big = response_with_addresses(&plain, 60);
        assert!(big.len() > 512);
        let sent = fit_for_udp(&plain, big.clone());
        assert!(is_truncated(&sent));
        assert!(sent.len() <= 512);
        assert_eq!(&sent[..2], &big[..2], "transaction ID kept");
        assert_eq!(&sent[4..6], &[0, 1], "question kept");
        assert_eq!(&sent[6..12], &[0; 6], "no records");
        assert_eq!(sent[12..], plain[12..], "question section echoed");
        let parsed = DnsResponse::parse(&sent).unwrap();
        assert_eq!(parsed.response_code(), ResponseCode::NoError);
        assert!(extract_ips(&sent, RecordType::A).is_empty());

        // The same answer fits a client that advertised a larger buffer.
        let roomy = query_with_edns("example.com", 4096);
        assert_eq!(fit_for_udp(&roomy, big.clone()), big);
    }
}
