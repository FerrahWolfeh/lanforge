#![forbid(unsafe_code)]
//! Zero-allocation DNS wire parser for hot-path routing.
//!
//! Replaces full Hickory Message parsing for local/upstream routing decisions.
//! Optimized for performance by avoiding UTF-8 validation and heap allocations.

use std::borrow::Borrow;
use std::fmt::{self, Debug, Display, Formatter};
use std::hash::{Hash, Hasher};
use std::mem;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ops::Deref;
use std::str;
use std::sync::Arc;

use smallvec::SmallVec;

use lanforge_types::network::dns::{DnsSoaData, DnsSvcbData};
use lanforge_types::network::{
    DnsClass, DnsHeader, DnsMessage, DnsQuestion, DnsRData, DnsRecord, DnsRecordType,
    DnsResponseCode,
};

/// Simple view into the DNS message header.
pub struct WireHeader<'a> {
    data: &'a [u8],
}

impl<'a> WireHeader<'a> {
    /// Parses the header from the start of the message.
    #[must_use]
    pub const fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < 12 {
            return None;
        }
        Some(Self { data })
    }

    #[inline]
    #[must_use]
    #[allow(dead_code)]
    pub fn id(&self) -> u16 {
        u16::from_be_bytes([self.data[0], self.data[1]])
    }

    #[inline]
    #[must_use]
    pub fn is_query(&self) -> bool {
        (self.data[2] & 0x80) == 0
    }

    #[inline]
    #[must_use]
    #[allow(dead_code)]
    pub fn rd(&self) -> bool {
        (self.data[2] & 0x01) != 0
    }

    #[inline]
    #[must_use]
    pub fn opcode(&self) -> u8 {
        (self.data[2] & 0x78) >> 3
    }

    #[inline]
    #[must_use]
    pub fn tc(&self) -> bool {
        (self.data[2] & 0x02) != 0
    }

    #[inline]
    #[must_use]
    pub fn qdcount(&self) -> u16 {
        u16::from_be_bytes([self.data[4], self.data[5]])
    }

    #[inline]
    #[must_use]
    pub fn ancount(&self) -> u16 {
        u16::from_be_bytes([self.data[6], self.data[7]])
    }

    #[inline]
    #[must_use]
    pub fn nscount(&self) -> u16 {
        u16::from_be_bytes([self.data[8], self.data[9]])
    }

    #[inline]
    #[must_use]
    pub fn arcount(&self) -> u16 {
        u16::from_be_bytes([self.data[10], self.data[11]])
    }

    /// Patches the DNS message ID in-place.
    #[inline]
    pub fn patch_id(data: &mut [u8], new_id: u16) {
        if data.len() >= 2 {
            let bytes = new_id.to_be_bytes();
            data[0] = bytes[0];
            data[1] = bytes[1];
        }
    }

    /// Converts the wire header into an owned `DnsHeader`.
    #[must_use]
    pub fn to_owned(&self) -> DnsHeader {
        DnsHeader {
            id: self.id(),
            qr: !self.is_query(),
            opcode: (self.data[2] & 0x78) >> 3,
            aa: (self.data[2] & 0x04) != 0,
            tc: self.tc(),
            rd: self.rd(),
            ra: (self.data[3] & 0x80) != 0,
            z: (self.data[3] & 0x40) != 0,
            ad: (self.data[3] & 0x20) != 0,
            cd: (self.data[3] & 0x10) != 0,
            rcode: DnsResponseCode::from(self.rcode()),
            qdcount: self.qdcount(),
            ancount: self.ancount(),
            nscount: self.nscount(),
            arcount: self.arcount(),
        }
    }

    #[inline]
    #[must_use]
    pub fn rcode(&self) -> u8 {
        self.data[3] & 0x0F
    }
}

/// Helper to skip a DNS name in the wire format without decompressing.
#[must_use]
pub fn skip_name(data: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        if pos >= data.len() {
            return None;
        }
        let len = data[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            // Pointer (2 bytes)
            if pos + 2 > data.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            // Reserved label type
            return None;
        }
        pos += 1 + (len as usize);
    }
}

/// Represents a question in the DNS message, parsed without following pointers.
///
/// This structure is used for the host-path decision and does not perform
/// full decompression of domain names. If pointers are encountered in the
/// question section, the parser returns `None`, signaling a fallback to the slow path.
pub struct WireQuestion<'a> {
    data: &'a [u8],
    qtype: u16,
    qname_end: usize,
}

impl<'a> WireQuestion<'a> {
    /// Attempts to parse the first question in the message.
    #[must_use]
    pub fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < 12 {
            return None;
        }
        let mut pos = 12;
        loop {
            if pos >= data.len() {
                return None;
            }
            let len = data[pos] as usize;
            if len == 0 {
                pos += 1;
                break;
            }
            if (len & 0xC0) != 0 {
                // Pointer or reserved label type in the question:
                // Unsupported in the zero-alloc fast path.
                return None;
            }
            pos += 1 + len;
            if pos > data.len() {
                return None;
            }
        }

        if pos + 4 > data.len() {
            return None;
        }
        let qtype = u16::from_be_bytes([data[pos], data[pos + 1]]);

        Some(Self {
            data: &data[..pos + 4],
            qtype,
            qname_end: pos,
        })
    }

    #[inline]
    #[must_use]
    pub const fn qtype(&self) -> u16 {
        self.qtype
    }

    /// Returns the raw QCLASS field.
    #[inline]
    #[must_use]
    pub const fn qclass(&self) -> u16 {
        // QCLASS is 2 bytes after QTYPE (which starts at qname_end)
        u16::from_be_bytes([self.data[self.qname_end + 2], self.data[self.qname_end + 3]])
    }

    /// Returns the total wire length of the header and question combined (the offset where answers start).
    #[inline]
    #[must_use]
    pub const fn wire_len(&self) -> usize {
        self.data.len()
    }

    /// Returns the raw QNAME slice (including label lengths and the null terminator).
    #[inline]
    #[must_use]
    pub fn qname_raw(&self) -> &'a [u8] {
        &self.data[12..self.qname_end]
    }

    /// Returns an iterator over the labels in the QNAME.
    ///
    /// # Example
    ///
    /// ```rust
    /// use lanforge_dns_wire::WireQuestion;
    ///
    /// // Raw DNS question for "host.lan"
    /// let data = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04host\x03lan\x00\x00\x01\x00\x01";
    /// let q = WireQuestion::parse(data).unwrap();
    /// let labels: Vec<&[u8]> = q.labels().collect();
    /// assert_eq!(labels, vec![b"host".as_ref(), b"lan".as_ref()]);
    /// ```
    #[must_use]
    pub fn labels(&self) -> WireLabelIter<'a> {
        WireLabelIter {
            data: &self.data[12..self.qname_end],
            pos: 0,
        }
    }

    /// Converts the wire question into an owned `DnsQuestion`.
    #[must_use]
    pub fn to_owned(&self) -> DnsQuestion {
        let mut decoder = WireDecoder::new(self.data);
        decoder.pos = 12;
        let name = decoder.decode_name().unwrap_or_else(|| Arc::from(""));
        DnsQuestion {
            name,
            qtype: DnsRecordType::from(self.qtype),
            qclass: DnsClass::from(self.qclass()),
        }
    }

    /// Returns the domain name in standard dot-separated representation, converted to lowercase in a single pass.
    #[must_use]
    pub fn to_domain_lowercase(&self) -> String {
        let mut domain = String::with_capacity(self.qname_end.saturating_sub(12));
        for label in self.labels() {
            if !domain.is_empty() {
                domain.push('.');
            }
            for &b in label {
                domain.push(b.to_ascii_lowercase() as char);
            }
        }
        domain
    }

    /// Returns the domain name in standard dot-separated lowercase representation as a [`StackDomain`],
    /// constructed entirely on the stack with zero heap allocations and strict bounds checking.
    #[must_use]
    pub fn to_domain_lowercase_stack(&self) -> StackDomain {
        let mut buf = [0u8; 256];
        let mut pos = 0;
        let mut first = true;
        for label in self.labels() {
            if !first && pos < buf.len() {
                buf[pos] = b'.';
                pos += 1;
            }
            first = false;
            let take = label.len().min(buf.len().saturating_sub(pos));
            for i in 0..take {
                buf[pos + i] = label[i].to_ascii_lowercase();
            }
            pos += take;
        }

        // Ensure valid UTF-8 guarantees for zero-copy string slicing
        if str::from_utf8(&buf[..pos]).is_err() {
            for b in &mut buf[..pos] {
                if !b.is_ascii() {
                    *b = b'?';
                }
            }
        }

        let len = pos.min(256) as u16;
        StackDomain { buf, len }
    }

    /// Returns the domain name in standard dot-separated lowercase representation wrapped in `Arc<str>`,
    /// constructed directly on stack without intermediate heap `String` allocation.
    #[must_use]
    pub fn to_domain_lowercase_arc(&self) -> Arc<str> {
        self.to_domain_lowercase_stack().to_arc_str()
    }
}

/// A stack-allocated DNS domain name (RFC 1035 max length is 253 octets + null / dots).
///
/// Guaranteed to be valid UTF-8. Implements `Deref<Target = str>`, `AsRef<str>`,
/// `Borrow<str>`, `Display`, `Debug`, `PartialEq`, `Eq`, `Hash`.
#[derive(Clone, Copy)]
pub struct StackDomain {
    buf: [u8; 256],
    len: u16,
}

impl Default for StackDomain {
    fn default() -> Self {
        Self::empty()
    }
}

impl StackDomain {
    /// Creates an empty `StackDomain`.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            buf: [0u8; 256],
            len: 0,
        }
    }

    /// Creates a `StackDomain` from a string slice with saturation at 256 bytes.
    #[must_use]
    pub fn from_str_truncate(s: &str) -> Self {
        let mut buf = [0u8; 256];
        let bytes = s.as_bytes();
        let take = bytes.len().min(256);
        buf[..take].copy_from_slice(&bytes[..take]);
        // Slice at char boundary if truncated
        let valid_str = match str::from_utf8(&buf[..take]) {
            Ok(v) => v,
            Err(e) => str::from_utf8(&buf[..e.valid_up_to()]).unwrap_or(""),
        };
        let len = valid_str.len() as u16;
        Self { buf, len }
    }

    /// Returns the domain name as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        let bound = (self.len as usize).min(self.buf.len());
        str::from_utf8(&self.buf[..bound]).unwrap_or("")
    }

    /// Converts the stack domain into an owned `Arc<str>` on the heap.
    #[must_use]
    pub fn to_arc_str(&self) -> Arc<str> {
        Arc::from(self.as_str())
    }

    /// Returns true if the domain is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Returns the length of the domain name in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.len as usize
    }
}

impl Deref for StackDomain {
    type Target = str;

    fn deref(&self) -> &Self::Target {
        self.as_str()
    }
}

impl AsRef<str> for StackDomain {
    fn as_ref(&self) -> &str {
        self.as_str()
    }
}

impl Borrow<str> for StackDomain {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl Display for StackDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Debug for StackDomain {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl PartialEq for StackDomain {
    fn eq(&self, other: &Self) -> bool {
        self.as_str() == other.as_str()
    }
}

impl Eq for StackDomain {}

impl Hash for StackDomain {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.as_str().hash(state);
    }
}

impl PartialEq<str> for StackDomain {
    fn eq(&self, other: &str) -> bool {
        self.as_str() == other
    }
}

impl PartialEq<&str> for StackDomain {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl PartialEq<StackDomain> for str {
    fn eq(&self, other: &StackDomain) -> bool {
        self == other.as_str()
    }
}

impl PartialEq<StackDomain> for &str {
    fn eq(&self, other: &StackDomain) -> bool {
        *self == other.as_str()
    }
}

#[derive(Clone)]
pub struct WireLabelIter<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for WireLabelIter<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.pos >= self.data.len() {
            return None;
        }
        let len = self.data[self.pos] as usize;
        if len == 0 {
            return None;
        }
        let start = self.pos + 1;
        let end = start + len;
        if end > self.data.len() {
            return None;
        }
        self.pos = end;
        Some(&self.data[start..end])
    }
}

/// Scans a DNS response to identify TTL field offsets for cache scrubbing.
pub struct WireResponseScanner<'a> {
    data: &'a [u8],
}

impl<'a> WireResponseScanner<'a> {
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    /// Identifies all TTL field offsets in the response (Answers, Authorities, and Additionals).
    /// Returns (offsets, `min_ttl`); a DNS message is at most 65535 bytes, so offsets fit `u16`.
    #[must_use]
    pub fn scan_ttls(&self) -> (SmallVec<[u16; 8]>, u32) {
        let Some(header) = WireHeader::parse(self.data) else {
            return (SmallVec::new(), 0);
        };

        let mut pos = 12; // Start after header

        // Skip Questions
        for _ in 0..header.qdcount() {
            pos = skip_name(self.data, pos).unwrap_or(self.data.len());
            pos += 4; // Type and Class
        }

        let record_count =
            header.ancount() as usize + header.nscount() as usize + header.arcount() as usize;
        let mut offsets = SmallVec::<[u16; 8]>::with_capacity(record_count);
        let mut min_ttl = u32::MAX;

        for _ in 0..record_count {
            if pos >= self.data.len() {
                break;
            }
            pos = skip_name(self.data, pos).unwrap_or(self.data.len());
            if pos + 10 > self.data.len() {
                break;
            }

            // TYPE(2), CLASS(2), TTL(4), RDLEN(2)
            let rtype = u16::from_be_bytes([self.data[pos], self.data[pos + 1]]);
            if rtype == 41 {
                // RFC 6891: OPT pseudo-RR TTL field encodes extended RCODE, version, and flags,
                // not an actual TTL. Never scrub it or count it toward min_ttl.
                let rdlen = u16::from_be_bytes([self.data[pos + 8], self.data[pos + 9]]) as usize;
                pos += 10 + rdlen;
                continue;
            }

            let ttl_offset = pos + 4;
            let Ok(ttl_at) = u16::try_from(ttl_offset) else {
                break;
            };
            let mut ttl = u32::from_be_bytes([
                self.data[ttl_offset],
                self.data[ttl_offset + 1],
                self.data[ttl_offset + 2],
                self.data[ttl_offset + 3],
            ]);

            // RFC 2308: Negative caching TTL is the minimum of the SOA's TTL
            // and the SOA's 'minimum' field (last field in RDATA).
            if rtype == 6 {
                // SOA RDATA starts at pos + 10
                if let Some(mname_end) = skip_name(self.data, pos + 10)
                    && let Some(rname_end) = skip_name(self.data, mname_end)
                {
                    // Serial(4), Refresh(4), Retry(4), Expire(4) = 16 bytes before Minimum(4)
                    let minimum_offset = rname_end + 16;
                    if minimum_offset + 4 <= self.data.len() {
                        let minimum_ttl = u32::from_be_bytes([
                            self.data[minimum_offset],
                            self.data[minimum_offset + 1],
                            self.data[minimum_offset + 2],
                            self.data[minimum_offset + 3],
                        ]);
                        if minimum_ttl < ttl {
                            ttl = minimum_ttl;
                        }
                    }
                }
            }

            if ttl < min_ttl {
                min_ttl = ttl;
            }
            offsets.push(ttl_at);

            let rdlen = u16::from_be_bytes([self.data[pos + 8], self.data[pos + 9]]) as usize;
            pos += 10 + rdlen;
        }

        if min_ttl == u32::MAX {
            min_ttl = 60;
        }
        (offsets, min_ttl)
    }
}

/// Scans for an EDNS OPT record without parsing the entire OPT RR.
#[derive(Clone, Copy)]
pub struct WireOptScanner {
    /// The maximum message size the requester can handle.
    pub max_payload: u16,
    /// The DO bit: the requester wants DNSSEC records (RFC 3225).
    pub dnssec_ok: bool,
}

impl WireOptScanner {
    /// Attempts to locate an OPT record (EDNS) without the cost of a full parse.
    /// Optimized for the common case: 1 question and 0 other records.
    #[must_use]
    pub fn scan(data: &[u8], header: &WireHeader, question: &WireQuestion) -> Option<Self> {
        if header.arcount() == 1 && header.qdcount() == 1 {
            let pos = question.data.len();
            if pos + 11 <= data.len() {
                // An OPT record starts with: Name=0 (1 byte), Type=41 (2 bytes)
                if data[pos] == 0 && u16::from_be_bytes([data[pos + 1], data[pos + 2]]) == 41 {
                    let max_payload = u16::from_be_bytes([data[pos + 3], data[pos + 4]]);
                    // TTL: extended RCODE, version, then the flags, DO first.
                    let dnssec_ok = data[pos + 7] & 0x80 != 0;
                    return Some(Self {
                        max_payload,
                        dnssec_ok,
                    });
                }
            }
        }
        None
    }
}

/// Helper for writing minimal DNS responses directly to the wire.
pub struct WireResponseWriter;

/// Arguments for writing a PTR response.
#[derive(Clone, Copy)]
pub struct PtrResponseArgs<'a> {
    pub query_data: &'a [u8],
    pub question: &'a WireQuestion<'a>,
    pub host: &'a str,
    pub domain: &'a str,
    pub ttl: u32,
    pub edns: Option<WireOptScanner>,
    pub ra: bool,
}

/// Arguments for writing a local reply that carries the zone's SOA.
#[derive(Clone, Copy)]
pub struct SoaResponseArgs<'a> {
    pub query_data: &'a [u8],
    pub question: &'a WireQuestion<'a>,
    /// `0` (NODATA, or the apex SOA itself) or `3` (NXDOMAIN).
    pub rcode: u8,
    /// The zone apex, dot-separated (`lan`); `None` for the queried name itself (a negative
    /// answer the router synthesizes for a name it owns no zone of: a block, a rewrite).
    pub zone: Option<&'a str>,
    /// The record's TTL and its MINIMUM field: how long a resolver keeps the negative answer
    /// (RFC 2308 §5).
    pub ttl: u32,
    /// In the answer section (a query for the apex SOA); otherwise in authority.
    pub answer: bool,
    pub edns: Option<WireOptScanner>,
    pub ra: bool,
}

impl WireResponseWriter {
    /// Appends dot-separated domain labels to a buffer in DNS wire format without terminating with 0.
    #[inline]
    pub fn write_domain_labels(resp: &mut Vec<u8>, domain: &str) {
        for label in domain.split('.') {
            if !label.is_empty() {
                resp.push(u8::try_from(label.len()).unwrap_or(u8::MAX));
                resp.extend_from_slice(label.as_bytes());
            }
        }
    }

    /// The second flags byte of a reply the router writes itself, from the query's: RA as
    /// given, CD copied (RFC 6840 §5.9), Z and AD clear — AD claims DNSSEC-validated data
    /// (RFC 4035 §3.2.3), which local and synthesized answers never are.
    #[must_use]
    pub const fn answer_flags(query_flags: u8, ra: bool, rcode: u8) -> u8 {
        let ra = if ra { 0x80 } else { 0 };
        ra | (query_flags & 0x10) | (rcode & 0x0F)
    }

    /// Writes a header-only FORMERR for a query whose question section cannot be answered
    /// (RFC 9619: a query carries exactly one question). `query_data` holds at least a header.
    pub fn write_header_formerr(query_data: &[u8], resp: &mut Vec<u8>) {
        resp.clear();
        resp.extend_from_slice(&query_data[..12]);
        resp[2] = (resp[2] & 0x79) | 0x80; // QR = 1; keep opcode and RD; clear AA, TC
        resp[3] = 0x01; // RA = 0, Z = 0, RCODE = FORMERR
        resp[4..12].fill(0); // no sections
    }

    /// Writes a minimal error response (REFUSED, FORMERR, etc) into the provided buffer.
    pub fn write_error_response(
        query_data: &[u8],
        question: &WireQuestion,
        rcode: u8,
        edns: Option<WireOptScanner>,
        ra: bool,
        resp: &mut Vec<u8>,
    ) {
        resp.clear();
        let capacity = 12 + question.data.len() + 11;
        if resp.capacity() < capacity {
            resp.reserve(capacity);
        }

        let mut h = [0u8; 12];
        h.copy_from_slice(&query_data[0..12]);
        h[2] |= 0x80; // QR = 1 (Response)
        // AA only on a local answer (NODATA / NXDOMAIN): an error (SERVFAIL, REFUSED, FORMERR)
        // carries no data, authoritative or not.
        if matches!(rcode, 0 | 3) {
            h[2] |= 0x04;
        }
        h[3] = Self::answer_flags(h[3], ra, rcode);
        h[6..12].fill(0); // AN/NS/AR count reset
        if edns.is_some() {
            h[11] = 1; // ARCOUNT = 1
        }
        resp.extend_from_slice(&h);
        resp.extend_from_slice(&question.data[12..]);

        if let Some(opt) = edns {
            Self::write_opt(resp, opt);
        }
    }

    /// Writes a successful A or AAAA response with one or more IP addresses into the buffer.
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    pub fn write_ip_response(
        query_data: &[u8],
        question: &WireQuestion,
        ips: &[IpAddr],
        ttl: u32,
        edns: Option<WireOptScanner>,
        ra: bool,
        resp: &mut Vec<u8>,
    ) {
        resp.clear();
        let capacity = 12 + question.data.len() + (ips.len() * (12 + 16)) + 11;
        if resp.capacity() < capacity {
            resp.reserve(capacity);
        }

        // 1. Header
        let mut h = [0u8; 12];
        h.copy_from_slice(&query_data[0..12]);
        h[2] |= 0x80; // QR = 1
        h[2] |= 0x04; // AA = 1
        h[3] = Self::answer_flags(h[3], ra, 0);

        let ancount = u16::try_from(ips.len()).unwrap_or(u16::MAX);
        let an_bytes = ancount.to_be_bytes();
        h[6] = an_bytes[0];
        h[7] = an_bytes[1];
        h[8] = 0;
        h[9] = 0; // NSCOUNT = 0
        h[10] = 0;
        h[11] = u8::from(edns.is_some()); // ARCOUNT

        resp.extend_from_slice(&h);

        // 2. Question
        resp.extend_from_slice(&question.data[12..]);

        // 3. Answers: each record of its own family (an ANY answer carries both).
        let ttl_bytes = ttl.to_be_bytes();
        for ip in ips {
            match ip {
                IpAddr::V4(addr) => {
                    let octets = addr.octets();
                    let record: [u8; 16] = [
                        0xC0,
                        0x0C,
                        0x00,
                        1, // A
                        0x00,
                        0x01,
                        ttl_bytes[0],
                        ttl_bytes[1],
                        ttl_bytes[2],
                        ttl_bytes[3],
                        0x00,
                        0x04,
                        octets[0],
                        octets[1],
                        octets[2],
                        octets[3],
                    ];
                    resp.extend_from_slice(&record);
                }
                IpAddr::V6(addr) => {
                    let octets = addr.octets();
                    let mut record = [0u8; 28];
                    record[0..2].copy_from_slice(&[0xC0, 0x0C]);
                    record[2..4].copy_from_slice(&28u16.to_be_bytes()); // AAAA
                    record[4..6].copy_from_slice(&[0x00, 0x01]);
                    record[6..10].copy_from_slice(&ttl_bytes);
                    record[10..12].copy_from_slice(&[0x00, 0x10]);
                    record[12..28].copy_from_slice(&octets);
                    resp.extend_from_slice(&record);
                }
            }
        }

        // 4. EDNS
        if let Some(opt) = edns {
            Self::write_opt(resp, opt);
        }
    }

    /// Writes a PTR response into the buffer.
    pub fn write_ptr_response(args: PtrResponseArgs, resp: &mut Vec<u8>) {
        resp.clear();
        let capacity = 12 + args.question.data.len() + 12 + args.host.len() + args.domain.len() + 4;
        if resp.capacity() < capacity {
            resp.reserve(capacity);
        }

        // 1. Header
        let mut h = [0u8; 12];
        h.copy_from_slice(&args.query_data[0..12]);
        h[2] |= 0x80; // QR = 1
        h[2] |= 0x04; // AA = 1
        h[3] = Self::answer_flags(h[3], args.ra, 0);
        h[6] = 0;
        h[7] = 1; // ANCOUNT = 1
        h[8] = 0;
        h[9] = 0;
        h[10] = 0;
        h[11] = u8::from(args.edns.is_some());
        resp.extend_from_slice(&h);

        // 2. Question
        resp.extend_from_slice(&args.question.data[12..]);

        // 3. Answer (PTR)
        let ttl_bytes = args.ttl.to_be_bytes();
        let ans_hdr: [u8; 10] = [
            0xC0,
            0x0C,
            0x00,
            12, // Type PTR (12)
            0x00,
            0x01, // Class IN (1)
            ttl_bytes[0],
            ttl_bytes[1],
            ttl_bytes[2],
            ttl_bytes[3],
        ];
        resp.extend_from_slice(&ans_hdr);

        // RDLEN and RDATA in a single pass
        let rdlen_pos = resp.len();
        resp.extend_from_slice(&[0, 0]); // Placeholder for RDLEN
        Self::write_domain_labels(resp, args.host);
        Self::write_domain_labels(resp, args.domain);
        resp.push(0); // Null terminator
        let rdlen = u16::try_from(resp.len() - rdlen_pos - 2).unwrap_or(u16::MAX);
        let rdlen_bytes = rdlen.to_be_bytes();
        resp[rdlen_pos] = rdlen_bytes[0];
        resp[rdlen_pos + 1] = rdlen_bytes[1];

        // 4. EDNS
        if let Some(opt) = args.edns {
            Self::write_opt(resp, opt);
        }
    }

    /// Writes a CNAME response into the buffer.
    pub fn write_cname_response(
        query_data: &[u8],
        question: &WireQuestion,
        target: &str,
        ttl: u32,
        edns: Option<WireOptScanner>,
        ra: bool,
        resp: &mut Vec<u8>,
    ) {
        resp.clear();
        let capacity = 12 + question.data.len() + 12 + target.len() + 2;
        if resp.capacity() < capacity {
            resp.reserve(capacity);
        }

        // 1. Header
        let mut h = [0u8; 12];
        h.copy_from_slice(&query_data[0..12]);
        h[2] |= 0x80; // QR = 1
        h[2] |= 0x04; // AA = 1
        h[3] = Self::answer_flags(h[3], ra, 0);
        h[6] = 0;
        h[7] = 1; // ANCOUNT = 1
        h[11] = u8::from(edns.is_some());
        resp.extend_from_slice(&h);

        // 2. Question
        resp.extend_from_slice(&question.data[12..]);

        // 3. Answer (CNAME)
        let ttl_bytes = ttl.to_be_bytes();
        let ans_hdr: [u8; 10] = [
            0xC0,
            0x0C,
            0x00,
            5, // Type CNAME (5)
            0x00,
            0x01, // Class IN (1)
            ttl_bytes[0],
            ttl_bytes[1],
            ttl_bytes[2],
            ttl_bytes[3],
        ];
        resp.extend_from_slice(&ans_hdr);

        // RDLEN and RDATA in a single pass
        let rdlen_pos = resp.len();
        resp.extend_from_slice(&[0, 0]); // Placeholder for RDLEN
        Self::write_domain_labels(resp, target);
        resp.push(0); // Null terminator
        let rdlen = u16::try_from(resp.len() - rdlen_pos - 2).unwrap_or(u16::MAX);
        let rdlen_bytes = rdlen.to_be_bytes();
        resp[rdlen_pos] = rdlen_bytes[0];
        resp[rdlen_pos + 1] = rdlen_bytes[1];

        // 4. EDNS
        if let Some(opt) = edns {
            Self::write_opt(resp, opt);
        }
    }

    /// Writes an authoritative reply with the zone's SOA: the answer to a query for it, or
    /// the authority record of a local NXDOMAIN/NODATA, without which a resolver may not cache
    /// the negative answer (RFC 2308 §3). The router serves no zone transfers: the serial and
    /// timers only have to be valid.
    pub fn write_soa_response(args: SoaResponseArgs, resp: &mut Vec<u8>) {
        const HOSTMASTER: &[u8] = b"\x0ahostmaster";
        resp.clear();
        let capacity = 12 + args.question.data.len() + 2 * args.zone.map_or(2, str::len) + 48 + 11;
        if resp.capacity() < capacity {
            resp.reserve(capacity);
        }

        // 1. Header
        let mut h = [0u8; 12];
        h.copy_from_slice(&args.query_data[0..12]);
        h[2] |= 0x84; // QR = 1, AA = 1
        h[3] = Self::answer_flags(h[3], args.ra, args.rcode);
        h[6..12].fill(0);
        if args.answer {
            h[7] = 1; // ANCOUNT = 1
        } else {
            h[9] = 1; // NSCOUNT = 1
        }
        h[11] = u8::from(args.edns.is_some());
        resp.extend_from_slice(&h);

        // 2. Question
        resp.extend_from_slice(&args.question.data[12..]);

        // 3. SOA: owner, then MNAME (the owner again) and RNAME `hostmaster.<zone>`, both
        // compressed against the owner.
        let owner = if let Some(zone) = args.zone {
            let owner = u16::try_from(resp.len()).unwrap_or(u16::MAX) | 0xC000;
            Self::write_domain_labels(resp, zone);
            resp.push(0);
            owner
        } else {
            resp.extend_from_slice(&[0xC0, 0x0C]); // the question's name
            0xC00C
        };
        let ttl = args.ttl.to_be_bytes();
        resp.extend_from_slice(&[0x00, 6, 0x00, 0x01]); // Type SOA (6), Class IN (1)
        resp.extend_from_slice(&ttl);
        let rdlen = 2 + HOSTMASTER.len() + 2 + 5 * 4;
        resp.extend_from_slice(&u16::try_from(rdlen).unwrap_or(u16::MAX).to_be_bytes());
        resp.extend_from_slice(&owner.to_be_bytes());
        resp.extend_from_slice(HOSTMASTER);
        resp.extend_from_slice(&owner.to_be_bytes());
        for field in [1u32, 3600, 600, 86_400] {
            // SERIAL, REFRESH, RETRY, EXPIRE
            resp.extend_from_slice(&field.to_be_bytes());
        }
        resp.extend_from_slice(&ttl); // MINIMUM

        // 4. EDNS
        if let Some(opt) = args.edns {
            Self::write_opt(resp, opt);
        }
    }

    /// The largest UDP reply sent to a client: what it takes (512 bytes without EDNS, RFC 1035
    /// §4.2.1), and never more than 1232 bytes, which crosses any path unfragmented (DNS Flag
    /// Day 2020).
    #[must_use]
    pub fn udp_limit(edns: Option<WireOptScanner>) -> usize {
        edns.map_or(512, |o| usize::from(o.max_payload).clamp(512, 1232))
    }

    /// Cuts a reply too large for a UDP client (see [`Self::udp_limit`]) down to its header and
    /// question with TC set, so the client asks again over TCP (RFC 1035 §4.2.1, RFC 6891
    /// §7). A partial record set would be taken as the whole.
    pub fn fit_udp(resp: &mut Vec<u8>, edns: Option<WireOptScanner>) {
        if resp.len() <= Self::udp_limit(edns) || resp.len() < 12 {
            return;
        }
        let question_end = WireQuestion::parse(resp).map_or(12, |q| q.data.len());
        resp.truncate(question_end);
        resp[2] |= 0x02; // TC
        if question_end == 12 {
            resp[4..6].fill(0); // QDCOUNT
        }
        resp[6..12].fill(0); // AN/NS/AR
        if let Some(opt) = edns {
            resp[11] = 1;
            Self::write_opt(resp, opt);
        }
    }

    /// Writes the query's spelling of the name into the question of `resp`, a reply to the same
    /// name in any case: a client that randomizes the case (DNS 0x20) checks the echo, and the
    /// records point at it.
    pub fn echo_qname(resp: &mut [u8], question: &WireQuestion<'_>) {
        let qname = question.qname_raw();
        if let Some(dst) = resp.get_mut(12..12 + qname.len()) {
            dst.copy_from_slice(qname);
        }
    }

    fn write_opt(resp: &mut Vec<u8>, opt: WireOptScanner) {
        let max_payload_bytes = opt.max_payload.to_be_bytes();
        let opt_rr: [u8; 11] = [
            0, // Root Name
            0x00,
            41, // Type 41 (OPT)
            max_payload_bytes[0],
            max_payload_bytes[1], // Class (Max Payload)
            0,
            0,
            0,
            0, // TTL
            0,
            0, // RDLEN = 0
        ];
        resp.extend_from_slice(&opt_rr);
    }
}

/// Full-featured DNS wire decoder.
pub struct WireDecoder<'a> {
    data: &'a [u8],
    pub pos: usize,
}

impl<'a> WireDecoder<'a> {
    #[must_use]
    pub const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn set_pos(&mut self, pos: usize) {
        self.pos = pos;
    }

    /// Decodes a domain name from the wire format, handling pointers (decompression).
    pub fn decode_name(&mut self) -> Option<Arc<str>> {
        let mut name = String::with_capacity(48);
        let mut pos = self.pos;
        let mut jumped = false;
        let mut first_label = true;
        let mut loop_count = 0;

        loop {
            loop_count += 1;
            if loop_count > 64 {
                return None;
            } // Loop protection (e.g. pointer cycles)

            if pos >= self.data.len() {
                return None;
            }
            let len = self.data[pos];

            if len == 0 {
                if !jumped {
                    self.pos = pos + 1;
                }
                break;
            }

            if (len & 0xC0) == 0xC0 {
                if pos + 1 >= self.data.len() {
                    return None;
                }
                let offset = (((len & 0x3F) as usize) << 8) | (self.data[pos + 1] as usize);
                if !jumped {
                    self.pos = pos + 2;
                }
                pos = offset;
                jumped = true;
                continue;
            }

            if !first_label {
                name.push('.');
            }
            let start = pos + 1;
            let end = start + (len as usize);
            if end > self.data.len() {
                return None;
            }
            name.push_str(str::from_utf8(&self.data[start..end]).ok()?);
            pos = end;
            first_label = false;
        }

        Some(Arc::from(name))
    }

    /// Decodes the full DNS message.
    pub fn decode_message(&mut self) -> Option<DnsMessage> {
        let header = WireHeader::parse(self.data)?.to_owned();
        self.pos = 12;

        let mut msg = DnsMessage {
            header: header.clone(),
            ..Default::default()
        };

        for _ in 0..header.qdcount {
            msg.questions.push(self.decode_question()?);
        }
        for _ in 0..header.ancount {
            msg.answers.push(self.decode_record()?);
        }
        for _ in 0..header.nscount {
            msg.authorities.push(self.decode_record()?);
        }
        for _ in 0..header.arcount {
            msg.additionals.push(self.decode_record()?);
        }

        Some(msg)
    }

    fn decode_question(&mut self) -> Option<DnsQuestion> {
        let name = self.decode_name()?;
        if self.pos + 4 > self.data.len() {
            return None;
        }
        let qtype = DnsRecordType::from(u16::from_be_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
        ]));
        let qclass = DnsClass::from(u16::from_be_bytes([
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]));
        self.pos += 4;
        Some(DnsQuestion {
            name,
            qtype,
            qclass,
        })
    }

    pub fn decode_record(&mut self) -> Option<DnsRecord> {
        let name = self.decode_name()?;
        if self.pos + 10 > self.data.len() {
            return None;
        }
        let rtype = DnsRecordType::from(u16::from_be_bytes([
            self.data[self.pos],
            self.data[self.pos + 1],
        ]));
        let rclass = DnsClass::from(u16::from_be_bytes([
            self.data[self.pos + 2],
            self.data[self.pos + 3],
        ]));
        let ttl = u32::from_be_bytes([
            self.data[self.pos + 4],
            self.data[self.pos + 5],
            self.data[self.pos + 6],
            self.data[self.pos + 7],
        ]);
        let rdlen = u16::from_be_bytes([self.data[self.pos + 8], self.data[self.pos + 9]]) as usize;
        self.pos += 10;
        if self.pos + rdlen > self.data.len() {
            return None;
        }

        let rdata_end = self.pos + rdlen;
        let rdata = self.decode_rdata(rtype, rdlen)?;
        self.pos = rdata_end;

        Some(DnsRecord {
            name,
            rtype,
            rclass,
            ttl,
            rdata,
        })
    }

    fn decode_rdata(&mut self, rtype: DnsRecordType, rdlen: usize) -> Option<DnsRData> {
        let start = self.pos;
        match rtype {
            DnsRecordType::A => {
                if rdlen != 4 {
                    return None;
                }
                Some(DnsRData::A(Ipv4Addr::new(
                    self.data[start],
                    self.data[start + 1],
                    self.data[start + 2],
                    self.data[start + 3],
                )))
            }
            DnsRecordType::AAAA => {
                if rdlen != 16 {
                    return None;
                }
                let mut b = [0u8; 16];
                b.copy_from_slice(&self.data[start..start + 16]);
                Some(DnsRData::AAAA(Ipv6Addr::from(b)))
            }
            DnsRecordType::CNAME => Some(DnsRData::CNAME(self.decode_name()?)),
            DnsRecordType::PTR => Some(DnsRData::PTR(self.decode_name()?)),
            DnsRecordType::NS => Some(DnsRData::NS(self.decode_name()?)),
            DnsRecordType::SOA => {
                let mname = self.decode_name()?;
                let rname = self.decode_name()?;
                if self.pos + 20 > self.data.len() {
                    return None;
                }
                let serial = u32::from_be_bytes([
                    self.data[self.pos],
                    self.data[self.pos + 1],
                    self.data[self.pos + 2],
                    self.data[self.pos + 3],
                ]);
                let refresh = i32::from_be_bytes([
                    self.data[self.pos + 4],
                    self.data[self.pos + 5],
                    self.data[self.pos + 6],
                    self.data[self.pos + 7],
                ]);
                let retry = i32::from_be_bytes([
                    self.data[self.pos + 8],
                    self.data[self.pos + 9],
                    self.data[self.pos + 10],
                    self.data[self.pos + 11],
                ]);
                let expire = i32::from_be_bytes([
                    self.data[self.pos + 12],
                    self.data[self.pos + 13],
                    self.data[self.pos + 14],
                    self.data[self.pos + 15],
                ]);
                let minimum = u32::from_be_bytes([
                    self.data[self.pos + 16],
                    self.data[self.pos + 17],
                    self.data[self.pos + 18],
                    self.data[self.pos + 19],
                ]);
                self.pos += 20;
                Some(DnsRData::SOA(Box::new(DnsSoaData {
                    mname,
                    rname,
                    serial,
                    refresh,
                    retry,
                    expire,
                    minimum,
                })))
            }
            DnsRecordType::TXT => {
                let mut pos = start;
                let mut txts = Vec::new();
                while pos < start + rdlen {
                    let len = self.data[pos] as usize;
                    if pos + 1 + len > start + rdlen {
                        break;
                    }
                    if let Ok(s) = str::from_utf8(&self.data[pos + 1..pos + 1 + len]) {
                        txts.push(Arc::from(s));
                    }
                    pos += 1 + len;
                }
                Some(DnsRData::TXT(txts))
            }
            DnsRecordType::MX => {
                if rdlen < 2 {
                    return None;
                }
                let preference = u16::from_be_bytes([self.data[start], self.data[start + 1]]);
                self.pos = start + 2;
                let exchange = self.decode_name()?;
                Some(DnsRData::MX {
                    preference,
                    exchange,
                })
            }
            DnsRecordType::SRV => {
                if rdlen < 6 {
                    return None;
                }
                let priority = u16::from_be_bytes([self.data[start], self.data[start + 1]]);
                let weight = u16::from_be_bytes([self.data[start + 2], self.data[start + 3]]);
                let port = u16::from_be_bytes([self.data[start + 4], self.data[start + 5]]);
                self.pos = start + 6;
                let target = self.decode_name()?;
                Some(DnsRData::SRV {
                    priority,
                    weight,
                    port,
                    target,
                })
            }
            DnsRecordType::HTTPS | DnsRecordType::SVCB => {
                if rdlen < 2 {
                    return None;
                }
                let svc_priority = u16::from_be_bytes([self.data[start], self.data[start + 1]]);
                self.pos = start + 2;
                let svc_domain = self.decode_name()?;
                let mut params = Vec::new();
                while self.pos + 4 <= start + rdlen {
                    let key = u16::from_be_bytes([self.data[self.pos], self.data[self.pos + 1]]);
                    let vlen =
                        u16::from_be_bytes([self.data[self.pos + 2], self.data[self.pos + 3]])
                            as usize;
                    self.pos += 4;
                    if self.pos + vlen > start + rdlen {
                        break;
                    }
                    params.push((key, self.data[self.pos..self.pos + vlen].to_vec()));
                    self.pos += vlen;
                }
                if rtype == DnsRecordType::HTTPS {
                    Some(DnsRData::HTTPS(Box::new(DnsSvcbData {
                        svc_priority,
                        svc_domain,
                        params,
                    })))
                } else {
                    Some(DnsRData::SVCB(Box::new(DnsSvcbData {
                        svc_priority,
                        svc_domain,
                        params,
                    })))
                }
            }
            _ => Some(DnsRData::Unknown(self.data[start..start + rdlen].to_vec())),
        }
    }
}

/// Helper for encoding DNS messages into wire format.
#[derive(Default)]
pub struct WireEncoder {
    buf: Vec<u8>,
}

impl WireEncoder {
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(512),
        }
    }

    pub fn encode_name(&mut self, name: &str) {
        WireResponseWriter::write_domain_labels(&mut self.buf, name);
        self.buf.push(0);
    }

    pub fn encode_header(&mut self, h: &DnsHeader) {
        let id_bytes = h.id.to_be_bytes();
        let mut b2 = 0u8;
        if h.qr {
            b2 |= 0x80;
        }
        b2 |= (h.opcode & 0x0F) << 3;
        if h.aa {
            b2 |= 0x04;
        }
        if h.tc {
            b2 |= 0x02;
        }
        if h.rd {
            b2 |= 0x01;
        }

        let mut b3 = 0u8;
        if h.ra {
            b3 |= 0x80;
        }
        if h.z {
            b3 |= 0x40;
        }
        if h.ad {
            b3 |= 0x20;
        }
        if h.cd {
            b3 |= 0x10;
        }
        b3 |= u8::from(h.rcode) & 0x0F;

        let qd = h.qdcount.to_be_bytes();
        let an = h.ancount.to_be_bytes();
        let ns = h.nscount.to_be_bytes();
        let ar = h.arcount.to_be_bytes();

        let header_bytes: [u8; 12] = [
            id_bytes[0],
            id_bytes[1],
            b2,
            b3,
            qd[0],
            qd[1],
            an[0],
            an[1],
            ns[0],
            ns[1],
            ar[0],
            ar[1],
        ];
        self.buf.extend_from_slice(&header_bytes);
    }

    pub fn encode_message(&mut self, msg: &DnsMessage) -> Vec<u8> {
        self.encode_header(&msg.header);
        for q in &msg.questions {
            self.encode_name(&q.name);
            self.buf
                .extend_from_slice(&u16::from(q.qtype).to_be_bytes());
            self.buf
                .extend_from_slice(&u16::from(q.qclass).to_be_bytes());
        }
        for r in &msg.answers {
            self.encode_record(r);
        }
        for r in &msg.authorities {
            self.encode_record(r);
        }
        for r in &msg.additionals {
            self.encode_record(r);
        }
        mem::take(&mut self.buf)
    }

    fn encode_record(&mut self, r: &DnsRecord) {
        self.encode_name(&r.name);
        let rtype_bytes = u16::from(r.rtype).to_be_bytes();
        let rclass_bytes = u16::from(r.rclass).to_be_bytes();
        let ttl_bytes = r.ttl.to_be_bytes();
        let header_suffix: [u8; 10] = [
            rtype_bytes[0],
            rtype_bytes[1],
            rclass_bytes[0],
            rclass_bytes[1],
            ttl_bytes[0],
            ttl_bytes[1],
            ttl_bytes[2],
            ttl_bytes[3],
            0,
            0, // rdlen placeholder
        ];
        let rdlen_pos = self.buf.len() + 8;
        self.buf.extend_from_slice(&header_suffix);

        let rdata_start = self.buf.len();
        self.encode_rdata(&r.rdata);
        let rdlen = u16::try_from(self.buf.len() - rdata_start).unwrap_or(u16::MAX);
        let rdlen_bytes = rdlen.to_be_bytes();
        self.buf[rdlen_pos] = rdlen_bytes[0];
        self.buf[rdlen_pos + 1] = rdlen_bytes[1];
    }

    fn encode_rdata(&mut self, rdata: &DnsRData) {
        match rdata {
            DnsRData::A(ip) => self.buf.extend_from_slice(&ip.octets()),
            DnsRData::AAAA(ip) => self.buf.extend_from_slice(&ip.octets()),
            DnsRData::CNAME(name) => self.encode_name(name),
            DnsRData::PTR(name) => self.encode_name(name),
            DnsRData::NS(name) => self.encode_name(name),
            DnsRData::SOA(soa) => {
                self.encode_name(&soa.mname);
                self.encode_name(&soa.rname);
                self.buf.extend_from_slice(&soa.serial.to_be_bytes());
                self.buf.extend_from_slice(&soa.refresh.to_be_bytes());
                self.buf.extend_from_slice(&soa.retry.to_be_bytes());
                self.buf.extend_from_slice(&soa.expire.to_be_bytes());
                self.buf.extend_from_slice(&soa.minimum.to_be_bytes());
            }
            DnsRData::TXT(txts) => {
                for s in txts {
                    self.buf.push(u8::try_from(s.len()).unwrap_or(u8::MAX));
                    self.buf.extend_from_slice(s.as_bytes());
                }
            }
            DnsRData::MX {
                preference,
                exchange,
            } => {
                self.buf.extend_from_slice(&preference.to_be_bytes());
                self.encode_name(exchange);
            }
            DnsRData::SRV {
                priority,
                weight,
                port,
                target,
            } => {
                self.buf.extend_from_slice(&priority.to_be_bytes());
                self.buf.extend_from_slice(&weight.to_be_bytes());
                self.buf.extend_from_slice(&port.to_be_bytes());
                self.encode_name(target);
            }
            DnsRData::OPT { options } => {
                for (code, data) in options {
                    self.buf.extend_from_slice(&code.to_be_bytes());
                    self.buf.extend_from_slice(
                        &(u16::try_from(data.len()).unwrap_or(u16::MAX)).to_be_bytes(),
                    );
                    self.buf.extend_from_slice(data);
                }
            }
            DnsRData::HTTPS(data) | DnsRData::SVCB(data) => {
                self.buf.extend_from_slice(&data.svc_priority.to_be_bytes());
                self.encode_name(&data.svc_domain);
                for (key, val) in &data.params {
                    self.buf.extend_from_slice(&key.to_be_bytes());
                    self.buf.extend_from_slice(
                        &(u16::try_from(val.len()).unwrap_or(u16::MAX)).to_be_bytes(),
                    );
                    self.buf.extend_from_slice(val);
                }
            }
            DnsRData::Unknown(data) => self.buf.extend_from_slice(data),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_formerr_keeps_id_opcode_rd_and_drops_every_section() {
        // ID 0xbeef, opcode 0, RD, AA and TC set by a confused client, QDCOUNT 2, ARCOUNT 1.
        let query = b"\xbe\xef\x07\x00\x00\x02\x00\x00\x00\x00\x00\x01extra";
        let mut resp = Vec::new();
        WireResponseWriter::write_header_formerr(query, &mut resp);
        assert_eq!(resp, b"\xbe\xef\x81\x01\0\0\0\0\0\0\0\0");
    }

    #[test]
    fn test_write_error_response_no_duplication() {
        // ID=0x1234, Flags=0x0100 (RD=1), QDCOUNT=1, ...
        // QNAME="\x04host\x03lan\x00", QTYPE=1 (A), QCLASS=1 (IN)
        let query_data =
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04host\x03lan\x00\x00\x01\x00\x01";
        let question = WireQuestion::parse(query_data).expect("Should parse question");
        let rcode = 5; // REFUSED
        let mut resp = Vec::new();
        WireResponseWriter::write_error_response(
            query_data, &question, rcode, None, false, &mut resp,
        );

        // Header (12) + QNAME ("4host3lan0" = 10) + QTYPE (2) + QCLASS (2) = 26 bytes
        assert_eq!(
            resp.len(),
            26,
            "Response size should be exactly 26 bytes (no 24-byte header duplication)"
        );
        assert_eq!(&resp[0..2], b"\x12\x34", "ID should match");
        assert_eq!(
            resp[2], 0x81,
            "Flags byte 1 should have QR=1 and RD=1; an error is not authoritative"
        );
        assert_eq!(resp[3] & 0x0F, 0x05, "RCODE should be 5 (REFUSED)");

        // NXDOMAIN and NODATA are the router's own answers: authoritative.
        for local in [0, 3] {
            WireResponseWriter::write_error_response(
                query_data, &question, local, None, true, &mut resp,
            );
            assert_eq!(resp[2], 0x85, "rcode {local}: QR, AA, RD");
            assert_eq!(resp[3], 0x80 | local, "rcode {local}: RA");
        }
        WireResponseWriter::write_error_response(query_data, &question, 2, None, true, &mut resp);
        assert_eq!(resp[2], 0x81, "SERVFAIL is not authoritative");

        // The question part MUST start immediately after the 12-byte header
        assert_eq!(
            &resp[12..17],
            b"\x04host",
            "Question section should start at index 12"
        );
    }

    #[test]
    fn test_name_decompression() {
        // "host.lan" at offset 12
        // pointer to offset 12 at offset 26
        let data = b"\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04host\x03lan\x00\x00\x01\x00\x01\xC0\x0C\x00\x01\x00\x01";
        let mut decoder = WireDecoder::new(data);
        decoder.pos = 12;
        let name1 = decoder.decode_name().unwrap();
        assert_eq!(&*name1, "host.lan");

        decoder.pos = 26;
        let name2 = decoder.decode_name().unwrap();
        assert_eq!(&*name2, "host.lan");
    }

    #[test]
    fn test_full_message_decode_encode() {
        let query_data =
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04host\x03lan\x00\x00\x01\x00\x01";
        let mut decoder = WireDecoder::new(query_data);
        let msg = decoder.decode_message().unwrap();

        assert_eq!(msg.header.id, 0x1234);
        assert_eq!(msg.questions.len(), 1);
        assert_eq!(&*msg.questions[0].name, "host.lan");

        let mut encoder = WireEncoder::new();
        let encoded = encoder.encode_message(&msg);
        assert_eq!(encoded, query_data);
    }

    #[test]
    fn test_to_domain_lowercase() {
        // Query for "Host.LAN"
        let query_data =
            b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x04Host\x03LAN\x00\x00\x01\x00\x01";
        let question = WireQuestion::parse(query_data).expect("Should parse question");
        assert_eq!(question.to_domain_lowercase(), "host.lan");
        assert_eq!(&*question.to_domain_lowercase_arc(), "host.lan");
    }

    #[test]
    fn test_write_ip_response_v4_v6_and_ttl_scan() {
        let query_data =
            b"\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03app\x03lan\x00\x00\x01\x00\x01";
        let question = WireQuestion::parse(query_data).expect("Should parse question");
        let ips = [
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 51)),
        ];
        let mut resp = Vec::new();
        WireResponseWriter::write_ip_response(
            query_data,
            &question,
            &ips,
            300,
            Some(WireOptScanner {
                max_payload: 1232,
                dnssec_ok: false,
            }),
            true,
            &mut resp,
        );

        let scanner = WireResponseScanner::new(&resp);
        let (offsets, min_ttl) = scanner.scan_ttls();
        assert_eq!(offsets.len(), 2);
        assert_eq!(min_ttl, 300);

        let mut decoder = WireDecoder::new(&resp);
        let msg = decoder
            .decode_message()
            .expect("Should decode response message");
        assert_eq!(msg.header.id, 0x5678);
        assert_eq!(msg.answers.len(), 2);
        assert_eq!(msg.answers[0].ttl, 300);
        assert_eq!(msg.answers[1].ttl, 300);

        // An IPv6 answer is encoded as AAAA with its own TTL.
        let v6 = [IpAddr::V6("fd00::1".parse().unwrap())];
        let mut resp6 = Vec::new();
        WireResponseWriter::write_ip_response(
            query_data, &question, &v6, 60, None, false, &mut resp6,
        );
        let msg6 = WireDecoder::new(&resp6)
            .decode_message()
            .expect("Should decode AAAA response");
        assert_eq!(msg6.answers.len(), 1);
        assert_eq!(msg6.answers[0].ttl, 60);
        assert!(matches!(
            msg6.answers[0].rdata,
            DnsRData::AAAA(a) if a == "fd00::1".parse::<Ipv6Addr>().unwrap()
        ));

        // An ANY answer carries both families, each record with its own type.
        let both = [IpAddr::V4(Ipv4Addr::new(192, 168, 1, 50)), v6[0]];
        WireResponseWriter::write_ip_response(
            query_data, &question, &both, 60, None, false, &mut resp6,
        );
        let msg = WireDecoder::new(&resp6).decode_message().expect("mixed");
        let types: Vec<_> = msg.answers.iter().map(|r| r.rtype).collect();
        assert_eq!(types, [DnsRecordType::A, DnsRecordType::AAAA]);
    }

    /// A reply larger than the client takes is cut to its question with TC set (it asks
    /// again over TCP); one that fits is untouched. Without EDNS the limit is 512 bytes, with it
    /// the client's size, at most 1232.
    #[test]
    fn a_reply_too_large_for_udp_is_cut_to_its_question_with_tc() {
        let query_data =
            b"\x56\x78\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03app\x03lan\x00\x00\x01\x00\x01";
        let question = WireQuestion::parse(query_data).unwrap();
        let ips: Vec<_> = (0..40u8)
            .map(|i| IpAddr::V4(Ipv4Addr::new(10, 0, 0, i)))
            .collect();
        let reply = |edns| {
            let mut resp = Vec::new();
            WireResponseWriter::write_ip_response(
                query_data, &question, &ips, 60, edns, true, &mut resp,
            );
            resp
        };
        let edns = |max_payload| {
            Some(WireOptScanner {
                max_payload,
                dnssec_ok: false,
            })
        };
        let full = reply(None).len(); // 40 records: over 512, under 1232
        assert!((513..1232).contains(&full), "{full}");

        for (client, fits) in [(None, false), (edns(4096), true), (edns(600), false)] {
            let mut resp = reply(client);
            let before = resp.clone();
            WireResponseWriter::fit_udp(&mut resp, client);
            let msg = WireDecoder::new(&resp).decode_message().expect("valid");
            if fits {
                assert_eq!(resp, before, "untouched");
            } else {
                assert!(msg.header.tc, "TC");
                assert!(msg.answers.is_empty(), "no partial record set");
                assert_eq!(msg.questions.len(), 1);
                assert_eq!(msg.header.arcount, u16::from(client.is_some()), "OPT kept");
            }
        }
    }

    #[test]
    fn malformed_wire_inputs_return_none() {
        // Header shorter than 12 bytes.
        assert!(WireHeader::parse(&[0u8; 11]).is_none());
        // Header only, no question.
        assert!(WireQuestion::parse(&[0u8; 12]).is_none());
        // Label length 10 with only 2 bytes of content.
        let mut data = vec![0u8; 12];
        data.extend_from_slice(b"\x0aab");
        assert!(WireQuestion::parse(&data).is_none());
        // Label without the null terminator or QTYPE/QCLASS.
        let mut data = vec![0u8; 12];
        data.extend_from_slice(b"\x01a");
        assert!(WireQuestion::parse(&data).is_none());
        // Truncated compression pointer.
        assert!(skip_name(&[0xC0], 0).is_none());
    }

    #[test]
    fn name_decompression_pointers_and_bounds() {
        // Self-referencing pointer and out-of-bounds pointer must terminate with None.
        for target in [12u8, 100] {
            let mut data = vec![0u8; 12];
            data.extend_from_slice(&[0xC0, target]);
            let mut decoder = WireDecoder::new(&data);
            decoder.set_pos(12);
            assert!(decoder.decode_name().is_none(), "pointer to {target}");
        }

        // "xyz" + pointer into the middle of the first question's name ("def.lan").
        let mut msg = DnsMessage::new();
        msg.questions.push(DnsQuestion {
            name: Arc::from("abc.def.lan"),
            qtype: DnsRecordType::A,
            qclass: DnsClass::IN,
        });
        let mut data = WireEncoder::new().encode_message(&msg);
        let start = data.len();
        data.extend_from_slice(b"\x03xyz\xC0\x10");
        let mut decoder = WireDecoder::new(&data);
        decoder.set_pos(start);
        let decoded = decoder.decode_name().expect("Should decode complex name");
        assert_eq!(decoded.as_ref(), "xyz.def.lan");
    }

    #[test]
    fn wire_opt_scanner_multiple_additionals() {
        // The scanner is optimised for exactly one additional record (ARCOUNT == 1).
        let mut data = vec![0u8; 12];
        data[11] = 2;
        data.extend_from_slice(b"\x04test\x03lan\x00\x00\x01\x00\x01");
        let header = WireHeader::parse(&data).unwrap();
        let question = WireQuestion::parse(&data).unwrap();
        assert!(WireOptScanner::scan(&data, &header, &question).is_none());
    }
}
