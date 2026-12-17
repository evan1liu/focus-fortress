use crate::AppState;
use anyhow::{Result, anyhow};
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::Utc;
use serde::Deserialize;
use tracing::{debug, warn};

#[derive(Deserialize)]
pub struct DohQueryParams {
    pub dns: Option<String>,
}

pub async fn doh_get_root(
    State(state): State<AppState>,
    Query(q): Query<DohQueryParams>,
) -> impl IntoResponse {
    doh_get_inner(state, "default".to_string(), q).await
}

pub async fn doh_get_device(
    State(state): State<AppState>,
    Path(device): Path<String>,
    Query(q): Query<DohQueryParams>,
) -> impl IntoResponse {
    doh_get_inner(state, device, q).await
}

pub async fn doh_post_root(State(state): State<AppState>, body: Bytes) -> impl IntoResponse {
    doh_handle_wire(state, "default", &body).await
}

pub async fn doh_post_device(
    State(state): State<AppState>,
    Path(device): Path<String>,
    body: Bytes,
) -> impl IntoResponse {
    doh_handle_wire(state, &device, &body).await
}

async fn doh_get_inner(
    state: AppState,
    device: String,
    q: DohQueryParams,
) -> impl IntoResponse {
    let Some(b64) = q.dns else {
        return (StatusCode::BAD_REQUEST, "missing ?dns= query parameter").into_response();
    };
    let wire = match URL_SAFE_NO_PAD.decode(b64.trim_end_matches('=')) {
        Ok(b) => b,
        Err(_) => return (StatusCode::BAD_REQUEST, "invalid base64url dns query").into_response(),
    };
    doh_handle_wire(state, &device, &wire).await.into_response()
}

async fn doh_handle_wire(state: AppState, device: &str, wire: &[u8]) -> Response {
    let parsed = match parse_dns_question(wire) {
        Ok(p) => p,
        Err(e) => {
            warn!("malformed DNS wire query from {}: {}", device, e);
            return (StatusCode::BAD_REQUEST, "malformed DNS message").into_response();
        }
    };

    let overrides = state.store.load_overrides().unwrap_or_default();
    let eff = state.policy.evaluate(Utc::now(), &overrides);

    if eff.should_block_domain(&parsed.qname) {
        debug!("BLOCK DNS [{}] {} (qtype={})", device, parsed.qname, parsed.qtype);
        state
            .store
            .record_event("dns_block", device, &parsed.qname);
        let nx = build_nxdomain_response(wire, parsed.question_end);
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            "application/dns-message".parse().unwrap(),
        );
        headers.insert(header::CACHE_CONTROL, "max-age=15".parse().unwrap());
        return (StatusCode::OK, headers, nx).into_response();
    }

    // Forward to upstream DoH (Cloudflare 1.1.1.1 with fallback 1.0.0.1)
    let mut resp_wire = match forward_upstream(&state, wire).await {
        Ok(b) => b,
        Err(e) => {
            warn!("upstream DoH failure for {}: {}", parsed.qname, e);
            return (StatusCode::BAD_GATEWAY, "upstream DNS failure").into_response();
        }
    };

    // Clamp TTL on scheduled domains so blocks snap shut within ~30s when sessions begin!
    let ttl_cap = if eff.is_scheduled_domain(&parsed.qname) {
        clamp_response_ttls(&mut resp_wire, state.policy.scheduled_domain_ttl_secs);
        state.policy.scheduled_domain_ttl_secs
    } else {
        300
    };

    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        "application/dns-message".parse().unwrap(),
    );
    headers.insert(
        header::CACHE_CONTROL,
        format!("max-age={}", ttl_cap).parse().unwrap(),
    );
    (StatusCode::OK, headers, resp_wire).into_response()
}

async fn forward_upstream(state: &AppState, wire: &[u8]) -> Result<Vec<u8>> {
    for url in [
        &state.policy.upstream_doh,
        &state.policy.upstream_doh_fallback,
    ] {
        if url.trim().is_empty() {
            continue;
        }
        let resp = state
            .http
            .post(url)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(wire.to_vec())
            .send()
            .await;
        if let Ok(r) = resp
            && r.status().is_success()
            && let Ok(bytes) = r.bytes().await
            && bytes.len() >= 12
        {
            return Ok(bytes.to_vec());
        }
    }
    Err(anyhow!("all upstream DoH resolvers failed"))
}

#[derive(Debug, Clone)]
pub struct ParsedQuestion {
    pub qname: String,
    pub qtype: u16,
    pub question_end: usize,
}

/// Parses the first question in an RFC 1035 DNS wire packet.
pub fn parse_dns_question(buf: &[u8]) -> Result<ParsedQuestion> {
    if buf.len() < 12 {
        return Err(anyhow!("packet shorter than 12-byte header"));
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]);
    if qdcount < 1 {
        return Err(anyhow!("DNS query has QDCOUNT=0"));
    }
    let (qname, after_name) = read_qname(buf, 12)?;
    if after_name + 4 > buf.len() {
        return Err(anyhow!("truncated QTYPE/QCLASS"));
    }
    let qtype = u16::from_be_bytes([buf[after_name], buf[after_name + 1]]);
    Ok(ParsedQuestion {
        qname,
        qtype,
        question_end: after_name + 4,
    })
}

fn read_qname(buf: &[u8], start: usize) -> Result<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start;
    let mut jumped = false;
    let mut end_pos = start;
    let mut jumps = 0;

    loop {
        if pos >= buf.len() {
            return Err(anyhow!("unexpected EOF inside QNAME"));
        }
        let len = buf[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= buf.len() {
                return Err(anyhow!("truncated compression pointer"));
            }
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (buf[pos + 1] as usize);
            if ptr >= buf.len() {
                return Err(anyhow!("compression pointer out of bounds"));
            }
            pos = ptr;
            jumps += 1;
            if jumps > 16 {
                return Err(anyhow!("DNS compression loop"));
            }
            continue;
        }
        if (len & 0xC0) != 0 {
            return Err(anyhow!("invalid DNS label flags"));
        }
        let llen = len as usize;
        pos += 1;
        if pos + llen > buf.len() {
            return Err(anyhow!("DNS label exceeds buffer"));
        }
        let label = String::from_utf8_lossy(&buf[pos..pos + llen]).to_ascii_lowercase();
        labels.push(label);
        pos += llen;
    }

    Ok((labels.join("."), end_pos))
}

/// Builds a valid RFC 1035 NXDOMAIN (RCODE=3) wire response for a blocked query.
pub fn build_nxdomain_response(req: &[u8], question_end: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(question_end);
    // Transaction ID
    out.push(req[0]);
    out.push(req[1]);
    // Flags: QR=1, preserve OPCODE & RD, TC=0, AA=0; RA=1, Z=0, RCODE=3 (NXDOMAIN)
    let flags_hi = 0x80 | (req[2] & 0x79);
    let flags_lo = 0x83;
    out.push(flags_hi);
    out.push(flags_lo);
    // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    // Original Question section
    out.extend_from_slice(&req[12..question_end]);
    out
}

/// Clamps TTLs on Answer + Authority resource records in an RFC 1035 wire response to `max_ttl`.
pub fn clamp_response_ttls(buf: &mut [u8], max_ttl: u32) {
    if buf.len() < 12 {
        return;
    }
    let qdcount = u16::from_be_bytes([buf[4], buf[5]]) as usize;
    let ancount = u16::from_be_bytes([buf[6], buf[7]]) as usize;
    let nscount = u16::from_be_bytes([buf[8], buf[9]]) as usize;

    let mut pos = 12;
    // Skip questions
    for _ in 0..qdcount {
        match skip_name(buf, pos) {
            Some(next) if next + 4 <= buf.len() => pos = next + 4,
            _ => return,
        }
    }
    // Clamp Answer + Authority RRs (skip Additional OPT pseudo-RR untouched)
    for _ in 0..(ancount + nscount) {
        let Some(after_name) = skip_name(buf, pos) else {
            return;
        };
        if after_name + 10 > buf.len() {
            return;
        }
        let rtype = u16::from_be_bytes([buf[after_name], buf[after_name + 1]]);
        let ttl_off = after_name + 4;
        let rdlen = u16::from_be_bytes([buf[after_name + 8], buf[after_name + 9]]) as usize;
        if rtype != 41 {
            let ttl = u32::from_be_bytes([
                buf[ttl_off],
                buf[ttl_off + 1],
                buf[ttl_off + 2],
                buf[ttl_off + 3],
            ]);
            if ttl > max_ttl {
                buf[ttl_off..ttl_off + 4].copy_from_slice(&max_ttl.to_be_bytes());
            }
        }
        pos = after_name + 10 + rdlen;
        if pos > buf.len() {
            return;
        }
    }
}

fn skip_name(buf: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0;
    while pos < buf.len() && steps < 128 {
        let len = buf[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return if pos + 2 <= buf.len() {
                Some(pos + 2)
            } else {
                None
            };
        }
        pos += 1 + (len as usize);
        steps += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sample_query(domain: &str) -> Vec<u8> {
        let mut p = vec![
            0xAB, 0xCD, // ID
            0x01, 0x00, // Standard query, RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        for label in domain.split('.') {
            p.push(label.len() as u8);
            p.extend_from_slice(label.as_bytes());
        }
        p.push(0);
        p.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
        p
    }

    #[test]
    fn test_parse_and_nxdomain() {
        let q = build_sample_query("api.X.com");
        let parsed = parse_dns_question(&q).unwrap();
        assert_eq!(parsed.qname, "api.x.com");
        assert_eq!(parsed.qtype, 1);

        let nx = build_nxdomain_response(&q, parsed.question_end);
        assert_eq!(&nx[0..2], &[0xAB, 0xCD]);
        assert_eq!(nx[2] & 0x80, 0x80); // QR=1
        assert_eq!(nx[3] & 0x0F, 0x03); // RCODE=3 (NXDOMAIN)
        let reparsed = parse_dns_question(&nx).unwrap();
        assert_eq!(reparsed.qname, "api.x.com");
    }

    #[test]
    fn test_ttl_clamping() {
        let mut resp = build_sample_query("x.com");
        resp[2] = 0x81;
        resp[3] = 0x80;
        resp[7] = 1; // ANCOUNT=1
        // Append A record using compression pointer 0xC00C, type A, class IN, TTL=3600, rdlen=4, 1.2.3.4
        resp.extend_from_slice(&[
            0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x0E, 0x10, 0x00, 0x04, 1, 2, 3, 4,
        ]);
        clamp_response_ttls(&mut resp, 30);
        let ttl_off = resp.len() - 10;
        let clamped = u32::from_be_bytes([
            resp[ttl_off],
            resp[ttl_off + 1],
            resp[ttl_off + 2],
            resp[ttl_off + 3],
        ]);
        assert_eq!(clamped, 30);
    }
}
