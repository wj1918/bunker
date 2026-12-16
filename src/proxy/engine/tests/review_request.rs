use super::*;

// Tests for the security-review commits on the request path:
// * total deadlines for small request bodies and response heads, bounded
//   error writes (85f94d4)
// * the end of a head looked for only in newly arrived bytes (e165dff)
// * the last piece of a streamed chunked upload counted (067d4d5)
// * CONNECT with any body refused (a5b4183)
// * a user name or password in the request target refused (21ab7f1)

// ---- helpers ----

/// How reading (and, if it was streamed, pumping) one request ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Whole,
    TooLarge,
    Malformed,
    Closed,
}

/// What `read_and_pump` saw.
struct Run {
    end: End,
    /// Everything that would have gone upstream: the part `read_request`
    /// returned, then whatever `pump_request_body` forwarded.
    sent: Vec<u8>,
    /// What was left in the client's buffer (a pipelined next request).
    left: Vec<u8>,
}

/// Read one request from `pieces` (one read each) the way `proxy_forward`
/// does: `read_request` up to `stream_above` body bytes, then the rest
/// through `pump_request_body`.
fn read_and_pump(pieces: &[&[u8]], max_body: u64, stream_above: usize) -> Run {
    let mut client = MockConn::new(pieces.to_vec());
    let mut upstream = MockConn::new(vec![]);
    let mut acc = BytesMut::new();
    let end = block_on(async {
        let read =
            match read_request(&mut client, &mut acc, None, None, max_body, stream_above).await {
                Ok(read) => read,
                Err(RelayErr::TooLarge) => return End::TooLarge,
                Err(RelayErr::Malformed) => return End::Malformed,
                Err(RelayErr::Closed) => return End::Closed,
            };
        upstream.written.extend_from_slice(&read.bytes);
        match pump_request_body(
            &mut client,
            &mut upstream,
            &mut acc,
            read.rest,
            max_body,
            None,
            None,
        )
        .await
        {
            Ok(()) => End::Whole,
            Err(PumpErr::TooLarge) => End::TooLarge,
            Err(PumpErr::Malformed) => End::Malformed,
            Err(PumpErr::ClientGone) => End::Closed,
            Err(PumpErr::Upstream { .. }) => unreachable!("the mock upstream takes everything"),
        }
    });
    Run {
        end,
        sent: upstream.written,
        left: acc.to_vec(),
    }
}

/// Ways to deliver `head` followed by `rest`: the head alone, then `rest`
/// whole, cut in two at every point, and a byte at a time. (An empty read
/// would be EOF, so no piece is empty.)
fn deliveries<'a>(head: &'a [u8], rest: &'a [u8]) -> Vec<Vec<&'a [u8]>> {
    let mut out = vec![vec![head, rest]];
    for k in 1..rest.len() {
        out.push(vec![head, &rest[..k], &rest[k..]]);
    }
    let mut trickle = vec![head];
    trickle.extend(rest.chunks(1));
    out.push(trickle);
    out
}

/// A `Connect` whose tunnels do nothing but count themselves, for CONNECT
/// requests through `proxy_forward` (`ScriptConnect` refuses to tunnel).
#[derive(Clone)]
struct TunnelConnect(ScriptConnect);

thread_local! {
    static TUNNELS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl Connect for TunnelConnect {
    type Conn = SharedConn;
    async fn connect(&self, addr: SocketAddr) -> std::io::Result<SharedConn> {
        self.0.connect(addr).await
    }
    async fn tunnel(_: SharedConn, _: SharedConn, _: Option<Duration>) {
        TUNNELS.with(|n| n.set(n.get() + 1));
    }
}

/// Run `proxy_forward` for `client` with a connector that can tunnel.
/// Returns what the client received, the connects and the tunnels opened.
fn run_tunnel_cfg(
    client: SharedConn,
    upstreams: &[SharedConn],
    cfg: Arc<EngineConfig>,
) -> (String, usize, usize) {
    TUNNELS.with(|n| n.set(0));
    let connector = TunnelConnect(ScriptConnect::new(upstreams));
    let pool = new_pool(4, 16, Duration::ZERO, Duration::ZERO);
    block_on(proxy_forward(
        client.clone(),
        connector.clone(),
        cfg,
        "10.0.0.7".parse().unwrap(),
        pool,
    ));
    (
        client.written(),
        connector.0.connects(),
        TUNNELS.with(|n| n.get()),
    )
}

fn run_tunnel(requests: Vec<&[u8]>, upstreams: &[SharedConn]) -> (String, usize, usize) {
    run_tunnel_cfg(SharedConn::new(requests), upstreams, forward_test_config())
}

// ---- e165dff: the end of a head, wherever the reads split it ----

/// The request head is found, parsed exactly once, and cut at the right
/// place for every way of splitting it (and a pipelined request after it)
/// into three reads — the terminator `\r|\n|\r|\n` split at every boundary
/// included.
#[test]
fn request_head_split_into_three_reads_anywhere_is_parsed_once() {
    let head: &[u8] = b"GET http://h/ HTTP/1.1\r\nHost: h\r\nX-A: b\r\n\r\n";
    let next: &[u8] = b"GET /n HTTP/1.1\r\n";
    let all = [head, next].concat();
    for i in 1..all.len() {
        for j in i + 1..all.len() {
            HEAD_PARSES.with(|n| n.set(0));
            let mut conn = MockConn::new(vec![&all[..i], &all[i..j], &all[j..]]);
            let mut acc = BytesMut::new();
            let msg = block_on(relay_once(&mut conn, &mut acc, None, 0))
                .unwrap_or_else(|e| panic!("cut at {i},{j}: {e:?}"));
            assert_eq!(&msg[..], head, "cut at {i},{j}");
            assert_eq!(HEAD_PARSES.with(|n| n.get()), 1, "cut at {i},{j}");
            // The pipelined bytes that came in stay buffered.
            let have = all.len() - conn.reads.iter().map(Vec::len).sum::<usize>();
            assert_eq!(&acc[..], &all[head.len()..have], "cut at {i},{j}");
        }
    }
}

/// A long head (most of the size limit) followed by its terminator in
/// every possible split: found and parsed once.
#[test]
fn terminator_split_across_reads_after_a_long_prefix_is_found() {
    let mut head = b"GET http://h/ HTTP/1.1\r\nHost: h\r\n".to_vec();
    for i in 0..90 {
        head.extend_from_slice(format!("X-Pad-{i}: {}\r\n", "v".repeat(600)).as_bytes());
    }
    head.extend_from_slice(b"\r\n");
    assert!(head.len() > 50_000 && head.len() < MAX_HEAD_BYTES);
    // The last four bytes are `\r\n\r\n`; cut them in every one of the 2^3
    // ways, after a prefix that arrives in one read.
    let (prefix, tail) = head.split_at(head.len() - 4);
    for mask in 0u8..8 {
        let mut pieces: Vec<&[u8]> = vec![prefix];
        let mut from = 0;
        for cut in 1..4 {
            if mask & (1 << (cut - 1)) != 0 {
                pieces.push(&tail[from..cut]);
                from = cut;
            }
        }
        pieces.push(&tail[from..]);
        HEAD_PARSES.with(|n| n.set(0));
        let mut conn = MockConn::new(pieces.clone());
        let mut acc = BytesMut::new();
        let msg = block_on(relay_once(&mut conn, &mut acc, None, 0))
            .unwrap_or_else(|e| panic!("{pieces:?}: {e:?}"));
        assert_eq!(msg.len(), head.len());
        assert_eq!(HEAD_PARSES.with(|n| n.get()), 1, "split mask {mask}");
    }
    // The prefix alone ending in `\r\n\r` and then `\n`, and `\r\n` + `\r\n`.
    for cut in [1, 2, 3] {
        let (a, b) = head.split_at(head.len() - cut);
        HEAD_PARSES.with(|n| n.set(0));
        let mut conn = MockConn::new(vec![a, b]);
        let mut acc = BytesMut::new();
        assert!(block_on(relay_once(&mut conn, &mut acc, None, 0)).is_ok());
        assert_eq!(HEAD_PARSES.with(|n| n.get()), 1, "cut {cut} from the end");
    }
}

/// A bare LF anywhere in a request head — as the first byte, in the
/// request line, in a header, as the empty line, right after a CRLF — is
/// refused however the reads split it, and as soon as it has arrived.
#[test]
fn bare_lf_in_a_request_head_is_refused_at_every_split() {
    let bad: [&[u8]; 6] = [
        b"\nGET http://h/ HTTP/1.1\r\nHost: h\r\n\r\n",
        b"GET http://h/ HTTP/1.1\nHost: h\r\n\r\n",
        b"GET http://h/ HTTP/1.1\r\nHost: h\n\r\n",
        b"GET http://h/ HTTP/1.1\r\nHost: h\r\n\n",
        b"GET http://h/ HTTP/1.1\n\n",
        b"GET http://h/ HTTP/1.1\r\nHost: h\r\n\nX: y\r\n\r\n",
    ];
    for raw in bad {
        let bare = (0..raw.len())
            .find(|&p| raw[p] == b'\n' && (p == 0 || raw[p - 1] != b'\r'))
            .unwrap();
        let mut splits: Vec<Vec<usize>> = vec![vec![]];
        for i in 1..raw.len() {
            splits.push(vec![i]);
            for j in i + 1..raw.len() {
                splits.push(vec![i, j]);
            }
        }
        splits.push((1..raw.len()).collect()); // a byte at a time
        for cuts in splits {
            let mut bounds = vec![0];
            bounds.extend(&cuts);
            bounds.push(raw.len());
            let pieces: Vec<&[u8]> = bounds.windows(2).map(|w| &raw[w[0]..w[1]]).collect();
            // The read the bare LF arrives in, and how many come after it.
            let with_lf = bounds.windows(2).position(|w| w[0] <= bare && bare < w[1]);
            let after = pieces.len() - with_lf.unwrap() - 1;
            let mut conn = MockConn::new(pieces);
            let mut acc = BytesMut::new();
            let result = block_on(relay_once(&mut conn, &mut acc, None, 0));
            assert!(
                matches!(result, Err(RelayErr::Malformed)),
                "{raw:?} cut at {cuts:?}: {result:?}"
            );
            assert_eq!(conn.reads.len(), after, "{raw:?} cut at {cuts:?}");
        }
    }
}

/// A response head split into three reads anywhere — its terminator at
/// every boundary included — is found and relayed unchanged.
#[test]
fn response_head_split_into_three_reads_anywhere_is_relayed() {
    for i in 1..OK_2.len() {
        for j in i + 1..OK_2.len() {
            let upstream = SharedConn::new(vec![&OK_2[..i], &OK_2[i..j], &OK_2[j..]]);
            let (client, _) = run_forward_test(vec![GET], std::slice::from_ref(&upstream));
            assert_eq!(client.as_bytes(), OK_2, "cut at {i},{j}");
        }
    }
}

/// After an interim response the search for the final head starts over,
/// whether the final head came in the same read as the interim one, in part
/// or whole, or later.
#[test]
fn final_response_head_after_an_interim_one_is_found_at_every_split() {
    let resp: &[u8] =
        b"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK";
    let mut cases: Vec<Vec<&[u8]>> = vec![vec![resp]];
    for k in 1..resp.len() {
        cases.push(vec![&resp[..k], &resp[k..]]);
    }
    for pieces in cases {
        let upstream = SharedConn::new(pieces.clone());
        let (client, _) = run_forward_test(vec![GET], std::slice::from_ref(&upstream));
        assert_eq!(client.as_bytes(), resp, "{pieces:?}");
    }
}

/// A bare LF in a response head gets a 502 however the reads split it.
#[test]
fn bare_lf_in_a_response_head_gets_502_at_every_split() {
    let bad: [&[u8]; 4] = [
        b"HTTP/1.1 200 OK\nContent-Length: 2\r\n\r\nOK",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\n\r\nOK",
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\nOK",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\nHTTP/1.1 200 OK\r\n\r\n",
    ];
    for raw in bad {
        let mut cases: Vec<Vec<&[u8]>> = vec![vec![raw], raw.chunks(1).collect()];
        for k in 1..raw.len() {
            cases.push(vec![&raw[..k], &raw[k..]]);
        }
        for pieces in cases {
            let upstream = SharedConn::new(pieces.clone());
            let (client, _) = run_forward_test(vec![GET], std::slice::from_ref(&upstream));
            assert_eq!(client.as_bytes(), RESP_502, "{pieces:?}");
        }
    }
}

/// The head size limit holds however the head arrives: a head well over
/// `MAX_HEAD_BYTES` is refused when it trickles in, and must be when it
/// comes in one read as well.
#[test]
#[ignore = "BUG: a head over MAX_HEAD_BYTES is accepted if its end is in the read that crosses the limit (size checked only while incomplete)"]
fn request_head_over_the_size_limit_is_refused_however_it_arrives() {
    let mut head = b"GET http://h/ HTTP/1.1\r\nHost: h\r\nX-Big: ".to_vec();
    head.extend(std::iter::repeat_n(b'a', MAX_HEAD_BYTES + 4096));
    head.extend_from_slice(b"\r\n\r\n");
    // In 1 KiB reads: refused once more than the limit is buffered.
    let mut conn = MockConn::new(head.chunks(1024).collect());
    let mut acc = BytesMut::new();
    let result = block_on(relay_once(&mut conn, &mut acc, None, 0));
    assert!(matches!(result, Err(RelayErr::Closed)), "{result:?}");
    // In one read: should be refused too.
    let mut conn = MockConn::new(vec![&head]);
    let mut acc = BytesMut::new();
    let result = block_on(relay_once(&mut conn, &mut acc, None, 0));
    assert!(result.is_err(), "a {}-byte head was accepted", head.len());
}

// ---- 067d4d5 and the body limit: at, under and over it ----

/// Content-Length: a body exactly at the limit, or under it, is forwarded
/// whole however it arrives and whether it is read whole or streamed; one
/// byte over is refused before any of it is read. 0 means unlimited.
#[test]
fn content_length_body_at_under_and_over_the_limit() {
    let head: &[u8] = b"POST http://h/ HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n";
    let body: &[u8] = b"0123456789";
    let next: &[u8] = b"GET /n HTTP/1.1\r\n";
    let rest = [body, next].concat();
    for pieces in deliveries(head, &rest) {
        for stream_above in [usize::MAX, 10, 9, 4, 0] {
            for max_body in [0, 9, 10, 11] {
                let run = read_and_pump(&pieces, max_body, stream_above);
                let ctx = format!(
                    "{} pieces, stream above {stream_above}, max {max_body}",
                    pieces.len()
                );
                if max_body == 9 {
                    assert_eq!(run.end, End::TooLarge, "{ctx}");
                    assert!(run.sent.is_empty(), "{ctx}");
                } else {
                    assert_eq!(run.end, End::Whole, "{ctx}");
                    assert_eq!(run.sent, [head, body].concat(), "{ctx}");
                    assert!(next.starts_with(&run.left), "{ctx}: {:?}", run.left);
                }
            }
        }
    }
    // Head and body in one read.
    let one = [head, body].concat();
    assert_eq!(read_and_pump(&[&one], 10, 4).end, End::Whole);
    assert_eq!(read_and_pump(&[&one], 9, 4).end, End::TooLarge);
}

/// Chunked (the limit counts the body as sent, framing included): a body
/// exactly at the limit is forwarded, one byte over is refused — also when
/// that last byte is the final CRLF of the terminator, when the overflow
/// arrives in the final piece of a streamed upload, with chunk extensions,
/// with trailers, and an empty body. 0 means unlimited.
#[test]
fn chunked_body_at_under_and_over_the_limit_whatever_the_split() {
    let head: &[u8] = b"POST http://h/ HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";
    let next: &[u8] = b"GET /n HTTP/1.1\r\n";
    let bodies: [&[u8]; 5] = [
        b"5\r\nhello\r\n0\r\n\r\n",
        b"5;name=value\r\nhello\r\n3;x\r\nabc\r\n0\r\n\r\n",
        b"5\r\nhello\r\n0\r\nX-Trailer: 1\r\nX-Other: two\r\n\r\n",
        b"a\r\n0123456789\r\n0;last\r\nT: v\r\n\r\n",
        b"0\r\n\r\n",
    ];
    for body in bodies {
        let wire = body.len() as u64;
        let rest = [body, next].concat();
        for pieces in deliveries(head, &rest) {
            for stream_above in [usize::MAX, 0, 1, 4, 9] {
                for max_body in [0, wire - 1, wire, wire + 1] {
                    let run = read_and_pump(&pieces, max_body, stream_above);
                    let ctx = format!(
                        "{:?} in {} pieces, stream above {stream_above}, max {max_body}",
                        String::from_utf8_lossy(body),
                        pieces.len()
                    );
                    if max_body == wire - 1 {
                        assert_eq!(run.end, End::TooLarge, "{ctx}");
                        // The upstream never gets the whole body.
                        assert!(run.sent.len() < head.len() + body.len(), "{ctx}");
                    } else {
                        assert_eq!(run.end, End::Whole, "{ctx}");
                        assert_eq!(run.sent, [head, body].concat(), "{ctx}");
                        assert!(next.starts_with(&run.left), "{ctx}: {:?}", run.left);
                    }
                }
            }
        }
    }
}

/// Through the proxy, with the real 64 KiB streaming threshold: a streamed
/// chunked upload whose final piece (last data, extension, trailers and
/// terminator) takes it exactly to the limit is forwarded; one byte less of
/// limit and it gets 413 without the upstream seeing its end.
#[test]
fn streamed_chunked_upload_ending_exactly_at_the_limit() {
    let chunk = {
        let mut c = b"7530\r\n".to_vec(); // 30000 bytes
        c.extend(std::iter::repeat_n(b'y', 30_000));
        c.extend_from_slice(b"\r\n");
        c
    };
    let last = [&chunk[..], b"3;ext=1\r\nabc\r\n0\r\nX-T: 1\r\n\r\n"].concat();
    let head: &[u8] =
        b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";
    let wire = (3 * chunk.len() + last.len()) as u64;
    for (limit, ok) in [(wire, true), (wire + 1, true), (wire - 1, false), (0, true)] {
        let client = SharedConn::new(vec![head, &chunk, &chunk, &chunk, &last]);
        let upstream = SharedConn::new(vec![OK_2]);
        let cfg = Arc::new(EngineConfig {
            max_request_body_bytes: limit,
            ..forward_test_engine_config()
        });
        let (received, connector) = run_forward_cfg(client, std::slice::from_ref(&upstream), cfg);
        assert_eq!(connector.connects(), 1, "limit {limit}");
        let sent = upstream.written();
        if ok {
            assert_eq!(received.as_bytes(), OK_2, "limit {limit}");
            assert!(sent.ends_with("0\r\nX-T: 1\r\n\r\n"), "limit {limit}");
        } else {
            assert_eq!(received.as_bytes(), RESP_413, "limit {limit}");
            assert!(!sent.contains("X-T: 1"), "limit {limit}");
        }
    }
}

/// max_request_body_bytes 0 is unlimited for large streamed uploads of
/// both kinds.
#[test]
fn no_limit_forwards_large_streamed_uploads_of_both_kinds() {
    let piece = vec![b'x'; 50_000];
    let upstream = SharedConn::new(vec![OK_2]);
    let client = SharedConn::new(vec![UPLOAD_HEAD, &piece, &piece, &piece, &piece]);
    let (received, _) = run_forward_with(client, std::slice::from_ref(&upstream));
    assert_eq!(received.as_bytes(), OK_2);
    assert!(upstream.written().ends_with(&"x".repeat(200_000)));

    let chunk = {
        let mut c = b"c350\r\n".to_vec(); // 50000 bytes
        c.extend(std::iter::repeat_n(b'z', 50_000));
        c.extend_from_slice(b"\r\n");
        c
    };
    let upstream = SharedConn::new(vec![OK_2]);
    let client = SharedConn::new(vec![
        b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n",
        &chunk,
        &chunk,
        &chunk,
        &chunk,
        b"0\r\n\r\n",
    ]);
    let (received, _) = run_forward_with(client, std::slice::from_ref(&upstream));
    assert_eq!(received.as_bytes(), OK_2);
    assert_eq!(upstream.written().matches("c350\r\n").count(), 4);
    assert!(upstream.written().ends_with("\r\n0\r\n\r\n"));
}

/// A body of exactly `stream_above` bytes is read whole; one more and the
/// rest is left to be streamed.
#[test]
fn body_of_exactly_the_streaming_threshold_is_read_whole() {
    for (len, whole) in [(10usize, true), (11, false)] {
        let head = format!("POST http://h/ HTTP/1.1\r\nHost: h\r\nContent-Length: {len}\r\n\r\n");
        let body = vec![b'b'; len];
        let mut conn = MockConn::new(vec![head.as_bytes(), &body[..3], &body[3..]]);
        let mut acc = BytesMut::new();
        let read = block_on(read_request(&mut conn, &mut acc, None, None, 0, 10)).unwrap();
        assert_eq!(matches!(read.rest, BodyRest::Complete), whole, "{len}");
        if whole {
            assert_eq!(read.bytes.len(), head.len() + len);
        } else {
            // Handed over as soon as the head is in; nothing of the body
            // was waited for.
            assert_eq!(read.bytes.len(), head.len());
            assert!(matches!(read.rest, BodyRest::Length(n) if n as usize == len));
            assert_eq!(conn.reads.len(), 2);
        }
    }
}

/// A Content-Length too large to address is refused, not wrapped around,
/// even with no size limit.
#[test]
fn content_length_beyond_addressable_memory_is_refused() {
    let head: &[u8] =
        b"POST http://h/ HTTP/1.1\r\nHost: h\r\nContent-Length: 18446744073709551615\r\n\r\n";
    let mut conn = MockConn::new(vec![head, b"abc"]);
    let mut acc = BytesMut::new();
    let result = block_on(read_request(&mut conn, &mut acc, None, None, 0, usize::MAX));
    assert!(matches!(result, Err(RelayErr::Malformed)));
}

// ---- 85f94d4: total deadlines ----

/// A small body that arrives within its deadline is accepted, and each
/// wait is given only what is left of the deadline, not the whole of it.
#[test]
fn small_body_arriving_in_time_is_accepted_and_waits_shrink() {
    let head: &[u8] = b"POST http://h/ HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n\r\n";
    let limit = Duration::from_secs(30);
    let each = Duration::from_millis(3);
    let mut conn = SharedConn::new(vec![head, b"ab", b"cd", b"ef"]).slow_reads(each);
    let mut acc = BytesMut::new();
    let (msg, _) = block_on(relay_once_with_metadata(
        &mut conn,
        &mut acc,
        None,
        Some(limit),
        0,
    ))
    .unwrap();
    assert_eq!(msg.len(), head.len() + 6);
    let waits = conn.timed_reads();
    assert_eq!(waits.len(), 3, "{waits:?}");
    assert!(waits[0] <= limit);
    for pair in waits.windows(2) {
        // Each read took at least `each`, and that came off the next wait.
        assert!(pair[1] + each <= pair[0], "{waits:?}");
    }
}

/// The body's deadline starts when the head is in: a head that took
/// longer than the body limit doesn't use any of the body's time.
#[test]
fn body_deadline_starts_after_the_head() {
    let head: &[u8] = b"POST http://h/ HTTP/1.1\r\nHost: h\r\nContent-Length: 3\r\n\r\n";
    let mut pieces: Vec<&[u8]> = head.chunks(head.len() / 4 + 1).collect();
    assert!(pieces.len() >= 4);
    pieces.push(b"abc");
    // Four head reads of 15 ms each: at least 60 ms, twice the body limit.
    let mut conn = SharedConn::new(pieces).slow_reads(Duration::from_millis(15));
    let mut acc = BytesMut::new();
    let result = block_on(relay_once_with_metadata(
        &mut conn,
        &mut acc,
        None,
        Some(Duration::from_millis(30)),
        0,
    ));
    assert!(result.is_ok(), "{:?}", result.err());
}

/// A small chunked body trickled in is cut off by the same total deadline.
#[test]
fn trickled_chunked_body_hits_its_total_deadline() {
    let head: &[u8] = b"POST http://h/ HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n";
    let mut pieces: Vec<&[u8]> = vec![head];
    pieces.extend(std::iter::repeat_n(&b"1\r\nx\r\n"[..], 10));
    pieces.push(b"0\r\n\r\n");
    // Each read is well inside the limit; all of them together are not.
    let mut conn = SharedConn::new(pieces).slow_reads(Duration::from_millis(10));
    let mut acc = BytesMut::new();
    let result = block_on(relay_once_with_metadata(
        &mut conn,
        &mut acc,
        None,
        Some(Duration::from_millis(40)),
        0,
    ));
    assert!(matches!(result, Err(RelayErr::Closed)), "{result:?}");
    assert!(conn.unread() > 0, "gave up before the body was in");
}

/// Through the proxy: a client trickling a small body is dropped without a
/// response, and nothing is sent upstream.
#[test]
fn proxy_drops_a_client_trickling_a_small_body() {
    let head: &[u8] =
        b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nContent-Length: 10\r\n\r\n";
    let mut pieces: Vec<&[u8]> = vec![head];
    pieces.extend(std::iter::repeat_n(&b"x"[..], 10));
    let client = SharedConn::new(pieces).slow_reads(Duration::from_millis(10));
    let upstream = SharedConn::new(vec![OK_2]);
    let cfg = Arc::new(EngineConfig {
        client_idle_timeout: Duration::from_millis(40),
        ..forward_test_engine_config()
    });
    let (received, connector) = run_forward_cfg(client.clone(), &[upstream], cfg);
    assert_eq!(received, "");
    assert_eq!(connector.connects(), 0);
    assert!(client.unread() > 0);
}

/// The part of a body streamed after the first 64 KiB is bounded per wait,
/// not in total: every read gets the full idle limit.
#[test]
fn streamed_part_of_a_body_gets_the_full_limit_for_each_wait() {
    let piece = vec![b'x'; 50_000];
    let upstream = SharedConn::new(vec![OK_2]);
    let client = SharedConn::new(vec![UPLOAD_HEAD, &piece, &piece, &piece, &piece]);
    let (received, _) = run_forward_cfg(
        client.clone(),
        std::slice::from_ref(&upstream),
        forward_test_config_with_timeouts(),
    );
    assert_eq!(received.as_bytes(), OK_2);
    let waits = client.timed_reads();
    assert_eq!(waits.len(), 4, "{waits:?}"); // the four body pieces
    assert!(
        waits.iter().all(|w| *w == Duration::from_secs(9)),
        "{waits:?}"
    );
}

/// The response head's deadline covers interim responses too: an origin
/// sending one 1xx after another (fewer than the interim cap) can't keep
/// the request open past it.
#[test]
fn interim_responses_count_toward_the_response_head_deadline() {
    let mut script: Vec<&[u8]> =
        std::iter::repeat_n(&b"HTTP/1.1 102 Processing\r\n\r\n"[..], 10).collect();
    script.push(OK_2);
    let upstream = SharedConn::new(script).slow_reads(Duration::from_millis(10));
    let cfg = Arc::new(EngineConfig {
        upstream_read_timeout: Duration::from_millis(40),
        ..forward_test_engine_config()
    });
    let (client, connector) = run_forward_cfg(
        SharedConn::new(vec![GET]),
        std::slice::from_ref(&upstream),
        cfg,
    );
    assert_eq!(client.as_bytes(), RESP_504);
    assert_eq!(connector.connects(), 1);
    assert!(upstream.unread() > 0);
}

/// A response head that arrives in time is relayed, and each wait for it
/// gets only what is left of the deadline.
#[test]
fn response_head_arriving_in_time_is_relayed_and_waits_shrink() {
    let each = Duration::from_millis(3);
    let upstream = SharedConn::new(OK_2.chunks(10).collect()).slow_reads(each);
    let cfg = Arc::new(EngineConfig {
        upstream_read_timeout: Duration::from_secs(30),
        ..forward_test_engine_config()
    });
    let (client, _) = run_forward_cfg(
        SharedConn::new(vec![GET]),
        std::slice::from_ref(&upstream),
        cfg,
    );
    assert_eq!(client.as_bytes(), OK_2);
    let waits = upstream.timed_reads();
    // The head ends in the last of the reads; all before it are head reads.
    let head_reads = OK_2.len().div_ceil(10) - 1;
    assert!(waits.len() >= head_reads, "{waits:?}");
    for pair in waits[..head_reads].windows(2) {
        assert!(pair[1] + each <= pair[0], "{waits:?}");
    }
}

// ---- 85f94d4: bounded writes ----

/// Every error response goes out with a bounded write: a client that never
/// reads it doesn't hold the connection. (Unbounded, `block_on` would spin
/// forever on the stalled write.)
#[test]
fn every_error_response_to_a_client_that_does_not_read_is_bounded() {
    let cases: [(&str, &[u8], EngineConfig, Vec<SharedConn>); 6] = [
        (
            "400 malformed",
            b"GET http://93.184.216.34/ HTTP/1.1\nHost: h\r\n\r\n",
            forward_test_engine_config(),
            vec![],
        ),
        (
            "400 user name",
            b"GET http://u:p@93.184.216.34/ HTTP/1.1\r\nHost: h\r\n\r\n",
            forward_test_engine_config(),
            vec![],
        ),
        (
            "400 CONNECT with a body",
            b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: h\r\nContent-Length: 2\r\n\r\nhi",
            forward_test_engine_config(),
            vec![],
        ),
        (
            "413",
            b"POST http://93.184.216.34/ HTTP/1.1\r\nHost: h\r\nContent-Length: 6\r\n\r\nabcdef",
            EngineConfig {
                max_request_body_bytes: 5,
                ..forward_test_engine_config()
            },
            vec![],
        ),
        (
            "502",
            GET, // no upstream to connect to
            forward_test_engine_config(),
            vec![],
        ),
        (
            "504",
            GET,
            EngineConfig {
                upstream_read_timeout: Duration::from_secs(5),
                ..forward_test_engine_config()
            },
            vec![SharedConn::new(vec![]).stalling()],
        ),
    ];
    for (name, request, cfg, upstreams) in cases {
        let client = SharedConn::new(vec![request]).stalling_writes_after(0);
        let (written, _, tunnels) = run_tunnel_cfg(client, &upstreams, Arc::new(cfg));
        assert_eq!(written, "", "{name}");
        assert_eq!(tunnels, 0, "{name}");
    }
}

/// The 100 Continue go-ahead is a bounded write too, for sized and chunked
/// bodies alike.
#[test]
fn continue_to_a_client_that_does_not_read_is_bounded() {
    let heads: [&[u8]; 2] = [
        b"POST http://h/ HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n",
        b"POST http://h/ HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\n\r\n",
    ];
    for head in heads {
        let mut conn =
            SharedConn::new(vec![head, b"5\r\nhello\r\n0\r\n\r\n"]).stalling_writes_after(0);
        let mut acc = BytesMut::new();
        let result = block_on(read_request(
            &mut conn,
            &mut acc,
            None,
            Some(Duration::from_secs(5)),
            0,
            usize::MAX,
        ));
        assert!(matches!(result, Err(RelayErr::Closed)));
        assert_eq!(conn.unread(), 1, "the body was never read");
    }
}

/// The CONNECT 200 is a bounded write: a client that doesn't read it gets
/// no tunnel and doesn't hold the connection.
#[test]
fn connect_ok_to_a_client_that_does_not_read_is_bounded() {
    let client = SharedConn::new(vec![
        b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n",
    ])
    .stalling_writes_after(0);
    let upstream = SharedConn::new(vec![]);
    let (written, connects, tunnels) = run_tunnel_cfg(
        client,
        std::slice::from_ref(&upstream),
        forward_test_config_with_timeouts(),
    );
    assert_eq!(written, "");
    assert_eq!(connects, 1);
    assert_eq!(tunnels, 0);
}

/// Bytes pipelined after a CONNECT head are a bounded write to the
/// upstream: one that doesn't take them gets no tunnel.
#[test]
fn bytes_pipelined_after_connect_to_a_stalled_upstream_are_bounded() {
    let client = SharedConn::new(vec![
        b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n\x16\x03\x01hello",
    ]);
    let upstream = SharedConn::new(vec![]).stalling_writes_after(0);
    let (written, connects, tunnels) = run_tunnel_cfg(
        client,
        std::slice::from_ref(&upstream),
        forward_test_config_with_timeouts(),
    );
    assert_eq!(written.as_bytes(), CONNECT_OK);
    assert_eq!(connects, 1);
    assert_eq!(tunnels, 0);
    assert_eq!(upstream.written(), "");
}

// ---- a5b4183: CONNECT with a body ----

/// A CONNECT with no body — no framing headers, or Content-Length: 0 —
/// still opens its tunnel; bytes pipelined after its head (a TLS
/// ClientHello) are not a body and go to the upstream.
#[test]
fn connect_without_a_body_opens_the_tunnel() {
    let cases: [(&[u8], &str); 3] = [
        (
            b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n",
            "",
        ),
        (
            b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\nContent-Length: 0\r\n\r\n",
            "",
        ),
        (
            b"CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n\x16\x03\x01hello",
            "\x16\x03\x01hello",
        ),
    ];
    for (request, early) in cases {
        let upstream = SharedConn::new(vec![]);
        let (written, connects, tunnels) =
            run_tunnel(vec![request], std::slice::from_ref(&upstream));
        let ctx = String::from_utf8_lossy(request);
        assert_eq!(written.as_bytes(), CONNECT_OK, "{ctx}");
        assert_eq!((connects, tunnels), (1, 1), "{ctx}");
        assert_eq!(upstream.written(), early, "{ctx}");
    }
}

/// A CONNECT carrying any body — one byte, small, arriving in a later
/// read, exactly at and above the streaming threshold, chunked (even an
/// empty chunked body) — is refused with 400, and nothing is connected.
#[test]
fn connect_with_any_body_is_refused() {
    const H: &str = "CONNECT 93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n";
    let at_threshold = vec![b'b'; STREAM_BODY_ABOVE];
    let big = vec![b'b'; 50_000];
    let cl = |n: usize| format!("{H}Content-Length: {n}\r\n\r\n").into_bytes();
    let chunked = format!("{H}Transfer-Encoding: chunked\r\n\r\n").into_bytes();
    let (one, five, thresh, large) = (cl(1), cl(5), cl(STREAM_BODY_ABOVE), cl(100_000));
    let five_with_body = [&five[..], b"hello"].concat();
    let cases: Vec<(&str, Vec<&[u8]>)> = vec![
        ("one byte", vec![&one, b"x"]),
        ("small, with the head", vec![&five_with_body]),
        ("small, later", vec![&five, b"hel", b"lo"]),
        ("at the threshold", vec![&thresh, &at_threshold]),
        ("over the threshold", vec![&large, &big]),
        ("empty chunked", vec![&chunked, b"0\r\n\r\n"]),
        ("chunked", vec![&chunked, b"5\r\nhello\r\n0\r\n\r\n"]),
    ];
    for (name, pieces) in cases {
        let (written, connects, tunnels) = run_tunnel(pieces, &[]);
        assert_eq!(written.as_bytes(), RESP_400, "{name}");
        assert_eq!((connects, tunnels), (0, 0), "{name}");
    }
    // A body over the size limit is a 413, and still no tunnel.
    let client = SharedConn::new(vec![&five, b"hello"]);
    let cfg = Arc::new(EngineConfig {
        max_request_body_bytes: 4,
        ..forward_test_engine_config()
    });
    let (written, connects, tunnels) = run_tunnel_cfg(client, &[], cfg);
    assert_eq!(written.as_bytes(), RESP_413);
    assert_eq!((connects, tunnels), (0, 0));
    // A body announced but never sent: the connection just ends.
    let (written, connects, tunnels) = run_tunnel(vec![&five, b"he"], &[]);
    assert_eq!(written, "");
    assert_eq!((connects, tunnels), (0, 0));
}

// ---- 21ab7f1: user name or password in the target ----

/// A user name or password in an absolute-form target, a Host header or a
/// CONNECT authority, in any of its forms, gets a 400 and nothing is
/// connected — in particular not the host named before the `@`.
#[test]
fn userinfo_in_any_request_target_gets_400_without_connecting() {
    let requests: [&[u8]; 12] = [
        b"GET http://user@93.184.216.34/ HTTP/1.1\r\nHost: h\r\n\r\n",
        b"GET http://user:pass@93.184.216.34/ HTTP/1.1\r\nHost: h\r\n\r\n",
        b"GET http://:@93.184.216.34/ HTTP/1.1\r\nHost: h\r\n\r\n",
        b"GET http://@93.184.216.34/ HTTP/1.1\r\nHost: h\r\n\r\n",
        b"GET http://93.184.216.34:80@1.1.1.1/ HTTP/1.1\r\nHost: h\r\n\r\n",
        b"GET http://u%40x@93.184.216.34/ HTTP/1.1\r\nHost: h\r\n\r\n",
        b"GET HTTP://user@93.184.216.34 HTTP/1.1\r\nHost: h\r\n\r\n",
        b"GET http://user@93.184.216.34?q HTTP/1.1\r\nHost: h\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: user@93.184.216.34\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: u:p@93.184.216.34:8080\r\n\r\n",
        b"CONNECT user:pass@93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n",
        b"CONNECT :@93.184.216.34:443 HTTP/1.1\r\nHost: 93.184.216.34:443\r\n\r\n",
    ];
    for request in requests {
        let upstream = SharedConn::new(vec![OK_2]);
        let (written, connects, tunnels) =
            run_tunnel(vec![request], std::slice::from_ref(&upstream));
        let ctx = String::from_utf8_lossy(request);
        assert_eq!(written.as_bytes(), RESP_400, "{ctx}");
        assert_eq!((connects, tunnels), (0, 0), "{ctx}");
    }
}

/// An `@` after the authority — in the path, the query or the fragment —
/// is not a user name: the request is forwarded, with its path intact.
#[test]
fn at_sign_in_the_path_or_query_is_forwarded() {
    let cases: [(&[u8], &str); 4] = [
        (
            b"GET http://93.184.216.34/a@b?c=@d HTTP/1.1\r\nHost: h\r\n\r\n",
            "GET /a@b?c=@d HTTP/1.1\r\nHost: 93.184.216.34\r\n",
        ),
        (
            b"GET http://93.184.216.34?q=u@x HTTP/1.1\r\nHost: h\r\n\r\n",
            "GET /?q=u@x HTTP/1.1\r\nHost: 93.184.216.34\r\n",
        ),
        (
            b"GET http://93.184.216.34:8080#u@x HTTP/1.1\r\nHost: h\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: 93.184.216.34:8080\r\n",
        ),
        (
            b"GET /p/@me HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n",
            "GET /p/@me HTTP/1.1\r\nHost: 93.184.216.34\r\n",
        ),
    ];
    for (request, upstream_head) in cases {
        let upstream = SharedConn::new(vec![OK_2]);
        let (written, connects, _) = run_tunnel(vec![request], std::slice::from_ref(&upstream));
        let ctx = String::from_utf8_lossy(request);
        assert_eq!(written.as_bytes(), OK_2, "{ctx}");
        assert_eq!(connects, 1, "{ctx}");
        assert!(
            upstream.written().starts_with(upstream_head),
            "{ctx}: {}",
            upstream.written()
        );
    }
}
