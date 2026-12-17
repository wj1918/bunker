//! Tests for the response-path security review fixes: hop-by-hop response
//! headers and upstream 407s (`client_response_head`, `HOP_BY_HOP_RESPONSE`),
//! HTTP/1.0 clients and `Connection: close`, upstream connection reuse and
//! sharing, and a single `100 Continue`.

use super::*;

// ---------------------------------------------------------------- helpers

/// A second origin, for tests that switch targets.
const GET_B: &[u8] = b"GET http://93.184.216.35/b HTTP/1.1\r\nHost: 93.184.216.35\r\n\r\n";

/// A `GET` to the usual origin with `extra` header lines (each ending in CRLF).
fn get_with(extra: &str) -> Vec<u8> {
    format!("GET http://93.184.216.34/a HTTP/1.1\r\nHost: 93.184.216.34\r\n{extra}\r\n")
        .into_bytes()
}

/// A request with `method` to the usual origin, with `extra` header lines and
/// `body` after the head.
fn request(method: &str, version: &str, extra: &str, body: &str) -> Vec<u8> {
    format!(
        "{method} http://93.184.216.34/a HTTP/1.{version}\r\nHost: 93.184.216.34\r\n{extra}\r\n{body}"
    )
    .into_bytes()
}

fn text(bytes: &[u8]) -> &str {
    std::str::from_utf8(bytes).unwrap()
}

/// `client_response_head` applied, or the head unchanged when it says `None`
/// (which is what the client receives either way).
fn as_sent(head: &[u8], close: bool) -> String {
    match client_response_head(head, close) {
        Some(out) => String::from_utf8(out).unwrap(),
        None => text(head).to_owned(),
    }
}

/// Run one client connection against scripted upstreams with a pool the
/// test can inspect afterwards.
fn run_pooled(
    client: SharedConn,
    upstreams: &[SharedConn],
) -> (String, ScriptConnect, SharedPool<SharedConn>) {
    let connector = ScriptConnect::new(upstreams);
    let pool = new_pool(4, 16, Duration::ZERO, Duration::ZERO);
    block_on(proxy_forward(
        client.clone(),
        connector.clone(),
        forward_test_config(),
        "10.0.0.7".parse().unwrap(),
        Rc::clone(&pool),
    ));
    (client.written(), connector, pool)
}

/// `Title-Case` of a lower-case header name.
fn title_case(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut chars = part.chars();
            match chars.next() {
                Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
                None => String::new(),
            }
        })
        .collect::<Vec<_>>()
        .join("-")
}

// ------------------------------------------- client_response_head, directly

/// The list itself: the RFC 7230 §6.1 hop-by-hop set plus the proxy ones,
/// and not Transfer-Encoding (the body is relayed with its framing).
#[test]
fn hop_by_hop_response_list_is_the_expected_set() {
    let mut names: Vec<&str> = HOP_BY_HOP_RESPONSE.iter().map(|n| text(n)).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authentication-info",
            "proxy-connection",
            "te",
            "upgrade",
        ]
    );
    // Lower case, so the case-insensitive compare is the only one needed.
    assert!(HOP_BY_HOP_RESPONSE
        .iter()
        .all(|n| n.iter().all(|b| !b.is_ascii_uppercase())));
}

/// Every listed name is removed, however it is spelt and wherever it sits;
/// everything else stays as it was.
#[test]
fn every_hop_by_hop_response_header_is_stripped_in_any_case_and_position() {
    for name in HOP_BY_HOP_RESPONSE.iter().map(|n| text(n)) {
        for spelt in [name.to_owned(), name.to_ascii_uppercase(), title_case(name)] {
            let heads = [
                format!("HTTP/1.1 200 OK\r\n{spelt}: v\r\nX-A: 1\r\nContent-Length: 2\r\n\r\n"),
                format!("HTTP/1.1 200 OK\r\nX-A: 1\r\n{spelt}: v\r\nContent-Length: 2\r\n\r\n"),
                format!("HTTP/1.1 200 OK\r\nX-A: 1\r\nContent-Length: 2\r\n{spelt}: v\r\n\r\n"),
            ];
            for head in heads {
                assert_eq!(
                    as_sent(head.as_bytes(), false),
                    "HTTP/1.1 200 OK\r\nX-A: 1\r\nContent-Length: 2\r\n\r\n",
                    "{head:?}"
                );
                assert_eq!(
                    as_sent(head.as_bytes(), true),
                    "HTTP/1.1 200 OK\r\nX-A: 1\r\nContent-Length: 2\r\nConnection: close\r\n\r\n",
                    "{head:?}"
                );
            }
        }
    }
}

/// Names that merely start or end like a hop-by-hop one are end-to-end.
#[test]
fn lookalike_header_names_are_kept() {
    for name in [
        "Keep-Alive-Extra",
        "Upgrade-Insecure-Requests",
        "X-Upgrade",
        "Connections",
        "Connection-Id",
        "X-Connection",
        "Tex",
        "TE-Extra",
        "Proxy-Authenticate-X",
        "Proxy-Authorization",
        "Proxy-Connection-Id",
        "Transfer-Encoding",
        "Trailer",
    ] {
        let head = format!("HTTP/1.1 200 OK\r\n{name}: v\r\nContent-Length: 2\r\n\r\n");
        assert_eq!(client_response_head(head.as_bytes(), false), None, "{name}");
        assert_eq!(
            as_sent(head.as_bytes(), true),
            format!(
                "HTTP/1.1 200 OK\r\n{name}: v\r\nContent-Length: 2\r\nConnection: close\r\n\r\n"
            ),
            "{name}"
        );
    }
}

/// Headers named in `Connection` go too: several, in several `Connection`
/// headers, before or after them, with odd spacing and empty list items,
/// repeated, in any case. The framing headers can't be removed that way.
#[test]
fn headers_nominated_in_connection_are_stripped() {
    let cases: &[(&str, &str)] = &[
        (
            "Connection: X-A, X-B\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3\r\n",
            "X-C: 3\r\n",
        ),
        (
            "Connection: ,, X-A ,\t, x-b  ,\r\nX-A: 1\r\nX-B: 2\r\nX-C: 3\r\n",
            "X-C: 3\r\n",
        ),
        ("Connection:x-a\r\nX-A: 1\r\nX-C: 3\r\n", "X-C: 3\r\n"),
        (
            "connection: x-a\r\nX-A: 1\r\nCONNECTION: X-B\r\nX-B: 2\r\nX-C: 3\r\n",
            "X-C: 3\r\n",
        ),
        // Nominated header before the Connection header that names it.
        ("X-A: 1\r\nX-C: 3\r\nConnection: X-A\r\n", "X-C: 3\r\n"),
        // Every instance of a repeated nominated header.
        (
            "X-A: 1\r\nX-C: 3\r\nX-A: 2\r\nConnection: x-A\r\nx-a: 3\r\n",
            "X-C: 3\r\n",
        ),
        // An end-to-end header named in Connection is the hop's own now.
        (
            "Connection: Date\r\nDate: Mon, 01 Jan 2024 00:00:00 GMT\r\nX-C: 3\r\n",
            "X-C: 3\r\n",
        ),
        // `close` and `keep-alive` name no header that is present.
        ("Connection: close\r\nX-C: 3\r\n", "X-C: 3\r\n"),
        ("Connection:\r\nX-C: 3\r\n", "X-C: 3\r\n"),
        // Framing headers stay, whatever Connection says.
        (
            "Connection: Content-Length, TRANSFER-encoding ,X-A\r\nContent-Length: 2\r\nX-A: 1\r\n",
            "Content-Length: 2\r\n",
        ),
        (
            "Connection: \tcontent-length\t, transfer-encoding\r\nTransfer-Encoding: chunked\r\n",
            "Transfer-Encoding: chunked\r\n",
        ),
        // A nominated hop-by-hop name is gone either way.
        (
            "Connection: Keep-Alive, Upgrade\r\nKeep-Alive: t=5\r\nUpgrade: h2c\r\nX-C: 3\r\n",
            "X-C: 3\r\n",
        ),
    ];
    for (fields, kept) in cases {
        let head = format!("HTTP/1.1 200 OK\r\n{fields}\r\n");
        assert_eq!(
            as_sent(head.as_bytes(), false),
            format!("HTTP/1.1 200 OK\r\n{kept}\r\n"),
            "{fields:?}"
        );
        assert_eq!(
            as_sent(head.as_bytes(), true),
            format!("HTTP/1.1 200 OK\r\n{kept}Connection: close\r\n\r\n"),
            "{fields:?}"
        );
    }
}

/// The headers that stay keep their order, case, spacing and values byte for
/// byte (colons and hop-by-hop words in values, empty values, duplicates,
/// non-ASCII), and so does the status line.
#[test]
fn kept_headers_and_status_line_are_byte_exact() {
    let head: &[u8] = b"HTTP/1.1 299 Odd: Connection Reason\r\n\
        x-lower: a\r\n\
        X-Time: 12:00:01\r\n\
        Set-Cookie: a=1; Path=/\r\n\
        Keep-Alive: timeout=5\r\n\
        Set-Cookie: b=2\r\n\
        X-Empty:\r\n\
        X-NoSpace:v\r\n\
        X-Spaces:   v  w  \r\n\
        X-Note: connection, upgrade, close\r\n\
        Content-Type: text/plain; connection=x\r\n\
        X-Bytes: \xc3\xa9\xff\r\n\
        Proxy-Connection: keep-alive\r\n\
        Content-Length: 2\r\n\r\n";
    let expected: &[u8] = b"HTTP/1.1 299 Odd: Connection Reason\r\n\
        x-lower: a\r\n\
        X-Time: 12:00:01\r\n\
        Set-Cookie: a=1; Path=/\r\n\
        Set-Cookie: b=2\r\n\
        X-Empty:\r\n\
        X-NoSpace:v\r\n\
        X-Spaces:   v  w  \r\n\
        X-Note: connection, upgrade, close\r\n\
        Content-Type: text/plain; connection=x\r\n\
        X-Bytes: \xc3\xa9\xff\r\n\
        Content-Length: 2\r\n\r\n";
    assert_eq!(client_response_head(head, false).unwrap(), expected);
    let mut closing = expected[..expected.len() - 2].to_vec();
    closing.extend_from_slice(b"Connection: close\r\n\r\n");
    assert_eq!(client_response_head(head, true).unwrap(), closing);
}

/// A head with nothing to remove goes as it came (`None`: no copy, and the
/// head is written together with the first piece of the body).
#[test]
fn head_that_needs_no_change_is_left_alone() {
    let heads: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\n\r\n",
        b"HTTP/1.1 304 Not Modified\r\nETag: \"x\"\r\n\r\n",
        b"HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"x\"\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nX-Note: close\r\nVary: Upgrade, Connection\r\n\r\n",
    ];
    for head in heads {
        assert_eq!(client_response_head(head, false), None, "{}", text(head));
    }
}

/// Applying the rewrite to its own output changes nothing more, and there is
/// exactly one `Connection` header afterwards when closing, none otherwise.
#[test]
fn rewrite_is_idempotent_and_leaves_at_most_one_connection_header() {
    let heads: &[&[u8]] = &[
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nConnection: close, X-A\r\nX-A: 1\r\nContent-Length: 2\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nconnection: keep-alive\r\nCONNECTION: close\r\nKeep-Alive: t\r\n\r\n",
        b"HTTP/1.0 200 OK\r\nProxy-Connection: close\r\nTE: trailers\r\nX: y\r\n\r\n",
    ];
    for head in heads {
        for close in [false, true] {
            let once = as_sent(head, close);
            let connection_headers = once
                .split("\r\n")
                .filter(|l| l.to_ascii_lowercase().starts_with("connection:"))
                .collect::<Vec<_>>();
            if close {
                assert_eq!(connection_headers, ["Connection: close"], "{once}");
                assert_eq!(
                    client_response_head(once.as_bytes(), true).unwrap(),
                    once.as_bytes()
                );
            } else {
                assert!(connection_headers.is_empty(), "{once}");
                assert_eq!(client_response_head(once.as_bytes(), false), None);
            }
            assert!(once.ends_with("\r\n\r\n") && !once.ends_with("\r\n\r\n\r\n"));
        }
    }
}

// ------------------------------------- rewritten heads with every body kind

/// A stripped head, then a Content-Length body: the head itself split across
/// reads, the body arriving in pieces. Everything arrives, and the upstream
/// is still reused.
#[test]
fn stripped_head_with_a_length_body_in_pieces_arrives_intact() {
    let upstream = SharedConn::new(vec![
        b"HTTP/1.1 200 OK\r\nKeep-Alive: timeout=5\r\nContent-",
        b"Length: 10\r\nConnection: keep-alive\r\n\r\n0123",
        b"456",
        b"789",
        OK_2,
    ]);
    let (client, connector) = run_forward_test(vec![GET, GET], &[upstream]);
    assert_eq!(
        client,
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n0123456789{}",
            text(OK_2)
        )
    );
    assert_eq!(connector.connects(), 1);
}

#[test]
fn stripped_head_with_a_chunked_body_in_pieces_arrives_intact() {
    let upstream = SharedConn::new(vec![
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: Keep-Alive, X-Hop\r\n\
          X-Hop: 1\r\n\r\n5\r\nhe",
        b"llo\r\n0",
        b"\r\nX-Trailer: t\r\n",
        b"\r\n",
        OK_2,
    ]);
    let (client, connector) = run_forward_test(vec![GET, GET], &[upstream]);
    assert_eq!(
        client,
        format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
             5\r\nhello\r\n0\r\nX-Trailer: t\r\n\r\n{}",
            text(OK_2)
        )
    );
    assert_eq!(connector.connects(), 1);
}

/// A body delimited by the upstream closing: the head is stripped (including
/// the upstream's `Connection: close`), the body runs to the close, and then
/// the client connection closes; the next request is not served.
#[test]
fn stripped_head_with_a_close_delimited_body_arrives_intact() {
    let upstream = SharedConn::new(vec![
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nProxy-Connection: close\r\nX-A: 1\r\n\r\npart1",
        b"part2",
    ]);
    let spare = SharedConn::new(vec![OK_2]);
    let (client, connector) = run_forward_test(vec![GET, GET], &[upstream, spare.clone()]);
    assert_eq!(client, "HTTP/1.1 200 OK\r\nX-A: 1\r\n\r\npart1part2");
    assert_eq!(connector.connects(), 1);
    assert_eq!(spare.written(), "");
}

/// Bodiless responses (HEAD, 204, 304) with hop-by-hop headers: stripped,
/// nothing else sent, and the upstream reused.
#[test]
fn stripped_bodiless_responses_keep_the_upstream_reusable() {
    let head_req: &[u8] = b"HEAD http://93.184.216.34/a HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n";
    let cases: [(&[u8], &[u8], &str); 3] = [
        (
            head_req,
            b"HTTP/1.1 200 OK\r\nContent-Length: 1256\r\nKeep-Alive: timeout=5\r\n\
              Connection: Keep-Alive\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1256\r\n\r\n",
        ),
        (
            GET,
            b"HTTP/1.1 204 No Content\r\nProxy-Authentication-Info: x\r\nX-A: 1\r\n\r\n",
            "HTTP/1.1 204 No Content\r\nX-A: 1\r\n\r\n",
        ),
        (
            GET,
            b"HTTP/1.1 304 Not Modified\r\nETag: \"e\"\r\nTE: trailers\r\n\r\n",
            "HTTP/1.1 304 Not Modified\r\nETag: \"e\"\r\n\r\n",
        ),
    ];
    for (req, resp, expected) in cases {
        let upstream = SharedConn::new(vec![resp, OK_2]);
        let (client, connector) = run_forward_test(vec![req, GET], &[upstream]);
        assert_eq!(client, format!("{expected}{}", text(OK_2)));
        assert_eq!(connector.connects(), 1, "{expected}");
    }
}

/// Bytes after the response (the upstream is out of step) still stop reuse
/// when the head was rewritten, for each body kind.
#[test]
fn stripped_head_with_unasked_bytes_after_it_is_not_reused() {
    let cases: [(&[u8], &str); 3] = [
        (
            b"HTTP/1.1 200 OK\r\nKeep-Alive: t\r\nContent-Length: 2\r\n\r\nOKextra",
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK",
        ),
        (
            b"HTTP/1.1 204 No Content\r\nKeep-Alive: t\r\n\r\nHTTP/1.1 200 OK\r\n\r\n",
            "HTTP/1.1 204 No Content\r\n\r\n",
        ),
        (
            b"HTTP/1.1 200 OK\r\nUpgrade: h2c\r\nTransfer-Encoding: chunked\r\n\r\n\
              2\r\nOK\r\n0\r\n\r\nPLANTED",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nOK\r\n0\r\n\r\n",
        ),
    ];
    for (resp, expected) in cases {
        let first = SharedConn::new(vec![resp, OK_2]);
        let second = SharedConn::new(vec![OK_2]);
        let (client, connector) = run_forward_test(vec![GET, GET], &[first, second]);
        assert_eq!(client, format!("{expected}{}", text(OK_2)));
        assert_eq!(connector.connects(), 2, "{expected}");
    }
}

/// An upstream's `Connection: close` is about its own connection: it is not
/// passed on, the client connection stays open, and the next request goes
/// on a new upstream connection.
#[test]
fn upstream_connection_close_is_not_passed_to_the_client() {
    let first = SharedConn::new(vec![
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nOK",
    ]);
    let second = SharedConn::new(vec![OK_2]);
    let (client, connector) = run_forward_test(vec![GET, GET], &[first, second.clone()]);
    assert_eq!(client.as_bytes(), [OK_2, OK_2].concat());
    assert_eq!(connector.connects(), 2);
    assert!(second.written().starts_with("GET /a HTTP/1.1\r\n"));
}

/// Both sides closing: the client is told once.
#[test]
fn upstream_and_client_closing_give_one_connection_close() {
    let upstream = SharedConn::new(vec![
        b"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nOK",
    ]);
    let (client, _) = run_forward_test(vec![&get_with("Connection: close\r\n")], &[upstream]);
    assert_eq!(client, OK_2_CLOSING);
}

// ------------------------------------------------- HTTP/1.0 on either side

/// HTTP/1.0 responses to an HTTP/1.1 client: relayed with their version;
/// without `keep-alive` the upstream isn't reused, with it it is (and the
/// keep-alive headers themselves are stripped). The client stays open.
#[test]
fn http10_responses_decide_upstream_reuse_by_keep_alive() {
    let plain: &[u8] = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nOK";
    let first = SharedConn::new(vec![plain, OK_2]);
    let second = SharedConn::new(vec![OK_2]);
    let (client, connector) = run_forward_test(vec![GET, GET], &[first, second]);
    assert_eq!(client.as_bytes(), [plain, OK_2].concat());
    assert_eq!(connector.connects(), 2);

    let kept: &[u8] = b"HTTP/1.0 200 OK\r\nConnection: keep-alive\r\nKeep-Alive: timeout=5\r\n\
        Content-Length: 2\r\n\r\nOK";
    let upstream = SharedConn::new(vec![kept, OK_2]);
    let (client, connector) = run_forward_test(vec![GET, GET], &[upstream]);
    assert_eq!(
        client,
        format!(
            "HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nOK{}",
            text(OK_2)
        )
    );
    assert_eq!(connector.connects(), 1);
}

/// To an HTTP/1.0 client, every response kind is stripped and says
/// `Connection: close`, with its body intact, and nothing more is read.
#[test]
fn http10_client_gets_stripped_closing_responses_for_every_body_kind() {
    let head10: &[u8] = b"HEAD http://93.184.216.34/a HTTP/1.0\r\nHost: 93.184.216.34\r\n\r\n";
    let get10: &[u8] = b"GET http://93.184.216.34/a HTTP/1.0\r\nHost: 93.184.216.34\r\n\r\n";
    let cases: [(&[u8], &[u8], &str); 4] = [
        (
            get10,
            b"HTTP/1.1 200 OK\r\nKeep-Alive: t\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nOK",
            OK_2_CLOSING,
        ),
        (
            get10,
            b"HTTP/1.0 200 OK\r\nX-A: 1\r\n\r\nuntil close",
            "HTTP/1.0 200 OK\r\nX-A: 1\r\nConnection: close\r\n\r\nuntil close",
        ),
        (
            get10,
            b"HTTP/1.1 304 Not Modified\r\nUpgrade: h2c\r\n\r\n",
            "HTTP/1.1 304 Not Modified\r\nConnection: close\r\n\r\n",
        ),
        (
            head10,
            b"HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 99\r\nConnection: close\r\n\r\n",
        ),
    ];
    for (req, resp, expected) in cases {
        let upstream = SharedConn::new(vec![resp]);
        let client = SharedConn::new(vec![req, GET]);
        let (received, connector) =
            run_forward_with(client.clone(), std::slice::from_ref(&upstream));
        assert_eq!(received, expected);
        assert_eq!(connector.connects(), 1);
        assert_eq!(client.unread(), 1, "the next request is not read");
        assert!(upstream.written().contains(" HTTP/1.0\r\n"));
    }
}

/// An HTTP/1.0 client asking for keep-alive is still closed after one
/// response, and the upstream used for its HTTP/1.0 request is not pooled.
#[test]
fn http10_client_asking_for_keep_alive_is_still_closed_and_upstream_not_pooled() {
    let req = request("GET", "0", "Connection: keep-alive\r\n", "");
    let upstream = SharedConn::new(vec![OK_2, OK_2]);
    let client = SharedConn::new(vec![&req, GET]);
    let (received, connector, pool) = run_pooled(client.clone(), std::slice::from_ref(&upstream));
    assert_eq!(received, OK_2_CLOSING);
    assert_eq!(connector.connects(), 1);
    assert_eq!(client.unread(), 1);
    assert_eq!(pool.borrow().total, 0);
    let sent = upstream.written();
    assert!(sent.starts_with("GET /a HTTP/1.0\r\n"), "{sent}");
}

/// `Connection: close` from the client is found in any case and spacing, in
/// a list, in a later Connection header; look-alikes don't count.
#[test]
fn client_connection_close_spellings() {
    let closing = [
        "Connection: close\r\n",
        "connection: CLOSE\r\n",
        "Connection:close\r\n",
        "Connection: foo ,  close  \r\n",
        "Connection: keep-alive\r\nConnection: Close\r\n",
    ];
    for extra in closing {
        let req = get_with(extra);
        let upstream = SharedConn::new(vec![OK_2, OK_2]);
        let client = SharedConn::new(vec![&req, GET]);
        let (received, connector, pool) =
            run_pooled(client.clone(), std::slice::from_ref(&upstream));
        assert_eq!(received, OK_2_CLOSING, "{extra:?}");
        assert_eq!(connector.connects(), 1);
        assert_eq!(client.unread(), 1, "{extra:?}");
        // The upstream connection itself is fine: it goes to the pool.
        assert_eq!(pool.borrow().total, 1, "{extra:?}");
    }
    let open = [
        "Connection: keep-alive\r\n",
        "Connection: closed\r\n",
        "Connection: close-later\r\n",
        "X-Connection: close\r\n",
        "Proxy-Connection: close\r\n",
    ];
    for extra in open {
        let req = get_with(extra);
        let upstream = SharedConn::new(vec![OK_2, OK_2]);
        let (received, connector) = run_forward_test(vec![&req, GET], &[upstream]);
        assert_eq!(received.as_bytes(), [OK_2, OK_2].concat(), "{extra:?}");
        assert_eq!(connector.connects(), 1);
    }
}

// ------------------------------------------------------------------- 407

/// Whatever form the 407 takes (body or not, any framing, any version,
/// with interim responses before it, to HEAD), the client gets only a 502,
/// nothing of the 407 leaks, and the upstream isn't pooled.
#[test]
fn upstream_407_in_any_form_becomes_a_bare_502() {
    let head_req: &[u8] = b"HEAD http://93.184.216.34/a HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n";
    let cases: [(&[u8], &[u8]); 6] = [
        (
            GET,
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"leak\"\r\n\
              Content-Length: 11\r\n\r\nsecret-body",
        ),
        (
            GET,
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"leak\"\r\n\
              Transfer-Encoding: chunked\r\n\r\nb\r\nsecret-body\r\n0\r\n\r\n",
        ),
        (
            GET,
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"leak\"\r\n\
              \r\nsecret-body until close",
        ),
        (
            GET,
            b"HTTP/1.0 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"leak\"\r\n\
              Content-Length: 0\r\n\r\n",
        ),
        (
            GET,
            b"HTTP/1.1 103 Early Hints\r\nLink: </leak>\r\n\r\n\
              HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"leak\"\r\n\
              Content-Length: 0\r\n\r\n",
        ),
        (
            head_req,
            b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"leak\"\r\n\
              Content-Length: 11\r\n\r\n",
        ),
    ];
    for (req, resp) in cases {
        let upstream = SharedConn::new(vec![resp]);
        let client = SharedConn::new(vec![req, GET]);
        let (received, connector, pool) =
            run_pooled(client.clone(), std::slice::from_ref(&upstream));
        assert_eq!(received.as_bytes(), RESP_502, "{}", text(resp));
        assert!(!received.contains("leak") && !received.contains("secret"));
        assert_eq!(connector.connects(), 1);
        assert_eq!(client.unread(), 1, "the client connection ends");
        assert_eq!(pool.borrow().total, 0);
    }
}

/// A 407 on a kept-alive connection: the earlier response is delivered, the
/// 407 becomes a 502 that closes the client connection, and the upstream
/// connection is dropped, not pooled.
#[test]
fn upstream_407_on_a_kept_alive_connection() {
    let resp407: &[u8] = b"HTTP/1.1 407 Proxy Authentication Required\r\n\
        Proxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n";
    let upstream = SharedConn::new(vec![OK_2, resp407, OK_2]);
    let client = SharedConn::new(vec![GET, GET, GET]);
    let (received, connector, pool) = run_pooled(client.clone(), std::slice::from_ref(&upstream));
    assert_eq!(received.as_bytes(), [OK_2, RESP_502].concat());
    assert_eq!(connector.connects(), 1);
    assert_eq!(client.unread(), 1);
    assert_eq!(upstream.unread(), 1);
    assert_eq!(pool.borrow().total, 0);
}

/// With `Expect: 100-continue` the proxy's own go-ahead is already out when
/// the 407 comes: it is followed by the 502, and nothing else.
#[test]
fn upstream_407_after_the_proxy_go_ahead() {
    let resp407: &[u8] =
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 407 Proxy Authentication Required\r\n\
        Proxy-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n";
    let upstream = SharedConn::new(vec![resp407]);
    let client = SharedConn::new(vec![
        b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\
          Expect: 100-continue\r\n\r\n",
        b"hello",
    ]);
    let (received, _) = run_forward_with(client, std::slice::from_ref(&upstream));
    assert_eq!(received.as_bytes(), [CONTINUE_100, RESP_502].concat());
}

/// Only 407 is refused: a 401 is relayed, minus any Proxy-Authenticate the
/// origin put in it, with its own WWW-Authenticate intact.
#[test]
fn other_auth_statuses_are_relayed_without_proxy_authenticate() {
    let upstream = SharedConn::new(vec![
        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"site\"\r\n\
          Proxy-Authenticate: Basic realm=\"proxy\"\r\nContent-Length: 2\r\n\r\nno",
        OK_2,
    ]);
    let (client, connector) = run_forward_test(vec![GET, GET], &[upstream]);
    assert_eq!(
        client,
        format!(
            "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"site\"\r\n\
             Content-Length: 2\r\n\r\nno{}",
            text(OK_2)
        )
    );
    assert_eq!(connector.connects(), 1);
}

// --------------------------------------------------------- 1xx responses

/// Interim responses are relayed before the final one (several, in order);
/// a closing announcement goes on the final response only.
#[test]
fn interim_responses_relayed_in_order_and_close_goes_on_the_final_one() {
    let upstream = SharedConn::new(vec![
        b"HTTP/1.1 102 Processing\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </s.css>\r\n\r\n",
        b"HTTP/1.1 103 Early Hints\r\nLink: </t.js>\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nKeep-Alive: t\r\nContent-Length: 2\r\n\r\nOK",
    ]);
    let (client, _) = run_forward_test(vec![&get_with("Connection: close\r\n")], &[upstream]);
    assert_eq!(
        client,
        format!(
            "HTTP/1.1 102 Processing\r\n\r\n\
             HTTP/1.1 103 Early Hints\r\nLink: </s.css>\r\n\r\n\
             HTTP/1.1 103 Early Hints\r\nLink: </t.js>\r\n\r\n{OK_2_CLOSING}"
        )
    );
}

/// Hop-by-hop headers in a relayed 1xx are the upstream hop's as much as in
/// the final response (RFC 9110 §7.6.1 applies to every forwarded message).
#[test]
fn interim_response_hop_by_hop_headers_are_stripped() {
    let upstream = SharedConn::new(vec![
        b"HTTP/1.1 103 Early Hints\r\nConnection: X-Hop\r\nX-Hop: 1\r\n\
          Proxy-Authenticate: Basic realm=\"leak\"\r\nLink: </s.css>\r\n\r\n",
        OK_2,
    ]);
    let (client, _) = run_forward_test(vec![GET], &[upstream]);
    assert_eq!(
        client,
        format!(
            "HTTP/1.1 103 Early Hints\r\nLink: </s.css>\r\n\r\n{}",
            text(OK_2)
        )
    );
}

/// A 101 (unasked: the request's Upgrade is never forwarded) is final: its
/// Upgrade/Connection headers are stripped and the upstream isn't kept.
#[test]
fn unasked_101_is_stripped_and_the_upstream_not_kept() {
    let upstream = SharedConn::new(vec![
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
    ]);
    let (client, connector, pool) =
        run_pooled(SharedConn::new(vec![GET]), std::slice::from_ref(&upstream));
    assert_eq!(client, "HTTP/1.1 101 Switching Protocols\r\n\r\n");
    assert_eq!(connector.connects(), 1);
    assert_eq!(pool.borrow().total, 0);
}

// ------------------------------------------------------------ 100 Continue

/// With `Expect: 100-continue` (in any case, alone or in a list) the client
/// gets exactly one 100 however many the origin sends, and the other 1xx
/// responses still come through in order.
#[test]
fn expect_100_continue_gets_exactly_one_100() {
    for expect in [
        "Expect: 100-continue",
        "Expect: 100-Continue",
        "expect: foo, 100-CONTINUE ",
    ] {
        let upstream = SharedConn::new(vec![
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 102 Processing\r\n\r\n",
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n",
            OK_2,
        ]);
        let head = format!(
            "POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n{expect}\r\n\r\n"
        );
        let client = SharedConn::new(vec![head.as_bytes(), b"hello"]);
        let (received, _) = run_forward_with(client, std::slice::from_ref(&upstream));
        assert_eq!(
            received,
            format!(
                "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 102 Processing\r\n\r\n\
                 HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n{}",
                text(OK_2)
            ),
            "{expect}"
        );
        assert_eq!(received.matches("100 Continue").count(), 1);
        assert!(upstream.written().ends_with("\r\n\r\nhello"));
    }
}

/// A chunked upload whose body follows the head gets the proxy's go-ahead,
/// and not the origin's as well.
#[test]
fn expect_100_continue_on_a_chunked_upload_gets_one_100() {
    let upstream = SharedConn::new(vec![b"HTTP/1.1 100 Continue\r\n\r\n", OK_2]);
    let client = SharedConn::new(vec![
        b"POST http://93.184.216.34/up HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\
          Expect: 100-continue\r\n\r\n",
        b"5\r\nhello\r\n0\r\n\r\n",
    ]);
    let (received, _) = run_forward_with(client, std::slice::from_ref(&upstream));
    assert_eq!(received.as_bytes(), [CONTINUE_100, OK_2].concat());
}

/// With nothing to wait for (no body, or the body came with the head), the
/// proxy sends no 100, and the origin's is dropped too: the client gets none.
#[test]
fn expect_100_continue_without_a_body_to_wait_for_gets_no_100() {
    let requests: [&[u8]; 2] = [
        b"GET http://93.184.216.34/a HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\n\r\n",
        b"POST http://93.184.216.34/a HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\n\
          Expect: 100-continue\r\n\r\n",
    ];
    for req in requests {
        let upstream = SharedConn::new(vec![b"HTTP/1.1 100 Continue\r\n\r\n", OK_2]);
        let (received, _) = run_forward_test(vec![req], &[upstream]);
        assert_eq!(received.as_bytes(), OK_2, "{}", text(req));
    }
}

/// The policy is per request: on the same upstream connection, a request
/// without `Expect` gets the origin's 100 relayed again.
#[test]
fn origin_100_is_dropped_only_for_the_request_that_expected_it() {
    let upstream = SharedConn::new(vec![
        b"HTTP/1.1 100 Continue\r\n\r\n",
        OK_2,
        b"HTTP/1.1 100 Continue\r\n\r\n",
        OK_2,
    ]);
    let client = SharedConn::new(vec![
        b"PUT http://93.184.216.34/a HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n\
          Expect: 100-continue\r\n\r\n",
        b"x",
        b"PUT http://93.184.216.34/a HTTP/1.1\r\nHost: h\r\nContent-Length: 1\r\n\r\ny",
    ]);
    let (received, connector) = run_forward_with(client, std::slice::from_ref(&upstream));
    assert_eq!(
        received.as_bytes(),
        [CONTINUE_100, OK_2, CONTINUE_100, OK_2].concat()
    );
    assert_eq!(connector.connects(), 1);
}

// -------------------------------------------------- upstream reuse/sharing

/// Methods that give a body no meaning lose the upstream connection after
/// one is sent; others keep it. A zero-length body is no body.
#[test]
fn reuse_after_a_request_body_depends_on_the_method() {
    let no_content: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
    let cases: [(Vec<u8>, usize); 7] = [
        (request("OPTIONS", "1", "Content-Length: 5\r\n", "hello"), 2),
        (request("TRACE", "1", "Content-Length: 5\r\n", "hello"), 2),
        (request("HEAD", "1", "Content-Length: 5\r\n", "hello"), 2),
        (
            request("GET", "1", "Transfer-Encoding: chunked\r\n", "0\r\n\r\n"),
            2,
        ),
        (request("GET", "1", "Content-Length: 0\r\n", ""), 1),
        (request("DELETE", "1", "Content-Length: 5\r\n", "hello"), 1),
        (request("PUT", "1", "Content-Length: 5\r\n", "hello"), 1),
    ];
    for (req, connects) in cases {
        let a = SharedConn::new(vec![no_content, no_content]);
        let b = SharedConn::new(vec![no_content]);
        let (received, connector) = run_forward_test(vec![&req, GET], &[a, b]);
        assert_eq!(
            received.as_bytes(),
            [no_content, no_content].concat(),
            "{}",
            text(&req)
        );
        assert_eq!(connector.connects(), connects, "{}", text(&req));
    }
}

/// A connection with unasked data left when the client is done is closed,
/// not pooled; a clean one is pooled.
#[test]
fn stale_upstream_is_not_parked_at_the_end() {
    let planted: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nPLANTED!";
    let stale = SharedConn::new(vec![OK_2, planted]).stale_when_unread();
    let (_, _, pool) = run_pooled(SharedConn::new(vec![GET]), &[stale]);
    assert_eq!(pool.borrow().total, 0);

    let clean = SharedConn::new(vec![OK_2]).stale_when_unread();
    let (_, _, pool) = run_pooled(SharedConn::new(vec![GET]), &[clean]);
    assert_eq!(pool.borrow().total, 1);
}

/// NTLM/Negotiate detection, from the request's Authorization and from a
/// 401's WWW-Authenticate: decides whether the connection may be pooled.
#[test]
fn connection_auth_forms_decide_pooling() {
    let ok_401 = |challenges: &str| {
        format!("HTTP/1.1 401 Unauthorized\r\n{challenges}Content-Length: 0\r\n\r\n").into_bytes()
    };
    let cases: [(Vec<u8>, Vec<u8>, usize); 10] = [
        (
            get_with("Authorization: negotiate YIIB\r\n"),
            OK_2.to_vec(),
            0,
        ),
        (get_with("authorization: NTLM TlRM\r\n"), OK_2.to_vec(), 0),
        (
            get_with("Authorization: Basic dXNlcg==\r\n"),
            OK_2.to_vec(),
            1,
        ),
        (get_with("Authorization: NTLMx abc\r\n"), OK_2.to_vec(), 1),
        (GET.to_vec(), ok_401("WWW-Authenticate: NTLM\r\n"), 0),
        (
            GET.to_vec(),
            ok_401("WWW-Authenticate: Basic realm=\"x\", Negotiate\r\n"),
            0,
        ),
        (
            GET.to_vec(),
            ok_401("WWW-Authenticate: Basic realm=\"x\"\r\nWWW-Authenticate: ntlm\r\n"),
            0,
        ),
        (
            GET.to_vec(),
            ok_401("WWW-Authenticate: Basic realm=\"x\"\r\n"),
            1,
        ),
        // Only a 401 offers authentication.
        (
            GET.to_vec(),
            b"HTTP/1.1 200 OK\r\nWWW-Authenticate: NTLM\r\nContent-Length: 0\r\n\r\n".to_vec(),
            1,
        ),
        (GET.to_vec(), ok_401(""), 1),
    ];
    for (req, resp, pooled) in cases {
        let upstream = SharedConn::new(vec![&resp]);
        let (_, connector, pool) =
            run_pooled(SharedConn::new(vec![&req]), std::slice::from_ref(&upstream));
        assert_eq!(connector.connects(), 1);
        assert_eq!(
            pool.borrow().total,
            pooled,
            "{} / {}",
            text(&req),
            text(&resp)
        );
    }
}

/// When the client moves on to another origin, its connection-authenticated
/// upstream is closed rather than handed to the pool; the ordinary one to
/// the new origin is pooled at the end.
#[test]
fn connection_authenticated_upstream_is_closed_when_the_client_moves_on() {
    let ntlm = get_with("Authorization: NTLM TlRMTVNTUAADAAAA\r\n");
    let a = SharedConn::new(vec![OK_2]);
    let b = SharedConn::new(vec![OK_2]);
    let (received, connector, pool) = run_pooled(SharedConn::new(vec![&ntlm, GET_B]), &[a, b]);
    assert_eq!(received.as_bytes(), [OK_2, OK_2].concat());
    assert_eq!(connector.connects(), 2);
    let mut pool = pool.borrow_mut();
    assert_eq!(pool.total, 1);
    assert!(pool.checkout("93.184.216.34", 80).is_none());
    assert!(pool.checkout("93.184.216.35", 80).is_some());
}

/// An authenticated connection keeps serving its own client across several
/// requests, including a 401 challenge on the way, and is never pooled.
#[test]
fn connection_authenticated_upstream_serves_its_own_client_throughout() {
    let challenge: &[u8] =
        b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: NTLM TlRMTVNTUAACAAAA\r\nContent-Length: 0\r\n\r\n";
    let upstream = SharedConn::new(vec![challenge, OK_2, OK_2]);
    let ntlm = get_with("Authorization: NTLM TlRMTVNTUAADAAAA\r\n");
    let (received, connector, pool) = run_pooled(
        SharedConn::new(vec![GET, &ntlm, GET]),
        std::slice::from_ref(&upstream),
    );
    assert_eq!(received.as_bytes(), [challenge, OK_2, OK_2].concat());
    assert_eq!(connector.connects(), 1);
    assert_eq!(pool.borrow().total, 0);
}

/// The head size limit holds for responses as for requests, whether the
/// oversized head trickles in or arrives in one read, and for a 1xx as for
/// the final head; a head just at the limit still goes through.
#[test]
fn response_head_over_the_size_limit_is_refused_however_it_arrives() {
    // A head of exactly `size` bytes, padded by one long header.
    let head_of = |status: &str, size: usize| {
        let start = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nX-Big: ");
        let mut head = start.into_bytes();
        head.extend(std::iter::repeat_n(b'a', size - head.len() - 4));
        head.extend_from_slice(b"\r\n\r\n");
        assert_eq!(head.len(), size);
        head
    };
    let over = head_of("200 OK", MAX_HEAD_BYTES + 1);
    let early = [
        head_of("103 Early Hints", MAX_HEAD_BYTES + 1),
        OK_2.to_vec(),
    ]
    .concat();
    for resp in [&over, &early] {
        for pieces in [vec![&resp[..]], resp.chunks(1024).collect::<Vec<_>>()] {
            let upstream = SharedConn::new(pieces);
            let (client, _) = run_forward_test(vec![GET], &[upstream]);
            assert_eq!(client.as_bytes(), RESP_502);
        }
    }
    let at_limit = head_of("200 OK", MAX_HEAD_BYTES);
    let upstream = SharedConn::new(vec![&at_limit[..]]);
    let (client, _) = run_forward_test(vec![GET], &[upstream]);
    assert!(
        client.starts_with("HTTP/1.1 200 OK\r\n"),
        "{}",
        &client[..40]
    );
}
