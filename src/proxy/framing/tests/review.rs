use super::*;

// Tests for "look for the end of a head only in newly arrived bytes"
// (e165dff) and the Content-Length limit the request reader relies on.

/// Feed `raw` in pieces ending at `ends` the way the engine does: after
/// each piece, ask `head_may_be_complete` from where the previous look
/// stopped, and when it says yes, search from the start. Returns what that
/// search found and after which piece (or `Incomplete`, `None`).
fn incremental(raw: &[u8], ends: &[usize]) -> (HeadEnd, Option<usize>) {
    let mut scanned = 0;
    for (i, &end) in ends.iter().enumerate() {
        if head_may_be_complete(&raw[..end], scanned) {
            return (find_head_end(&raw[..end]), Some(i));
        }
        scanned = end;
    }
    (HeadEnd::Incomplete, None)
}

/// Every split into up to three pieces, and a byte at a time: the
/// incremental search finds what a search of the whole finds, and says
/// "maybe complete" first at the piece that brings the terminator (or the
/// first bare LF) in — never earlier, so the head is parsed once.
#[test]
fn incremental_head_end_search_agrees_with_a_full_one_at_every_split() {
    let mut long = b"GET / HTTP/1.1\r\n".to_vec();
    for i in 0..40 {
        long.extend_from_slice(format!("X-{i}: {}\r\n", "v".repeat(30)).as_bytes());
    }
    long.extend_from_slice(b"\r\nbody");
    let samples: Vec<&[u8]> = vec![
        b"GET / HTTP/1.1\r\nHost: x\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: x\r\n\r\nbody\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        b"\r\n\r\n",
        b"\r\n\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: x\r\n",
        b"GET / HTTP/1.1\r\nHost: x\r\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: x\n\r\n",
        b"GET / HTTP/1.1\r\nHost: x\r\n\n",
        b"\nGET / HTTP/1.1\r\n\r\n",
        b"GET / HTTP/1.1\n\n",
        b"GET / HTTP/1.1\r\n\r\r\n\r\n",
        &long,
    ];
    for raw in samples {
        let full = find_head_end(raw);
        // Where the deciding `\n` is: the terminator's, or the bare one.
        let decisive = match full {
            HeadEnd::At(end) => Some(end - 1),
            HeadEnd::BareLf => {
                (0..raw.len()).find(|&p| raw[p] == b'\n' && (p == 0 || raw[p - 1] != b'\r'))
            }
            HeadEnd::Incomplete => None,
        };
        let mut splits: Vec<Vec<usize>> = vec![vec![raw.len()], (1..=raw.len()).collect()];
        if raw.len() <= 200 {
            for i in 1..raw.len() {
                splits.push(vec![i, raw.len()]);
                for j in i + 1..raw.len() {
                    splits.push(vec![i, j, raw.len()]);
                }
            }
        } else {
            // A long head: cut the last 8 bytes every which way.
            let tail = raw.len() - 8;
            for i in tail..raw.len() {
                for j in i + 1..raw.len() {
                    splits.push(vec![i, j, raw.len()]);
                }
            }
        }
        for ends in splits {
            let (found, at) = incremental(raw, &ends);
            assert_eq!(found, full, "{raw:?} in pieces ending at {ends:?}");
            let expected_at = decisive.map(|p| ends.iter().position(|&e| e > p).unwrap());
            assert_eq!(at, expected_at, "{raw:?} in pieces ending at {ends:?}");
        }
    }
}

/// Resuming from the length the buffer had keeps the search linear: the
/// call over a long head that has not ended looks only at the new bytes,
/// so the same answer comes back whether the old part is clean or not —
/// the caller guarantees it was already checked.
#[test]
fn head_end_search_from_an_offset_looks_only_at_new_bytes() {
    // A bare LF before `from` is not looked at again...
    assert!(!head_may_be_complete(b"GET /\nX: y\r\n", 12));
    // ...and nor is a terminator wholly before it.
    assert!(!head_may_be_complete(b"GET /\r\n\r\nmore", 9));
    // A terminator straddling `from` is found.
    for from in 6..=8 {
        assert!(head_may_be_complete(b"GET /\r\n\r\n", from), "from {from}");
    }
    // An offset past the end is just nothing new.
    assert!(!head_may_be_complete(b"GET /\r\n", 99));
}

/// `parse_request_head` and the Content-Length limit: at the limit is fine,
/// one over is refused before the body is waited for, 0 is unlimited (even
/// for the largest length that can be written).
#[test]
fn request_head_content_length_limit_boundaries() {
    let head = |n: u64| format!("POST / HTTP/1.1\r\nHost: x\r\nContent-Length: {n}\r\n\r\n");
    for (len, max, ok) in [
        (10, 10, true),
        (9, 10, true),
        (11, 10, false),
        (0, 1, true),
        (1, 1, true),
        (2, 1, false),
        (u64::MAX, 0, true),
        (u64::MAX, u64::MAX - 1, false),
        (u64::MAX, u64::MAX, true),
    ] {
        let parsed = parse_request_head(head(len).as_bytes(), max);
        if ok {
            assert!(
                matches!(parsed, RequestHead::Complete { .. }),
                "{len} with limit {max}: {parsed:?}"
            );
        } else {
            assert_eq!(
                parsed,
                RequestHead::Error(MessageError::BodyTooLarge),
                "{len} with limit {max}"
            );
        }
    }
    // A chunked head has no length to check up front.
    let chunked = b"POST / HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n";
    assert!(matches!(
        parse_request_head(chunked, 1),
        RequestHead::Complete {
            framing: BodyFraming::Chunked,
            ..
        }
    ));
}

/// The streaming chunk tracker passes the whole body — extensions and
/// trailers included — and stops exactly at its end, however it is split,
/// so the bytes the engine counts toward the limit are exactly the body as
/// sent.
#[test]
fn chunked_tracker_accounts_for_every_byte_of_the_body_at_every_split() {
    let bodies: [&[u8]; 4] = [
        b"5\r\nhello\r\n0\r\n\r\n",
        b"5;name=value\r\nhello\r\n3;x\r\nabc\r\n0\r\n\r\n",
        b"5\r\nhello\r\n0\r\nX-Trailer: 1\r\nX-Other: two\r\n\r\n",
        b"0;last\r\nT: v\r\n\r\n",
    ];
    for body in bodies {
        let stream = [body, b"GET / HTTP/1.1\r\n"].concat();
        for i in 1..stream.len() {
            for j in i + 1..=stream.len() {
                // Pieces end at i, j and the stream's end; offer each
                // piece appended to what the tracker left unconsumed.
                let mut tracker = ChunkedTracker::new();
                let mut buf: Vec<u8> = Vec::new();
                let mut counted = 0usize;
                let mut done = false;
                for (from, to) in [(0, i), (i, j), (j, stream.len())] {
                    buf.extend_from_slice(&stream[from..to]);
                    match tracker.advance(&buf) {
                        ChunkProgress::More(n) => {
                            counted += n;
                            buf.drain(..n);
                        }
                        ChunkProgress::Done(n) => {
                            counted += n;
                            done = true;
                            break;
                        }
                        ChunkProgress::Malformed => panic!("{body:?} cut at {i},{j}"),
                    }
                }
                assert!(done, "{body:?} cut at {i},{j}");
                assert_eq!(counted, body.len(), "{body:?} cut at {i},{j}");
            }
        }
    }
}
