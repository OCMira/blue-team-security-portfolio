# TCP byte coverage and HTTP direction check

The earlier case reports a large declared HTTP response and two impossible ARP frame lengths. This follow-up checks captured TCP payload bytes rather than adding reported frame lengths. It does not decode, execute, export or identify HTTP body content.

The pinned OTRF archive and PCAPNG hashes match `run_public.py`. Offline extraction used TShark (Wireshark) 4.6.4 on 2026-12-22T15:26:44.321307+00:00. Only stream 0's known lab tuple, 192.168.1.4:59559 and 192.168.56.40:8888, is reassembled. Each direction starts at the observed SYN plus one sequence position; sequence arithmetic is modulo 2^32 and the parser refuses gaps, conflicting overlaps, IP fragmentation or oversized spans.

| Direction relative to 192.168.1.4 | Payload segments | Summed segment bytes | Unique sequence bytes | Repeated sequence bytes | HTTP headers | HTTP bodies |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Outbound to server | 28 | 5356 | 5356 | 0 | 4468 | 888 |
| Inbound from server | 391 | 505858 | 505858 | 0 | 5450 | 500408 |

## Largest response

Response 16 has a declared body length of **424,526 bytes**. Its headers begin in frame **461**; the last required captured byte is available by frame **793**, where tshark displays the reassembled HTTP response. The sequence coverage contains that complete body length, followed by later parseable messages. It travels **server to client**, not out from the client. This supports a captured inbound HTTP-body byte count; it does not identify NTDS.dit, show a file was written, establish an operator or prove exfiltration.

The independent HTTP dissector agrees on all **24 requests and 24 responses**: method/path or status, response Content-Length, and the completion-frame references. The capture-specific reader follows GET/POST and explicit Content-Length framing, rejecting transfer coding, repeated framing headers and incomplete bodies rather than guessing. Its scope is deliberately narrower than a general HTTP implementation.

## Evidence and limits

The [per-frame segment table](segments.csv) contains sequence offsets and lengths only. [Message metadata](messages.json) links HTTP bounds to header and completion frames. [Validation results](validation.json) separate summed segment payload, unique stream bytes, HTTP headers and HTTP bodies. Body bytes, body hashes, cookies and command content are omitted. The original pinned capture is read locally and is not republished.

No holes were observed between each direction's observed SYN and last captured payload. That is a bounded capture observation, not proof that every future byte of the connection was captured or that an application saved a file. TCP flags, request timing, packet annotations and file names do not establish body provenance. Repeated sequence bytes can reflect retransmission or capture duplication; they must not be counted twice without reviewing the capture context. The earlier ARP `frame.len` anomalies remain and are excluded from TCP-payload accounting.

## Reproduce

```powershell
python stream_coverage.py --archive C:\path\to\pinned_capture.zip --wsl
python -m unittest discover -s tests -v
```

Use `--wsl` only on Windows with the already-installed Ubuntu/tshark environment. On Linux, omit it and use tshark on PATH. All extraction is offline; there is no packet capture, live traffic generation, payload execution or endpoint action. Tests challenge missing and conflicting segments, wraparound, duplicate-byte accounting, HTTP truncation and mismatched dissector evidence.

**Interview explanation:** First distinguish a packet's reported length, observed TCP payload, unique sequence bytes and HTTP body length. Then identify direction. A complete large response to a client still does not identify its content or establish a stolen-file transfer.

This analysis was assistant-executed. Rafael's independent replay and explanation remain pending; the resume and platform-completion counts were not changed.

References: [OTRF source and pinned hashes](../validation.json), [original packet case](../case.md), [host correlation](../host_network_case.md), [Wireshark TCP analysis](https://www.wireshark.org/docs/wsug_html_chunked/ChAdvTCPAnalysis.html), [HTTP/1.1 framing, RFC 9112 section 6.3](https://www.rfc-editor.org/rfc/rfc9112.html#section-6.3).
