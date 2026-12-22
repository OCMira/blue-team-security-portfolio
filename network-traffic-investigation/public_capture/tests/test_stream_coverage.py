import copy
import csv
import json
import sys
import unittest
from array import array
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from stream_coverage import assemble, http_messages, packet_rows, validate_dissector, validate_metadata


def packet(frame, seq, payload=b"", syn=False):
    return {"frame": frame, "direction": "client_to_server", "raw_sequence": seq % (2**32),
            "payload": payload, "syn": syn, "fin": False,
            "captured_frame_bytes": len(payload) + 54, "reported_frame_bytes": len(payload) + 54}


def parse(data, role="request", frame=2):
    return http_messages(data, array("I", [frame]) * len(data), role)


class StreamCoverageTests(unittest.TestCase):
    def test_reordering_wraparound_and_duplicate_bytes_preserve_framing(self):
        data = b"POST /news.php HTTP/1.1\r\nContent-Length: 4\r\n\r\nABCD"
        isn = 2**32 - 7
        packets = [packet(1, isn, syn=True), packet(2, isn + 1 + 10, data[10:]),
                   packet(3, isn + 1, data[:10]), packet(4, isn + 1 + 10, data[10:])]
        stream, owners, summary, _ = assemble(packets, "client_to_server")
        self.assertEqual(stream, data)
        self.assertEqual(summary["unique_sequence_bytes"], len(data))
        self.assertEqual(summary["overlapping_sequence_bytes"], len(data) - 10)
        self.assertEqual(summary["summed_segment_payload_bytes"], 2 * len(data) - 10)
        message = http_messages(stream, owners, "request")[0]
        self.assertEqual(message["body_bytes"], 4)
        self.assertEqual(message["completed_at_frame"], 3)
        self.assertEqual(message["message_end_frame"], 2)

    def test_missing_syn_missing_byte_and_conflicting_overlap_are_rejected(self):
        base = [packet(1, 100, syn=True), packet(2, 101, b"ABC"), packet(3, 104, b"DEF")]
        for kind in ("syn", "gap", "conflict"):
            altered = copy.deepcopy(base)
            if kind == "syn": altered.pop(0)
            if kind == "gap": altered[2]["raw_sequence"] += 1
            if kind == "conflict": altered.append(packet(4, 102, b"different"))
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                assemble(altered, "client_to_server")

    def test_reported_frame_length_is_not_used_as_tcp_byte_volume(self):
        packets = [packet(1, 100, syn=True), packet(2, 101, b"ABC")]
        packets[1]["reported_frame_bytes"] = 2_000_000_000
        _, _, summary, _ = assemble(packets, "client_to_server")
        self.assertEqual(summary["unique_sequence_bytes"], 3)
        self.assertEqual(summary["summed_segment_payload_bytes"], 3)

    def test_truncated_packet_and_fragmented_ip_do_not_support_complete_bytes(self):
        row = {"frame.number": "1", "frame.cap_len": "57", "frame.len": "57",
               "ip.src": "192.168.1.4", "tcp.srcport": "59559", "ip.dst": "192.168.56.40",
               "tcp.dstport": "8888", "tcp.seq_raw": "101", "tcp.len": "3",
               "tcp.flags.syn": "0", "tcp.flags.fin": "0", "ip.frag_offset": "0",
               "ip.flags.mf": "0", "tcp.payload": "41:42:43"}
        self.assertEqual(packet_rows([row])[0]["payload"], b"ABC")
        for key, value in (("tcp.len", "4"), ("frame.cap_len", "2"), ("ip.flags.mf", "1"),
                           ("ip.frag_offset", "1"), ("ip.dst", "198.51.100.1")):
            altered = dict(row); altered[key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                packet_rows([altered])

    def test_http_framing_rejects_unsupported_or_incomplete_messages(self):
        good = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nABCD"
        self.assertEqual(parse(good, "response")[0]["body_bytes"], 4)
        bad = [good[:-1], good.replace(b"4\r\n", b"-1\r\n"),
               good.replace(b"Content-Length: 4", b"Content-Length: 4\r\nContent-Length: 4"),
               good.replace(b"Content-Length: 4", b"Transfer-Encoding: chunked"),
               good.replace(b"Content-Length: 4\r\n", b""),
               good.replace(b"Content-Length: 4", b" Content-Length: 4")]
        for index, message in enumerate(bad):
            with self.subTest(index=index), self.assertRaises(ValueError):
                parse(message, "response")

    def test_independent_dissector_contradiction_is_rejected(self):
        requests = parse(b"GET /news.php HTTP/1.1\r\nHost: lab\r\n\r\n")
        responses = parse(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nABCD", "response", 3)
        rows = [{"frame.number": "2", "http.request.method": "GET", "http.request.uri": "/news.php",
                 "http.response.code": "", "http.content_length": ""},
                {"frame.number": "3", "http.request.method": "", "http.request.uri": "",
                 "http.response.code": "200", "http.content_length": "4"}]
        validate_dissector(requests, responses, rows)
        for key, value in (("frame.number", "4"), ("http.response.code", "404"), ("http.content_length", "5")):
            altered = copy.deepcopy(rows); altered[1][key] = value
            with self.subTest(key=key), self.assertRaises(ValueError):
                validate_dissector(requests, responses, altered)

    def evidence(self):
        folder = ROOT / "build" / "stream_coverage"
        summary = json.loads((folder / "validation.json").read_text(encoding="utf-8"))
        messages = json.loads((folder / "messages.json").read_text(encoding="utf-8"))
        with (folder / "segments.csv").open(newline="", encoding="utf-8") as source:
            segments = [{key: value if key == "direction" else int(value) for key, value in row.items()}
                        for row in csv.DictReader(source)]
        return summary, messages, segments

    def test_saved_capture_byte_accounting_and_original_tshark_frames_agree(self):
        summary, messages, segments = self.evidence()
        validate_metadata(summary, messages, segments)
        self.assertEqual(summary["directions"]["client_to_server"]["http_body_bytes"], 888)
        self.assertEqual(summary["directions"]["server_to_client"]["http_body_bytes"], 500408)
        largest = max(messages["responses"], key=lambda row: row["body_bytes"])
        self.assertEqual((largest["header_start_frame"], largest["completed_at_frame"], largest["body_bytes"]), (461, 793, 424526))
        rows = []
        for filename in ("requests.csv", "responses.csv"):
            with (ROOT / "build" / filename).open(newline="", encoding="utf-8") as source:
                for row in csv.DictReader(source):
                    rows.append({key: row.get(key, "") for key in (
                        "frame.number", "http.request.method", "http.request.uri", "http.response.code", "http.content_length")})
        validate_dissector(messages["requests"], messages["responses"], rows)
        self.assertFalse(summary["body_identity_verified"] or summary["payloads_exported"])

    def test_saved_claims_withdraw_on_direction_length_frame_or_identity_drift(self):
        summary, messages, segments = self.evidence()
        for kind in ("direction", "bytes", "frame", "content", "export", "body", "segment_payload", "summary_payload"):
            changed_summary, changed_messages, changed_segments = copy.deepcopy((summary, messages, segments))
            if kind == "direction": changed_segments[0]["direction"] = "other"
            if kind == "bytes": changed_segments[0]["payload_bytes"] -= 1
            if kind == "frame": changed_messages["responses"][15]["header_start_frame"] = 793
            if kind == "content": changed_summary["body_identity_verified"] = True
            if kind == "export": changed_summary["payloads_exported"] = True
            if kind == "body": changed_messages["responses"][0]["body"] = "unexpected body content"
            if kind == "segment_payload": changed_segments[0]["payload"] = "unexpected packet content"
            if kind == "summary_payload": changed_summary["raw_content"] = "unexpected content"
            with self.subTest(kind=kind), self.assertRaises(ValueError):
                validate_metadata(changed_summary, changed_messages, changed_segments)


if __name__ == "__main__":
    unittest.main()
