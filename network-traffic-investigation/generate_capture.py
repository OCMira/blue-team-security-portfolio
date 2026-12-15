"""Generate deterministic, harmless Ethernet/IPv4 traffic for a SOC packet lab.

All addresses are documentation ranges and all domains end in .test. No network
connections are opened; the script only writes a PCAP file.
"""

import argparse
import ipaddress
import struct
from datetime import datetime, timezone
from pathlib import Path


BASE_TIME = int(datetime(2026, 12, 15, 0, 0, tzinfo=timezone.utc).timestamp())
CLIENT = "192.0.2.25"
BENIGN = "192.0.2.30"
DNS = "192.0.2.53"
SUSPICIOUS = "203.0.113.66"
INTRANET = "192.0.2.80"


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4(address: str) -> bytes:
    return ipaddress.IPv4Address(address).packed


def ethernet(payload: bytes) -> bytes:
    return bytes.fromhex("0200000000020200000000010800") + payload


def ip_packet(source: str, target: str, protocol: int, payload: bytes, identity: int) -> bytes:
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), identity, 0, 64, protocol, 0, ipv4(source), ipv4(target))
    header = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return ethernet(header + payload)


def udp_packet(source: str, target: str, source_port: int, target_port: int, payload: bytes, identity: int) -> bytes:
    length = 8 + len(payload)
    header = struct.pack("!HHHH", source_port, target_port, length, 0)
    pseudo = ipv4(source) + ipv4(target) + struct.pack("!BBH", 0, 17, length)
    header = header[:6] + struct.pack("!H", checksum(pseudo + header + payload))
    return ip_packet(source, target, 17, header + payload, identity)


def tcp_packet(source: str, target: str, source_port: int, target_port: int, sequence: int, acknowledgement: int, flags: int, payload: bytes, identity: int) -> bytes:
    header = struct.pack("!HHIIHHHH", source_port, target_port, sequence, acknowledgement, (5 << 12) | flags, 65535, 0, 0)
    length = len(header) + len(payload)
    pseudo = ipv4(source) + ipv4(target) + struct.pack("!BBH", 0, 6, length)
    header = header[:16] + struct.pack("!H", checksum(pseudo + header + payload)) + header[18:]
    return ip_packet(source, target, 6, header + payload, identity)


def dns_name(name: str) -> bytes:
    return b"".join(bytes([len(part)]) + part.encode("ascii") for part in name.split(".")) + b"\x00"


def dns_pair(name: str, answer: str, transaction: int) -> tuple[bytes, bytes]:
    question = dns_name(name) + struct.pack("!HH", 1, 1)
    request = struct.pack("!HHHHHH", transaction, 0x0100, 1, 0, 0, 0) + question
    response = struct.pack("!HHHHHH", transaction, 0x8180, 1, 1, 0, 0) + question
    response += b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + ipv4(answer)
    return request, response


def tls_client_hello(name: str) -> bytes:
    encoded = name.encode("ascii")
    server_name = b"\x00" + struct.pack("!H", len(encoded)) + encoded
    name_list = struct.pack("!H", len(server_name)) + server_name
    sni = struct.pack("!HH", 0, len(name_list)) + name_list
    body = b"\x03\x03" + bytes(range(32)) + b"\x00" + struct.pack("!H", 2) + b"\x13\x01" + b"\x01\x00" + struct.pack("!H", len(sni)) + sni
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def build_packets() -> list[tuple[int, bytes]]:
    packets = []
    identity = 1

    def add(second: int, packet: bytes) -> None:
        nonlocal identity
        packets.append((second, packet))
        identity += 1

    def dns_exchange(second: int, client: str, name: str, answer: str, port: int, transaction: int) -> None:
        nonlocal identity
        request, response = dns_pair(name, answer, transaction)
        add(second, udp_packet(client, DNS, port, 53, request, identity))
        add(second + 1, udp_packet(DNS, client, 53, port, response, identity))

    def tcp_exchange(second: int, client: str, server: str, source_port: int, target_port: int, request: bytes, response: bytes = b"") -> None:
        nonlocal identity
        client_seq, server_seq = 1000 + source_port, 9000 + source_port
        add(second, tcp_packet(client, server, source_port, target_port, client_seq, 0, 0x02, b"", identity))
        add(second + 1, tcp_packet(server, client, target_port, source_port, server_seq, client_seq + 1, 0x12, b"", identity))
        add(second + 2, tcp_packet(client, server, source_port, target_port, client_seq + 1, server_seq + 1, 0x10, b"", identity))
        add(second + 3, tcp_packet(client, server, source_port, target_port, client_seq + 1, server_seq + 1, 0x18, request, identity))
        if response:
            add(second + 4, tcp_packet(server, client, target_port, source_port, server_seq + 1, client_seq + 1 + len(request), 0x18, response, identity))
            add(second + 5, tcp_packet(client, server, source_port, target_port, client_seq + 1 + len(request), server_seq + 1 + len(response), 0x10, b"", identity))

    suspicious_host = "updates-review.example.test"
    benign_host = "intranet.example.test"
    dns_exchange(0, CLIENT, suspicious_host, SUSPICIOUS, 53001, 0x1001)
    get_request = f"GET /stage.txt HTTP/1.1\r\nHost: {suspicious_host}\r\nUser-Agent: LabClient/1.0\r\n\r\n".encode()
    get_response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 24\r\n\r\nDEMO-NONEXECUTABLE-STAGE"
    tcp_exchange(3, CLIENT, SUSPICIOUS, 50001, 80, get_request, get_response)
    post_body = b"demo=synthetic"
    post_request = f"POST /collect HTTP/1.1\r\nHost: {suspicious_host}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {len(post_body)}\r\n\r\n".encode() + post_body
    post_response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    tcp_exchange(12, CLIENT, SUSPICIOUS, 50002, 80, post_request, post_response)
    tcp_exchange(22, CLIENT, SUSPICIOUS, 50003, 443, tls_client_hello(suspicious_host))

    dns_exchange(35, BENIGN, benign_host, INTRANET, 53002, 0x1002)
    benign_request = f"GET /health HTTP/1.1\r\nHost: {benign_host}\r\nUser-Agent: LabClient/1.0\r\n\r\n".encode()
    benign_response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK"
    tcp_exchange(38, BENIGN, INTRANET, 50004, 80, benign_request, benign_response)
    tcp_exchange(48, BENIGN, INTRANET, 50005, 443, tls_client_hello(benign_host))
    return packets


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=Path("samples/synthetic_network.pcap"))
    args = parser.parse_args()
    args.output.parent.mkdir(parents=True, exist_ok=True)
    packets = build_packets()
    with args.output.open("wb") as capture:
        capture.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for offset, packet in packets:
            capture.write(struct.pack("<IIII", BASE_TIME + offset, 0, len(packet), len(packet)))
            capture.write(packet)
    print(f"Wrote {len(packets)} packets to {args.output}")


if __name__ == "__main__":
    main()
