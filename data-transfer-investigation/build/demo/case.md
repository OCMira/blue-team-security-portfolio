# Data-transfer investigation

Synthetic DNS, endpoint, proxy, and baseline records only. Outbound volume is a review lead, not proof of exfiltration.

- Events reviewed: 10
- Correlated leads: 1
- Volume/sanctioned controls: 2
- Data gaps: 1

## WS-104 to archive-sync.example

Evidence IDs: DX-001, DX-002, DX-003
Outbound volume: 650 MiB; historical median: 20 MiB; ratio: 32.5×.
Assessment: large outbound transfer after DNS and bulk file-read events; data content and exfiltration unverified
Next check: Validate proxy direction, destination ownership, process identity, file access, user intent, and approved transfer records

## Controls

- APP-02 / DX-006: sanctioned destination requires routine validation; 14.0× baseline.
- WS-105 / DX-007: below volume threshold; 1.1× baseline.

## Data gaps

- WS-106: fewer than five baseline days; manual volume review needed (DX-008).

The baseline is seven fictional daily totals per host, not measured enterprise traffic. Destination sanctioning is a fixture assumption. A real case needs data classification, proxy and DNS completeness, NAT/proxy attribution, business context, and legal handling before a disposition.
