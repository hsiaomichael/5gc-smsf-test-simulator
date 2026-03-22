# 5GC SMSF Test Simulator

Pure-Python simulation of three 5G core network functions over HTTP/2 (SBI interface).
Built for interoperability testing with a real **SMSF (SMS Function)** — no third-party
libraries required, compatible with **Python 3.6.8+**.

---

## Files

| File | NF | Port | Role |
|---|---|---|---|
| `nrf_service.py` | NRF – Network Repository Function | 8070 | Handles NF registration & discovery |
| `udm_service.py` | UDM – Unified Data Management | 8090 | Handles subscriber data & UE context |
| `amf_service.py` | AMF – Access & Mobility Management | 8091 (server) / 8090 (client) | Handles N1/N2 messages & SMS-over-NAS |

---

## Architecture

```
SMSF
  │
  ├── PUT/PATCH  /nnrf-nfm/...   ──►  nrf_service.py :8070  (NF registration / heartbeat)
  ├── GET        /nnrf-disc/...  ──►  nrf_service.py :8070  (NF discovery)
  │
  ├── PUT/DELETE /nudm-uecm/...  ──►  udm_service.py :8090  (UECM registration)
  ├── GET        /nudm-sdm/...   ──►  udm_service.py :8090  (SMS subscription data)
  ├── POST       /nudm-sdm/.../sdm-subscriptions  ──►  udm_service.py :8090
  │
  └── POST /namf-comm/.../n1-n2-messages  ──►  amf_service.py :8091  (CP-DATA / CP-ACK)
      GET  /namf-mt/.../ue-reachind       ──►  amf_service.py :8091  (reachability)

amf_service.py (client) ──► SMSF
  ├── PUT    /nsmsf-sms/v1/ue-contexts/<supi>           (activate)
  ├── DELETE /nsmsf-sms/v1/ue-contexts/<supi>           (deactivate)
  └── POST   /nsmsf-sms/v1/ue-contexts/<supi>/sendsms   (SMS-SUBMIT)
```

---

## Configuration

Each service loads its settings from a `.ini` file — no editing of Python source required.
This makes it easy to switch between different test environments.

### Quick start

```bash
# copy the example templates
cp nrf_service.ini.example  nrf_service.ini
cp udm_service.ini.example  udm_service.ini
cp amf_service.ini.example  amf_service.ini

# edit each file with your IPs, ports, and MSISDNs
nano nrf_service.ini
nano udm_service.ini
nano amf_service.ini
```

Each script automatically loads the `.ini` file from the same directory.
The real `.ini` files are excluded from git (see `.gitignore`) — only the
`.example` templates are committed.

### Custom config path

```bash
python3 nrf_service.py --config /path/to/nrf_service.ini
python3 udm_service.py --config /path/to/udm_service.ini
python3 amf_service.py --config /path/to/amf_service.ini
```

### Per-environment config directory

For multiple test environments keep configs in subdirectories:

```
config/
  env1/
    nrf_service.ini
    udm_service.ini
    amf_service.ini
  env2/
    nrf_service.ini
    udm_service.ini
    amf_service.ini
```

The entire `config/` directory is excluded from git so environment names
and IP addresses stay private.

Run for a specific environment:

```bash
ENV=config/env1
python3 nrf_service.py --config $ENV/nrf_service.ini
python3 udm_service.py --config $ENV/udm_service.ini
python3 amf_service.py --config $ENV/amf_service.ini
```

### Config file reference

**nrf_service.ini**

| Section | Key | Description |
|---|---|---|
| `[network]` | `listen_addr` | Bind address (`0.0.0.0` for all interfaces) |
| `[network]` | `local_port` | NRF listen port |
| `[network]` | `local_host` | This machine's IP (returned in discovery responses) |
| `[advertised_services]` | `udm_port` | UDM port advertised in discovery |
| `[advertised_services]` | `amf_port` | AMF port advertised in discovery |
| `[logging]` | `log_level` | `DEBUG` / `INFO` / `WARNING` / `ERROR` |

**udm_service.ini**

| Section | Key | Description |
|---|---|---|
| `[network]` | `listen_addr` | Bind address |
| `[network]` | `local_port` | UDM listen port |
| `[network]` | `local_host` | This machine's IP |
| `[smsf]` | `remote_host` | SMSF IP for outbound connection |
| `[smsf]` | `remote_port` | SMSF port for outbound connection |
| `[smsf]` | `connect_retry_interval` | Seconds between reconnect attempts |
| `[subscriber]` | `default_imsi` | IMSI for MSISDN to SUPI translation |
| `[subscriber]` | `udm_base_url` | Base URL in SDM subscription Location header |
| `[logging]` | `log_level` | `DEBUG` / `INFO` / `WARNING` / `ERROR` |

**amf_service.ini**

| Section | Key | Description |
|---|---|---|
| `[network]` | `listen_addr` | Bind address |
| `[network]` | `local_port` | AMF listen port |
| `[network]` | `local_host` | This machine's IP |
| `[smsf]` | `remote_host` | SMSF IP for outbound connection |
| `[smsf]` | `remote_port` | SMSF port for outbound connection |
| `[smsf]` | `connect_retry_interval` | Seconds between reconnect attempts |
| `[subscriber]` | `default_imsi` | Default IMSI for CLI commands |
| `[subscriber]` | `default_msisdn` | Default source MSISDN (UE phone number) |
| `[subscriber]` | `default_dst` | Default destination MSISDN for SMS-SUBMIT |
| `[subscriber]` | `sc_address` | SMS-C address in RP-DATA |
| `[behaviour]` | `reach_error` | `true` = return 504 on ue-reachind, `false` = 200 |
| `[logging]` | `log_level` | `DEBUG` / `INFO` / `WARNING` / `ERROR` |

---

## Running

Start each service in a separate terminal:

```bash
python3 nrf_service.py
python3 udm_service.py
python3 amf_service.py
```

Services can be started in any order. `udm_service.py` and `amf_service.py` will
keep retrying the outbound connection to the SMSF every 5 seconds until it is available.

---

## AMF Interactive Commands

`amf_service.py` provides a CLI prompt after the SMSF connection is established:

```
5G AMF> activate
5G AMF> submit
5G AMF> deactivate
5G AMF> quit
```

Optional arguments (defaults come from `amf_service.ini`):

```
activate   [imsi [msisdn]]
deactivate [imsi]
submit     [imsi [src_msisdn [dst_msisdn]]]
```

---

## NRF - Supported Endpoints

| Method | Path | Response |
|---|---|---|
| `PUT` | `/nnrf-nfm/v1/nf-instances/<id>` | 201 + NF profile |
| `PATCH` | `/nnrf-nfm/v1/nf-instances/<id>` | 200 (heartbeat) |
| `GET` | `/nnrf-nfm/v1/nf-instances/<id>` | 200 + NF profile |
| `DELETE` | `/nnrf-nfm/v1/nf-instances/<id>` | 204 |
| `GET` | `/nnrf-disc/v1/nf-instances?target-nf-type=<T>` | 200 + NF instances JSON |

---

## UDM - Supported Endpoints

| Method | Path | Response |
|---|---|---|
| `PUT` | `/nudm-uecm/v1/<supi>/registrations/smsf-3gpp-access` | 201 + JSON |
| `DELETE` | `/nudm-uecm/v1/<supi>/registrations/smsf-3gpp-access` | 204 |
| `GET` | `/nudm-sdm/v*/.../<supi>/sms-mng-data` | 200 + `{"mtSmsSubscribed":true,...}` |
| `POST` | `/nudm-sdm/v*/.../<supi>/sdm-subscriptions` | 201 + Location + JSON |
| `DELETE` | `/nudm-sdm/v*/.../<supi>/sdm-subscriptions/<id>` | 204 |
| `GET` | `/nudm-sdm/v*/.../<msisdn>/id-translation-result` | 200 + `{"supi":"imsi-..."}` |

---

## AMF - Supported Endpoints

| Method | Path | Response |
|---|---|---|
| `GET` | `/namf-mt/v1/ue-contexts/<supi>/ue-reachind` | 200 `{"reachability":"REACHABLE"}` |
| `POST` | `/namf-comm/v1/ue-contexts/<supi>/n1-n2-messages` | 200 + SMS protocol handling |

### SMS Protocol Stack

`amf_service.py` implements the full 3GPP SMS-over-NAS stack in pure Python:

```
HTTP/2 multipart body
  └── CP layer  (3GPP TS 24.011 §7)   CP-DATA / CP-ACK
        └── RP layer  (3GPP TS 24.011 §8)   RP-DATA / RP-ACK
              └── TPDU  (3GPP TS 23.040)   SMS-SUBMIT / SMS-DELIVER / SMS-STATUS-REPORT
                    └── GSM 7-bit alphabet  (3GPP TS 23.038)
```

Every SMS event is logged in human-readable form:

```
<<  [SMS] CP-DATA tid=0 | RP-DATA-MO ref=0 | SMS-SUBMIT -> dst:XXXXXXXXXXX | text: "Hello from 5G"
>>  [SMS] CP-DATA tid=0 | RP-DATA-MT ref=5 | SMS-DELIVER src:XXXXXXXXXXX  | text: "Hello back"
>>  [SMS] CP-DATA tid=0 | RP-ACK-MT  ref=1
<<  [SMS] CP-ACK  tid=0
```

`<<` = sent to SMSF, `>>` = received from SMSF.

---

## HTTP/2 Implementation Notes

All three services implement HTTP/2 (RFC 7540) from scratch using only Python
built-in libraries (`socket`, `struct`, `threading`, `json`, `configparser`):

- **HPACK** header compression (RFC 7541) — static table, dynamic table, Huffman decode
- **Frame types** handled: SETTINGS, HEADERS, DATA, WINDOW_UPDATE, PING, RST_STREAM,
  GOAWAY, CONTINUATION, PRIORITY
- **Frame builder** uses explicit byte manipulation to avoid `struct` alignment/endian
  bugs on little-endian platforms (`struct.pack('BBi',...)` pads to 8 bytes — we use
  `struct.pack('BBBBBBBBB',...)` instead)
- **Connection keepalive** — TCP `SO_KEEPALIVE` + HTTP/2 PING frames every 20 s
- **END_STREAM** always sent on a DATA frame, never on HEADERS — keeps connections
  alive across multiple request/response streams

---

## 3GPP Specifications Reference

| Spec | Topic |
|---|---|
| 3GPP TS 29.510 | NRF — NF Management & Discovery |
| 3GPP TS 29.503 | UDM — UE Context Management & Subscriber Data |
| 3GPP TS 29.518 | AMF — N1/N2 message transfer & Mobile Terminated |
| 3GPP TS 24.011 | SMS CP layer (CP-DATA/CP-ACK) and RP layer (RP-DATA/RP-ACK) |
| 3GPP TS 23.040 | SMS TPDU (SMS-SUBMIT / SMS-DELIVER / SMS-STATUS-REPORT) |
| 3GPP TS 23.038 | GSM 7-bit alphabet encoding |
| RFC 7540 | HTTP/2 protocol |
| RFC 7541 | HPACK header compression |

---

## Tested Against

- SMSF: Mavenir MCO-SMSF
- Python: 3.6.8 on Linux
