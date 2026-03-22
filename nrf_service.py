#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
5G NRF (Network Repository Function) Service
Implements NRF interface over TCP/HTTP-2 protocol
Compatible with Python 3.6.8, uses built-in libraries only.

Handles:
  - NF Management (nnrf-nfm):
      PUT   -> 201 + Location header  (initial registration)
      PATCH -> 200                    (heartbeat / status update)
      GET   -> 200                    (profile query)
      DELETE-> 204                    (deregistration)
  - NF Discovery (nnrf-disc):
      GET   -> 200 + JSON body

Key fix vs v1:
  - Returns "Location: /nnrf-nfm/v1/nf-instances/<id>" on 201 so the
    SMSF/client knows registration was accepted and keeps the connection
    alive for heartbeats instead of reconnecting every 30 s.
  - In-memory NF instance registry so PATCH heartbeats get 200 (not 404).
  - TCP SO_KEEPALIVE enabled so idle connections survive NAT timeouts.
  - NRF base URL configurable via NRF_BASE_URL.
"""

import socket
import threading
import struct
import json
import logging
import sys
import time
import traceback
import argparse
import configparser
import os

# ─────────────────────────────────────────────
# Configuration  – loaded from nrf_service.ini
# ─────────────────────────────────────────────

def _load_config(config_path=None):
    """Load configuration from .ini file.
    Search order:
      1. --config argument (if provided)
      2. same directory as this script (nrf_service.ini)
      3. built-in defaults
    """
    cfg = configparser.ConfigParser()

    # Built-in defaults
    cfg.read_dict({
        'network':             {'listen_addr': '0.0.0.0',
                                'local_port':  '8070',
                                'local_host':  '192.168.0.100'},
        'advertised_services': {'udm_port': '8090',
                                'amf_port': '8091'},
        'logging':             {'log_level': 'INFO'},
    })

    # Locate ini file
    if config_path is None:
        config_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   'nrf_service.ini')
    if os.path.exists(config_path):
        cfg.read(config_path)
        print('Loaded config from {}'.format(config_path))
    else:
        print('Config file not found: {} – using defaults'.format(config_path))

    return cfg

# Parse --config argument early (before logging is set up)
_ap = argparse.ArgumentParser(add_help=False)
_ap.add_argument('--config', default=None)
_args, _ = _ap.parse_known_args()
_cfg = _load_config(_args.config)

LOCAL_PORT   = _cfg.getint('network', 'local_port')
LOCAL_HOST   = _cfg.get('network', 'local_host')
LISTEN_ADDR  = _cfg.get('network', 'listen_addr')
UDM_PORT     = _cfg.getint('advertised_services', 'udm_port')
AMF_PORT     = _cfg.getint('advertised_services', 'amf_port')
NRF_BASE_URL = 'http://{}:{}'.format(LOCAL_HOST, LOCAL_PORT)
_LOG_LEVEL   = _cfg.get('logging', 'log_level').upper()

# ─────────────────────────────────────────────
# In-memory NF Instance Registry
# Stores registered NF profiles keyed by nfInstanceId.
# Protected by a lock so multiple connections can update safely.
# ─────────────────────────────────────────────
_registry_lock = threading.Lock()
_nf_registry   = {}   # { nfInstanceId: { profile_dict, registered_at } }


def registry_put(nf_instance_id, profile):
    with _registry_lock:
        _nf_registry[nf_instance_id] = {
            'profile':         profile,
            'registered_at':   time.time(),
            'last_heartbeat':  time.time(),
        }
    log.info('[Registry] Registered NF instance: {}'.format(nf_instance_id))


def registry_patch(nf_instance_id, patch_ops):
    """Apply JSON Patch (RFC 6902) ops – only /nfStatus replace supported."""
    with _registry_lock:
        if nf_instance_id not in _nf_registry:
            return False
        entry = _nf_registry[nf_instance_id]
        for op in patch_ops:
            if op.get('op') == 'replace' and op.get('path') == '/nfStatus':
                entry['profile']['nfStatus'] = op.get('value', 'REGISTERED')
        entry['last_heartbeat'] = time.time()
    return True


def registry_get(nf_instance_id):
    with _registry_lock:
        return _nf_registry.get(nf_instance_id)


def registry_delete(nf_instance_id):
    with _registry_lock:
        return _nf_registry.pop(nf_instance_id, None) is not None


def registry_exists(nf_instance_id):
    with _registry_lock:
        return nf_instance_id in _nf_registry

# ─────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────
logging.basicConfig(
    level=getattr(logging, _LOG_LEVEL, logging.INFO),
    format='%(asctime)s [%(levelname)s] %(message)s',
    stream=sys.stdout
)
log = logging.getLogger('NRF')

# ─────────────────────────────────────────────
# HTTP/2 constants  (RFC 7540)
# ─────────────────────────────────────────────
HTTP2_PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'

# Frame types
FRAME_DATA          = 0x0
FRAME_HEADERS       = 0x1
FRAME_PRIORITY      = 0x2
FRAME_RST_STREAM    = 0x3
FRAME_SETTINGS      = 0x4
FRAME_PUSH_PROMISE  = 0x5
FRAME_PING          = 0x6
FRAME_GOAWAY        = 0x7
FRAME_WINDOW_UPDATE = 0x8
FRAME_CONTINUATION  = 0x9

# Flags
FLAG_END_STREAM  = 0x01
FLAG_END_HEADERS = 0x04
FLAG_ACK         = 0x01
FLAG_PADDED      = 0x08
FLAG_PRIORITY    = 0x20

# Settings IDs
SETTINGS_HEADER_TABLE_SIZE      = 0x1
SETTINGS_ENABLE_PUSH            = 0x2
SETTINGS_MAX_CONCURRENT_STREAMS = 0x3
SETTINGS_INITIAL_WINDOW_SIZE    = 0x4
SETTINGS_MAX_FRAME_SIZE         = 0x5
SETTINGS_MAX_HEADER_LIST_SIZE   = 0x6

# ─────────────────────────────────────────────
# Minimal HPACK  (static table decode only)
# Handles the subset of headers used by 5G NF clients:
#   :method, :path, :scheme, :authority, content-type, content-length
# ─────────────────────────────────────────────

# RFC 7541 Appendix A – static header table (1-indexed)
HPACK_STATIC_TABLE = [
    None,  # index 0 unused
    (':authority',                  ''),
    (':method',                     'GET'),
    (':method',                     'POST'),
    (':path',                       '/'),
    (':path',                       '/index.html'),
    (':scheme',                     'http'),
    (':scheme',                     'https'),
    (':status',                     '200'),
    (':status',                     '204'),
    (':status',                     '206'),
    (':status',                     '304'),
    (':status',                     '400'),
    (':status',                     '404'),
    (':status',                     '500'),
    ('accept-charset',              ''),
    ('accept-encoding',             'gzip, deflate'),
    ('accept-language',             ''),
    ('accept-ranges',               ''),
    ('accept',                      ''),
    ('access-control-allow-origin', ''),
    ('age',                         ''),
    ('allow',                       ''),
    ('authorization',               ''),
    ('cache-control',               ''),
    ('content-disposition',         ''),
    ('content-encoding',            ''),
    ('content-language',            ''),
    ('content-length',              ''),
    ('content-location',            ''),
    ('content-range',               ''),
    ('content-type',                ''),
    ('cookie',                      ''),
    ('date',                        ''),
    ('etag',                        ''),
    ('expect',                      ''),
    ('expires',                     ''),
    ('from',                        ''),
    ('host',                        ''),
    ('if-match',                    ''),
    ('if-modified-since',           ''),
    ('if-none-match',               ''),
    ('if-range',                    ''),
    ('if-unmodified-since',         ''),
    ('last-modified',               ''),
    ('link',                        ''),
    ('location',                    ''),
    ('max-forwards',                ''),
    ('proxy-authenticate',          ''),
    ('proxy-authorization',         ''),
    ('range',                       ''),
    ('referer',                     ''),
    ('refresh',                     ''),
    ('retry-after',                 ''),
    ('server',                      ''),
    ('set-cookie',                  ''),
    ('strict-transport-security',   ''),
    ('transfer-encoding',           ''),
    ('user-agent',                  ''),
    ('vary',                        ''),
    ('via',                         ''),
    ('www-authenticate',            ''),
]


def hpack_decode_int(data, pos, prefix_bits):
    """Decode an HPACK integer starting at bit position within data[pos]."""
    max_prefix = (1 << prefix_bits) - 1
    value = data[pos] & max_prefix
    pos += 1
    if value < max_prefix:
        return value, pos
    m = 0
    while pos < len(data):
        b = data[pos]
        pos += 1
        value += (b & 0x7F) << m
        m += 7
        if (b & 0x80) == 0:
            break
    return value, pos


def hpack_decode_string(data, pos):
    """Decode an HPACK Huffman or literal string."""
    if pos >= len(data):
        return '', pos
    huffman = (data[pos] & 0x80) != 0
    length, pos = hpack_decode_int(data, pos, 7)
    raw = data[pos:pos + length]
    pos += length
    if huffman:
        # Minimal Huffman decode – fall back to latin-1 approximation
        # (sufficient for ASCII paths/methods used in 5G NRF)
        try:
            s = huffman_decode(raw)
        except Exception:
            s = raw.decode('latin-1', errors='replace')
    else:
        s = raw.decode('utf-8', errors='replace')
    return s, pos


# Huffman code table (RFC 7541 Appendix B) – only printable ASCII needed
HUFFMAN_TABLE = {
    0:   (0x1ff8,     13),
    32:  (0x14,        6),
    33:  (0x3f8,      10),
    34:  (0x3f9,      10),
    35:  (0xffa,      12),
    36:  (0x1ff9,     13),
    37:  (0x15,        6),
    38:  (0xf8,        8),
    39:  (0x7fa,      11),
    40:  (0x3fa,      10),
    41:  (0x3fb,      10),
    42:  (0xf9,        8),
    43:  (0x7fb,      11),
    44:  (0xfa,        8),
    45:  (0x16,        6),
    46:  (0x17,        6),
    47:  (0x18,        6),
    48:  (0x0,         5),
    49:  (0x1,         5),
    50:  (0x2,         5),
    51:  (0x19,        6),
    52:  (0x1a,        6),
    53:  (0x1b,        6),
    54:  (0x1c,        6),
    55:  (0x1d,        6),
    56:  (0x1e,        6),
    57:  (0x1f,        6),
    58:  (0x5c,        7),
    59:  (0xfb,        8),
    60:  (0x7ffc,     15),
    61:  (0x20,        6),
    62:  (0xffb,      12),
    63:  (0x3fc,      10),
    64:  (0x1ffa,     13),
    65:  (0x21,        6),
    66:  (0x5d,        7),
    67:  (0x5e,        7),
    68:  (0x5f,        7),
    69:  (0x60,        7),
    70:  (0x61,        7),
    71:  (0x62,        7),
    72:  (0x63,        7),
    73:  (0x64,        7),
    74:  (0x65,        7),
    75:  (0x66,        7),
    76:  (0x67,        7),
    77:  (0x68,        7),
    78:  (0x69,        7),
    79:  (0x6a,        7),
    80:  (0x6b,        7),
    81:  (0x6c,        7),
    82:  (0x6d,        7),
    83:  (0x6e,        7),
    84:  (0x6f,        7),
    85:  (0x70,        7),
    86:  (0x71,        7),
    87:  (0x72,        7),
    88:  (0xfc,        8),
    89:  (0x73,        7),
    90:  (0xfd,        8),
    91:  (0x1ffb,     13),
    92:  (0x7fff0,    19),
    93:  (0x1ffc,     13),
    94:  (0x3ffc,     14),
    95:  (0x22,        6),
    96:  (0x7ffd,     15),
    97:  (0x3,         5),
    98:  (0x23,        6),
    99:  (0x4,         5),
    100: (0x24,        6),
    101: (0x5,         5),
    102: (0x25,        6),
    103: (0x26,        6),
    104: (0x27,        6),
    105: (0x6,         5),
    106: (0x74,        7),
    107: (0x75,        7),
    108: (0x28,        6),
    109: (0x29,        6),
    110: (0x2a,        6),
    111: (0x7,         5),
    112: (0x2b,        6),
    113: (0x76,        7),
    114: (0x2c,        6),
    115: (0x8,         5),
    116: (0x9,         5),
    117: (0x2d,        6),
    118: (0x77,        7),
    119: (0x78,        7),
    120: (0x79,        7),
    121: (0x7a,        7),
    122: (0x7b,        7),
    256: (0x3fffffff, 30),  # EOS
}

# Build reverse lookup: (code, nbits) -> char
_HUFFMAN_REVERSE = {}
for _char, (_code, _nbits) in HUFFMAN_TABLE.items():
    _HUFFMAN_REVERSE[(_code, _nbits)] = _char


def huffman_decode(data):
    """Decode Huffman-encoded bytes to a string."""
    bits = 0
    bit_count = 0
    result = []
    for byte in data:
        bits = (bits << 8) | byte
        bit_count += 8
        # Try to match from the most-significant bits
        while bit_count >= 5:
            matched = False
            for nbits in range(5, min(bit_count, 30) + 1):
                shift = bit_count - nbits
                code = (bits >> shift) & ((1 << nbits) - 1)
                if (code, nbits) in _HUFFMAN_REVERSE:
                    char = _HUFFMAN_REVERSE[(code, nbits)]
                    if char == 256:  # EOS
                        return ''.join(chr(c) for c in result)
                    result.append(char)
                    bits &= (1 << shift) - 1
                    bit_count -= nbits
                    matched = True
                    break
            if not matched:
                break
    return ''.join(chr(c) for c in result)


class HpackDecoder:
    """Simple HPACK decoder with dynamic table support."""

    def __init__(self):
        self.dynamic_table = []   # list of (name, value)
        self.max_table_size = 4096

    def _get_entry(self, index):
        if 1 <= index <= len(HPACK_STATIC_TABLE) - 1:
            return HPACK_STATIC_TABLE[index]
        dyn_idx = index - len(HPACK_STATIC_TABLE)
        if 0 <= dyn_idx < len(self.dynamic_table):
            return self.dynamic_table[dyn_idx]
        return ('', '')

    def _add_to_dynamic(self, name, value):
        self.dynamic_table.insert(0, (name, value))
        # Evict entries that exceed the max table size
        while self._current_table_size() > self.max_table_size and self.dynamic_table:
            self.dynamic_table.pop()

    def _current_table_size(self):
        return sum(len(n) + len(v) + 32 for n, v in self.dynamic_table)

    def decode(self, data):
        """Return list of (name, value) header tuples."""
        headers = []
        pos = 0
        data = bytes(data)
        while pos < len(data):
            b = data[pos]

            # Indexed Header Field (1xxxxxxx)
            if b & 0x80:
                index, pos = hpack_decode_int(data, pos, 7)
                if index > 0:
                    entry = self._get_entry(index)
                    headers.append((entry[0], entry[1]))

            # Literal with Incremental Indexing (01xxxxxx)
            elif b & 0x40:
                index, pos = hpack_decode_int(data, pos, 6)
                if index:
                    name = self._get_entry(index)[0]
                else:
                    name, pos = hpack_decode_string(data, pos)
                value, pos = hpack_decode_string(data, pos)
                self._add_to_dynamic(name, value)
                headers.append((name, value))

            # Dynamic Table Size Update (001xxxxx)
            elif b & 0x20:
                new_size, pos = hpack_decode_int(data, pos, 5)
                self.max_table_size = new_size
                while self._current_table_size() > new_size and self.dynamic_table:
                    self.dynamic_table.pop()

            # Literal without Indexing (0000xxxx) or Never Indexed (0001xxxx)
            else:
                index, pos = hpack_decode_int(data, pos, 4)
                if index:
                    name = self._get_entry(index)[0]
                else:
                    name, pos = hpack_decode_string(data, pos)
                value, pos = hpack_decode_string(data, pos)
                headers.append((name, value))

        return headers


class HpackEncoder:
    """Minimal HPACK encoder – always uses literal without indexing."""

    def encode(self, headers):
        """Encode list of (name, value) tuples."""
        out = bytearray()
        for name, value in headers:
            # Check static table for indexed representation
            idx = self._static_index(name, value)
            if idx is not None:
                # Fully indexed
                out += self._encode_int(idx, 7, 0x80)
            else:
                # Literal without indexing, new name
                out.append(0x00)
                out += self._encode_string(name)
                out += self._encode_string(value)
        return bytes(out)

    def _static_index(self, name, value):
        for i, entry in enumerate(HPACK_STATIC_TABLE):
            if entry is None:
                continue
            if entry[0] == name and entry[1] == value:
                return i
        return None

    def _encode_int(self, value, prefix_bits, prefix_byte):
        max_prefix = (1 << prefix_bits) - 1
        if value < max_prefix:
            return bytes([prefix_byte | value])
        out = bytearray([prefix_byte | max_prefix])
        value -= max_prefix
        while value >= 128:
            out.append((value & 0x7F) | 0x80)
            value >>= 7
        out.append(value)
        return bytes(out)

    def _encode_string(self, s):
        encoded = s.encode('utf-8')
        length = self._encode_int(len(encoded), 7, 0x00)
        return length + encoded


# ─────────────────────────────────────────────
# HTTP/2 Frame helpers
# ─────────────────────────────────────────────

def build_frame(frame_type, flags, stream_id, payload=b''):
    """Construct a raw HTTP/2 frame (RFC 7540 section 4.1).
    Frame header is exactly 9 bytes:
      3 bytes length | 1 byte type | 1 byte flags | 4 bytes stream-id
    ALL fields big-endian. Using '>BBBBBBBBI' to avoid struct alignment
    padding that 'BBi' causes on little-endian platforms.
    """
    length = len(payload)
    # Pack length as 3 bytes (drop the high byte of a 4-byte big-endian int)
    l0 = (length >> 16) & 0xFF
    l1 = (length >>  8) & 0xFF
    l2 =  length        & 0xFF
    # Stream ID: 4 bytes big-endian, top bit reserved (must be 0)
    sid = stream_id & 0x7FFFFFFF
    s0 = (sid >> 24) & 0xFF
    s1 = (sid >> 16) & 0xFF
    s2 = (sid >>  8) & 0xFF
    s3 =  sid        & 0xFF
    header = struct.pack('BBBBBBBBB', l0, l1, l2, frame_type, flags, s0, s1, s2, s3)
    return header + payload


def parse_frame_header(data):
    """Parse 9-byte frame header, return (length, type, flags, stream_id)."""
    length = struct.unpack('>I', b'\x00' + data[0:3])[0]
    frame_type = data[3]
    flags = data[4]
    stream_id = struct.unpack('>I', data[5:9])[0] & 0x7FFFFFFF
    return length, frame_type, flags, stream_id


def recv_exact(sock, n):
    """Read exactly n bytes from socket."""
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError('Connection closed')
        buf += chunk
    return buf


# ─────────────────────────────────────────────
# NRF Logic  (ported from Lua)
# ─────────────────────────────────────────────

def build_nrf_discovery_response(target_nf_type):
    """Return JSON body for NRF discovery response (mirrors Lua script)."""
    body = {
        "validityPeriod": 60,
        "nfInstances": [
            {
                "nfInstanceId": "{}-kokod".format(target_nf_type.lower()),
                "nfType": target_nf_type,
                "nfStatus": "REGISTERED",
                "ipv4Addresses": [LOCAL_HOST],
                "nfServices": [
                    {
                        "serviceInstanceId": "whatever",
                        "serviceName": "namf-mt",
                        "nfServiceStatus": "REGISTERED",
                        "ipEndPoints": [{"ipv4Address": LOCAL_HOST, "port": AMF_PORT}]
                    },
                    {
                        "serviceInstanceId": "whatever",
                        "serviceName": "namf-comm",
                        "nfServiceStatus": "REGISTERED",
                        "ipEndPoints": [{"ipv4Address": LOCAL_HOST, "port": AMF_PORT}]
                    },
                    {
                        "serviceInstanceId": "whatever",
                        "serviceName": "nudm-uecm",
                        "nfServiceStatus": "REGISTERED",
                        "ipEndPoints": [{"ipv4Address": LOCAL_HOST, "port": UDM_PORT}]
                    },
                    {
                        "serviceInstanceId": "whatever",
                        "serviceName": "nudm-sdm",
                        "nfServiceStatus": "REGISTERED",
                        "ipEndPoints": [{"ipv4Address": LOCAL_HOST, "port": UDM_PORT}]
                    },
                ]
            }
        ]
    }
    return json.dumps(body, indent=4)


def _extract_nf_instance_id(path):
    """
    Pull the nfInstanceId UUID from paths like:
      /nnrf-nfm/v1/nf-instances/1234-1234-1234-1234
    Returns the ID string or None.
    """
    import re
    m = re.search(r'/nf-instances/([^/?]+)', path)
    return m.group(1) if m else None


def handle_nrf_request(method, path, content, extra_headers=None):
    """
    Process an NRF request and return (status_code, response_body, content_type,
    extra_response_headers).

    extra_headers: dict of additional request headers (unused currently)
    Returns: (status_code, body_str, content_type_str, resp_headers_dict)
    """
    log.info('------------------------------------------')
    log.info('req path={}'.format(path))
    if content:
        log.info('req content={}'.format(content))
    log.info('------------------------------------------')

    resp_headers = {}

    # ── NF Discovery  (/nnrf-disc/...) ──────────────────────────────────
    if 'disc' in path:
        log.info('>> NRF from MCO-SMSF')
        import re
        m = re.search(r'target-nf-type=([a-zA-Z]+)', path)
        target_nf_type = m.group(1) if m else 'UNKNOWN'
        log.info('>> NRF DISCOVERY req: {}'.format(target_nf_type))
        body = build_nrf_discovery_response(target_nf_type)
        log.info('<< NRF DISC resp send local_ip and port back to client')
        log.info('<< NRF DISC resp')
        return 200, body, 'application/json', {}

    # ── NF Management  (/nnrf-nfm/...) ──────────────────────────────────
    if 'nfm' in path:
        log.info('>> NRF NFM req method={}'.format(method))
        nf_id = _extract_nf_instance_id(path)

        # ── PUT: initial registration ────────────────────────────────────
        # Mirror Lua behaviour exactly: 201 + empty body.
        # The connection stays alive because we now correctly send
        # END_STREAM only on a DATA frame, never on the HEADERS frame.
        if method == 'PUT':
            profile = {}
            if content:
                try:
                    profile = json.loads(content)
                except ValueError:
                    log.warning('PUT body is not valid JSON')
            if nf_id:
                registry_put(nf_id, profile)
                location = '{}/nnrf-nfm/v1/nf-instances/{}'.format(NRF_BASE_URL, nf_id)
                resp_headers['location'] = location
                log.info('http2 status 201  Location: {}'.format(location))
            else:
                log.warning('PUT without nfInstanceId in path')
            log.info('http2 status 201')
            log.info('<< NRF NFM resp')
            return 201, '', '', resp_headers

        # ── PATCH: heartbeat / status update ────────────────────────────
        # Mirror Lua: 200 + empty body. Connection stays alive because
        # END_STREAM is now on a DATA frame, not the HEADERS frame.
        if method == 'PATCH':
            if nf_id:
                patch_ops = []
                if content:
                    try:
                        patch_ops = json.loads(content)
                    except ValueError:
                        pass
                existed = registry_patch(nf_id, patch_ops)
                if not existed:
                    log.warning('PATCH for unknown instance {} – auto-registering'.format(nf_id))
                    registry_put(nf_id, {'nfInstanceId': nf_id, 'nfStatus': 'REGISTERED'})
                    registry_patch(nf_id, patch_ops)
            log.info('http2 status 200')
            log.info('<< NRF NFM resp')
            return 200, '', '', {}

        # ── DELETE: deregistration ───────────────────────────────────────
        if method == 'DELETE':
            if nf_id:
                removed = registry_delete(nf_id)
                log.info('DELETE nfInstanceId={} removed={}'.format(nf_id, removed))
            log.info('http2 status 204')
            log.info('<< NRF NFM resp (DELETE/204)')
            return 204, '', '', {}

        # ── GET: profile query ───────────────────────────────────────────
        if method == 'GET':
            if nf_id:
                entry = registry_get(nf_id)
                if entry:
                    body = json.dumps(entry['profile'])
                    log.info('http2 status 200 (profile found)')
                    return 200, body, 'application/json', {}
                else:
                    log.warning('GET for unknown instance {}'.format(nf_id))
                    return 404, '{"error":"nfInstance not found"}', 'application/json', {}
            # List all instances
            with _registry_lock:
                instances = [e['profile'] for e in _nf_registry.values()]
            body = json.dumps({'nfInstances': instances})
            log.info('http2 status 200 (list {} instances)'.format(len(instances)))
            return 200, body, 'application/json', {}

        # ── Other methods ────────────────────────────────────────────────
        log.info('http2 status 200')
        log.info('<< NRF NFM resp')
        return 200, '', '', {}

    # ── Unknown NRF path ─────────────────────────────────────────────────
    log.warning('Unknown NRF path: {}'.format(path))
    return 404, '{"error":"not found"}', 'application/json', {}


# ─────────────────────────────────────────────
# HTTP/2 Connection Handler
# ─────────────────────────────────────────────

class Http2Connection:
    """Handles one HTTP/2 connection over a TCP socket."""

    def __init__(self, sock, addr):
        self.sock = sock
        self.addr = addr
        self.hpack_decoder = HpackDecoder()
        self.hpack_encoder = HpackEncoder()
        # per-stream accumulator: stream_id -> {'headers':[], 'data':b''}
        self.streams = {}
        self.peer_settings = {}
        self.our_settings_acked = False

    # ── Low-level send ───────────────────────────────────────────────────

    FRAME_TYPE_NAMES = {
        0x0: 'DATA', 0x1: 'HEADERS', 0x2: 'PRIORITY', 0x3: 'RST_STREAM',
        0x4: 'SETTINGS', 0x5: 'PUSH_PROMISE', 0x6: 'PING',
        0x7: 'GOAWAY', 0x8: 'WINDOW_UPDATE', 0x9: 'CONTINUATION',
    }

    def _frame_flags_str(self, frame_type, flags):
        names = []
        if flags & 0x01:
            names.append('END_STREAM' if frame_type in (0,1) else 'ACK')
        if flags & 0x04: names.append('END_HEADERS')
        if flags & 0x08: names.append('PADDED')
        if flags & 0x20: names.append('PRIORITY')
        return '|'.join(names) if names else '0'

    def send_frame(self, frame_type, flags, stream_id, payload=b''):
        frame = build_frame(frame_type, flags, stream_id, payload)
        tname = self.FRAME_TYPE_NAMES.get(frame_type, '0x{:02x}'.format(frame_type))
        fstr  = self._frame_flags_str(frame_type, flags)
        log.debug('>> TX  {:13s} flags=[{:15s}] stream={:3d} len={:4d}  hex={}'.format(
            tname, fstr, stream_id, len(payload),
            frame[:min(32,len(frame))].hex()))
        self.sock.sendall(frame)

    # ── Settings exchange ────────────────────────────────────────────────

    def send_settings(self):
        """Send our SETTINGS frame (empty = use defaults)."""
        self.send_frame(FRAME_SETTINGS, 0, 0, b'')
        log.debug('Sent SETTINGS')

    def send_settings_ack(self):
        self.send_frame(FRAME_SETTINGS, FLAG_ACK, 0, b'')
        log.debug('Sent SETTINGS ACK')

    def send_window_update(self, stream_id, increment):
        payload = struct.pack('>I', increment & 0x7FFFFFFF)
        self.send_frame(FRAME_WINDOW_UPDATE, 0, stream_id, payload)

    # ── Response builder ─────────────────────────────────────────────────

    def send_response(self, stream_id, status_code, body='', content_type='',
                      extra_headers=None):
        """Send HEADERS + optional DATA frames for a response.

        extra_headers: dict of additional response headers (e.g. location).
        """
        headers = [(':status', str(status_code))]
        body_bytes = b''
        if body:
            body_bytes = body.encode('utf-8')
            headers.append(('content-type', content_type))
            headers.append(('content-length', str(len(body_bytes))))
        # Append extra headers (e.g. location for 201)
        if extra_headers:
            for k, v in extra_headers.items():
                headers.append((k.lower(), str(v)))

        encoded_headers = self.hpack_encoder.encode(headers)

        if body_bytes:
            # HEADERS frame (END_HEADERS only, not END_STREAM)
            self.send_frame(FRAME_HEADERS, FLAG_END_HEADERS, stream_id, encoded_headers)
            # DATA frame with END_STREAM – closes this stream, NOT the connection
            self.send_frame(FRAME_DATA, FLAG_END_STREAM, stream_id, body_bytes)
        else:
            # No body: HEADERS without END_STREAM, then empty DATA with END_STREAM.
            # This is critical – sending END_STREAM on the HEADERS frame itself
            # causes some clients (including 5G NFs) to interpret it as the server
            # closing the entire connection rather than just the stream.
            self.send_frame(FRAME_HEADERS, FLAG_END_HEADERS, stream_id, encoded_headers)
            self.send_frame(FRAME_DATA, FLAG_END_STREAM, stream_id, b'')

        log.info('>> RESP status={} stream={} body_bytes={} extra_hdrs={}'.format(
            status_code, stream_id, len(body_bytes),
            list(extra_headers.keys()) if extra_headers else []))

    # ── Frame dispatcher ─────────────────────────────────────────────────

    def handle_settings_frame(self, flags, payload):
        if flags & FLAG_ACK:
            log.info('got settings ack')
            self.our_settings_acked = True
            return
        log.info('got settings')
        # Parse peer settings
        for i in range(0, len(payload), 6):
            sid, val = struct.unpack('>HI', payload[i:i+6])
            self.peer_settings[sid] = val
        self.send_settings_ack()

    def handle_window_update_frame(self, stream_id, payload):
        increment = struct.unpack('>I', payload)[0] & 0x7FFFFFFF
        log.info('got window update (stream={} increment={})'.format(stream_id, increment))

    def handle_headers_frame(self, flags, stream_id, payload):
        """Decode HEADERS frame, accumulate on stream state."""
        pad_length = 0
        offset = 0

        if flags & FLAG_PADDED:
            pad_length = payload[0]
            offset = 1

        if flags & FLAG_PRIORITY:
            offset += 5  # skip exclusive + stream dependency + weight

        header_block = payload[offset:len(payload) - pad_length]
        decoded = self.hpack_decoder.decode(header_block)

        if stream_id not in self.streams:
            self.streams[stream_id] = {'headers': [], 'data': b'', 'end_stream': False}

        self.streams[stream_id]['headers'].extend(decoded)

        if flags & FLAG_END_STREAM:
            self.streams[stream_id]['end_stream'] = True
            self._dispatch_request(stream_id)

    def handle_data_frame(self, flags, stream_id, payload):
        """Accumulate DATA frame body."""
        if stream_id not in self.streams:
            self.streams[stream_id] = {'headers': [], 'data': b'', 'end_stream': False}
        self.streams[stream_id]['data'] += payload

        if flags & FLAG_END_STREAM:
            self.streams[stream_id]['end_stream'] = True
            self._dispatch_request(stream_id)

    def handle_continuation_frame(self, flags, stream_id, payload):
        """Handle CONTINUATION frames (header block continuation)."""
        if stream_id not in self.streams:
            self.streams[stream_id] = {'headers': [], 'data': b'', 'end_stream': False}
        decoded = self.hpack_decoder.decode(payload)
        self.streams[stream_id]['headers'].extend(decoded)

        if flags & FLAG_END_HEADERS:
            pass  # headers complete, wait for END_STREAM via DATA or HEADERS

    def handle_rst_stream_frame(self, stream_id, payload):
        error_code = struct.unpack('>I', payload)[0]
        log.info('RST_STREAM stream={} error_code={}'.format(stream_id, error_code))
        if stream_id in self.streams:
            del self.streams[stream_id]

    def handle_ping_frame(self, flags, payload):
        if not (flags & FLAG_ACK):
            self.send_frame(FRAME_PING, FLAG_ACK, 0, payload)

    # ── Request dispatcher ───────────────────────────────────────────────

    def _dispatch_request(self, stream_id):
        """Called when a stream has all headers + data."""
        stream = self.streams.get(stream_id)
        if stream is None:
            return

        hdrs = dict(stream['headers'])
        method  = hdrs.get(':method', 'GET')
        path    = hdrs.get(':path', '/')
        content = stream['data'].decode('utf-8', errors='replace') if stream['data'] else None

        if 'nnrf' in path:
            status, body, ctype, resp_hdrs = handle_nrf_request(method, path, content, hdrs)
            self.send_response(stream_id, status, body, ctype, extra_headers=resp_hdrs)
        else:
            log.warning('request not nrf: {}'.format(path))
            self.send_response(stream_id, 404, '{"error":"not found"}', 'application/json')

        # Clean up stream state
        del self.streams[stream_id]

    # ── Main connection loop ─────────────────────────────────────────────

    def _ping_loop(self):
        """Send HTTP/2 PING every 20 s to keep idle connections alive.
        Runs in its own daemon thread per connection.
        Stops when self._alive is False.
        """
        import os
        seq = 0
        while self._alive:
            time.sleep(20)
            if not self._alive:
                break
            try:
                # 8-byte opaque ping payload – just a counter
                payload = struct.pack('>Q', seq & 0xFFFFFFFFFFFFFFFF)
                self.send_frame(FRAME_PING, 0, 0, payload)
                log.debug('>> PING seq={}'.format(seq))
                seq += 1
            except Exception:
                break

    def run(self):
        log.info('[tcp] New connection from {}:{}'.format(*self.addr))
        self._alive = True
        # Start keepalive ping thread
        ping_t = threading.Thread(target=self._ping_loop, daemon=True)
        ping_t.start()
        try:
            # 1. Read and validate client connection preface
            preface = recv_exact(self.sock, len(HTTP2_PREFACE))
            if preface != HTTP2_PREFACE:
                log.error('Invalid HTTP/2 connection preface')
                return
            log.info('http2 state ready')

            # 2. Send our SETTINGS immediately
            self.send_settings()

            # 3. Send initial WINDOW_UPDATE for connection level
            self.send_window_update(0, 65535)

            # 4. Frame read loop
            while True:
                raw_header = recv_exact(self.sock, 9)
                length, frame_type, flags, stream_id = parse_frame_header(raw_header)

                payload = recv_exact(self.sock, length) if length > 0 else b''

                tname = self.FRAME_TYPE_NAMES.get(frame_type, '0x{:02x}'.format(frame_type))
                fstr  = self._frame_flags_str(frame_type, flags)
                log.debug('<< RX  {:13s} flags=[{:15s}] stream={:3d} len={:4d}  hex={}'.format(
                    tname, fstr, stream_id, length,
                    (raw_header + payload)[:min(32, 9+length)].hex()))

                if frame_type == FRAME_SETTINGS:
                    self.handle_settings_frame(flags, payload)

                elif frame_type == FRAME_WINDOW_UPDATE:
                    self.handle_window_update_frame(stream_id, payload)

                elif frame_type == FRAME_HEADERS:
                    self.handle_headers_frame(flags, stream_id, payload)

                elif frame_type == FRAME_DATA:
                    self.handle_data_frame(flags, stream_id, payload)

                elif frame_type == FRAME_CONTINUATION:
                    self.handle_continuation_frame(flags, stream_id, payload)

                elif frame_type == FRAME_RST_STREAM:
                    self.handle_rst_stream_frame(stream_id, payload)

                elif frame_type == FRAME_PING:
                    self.handle_ping_frame(flags, payload)

                elif frame_type == FRAME_GOAWAY:
                    log.info('Received GOAWAY, closing connection')
                    break

                elif frame_type == FRAME_PRIORITY:
                    pass  # ignore PRIORITY frames

                else:
                    log.debug('Unhandled frame type=0x{:02x}'.format(frame_type))

        except ConnectionError as e:
            log.warning('!! CONNECTION CLOSED by remote: {}'.format(e))
        except OSError as e:
            log.warning('!! SOCKET ERROR: errno={} msg={}'.format(e.errno, e))
        except Exception:
            log.error('!! UNEXPECTED ERROR:\n{}'.format(traceback.format_exc()))
        finally:
            self._alive = False
            try:
                # Try to get socket error state before closing
                err = self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if err:
                    log.warning('!! SO_ERROR on socket at close: {}'.format(err))
            except Exception:
                pass
            try:
                self.sock.close()
            except Exception:
                pass
            log.info('Connection from {}:{} closed'.format(*self.addr))


# ─────────────────────────────────────────────
# TCP Server
# ─────────────────────────────────────────────

def start_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LISTEN_ADDR, LOCAL_PORT))
    srv.listen(10)
    log.info('5G NRF service listening on {}:{}'.format(LISTEN_ADDR, LOCAL_PORT))
    log.info('local_host={} amf_port={} udm_port={}'.format(LOCAL_HOST, AMF_PORT, UDM_PORT))

    while True:
        try:
            client_sock, client_addr = srv.accept()
            # Enable TCP keepalive so idle connections survive NAT/firewall timeouts
            client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            try:
                # Linux-specific fine-tuning: start probes after 60 s idle,
                # send every 10 s, drop after 5 missed probes
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE,  60)
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT,    5)
            except AttributeError:
                pass  # not available on all platforms
            conn = Http2Connection(client_sock, client_addr)
            t = threading.Thread(target=conn.run, daemon=True)
            t.start()
        except KeyboardInterrupt:
            log.info('Shutting down.')
            break
        except Exception:
            log.error(traceback.format_exc())

    srv.close()


if __name__ == '__main__':
    start_server()
