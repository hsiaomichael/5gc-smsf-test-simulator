#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
5G UDM (Unified Data Management) Service
Implements UDM interface over TCP/HTTP-2 protocol.
Compatible with Python 3.6.8, uses built-in libraries only.

Ported from udm.lua.  Handles:

  nudm-uecm  (UE Context Management)
  ──────────────────────────────────
  PUT  /nudm-uecm/v1/<supi>/registrations/smsf-3gpp-access
       -> 201 + JSON body  (SMSF UECM registration)
  DELETE same path
       -> 204              (SMSF UECM deregistration)

  nudm-sdm   (Subscriber Data Management)
  ────────────────────────────────────────
  GET  /nudm-sdm/v*/.../<supi>/sms-mng-data
       -> 200 + JSON body  (SMS management data)

  POST /nudm-sdm/v*/.../<supi>/sdm-subscriptions
       -> 201 + Location + JSON body  (SDM subscription)

  DELETE /nudm-sdm/v*/.../<supi>/sdm-subscriptions/<subId>
       -> 204              (SDM unsubscription)

  GET  /nudm-sdm/v*/.../<msisdn>/id-translation-result
       -> 200 + JSON body  (MSISDN -> SUPI translation)
"""

import socket
import threading
import struct
import json
import logging
import sys
import time
import traceback
import re
import argparse
import configparser
import os

# ─────────────────────────────────────────────
# Configuration  – loaded from udm_service.ini
# ─────────────────────────────────────────────

def _load_config(config_path=None):
    """Load configuration from .ini file.
    Search order:
      1. --config argument (if provided)
      2. same directory as this script (udm_service.ini)
      3. built-in defaults
    """
    cfg = configparser.ConfigParser()

    cfg.read_dict({
        'network':    {'listen_addr':  '0.0.0.0',
                       'local_port':   '8090',
                       'local_host':   '192.168.0.100'},
        'smsf':       {'remote_host':  '192.168.0.129',
                       'remote_port':  '8090',
                       'connect_retry_interval': '5'},
        'subscriber': {'default_imsi': '505012000000069',
                       'udm_base_url': 'http://1.2.3.4'},
        'logging':    {'log_level':    'INFO'},
    })

    if config_path is None:
        config_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   'udm_service.ini')
    if os.path.exists(config_path):
        cfg.read(config_path)
        print('Loaded config from {}'.format(config_path))
    else:
        print('Config file not found: {} – using defaults'.format(config_path))

    return cfg

_ap = argparse.ArgumentParser(add_help=False)
_ap.add_argument('--config', default=None)
_args, _ = _ap.parse_known_args()
_cfg = _load_config(_args.config)

LOCAL_PORT              = _cfg.getint('network', 'local_port')
LOCAL_HOST              = _cfg.get('network', 'local_host')
LISTEN_ADDR             = _cfg.get('network', 'listen_addr')
REMOTE_HOST             = _cfg.get('smsf', 'remote_host')
REMOTE_PORT             = _cfg.getint('smsf', 'remote_port')
CONNECT_RETRY_INTERVAL  = _cfg.getint('smsf', 'connect_retry_interval')
DEFAULT_IMSI            = _cfg.get('subscriber', 'default_imsi')
UDM_BASE_URL            = _cfg.get('subscriber', 'udm_base_url')
_LOG_LEVEL              = _cfg.get('logging', 'log_level').upper()

# ─────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────
logging.basicConfig(
    level=getattr(logging, _LOG_LEVEL, logging.INFO),
    format='%(asctime)s [%(levelname)s] %(message)s',
    stream=sys.stdout
)
log = logging.getLogger('UDM')

# ─────────────────────────────────────────────
# HTTP/2 constants  (RFC 7540)
# ─────────────────────────────────────────────
HTTP2_PREFACE = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'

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

FLAG_END_STREAM  = 0x01
FLAG_END_HEADERS = 0x04
FLAG_ACK         = 0x01
FLAG_PADDED      = 0x08
FLAG_PRIORITY    = 0x20

# ─────────────────────────────────────────────
# HPACK static table (RFC 7541 Appendix A)
# ─────────────────────────────────────────────
HPACK_STATIC_TABLE = [
    None,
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

# ─────────────────────────────────────────────
# HPACK Huffman table (RFC 7541 Appendix B)
# ─────────────────────────────────────────────
HUFFMAN_TABLE = {
    0:   (0x1ff8,     13),  32:  (0x14,        6),  33:  (0x3f8,      10),
    34:  (0x3f9,      10),  35:  (0xffa,      12),  36:  (0x1ff9,     13),
    37:  (0x15,        6),  38:  (0xf8,        8),  39:  (0x7fa,      11),
    40:  (0x3fa,      10),  41:  (0x3fb,      10),  42:  (0xf9,        8),
    43:  (0x7fb,      11),  44:  (0xfa,        8),  45:  (0x16,        6),
    46:  (0x17,        6),  47:  (0x18,        6),  48:  (0x0,         5),
    49:  (0x1,         5),  50:  (0x2,         5),  51:  (0x19,        6),
    52:  (0x1a,        6),  53:  (0x1b,        6),  54:  (0x1c,        6),
    55:  (0x1d,        6),  56:  (0x1e,        6),  57:  (0x1f,        6),
    58:  (0x5c,        7),  59:  (0xfb,        8),  60:  (0x7ffc,     15),
    61:  (0x20,        6),  62:  (0xffb,      12),  63:  (0x3fc,      10),
    64:  (0x1ffa,     13),  65:  (0x21,        6),  66:  (0x5d,        7),
    67:  (0x5e,        7),  68:  (0x5f,        7),  69:  (0x60,        7),
    70:  (0x61,        7),  71:  (0x62,        7),  72:  (0x63,        7),
    73:  (0x64,        7),  74:  (0x65,        7),  75:  (0x66,        7),
    76:  (0x67,        7),  77:  (0x68,        7),  78:  (0x69,        7),
    79:  (0x6a,        7),  80:  (0x6b,        7),  81:  (0x6c,        7),
    82:  (0x6d,        7),  83:  (0x6e,        7),  84:  (0x6f,        7),
    85:  (0x70,        7),  86:  (0x71,        7),  87:  (0x72,        7),
    88:  (0xfc,        8),  89:  (0x73,        7),  90:  (0xfd,        8),
    91:  (0x1ffb,     13),  92:  (0x7fff0,    19),  93:  (0x1ffc,     13),
    94:  (0x3ffc,     14),  95:  (0x22,        6),  96:  (0x7ffd,     15),
    97:  (0x3,         5),  98:  (0x23,        6),  99:  (0x4,         5),
    100: (0x24,        6),  101: (0x5,         5),  102: (0x25,        6),
    103: (0x26,        6),  104: (0x27,        6),  105: (0x6,         5),
    106: (0x74,        7),  107: (0x75,        7),  108: (0x28,        6),
    109: (0x29,        6),  110: (0x2a,        6),  111: (0x7,         5),
    112: (0x2b,        6),  113: (0x76,        7),  114: (0x2c,        6),
    115: (0x8,         5),  116: (0x9,         5),  117: (0x2d,        6),
    118: (0x77,        7),  119: (0x78,        7),  120: (0x79,        7),
    121: (0x7a,        7),  122: (0x7b,        7),  256: (0x3fffffff, 30),
}
_HUFFMAN_REVERSE = {(_c, _n): _ch for _ch, (_c, _n) in HUFFMAN_TABLE.items()}


def huffman_decode(data):
    bits = bit_count = 0
    result = []
    for byte in data:
        bits = (bits << 8) | byte
        bit_count += 8
        while bit_count >= 5:
            matched = False
            for nbits in range(5, min(bit_count, 30) + 1):
                shift = bit_count - nbits
                code = (bits >> shift) & ((1 << nbits) - 1)
                if (code, nbits) in _HUFFMAN_REVERSE:
                    ch = _HUFFMAN_REVERSE[(code, nbits)]
                    if ch == 256:
                        return ''.join(chr(c) for c in result)
                    result.append(ch)
                    bits &= (1 << shift) - 1
                    bit_count -= nbits
                    matched = True
                    break
            if not matched:
                break
    return ''.join(chr(c) for c in result)


def hpack_decode_int(data, pos, prefix_bits):
    max_prefix = (1 << prefix_bits) - 1
    value = data[pos] & max_prefix
    pos += 1
    if value < max_prefix:
        return value, pos
    m = 0
    while pos < len(data):
        b = data[pos]; pos += 1
        value += (b & 0x7F) << m; m += 7
        if (b & 0x80) == 0:
            break
    return value, pos


def hpack_decode_string(data, pos):
    if pos >= len(data):
        return '', pos
    huffman = (data[pos] & 0x80) != 0
    length, pos = hpack_decode_int(data, pos, 7)
    raw = data[pos:pos + length]; pos += length
    if huffman:
        try:
            return huffman_decode(raw), pos
        except Exception:
            return raw.decode('latin-1', errors='replace'), pos
    return raw.decode('utf-8', errors='replace'), pos


class HpackDecoder:
    def __init__(self):
        self.dynamic_table = []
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
        while sum(len(n)+len(v)+32 for n,v in self.dynamic_table) > self.max_table_size \
              and self.dynamic_table:
            self.dynamic_table.pop()

    def decode(self, data):
        headers = []; pos = 0; data = bytes(data)
        while pos < len(data):
            b = data[pos]
            if b & 0x80:
                index, pos = hpack_decode_int(data, pos, 7)
                if index > 0:
                    e = self._get_entry(index)
                    headers.append((e[0], e[1]))
            elif b & 0x40:
                index, pos = hpack_decode_int(data, pos, 6)
                name = self._get_entry(index)[0] if index else ''
                if not index:
                    name, pos = hpack_decode_string(data, pos)
                value, pos = hpack_decode_string(data, pos)
                self._add_to_dynamic(name, value)
                headers.append((name, value))
            elif b & 0x20:
                new_size, pos = hpack_decode_int(data, pos, 5)
                self.max_table_size = new_size
                while sum(len(n)+len(v)+32 for n,v in self.dynamic_table) > new_size \
                      and self.dynamic_table:
                    self.dynamic_table.pop()
            else:
                index, pos = hpack_decode_int(data, pos, 4)
                name = self._get_entry(index)[0] if index else ''
                if not index:
                    name, pos = hpack_decode_string(data, pos)
                value, pos = hpack_decode_string(data, pos)
                headers.append((name, value))
        return headers


class HpackEncoder:
    def encode(self, headers):
        out = bytearray()
        for name, value in headers:
            idx = self._static_index(name, value)
            if idx is not None:
                out += self._encode_int(idx, 7, 0x80)
            else:
                out.append(0x00)
                out += self._encode_string(name)
                out += self._encode_string(value)
        return bytes(out)

    def _static_index(self, name, value):
        for i, entry in enumerate(HPACK_STATIC_TABLE):
            if entry and entry[0] == name and entry[1] == value:
                return i
        return None

    def _encode_int(self, value, prefix_bits, prefix_byte):
        max_p = (1 << prefix_bits) - 1
        if value < max_p:
            return bytes([prefix_byte | value])
        out = bytearray([prefix_byte | max_p])
        value -= max_p
        while value >= 128:
            out.append((value & 0x7F) | 0x80); value >>= 7
        out.append(value)
        return bytes(out)

    def _encode_string(self, s):
        enc = s.encode('utf-8')
        return self._encode_int(len(enc), 7, 0x00) + enc


# ─────────────────────────────────────────────
# HTTP/2 frame helpers
# ─────────────────────────────────────────────

def build_frame(frame_type, flags, stream_id, payload=b''):
    """Build a correctly-formed 9-byte HTTP/2 frame header + payload.
    Uses explicit byte manipulation to avoid struct alignment/endian bugs.
    """
    n = len(payload)
    sid = stream_id & 0x7FFFFFFF
    header = struct.pack('BBBBBBBBB',
        (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF,
        frame_type, flags,
        (sid >> 24) & 0xFF, (sid >> 16) & 0xFF, (sid >> 8) & 0xFF, sid & 0xFF)
    return header + payload


def parse_frame_header(data):
    length   = struct.unpack('>I', b'\x00' + data[0:3])[0]
    ftype    = data[3]
    flags    = data[4]
    stream   = struct.unpack('>I', data[5:9])[0] & 0x7FFFFFFF
    return length, ftype, flags, stream


def recv_exact(sock, n):
    buf = b''
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError('Connection closed')
        buf += chunk
    return buf


# ─────────────────────────────────────────────
# UDM Business Logic  (ported from udm.lua)
# ─────────────────────────────────────────────

def _extract_supi(path):
    """Extract 'imsi-XXXXXXXXXXXXXXX' from path."""
    m = re.search(r'imsi-\d+', path)
    return m.group(0) if m else None


def handle_udm_request(method, path, content):
    """
    Route an incoming request to the correct UDM handler.
    Returns (status_code, body_str, content_type, extra_headers_dict).
    """
    log.info('------------------------------------------')
    log.info('req path={}'.format(path))
    if content:
        log.info('req content={}'.format(content))
    log.info('------------------------------------------')

    supi = _extract_supi(path)

    # ── nudm-uecm: UE Context Management ────────────────────────────────
    if 'registrations' in path:
        return _handle_uecm(method, path, content, supi)

    # ── nudm-sdm: SMS management data ───────────────────────────────────
    if 'sms-mng-data' in path or 'sms_mng_data' in path:
        return _handle_sdm_mngdata(path, supi)

    # ── nudm-sdm: subscriptions ──────────────────────────────────────────
    if 'sdm-subscriptions' in path or 'sdm_subscriptions' in path:
        return _handle_sdm_subscriptions(method, path, content, supi)

    # ── nudm-sdm: MSISDN -> SUPI translation ────────────────────────────
    if 'id-translation-result' in path or 'id_translation_result' in path:
        return _handle_sdm_translation(path)

    log.warning('Unknown UDM path: {}'.format(path))
    return 404, '{"error":"not found"}', 'application/json', {}


# ── UECM ──────────────────────────────────────────────────────────────────

def _handle_uecm(method, path, content, supi):
    if method == 'PUT':
        log.info('>> UECM REG req ({})'.format(supi))
        body = json.dumps({
            "plmnId": {
                "mcc": "666",
                "mnc": "666"
            },
            "smsfMAPAddress": "420444555666",
            "smsfInstanceId": "1234-1234-1234-1234"
        }, indent=4)
        log.info('resp content={}'.format(body))
        log.info('<< UECM REG resp')
        return 201, body, 'application/json', {}

    else:   # DELETE / other
        log.info('>> UECM DEREG req ({})'.format(supi))
        log.info('<< UECM DEREG resp')
        return 204, '', '', {}


# ── SDM: SMS management data ──────────────────────────────────────────────

def _handle_sdm_mngdata(path, supi):
    log.info('>> SDM MNGDATA req')
    body = json.dumps({"mtSmsSubscribed": True, "moSmsSubscribed": True})
    log.info('<< SDM MNGDATA resp')
    log.info('resp content={}'.format(body))
    return 200, body, 'application/json', {}


# ── SDM: subscriptions ────────────────────────────────────────────────────

def _handle_sdm_subscriptions(method, path, content, supi):
    if method == 'POST':
        log.info('>> SDM SUBS req')
        # Mirror Lua: always use this fixed SUPI in the response
        resp_supi = 'imsi-{}'.format(DEFAULT_IMSI)
        location  = '{}/nudm-sdm/v1/{}/sdm-subscriptions/kokodsubscriptionid'.format(
            UDM_BASE_URL, resp_supi)
        body = json.dumps({
            "nfInstanceId": "1234-1234-1234-1234",
            "implicitUnsubscribe": True,
            "callbackReference": "http://192.168.0.129:8090/nsmsf-sms/v1/ue-contexts/{}/sms-mgmt-data-update".format(resp_supi),
            "monitoredResourceUris": ["/nudm-sdm/v1/{}/sms-mng-data".format(resp_supi)]
        }, indent=4)
        log.info('resp content={}'.format(body))
        log.info('<< SDM SUBS resp')
        return 201, body, 'application/json', {'location': location}

    else:   # DELETE
        sub_id = path.split('sdm-subscriptions/')[-1].split('?')[0] \
                 if 'sdm-subscriptions/' in path else ''
        if supi:
            log.info('>> SDM UNSUBS req ({})'.format(supi))
        else:
            log.info('>> SDM UNSUBS req')
        log.info('<< SDM UNSUBS resp')
        return 204, '', '', {}


# ── SDM: MSISDN -> SUPI translation ──────────────────────────────────────

def _handle_sdm_translation(path):
    # Extract the leading digit string from the path (the MSISDN)
    m = re.search(r'/(\d{5,})', path)
    msisdn = m.group(1) if m else 'unknown'
    log.info('>> SDM TRANSLATION req (msisdn: {})'.format(msisdn))
    body = json.dumps({"supi": "imsi-{}".format(DEFAULT_IMSI)})
    log.info('<< SDM TRANSLATION resp')
    log.info('resp content={}'.format(body))
    return 200, body, 'application/json', {}


# ─────────────────────────────────────────────
# HTTP/2 Connection Handler  (identical engine to nrf_service)
# ─────────────────────────────────────────────

FRAME_TYPE_NAMES = {
    0x0: 'DATA', 0x1: 'HEADERS', 0x2: 'PRIORITY', 0x3: 'RST_STREAM',
    0x4: 'SETTINGS', 0x5: 'PUSH_PROMISE', 0x6: 'PING',
    0x7: 'GOAWAY', 0x8: 'WINDOW_UPDATE', 0x9: 'CONTINUATION',
}


class Http2Connection:

    def __init__(self, sock, addr):
        self.sock          = sock
        self.addr          = addr
        self.hpack_decoder = HpackDecoder()
        self.hpack_encoder = HpackEncoder()
        self.streams       = {}   # stream_id -> {'headers':[], 'data':b''}
        self.peer_settings = {}
        self._alive        = False

    # ── Frame I/O ────────────────────────────────────────────────────────

    def _flags_str(self, ftype, flags):
        parts = []
        if flags & 0x01: parts.append('END_STREAM' if ftype in (0, 1) else 'ACK')
        if flags & 0x04: parts.append('END_HEADERS')
        if flags & 0x08: parts.append('PADDED')
        if flags & 0x20: parts.append('PRIORITY')
        return '|'.join(parts) if parts else '0'

    def send_frame(self, ftype, flags, stream_id, payload=b''):
        frame = build_frame(ftype, flags, stream_id, payload)
        tname = FRAME_TYPE_NAMES.get(ftype, '0x{:02x}'.format(ftype))
        log.debug('>> TX  {:13s} flags=[{:15s}] stream={:3d} len={:4d}'.format(
            tname, self._flags_str(ftype, flags), stream_id, len(payload)))
        self.sock.sendall(frame)

    # ── Settings / flow control ──────────────────────────────────────────

    def send_settings(self):
        self.send_frame(FRAME_SETTINGS, 0, 0, b'')

    def send_settings_ack(self):
        self.send_frame(FRAME_SETTINGS, FLAG_ACK, 0, b'')

    def send_window_update(self, stream_id, increment):
        payload = struct.pack('BBBB',
            (increment >> 24) & 0x7F,
            (increment >> 16) & 0xFF,
            (increment >>  8) & 0xFF,
             increment        & 0xFF)
        self.send_frame(FRAME_WINDOW_UPDATE, 0, stream_id, payload)

    # ── Response ─────────────────────────────────────────────────────────

    def send_response(self, stream_id, status_code, body='',
                      content_type='', extra_headers=None):
        resp_headers = [(':status', str(status_code))]
        body_bytes = b''
        if body:
            body_bytes = body.encode('utf-8')
            resp_headers.append(('content-type',   content_type))
            resp_headers.append(('content-length', str(len(body_bytes))))
        if extra_headers:
            for k, v in extra_headers.items():
                resp_headers.append((k.lower(), str(v)))

        encoded = self.hpack_encoder.encode(resp_headers)

        # Always: HEADERS[END_HEADERS] then DATA[END_STREAM]
        # Never put END_STREAM on HEADERS — keeps connection alive.
        self.send_frame(FRAME_HEADERS, FLAG_END_HEADERS, stream_id, encoded)
        self.send_frame(FRAME_DATA,    FLAG_END_STREAM,  stream_id, body_bytes)

        log.info('>> RESP status={} stream={} body_bytes={}'.format(
            status_code, stream_id, len(body_bytes)))

    # ── Frame handlers ───────────────────────────────────────────────────

    def handle_settings(self, flags, payload):
        if flags & FLAG_ACK:
            log.info('got settings ack')
            return
        log.info('got settings')
        for i in range(0, len(payload), 6):
            sid, val = struct.unpack('>HI', payload[i:i+6])
            self.peer_settings[sid] = val
        self.send_settings_ack()

    def handle_window_update(self, stream_id, payload):
        inc = struct.unpack('>I', payload)[0] & 0x7FFFFFFF
        log.info('got window update (stream={} increment={})'.format(stream_id, inc))

    def handle_headers(self, flags, stream_id, payload):
        pad = 0; offset = 0
        if flags & FLAG_PADDED:
            pad = payload[0]; offset = 1
        if flags & FLAG_PRIORITY:
            offset += 5
        block = payload[offset:len(payload) - pad]
        decoded = self.hpack_decoder.decode(block)
        if stream_id not in self.streams:
            self.streams[stream_id] = {'headers': [], 'data': b''}
        self.streams[stream_id]['headers'].extend(decoded)
        if flags & FLAG_END_STREAM:
            self._dispatch(stream_id)

    def handle_data(self, flags, stream_id, payload):
        if stream_id not in self.streams:
            self.streams[stream_id] = {'headers': [], 'data': b''}
        self.streams[stream_id]['data'] += payload
        if flags & FLAG_END_STREAM:
            self._dispatch(stream_id)

    def handle_continuation(self, flags, stream_id, payload):
        if stream_id not in self.streams:
            self.streams[stream_id] = {'headers': [], 'data': b''}
        self.streams[stream_id]['headers'].extend(
            self.hpack_decoder.decode(payload))

    def handle_rst_stream(self, stream_id, payload):
        err = struct.unpack('>I', payload)[0]
        log.info('RST_STREAM stream={} error={}'.format(stream_id, err))
        self.streams.pop(stream_id, None)

    def handle_ping(self, flags, payload):
        if not (flags & FLAG_ACK):
            self.send_frame(FRAME_PING, FLAG_ACK, 0, payload)

    # ── Request dispatch ─────────────────────────────────────────────────

    def _dispatch(self, stream_id):
        stream = self.streams.pop(stream_id, None)
        if stream is None:
            return
        hdrs    = dict(stream['headers'])
        method  = hdrs.get(':method', 'GET')
        path    = hdrs.get(':path', '/')
        content = stream['data'].decode('utf-8', errors='replace') \
                  if stream['data'] else None

        if 'nudm' in path:
            status, body, ctype, extra = handle_udm_request(method, path, content)
            self.send_response(stream_id, status, body, ctype, extra)
        else:
            log.warning('request not for UDM: {}'.format(path))
            self.send_response(stream_id, 404,
                               '{"error":"not found"}', 'application/json')

    # ── Keepalive ping loop ──────────────────────────────────────────────

    def _ping_loop(self):
        seq = 0
        while self._alive:
            time.sleep(20)
            if not self._alive:
                break
            try:
                self.send_frame(FRAME_PING, 0, 0,
                    struct.pack('>Q', seq & 0xFFFFFFFFFFFFFFFF))
                log.debug('>> PING seq={}'.format(seq))
                seq += 1
            except Exception:
                break

    # ── Main connection loop ─────────────────────────────────────────────

    def run(self):
        log.info('[tcp] New connection from {}:{}'.format(*self.addr))
        self._alive = True
        threading.Thread(target=self._ping_loop, daemon=True).start()
        try:
            # 1. Client connection preface
            preface = recv_exact(self.sock, len(HTTP2_PREFACE))
            if preface != HTTP2_PREFACE:
                log.error('Invalid HTTP/2 preface')
                return
            log.info('http2 state ready')

            # 2. Send our SETTINGS + connection-level WINDOW_UPDATE
            self.send_settings()
            self.send_window_update(0, 65535)

            # 3. Frame loop
            while True:
                raw_hdr = recv_exact(self.sock, 9)
                length, ftype, flags, stream_id = parse_frame_header(raw_hdr)
                payload = recv_exact(self.sock, length) if length else b''

                tname = FRAME_TYPE_NAMES.get(ftype, '0x{:02x}'.format(ftype))
                log.debug('<< RX  {:13s} flags=[{:15s}] stream={:3d} len={:4d}'.format(
                    tname, self._flags_str(ftype, flags), stream_id, length))

                if   ftype == FRAME_SETTINGS:      self.handle_settings(flags, payload)
                elif ftype == FRAME_WINDOW_UPDATE:  self.handle_window_update(stream_id, payload)
                elif ftype == FRAME_HEADERS:        self.handle_headers(flags, stream_id, payload)
                elif ftype == FRAME_DATA:           self.handle_data(flags, stream_id, payload)
                elif ftype == FRAME_CONTINUATION:   self.handle_continuation(flags, stream_id, payload)
                elif ftype == FRAME_RST_STREAM:     self.handle_rst_stream(stream_id, payload)
                elif ftype == FRAME_PING:           self.handle_ping(flags, payload)
                elif ftype == FRAME_GOAWAY:
                    log.info('Received GOAWAY, closing connection')
                    break
                elif ftype == FRAME_PRIORITY:
                    pass
                else:
                    log.debug('Unhandled frame type=0x{:02x}'.format(ftype))

        except ConnectionError as e:
            log.warning('!! CONNECTION CLOSED by remote: {}'.format(e))
        except OSError as e:
            log.warning('!! SOCKET ERROR: errno={} msg={}'.format(e.errno, e))
        except Exception:
            log.error('!! UNEXPECTED ERROR:\n{}'.format(traceback.format_exc()))
        finally:
            self._alive = False
            try:
                err = self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if err:
                    log.warning('!! SO_ERROR at close: {}'.format(err))
            except Exception:
                pass
            try:
                self.sock.close()
            except Exception:
                pass
            log.info('Connection from {}:{} closed'.format(*self.addr))


# ─────────────────────────────────────────────
# HTTP/2 Outbound Client  (mirrors Lua http2cli)
# Connects to SMSF, sends connection preface, then
# loops reading response frames and logging status codes.
# Mirrors: con = ctrl('tcp', 'connect', remote_host, remote_port, 'http2cli')
#          function http2c_event(m)  log('>> REQ ' .. status)  end
# ─────────────────────────────────────────────

class Http2ClientConnection:
    """Outbound HTTP/2 connection to the SMSF (client role)."""

    def __init__(self, sock, addr):
        self.sock          = sock
        self.addr          = addr
        self.hpack_decoder = HpackDecoder()
        self._alive        = True

    def _flags_str(self, ftype, flags):
        parts = []
        if flags & 0x01: parts.append('END_STREAM' if ftype in (0,1) else 'ACK')
        if flags & 0x04: parts.append('END_HEADERS')
        return '|'.join(parts) if parts else '0'

    def run(self):
        log.info('[tcp] Established connection to {}:{}'.format(*self.addr))
        try:
            # Send HTTP/2 client connection preface (RFC 7540 §3.5)
            self.sock.sendall(HTTP2_PREFACE)

            # Send our SETTINGS frame
            settings_frame = build_frame(FRAME_SETTINGS, 0, 0, b'')
            self.sock.sendall(settings_frame)
            log.debug('>> TX  SETTINGS (client preface)')

            # Send connection-level WINDOW_UPDATE
            inc = 65535
            wu_payload = struct.pack('BBBB',
                (inc>>24)&0x7F, (inc>>16)&0xFF, (inc>>8)&0xFF, inc&0xFF)
            self.sock.sendall(build_frame(FRAME_WINDOW_UPDATE, 0, 0, wu_payload))

            # Read frames from server (SMSF responses / server settings)
            while self._alive:
                raw_hdr = recv_exact(self.sock, 9)
                length, ftype, flags, stream_id = parse_frame_header(raw_hdr)
                payload = recv_exact(self.sock, length) if length else b''

                tname = FRAME_TYPE_NAMES.get(ftype, '0x{:02x}'.format(ftype))
                log.debug('<< CLI RX  {:13s} flags=[{:15s}] stream={:3d} len={:4d}'.format(
                    tname, self._flags_str(ftype, flags), stream_id, length))

                if ftype == FRAME_SETTINGS:
                    if flags & FLAG_ACK:
                        log.info('got settings ack')
                    else:
                        log.info('got settings')
                        # ACK the server's SETTINGS
                        self.sock.sendall(build_frame(FRAME_SETTINGS, FLAG_ACK, 0, b''))
                        log.debug('>> TX  SETTINGS ACK (client)')

                elif ftype == FRAME_WINDOW_UPDATE:
                    inc = struct.unpack('>I', payload)[0] & 0x7FFFFFFF
                    log.info('got window update (stream={} increment={})'.format(
                        stream_id, inc))

                elif ftype == FRAME_HEADERS:
                    # Decode response headers – log :status (mirrors http2c_event)
                    pad = 0; offset = 0
                    if flags & FLAG_PADDED:
                        pad = payload[0]; offset = 1
                    if flags & FLAG_PRIORITY:
                        offset += 5
                    block = payload[offset:len(payload)-pad]
                    hdrs = dict(self.hpack_decoder.decode(block))
                    status = hdrs.get(':status', '?')
                    log.info('>> REQ {}'.format(status))   # mirrors http2c_event

                elif ftype == FRAME_PING:
                    if not (flags & FLAG_ACK):
                        self.sock.sendall(build_frame(FRAME_PING, FLAG_ACK, 0, payload))

                elif ftype == FRAME_GOAWAY:
                    log.info('[client] Received GOAWAY from SMSF')
                    break

        except ConnectionError as e:
            log.warning('[client] Connection closed: {}'.format(e))
        except OSError as e:
            log.warning('[client] Socket error: {}'.format(e))
        except Exception:
            log.error('[client] Error:\n{}'.format(traceback.format_exc()))
        finally:
            self._alive = False
            try:
                self.sock.close()
            except Exception:
                pass
            log.info('[client] Disconnected from {}:{}'.format(*self.addr))


def connect_to_smsf():
    """
    Outbound connector thread.  Mirrors:
      con = ctrl('tcp', 'connect', remote_host, remote_port, 'http2cli')
    Keeps retrying until successful, then hands off to Http2ClientConnection.
    Restarts automatically if the connection drops.
    """
    while True:
        try:
            log.info('[client] Connecting to SMSF {}:{}...'.format(
                REMOTE_HOST, REMOTE_PORT))
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE,  60)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT,    5)
            except AttributeError:
                pass
            sock.connect((REMOTE_HOST, REMOTE_PORT))
            cli = Http2ClientConnection(sock, (REMOTE_HOST, REMOTE_PORT))
            cli.run()   # blocks until disconnected
        except (ConnectionRefusedError, OSError) as e:
            log.warning('[client] Could not connect to SMSF: {} – retry in {}s'.format(
                e, CONNECT_RETRY_INTERVAL))
        time.sleep(CONNECT_RETRY_INTERVAL)


# ─────────────────────────────────────────────
# TCP Server
# ─────────────────────────────────────────────

def start_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LISTEN_ADDR, LOCAL_PORT))
    srv.listen(10)
    log.info('5G UDM service listening on {}:{}'.format(LISTEN_ADDR, LOCAL_PORT))
    log.info('local_host={} local_port={}'.format(LOCAL_HOST, LOCAL_PORT))

    while True:
        try:
            client_sock, client_addr = srv.accept()
            client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            try:
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE,  60)
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT,    5)
            except AttributeError:
                pass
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
    # Start outbound connector to SMSF in background thread (mirrors http2cli)
    t = threading.Thread(target=connect_to_smsf, daemon=True, name='smsf-client')
    t.start()
    # Start inbound HTTP/2 server (mirrors http2srv)
    start_server()
