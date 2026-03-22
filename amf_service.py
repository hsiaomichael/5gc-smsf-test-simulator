#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
5G AMF (Access and Mobility Management Function) Service
Implements AMF + SMS-over-NAS interface over TCP/HTTP-2 protocol.
Compatible with Python 3.6.8, uses built-in libraries only.

Ported from amf.lua.

Roles
─────
  HTTP/2 CLIENT  (port 8090 → SMSF)
    activate(imsi, msisdn)  – PUT  /nsmsf-sms/v1/ue-contexts/<supi>
    deactivate(imsi)        – DELETE /nsmsf-sms/v1/ue-contexts/<supi>
    submit(imsi,src,dst)    – POST /nsmsf-sms/v1/ue-contexts/<supi>/sendsms
                              multipart body carrying CP-DATA with SMS-SUBMIT TPDU

  HTTP/2 SERVER  (port 8091 ← SMSF)
    POST /namf-comm/v1/ue-contexts/<supi>/n1-n2-messages
         – receives CP-ACK  → respond 200  {"cause":"N1_N2_TRANSFER_INITIATED"}
         – receives CP-DATA → respond 200, send CP-ACK back to SMSF,
                              decode RP-layer, optionally send CP-DATA (RP-ACK)
    GET  /namf-mt/v1/ue-contexts/<supi>/ue-reachind
         – respond 200  {"reachability":"REACHABLE"}  (or 504 if reacherror set)

SMS Protocol Stack (pure Python, no external libs)
───────────────────────────────────────────────────
  3GPP TS 24.011 CP layer  (CP-DATA=1, CP-ACK=4)
  3GPP TS 24.011 RP layer  (RP-DATA-MO=0, RP-DATA-MT=1, RP-ACK-MO=2, RP-ACK-MT=3)
  3GPP TS 23.040 TPDU      (SMS-SUBMIT, SMS-DELIVER, SMS-STATUS-REPORT)
  GSM 7-bit alphabet encoding/decoding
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
# Configuration  – loaded from amf_service.ini
# ─────────────────────────────────────────────

def _load_config(config_path=None):
    """Load configuration from .ini file.
    Search order:
      1. --config argument (if provided)
      2. same directory as this script (amf_service.ini)
      3. built-in defaults
    """
    cfg = configparser.ConfigParser()

    cfg.read_dict({
        'network':    {'listen_addr':  '0.0.0.0',
                       'local_port':   '8091',
                       'local_host':   '192.168.0.100'},
        'smsf':       {'remote_host':  '192.168.0.129',
                       'remote_port':  '8090',
                       'connect_retry_interval': '5'},
        'subscriber': {'default_imsi':   '505012000000069',
                       'default_msisdn': '61418700016',
                       'default_dst':    '61418703001',
                       'sc_address':     '61418709999'},
        'behaviour':  {'reach_error': 'false'},
        'logging':    {'log_level':   'INFO'},
    })

    if config_path is None:
        config_path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   'amf_service.ini')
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

LOCAL_PORT             = _cfg.getint('network', 'local_port')
LOCAL_HOST             = _cfg.get('network', 'local_host')
LISTEN_ADDR            = _cfg.get('network', 'listen_addr')
REMOTE_HOST            = _cfg.get('smsf', 'remote_host')
REMOTE_PORT            = _cfg.getint('smsf', 'remote_port')
CONNECT_RETRY_INTERVAL = _cfg.getint('smsf', 'connect_retry_interval')
DEFAULT_IMSI           = _cfg.get('subscriber', 'default_imsi')
DEFAULT_MSISDN         = _cfg.get('subscriber', 'default_msisdn')
DEFAULT_DST            = _cfg.get('subscriber', 'default_dst')
SC_ADDRESS             = _cfg.get('subscriber', 'sc_address')
REACH_ERROR            = _cfg.getboolean('behaviour', 'reach_error')
_LOG_LEVEL             = _cfg.get('logging', 'log_level').upper()

# ─────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────
logging.basicConfig(
    level=getattr(logging, _LOG_LEVEL, logging.INFO),
    format='%(asctime)s [%(levelname)s] %(message)s',
    stream=sys.stdout
)
log = logging.getLogger('AMF')

# ─────────────────────────────────────────────
# HTTP/2 constants (RFC 7540)
# ─────────────────────────────────────────────
HTTP2_PREFACE   = b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n'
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
FLAG_PRIORITY_F  = 0x20

FRAME_TYPE_NAMES = {
    0x0:'DATA', 0x1:'HEADERS', 0x2:'PRIORITY', 0x3:'RST_STREAM',
    0x4:'SETTINGS', 0x5:'PUSH_PROMISE', 0x6:'PING',
    0x7:'GOAWAY', 0x8:'WINDOW_UPDATE', 0x9:'CONTINUATION',
}

# ─────────────────────────────────────────────
# HPACK static table (RFC 7541 Appendix A)
# ─────────────────────────────────────────────
HPACK_STATIC_TABLE = [
    None,
    (':authority',''),(':method','GET'),(':method','POST'),
    (':path','/'),(':path','/index.html'),
    (':scheme','http'),(':scheme','https'),
    (':status','200'),(':status','204'),(':status','206'),
    (':status','304'),(':status','400'),(':status','404'),(':status','500'),
    ('accept-charset',''),('accept-encoding','gzip, deflate'),
    ('accept-language',''),('accept-ranges',''),('accept',''),
    ('access-control-allow-origin',''),('age',''),('allow',''),
    ('authorization',''),('cache-control',''),('content-disposition',''),
    ('content-encoding',''),('content-language',''),('content-length',''),
    ('content-location',''),('content-range',''),('content-type',''),
    ('cookie',''),('date',''),('etag',''),('expect',''),('expires',''),
    ('from',''),('host',''),('if-match',''),('if-modified-since',''),
    ('if-none-match',''),('if-range',''),('if-unmodified-since',''),
    ('last-modified',''),('link',''),('location',''),('max-forwards',''),
    ('proxy-authenticate',''),('proxy-authorization',''),('range',''),
    ('referer',''),('refresh',''),('retry-after',''),('server',''),
    ('set-cookie',''),('strict-transport-security',''),
    ('transfer-encoding',''),('user-agent',''),('vary',''),('via',''),
    ('www-authenticate',''),
]

HUFFMAN_TABLE = {
    0:(0x1ff8,13), 32:(0x14,6), 33:(0x3f8,10), 34:(0x3f9,10),
    35:(0xffa,12), 36:(0x1ff9,13), 37:(0x15,6), 38:(0xf8,8),
    39:(0x7fa,11), 40:(0x3fa,10), 41:(0x3fb,10), 42:(0xf9,8),
    43:(0x7fb,11), 44:(0xfa,8), 45:(0x16,6), 46:(0x17,6), 47:(0x18,6),
    48:(0x0,5), 49:(0x1,5), 50:(0x2,5), 51:(0x19,6), 52:(0x1a,6),
    53:(0x1b,6), 54:(0x1c,6), 55:(0x1d,6), 56:(0x1e,6), 57:(0x1f,6),
    58:(0x5c,7), 59:(0xfb,8), 60:(0x7ffc,15), 61:(0x20,6), 62:(0xffb,12),
    63:(0x3fc,10), 64:(0x1ffa,13), 65:(0x21,6), 66:(0x5d,7), 67:(0x5e,7),
    68:(0x5f,7), 69:(0x60,7), 70:(0x61,7), 71:(0x62,7), 72:(0x63,7),
    73:(0x64,7), 74:(0x65,7), 75:(0x66,7), 76:(0x67,7), 77:(0x68,7),
    78:(0x69,7), 79:(0x6a,7), 80:(0x6b,7), 81:(0x6c,7), 82:(0x6d,7),
    83:(0x6e,7), 84:(0x6f,7), 85:(0x70,7), 86:(0x71,7), 87:(0x72,7),
    88:(0xfc,8), 89:(0x73,7), 90:(0xfd,8), 91:(0x1ffb,13), 92:(0x7fff0,19),
    93:(0x1ffc,13), 94:(0x3ffc,14), 95:(0x22,6), 96:(0x7ffd,15),
    97:(0x3,5), 98:(0x23,6), 99:(0x4,5), 100:(0x24,6), 101:(0x5,5),
    102:(0x25,6), 103:(0x26,6), 104:(0x27,6), 105:(0x6,5), 106:(0x74,7),
    107:(0x75,7), 108:(0x28,6), 109:(0x29,6), 110:(0x2a,6), 111:(0x7,5),
    112:(0x2b,6), 113:(0x76,7), 114:(0x2c,6), 115:(0x8,5), 116:(0x9,5),
    117:(0x2d,6), 118:(0x77,7), 119:(0x78,7), 120:(0x79,7), 121:(0x7a,7),
    122:(0x7b,7), 256:(0x3fffffff,30),
}
_HREV = {(_c,_n):_ch for _ch,(_c,_n) in HUFFMAN_TABLE.items()}


def huffman_decode(data):
    bits = bc = 0; result = []
    for byte in data:
        bits = (bits<<8)|byte; bc += 8
        while bc >= 5:
            matched = False
            for nb in range(5, min(bc,30)+1):
                sh = bc-nb; code = (bits>>sh)&((1<<nb)-1)
                if (code,nb) in _HREV:
                    ch = _HREV[(code,nb)]
                    if ch == 256: return ''.join(chr(c) for c in result)
                    result.append(ch); bits &= (1<<sh)-1; bc -= nb
                    matched = True; break
            if not matched: break
    return ''.join(chr(c) for c in result)


def hpack_decode_int(data, pos, prefix_bits):
    mp = (1<<prefix_bits)-1; val = data[pos]&mp; pos += 1
    if val < mp: return val, pos
    m = 0
    while pos < len(data):
        b = data[pos]; pos += 1; val += (b&0x7F)<<m; m += 7
        if not (b&0x80): break
    return val, pos


def hpack_decode_string(data, pos):
    if pos >= len(data): return '', pos
    huff = (data[pos]&0x80) != 0
    length, pos = hpack_decode_int(data, pos, 7)
    raw = data[pos:pos+length]; pos += length
    if huff:
        try: return huffman_decode(raw), pos
        except: return raw.decode('latin-1','replace'), pos
    return raw.decode('utf-8','replace'), pos


class HpackDecoder:
    def __init__(self):
        self.dyn = []; self.max_sz = 4096

    def _get(self, idx):
        if 1 <= idx <= len(HPACK_STATIC_TABLE)-1: return HPACK_STATIC_TABLE[idx]
        i = idx - len(HPACK_STATIC_TABLE)
        return self.dyn[i] if 0 <= i < len(self.dyn) else ('','')

    def _add(self, n, v):
        self.dyn.insert(0,(n,v))
        while sum(len(a)+len(b)+32 for a,b in self.dyn) > self.max_sz and self.dyn:
            self.dyn.pop()

    def decode(self, data):
        hdrs=[]; pos=0; data=bytes(data)
        while pos < len(data):
            b = data[pos]
            if b&0x80:
                idx,pos = hpack_decode_int(data,pos,7)
                if idx > 0: e=self._get(idx); hdrs.append((e[0],e[1]))
            elif b&0x40:
                idx,pos = hpack_decode_int(data,pos,6)
                name = self._get(idx)[0] if idx else ''
                if not idx: name,pos = hpack_decode_string(data,pos)
                val,pos = hpack_decode_string(data,pos)
                self._add(name,val); hdrs.append((name,val))
            elif b&0x20:
                sz,pos = hpack_decode_int(data,pos,5); self.max_sz=sz
                while sum(len(a)+len(b)+32 for a,b in self.dyn)>sz and self.dyn: self.dyn.pop()
            else:
                idx,pos = hpack_decode_int(data,pos,4)
                name = self._get(idx)[0] if idx else ''
                if not idx: name,pos = hpack_decode_string(data,pos)
                val,pos = hpack_decode_string(data,pos); hdrs.append((name,val))
        return hdrs


class HpackEncoder:
    def encode(self, headers):
        out = bytearray()
        for name,value in headers:
            idx = next((i for i,e in enumerate(HPACK_STATIC_TABLE)
                        if e and e[0]==name and e[1]==value), None)
            if idx: out += self._int(idx,7,0x80)
            else:
                out.append(0x00)
                out += self._str(name); out += self._str(value)
        return bytes(out)

    def _int(self, v, pb, prefix):
        mp=(1<<pb)-1
        if v<mp: return bytes([prefix|v])
        out=bytearray([prefix|mp]); v-=mp
        while v>=128: out.append((v&0x7F)|0x80); v>>=7
        out.append(v); return bytes(out)

    def _str(self, s):
        enc=s.encode('utf-8'); return self._int(len(enc),7,0x00)+enc


# ─────────────────────────────────────────────
# HTTP/2 frame helpers
# ─────────────────────────────────────────────

def build_frame(ftype, flags, stream_id, payload=b''):
    n=len(payload); sid=stream_id&0x7FFFFFFF
    hdr=struct.pack('BBBBBBBBB',
        (n>>16)&0xFF,(n>>8)&0xFF,n&0xFF, ftype, flags,
        (sid>>24)&0xFF,(sid>>16)&0xFF,(sid>>8)&0xFF,sid&0xFF)
    return hdr+payload


def parse_frame_header(data):
    length=struct.unpack('>I',b'\x00'+data[0:3])[0]
    return length, data[3], data[4], struct.unpack('>I',data[5:9])[0]&0x7FFFFFFF


def recv_exact(sock, n):
    buf=b''
    while len(buf)<n:
        chunk=sock.recv(n-len(buf))
        if not chunk: raise ConnectionError('Connection closed')
        buf+=chunk
    return buf


# ─────────────────────────────────────────────
# SMS Protocol Stack
# ─────────────────────────────────────────────

# GSM 7-bit default alphabet (TS 23.038 Table 1)
_GSM7 = (
    '@£$¥èéùìòÇ\nØø\rÅåΔ_ΦΓΛΩΠΨΣΘΞ\x1bÆæßÉ !"#¤%&\'()*+,-./'
    '0123456789:;<=>?¡ABCDEFGHIJKLMNOPQRSTUVWXYZÄÖÑÜ§'
    '¿abcdefghijklmnopqrstuvwxyzäöñüà'
)


def gsm7_encode(text):
    """Encode text to GSM 7-bit packed bytes. Returns bytes."""
    septets = []
    for ch in text:
        idx = _GSM7.find(ch)
        if idx < 0: idx = _GSM7.find('?')
        septets.append(idx & 0x7F)
    # Pack 7-bit values into 8-bit bytes
    out = bytearray()
    buf = 0; bits = 0
    for s in septets:
        buf |= (s << bits); bits += 7
        while bits >= 8:
            out.append(buf & 0xFF); buf >>= 8; bits -= 8
    if bits: out.append(buf & 0xFF)
    return bytes(out)


def gsm7_decode(data, num_septets):
    """Decode GSM 7-bit packed bytes to string."""
    buf = 0; bits = 0; septets = []
    for byte in data:
        buf |= (byte << bits); bits += 8
        while bits >= 7:
            septets.append(buf & 0x7F); buf >>= 7; bits -= 7
    result = ''
    for s in septets[:num_septets]:
        if s < len(_GSM7): result += _GSM7[s]
    return result


def encode_address(number, ton_npi=0x91):
    """
    Encode a phone number as GSM TS 24.011 / 23.040 address field.
    ton_npi=0x91 = international ISDN, 0x81 = unknown ISDN.
    Returns bytes: [length_in_digits, ton_npi, bcd_digits...]
    """
    # Strip leading + or 1.1. prefix
    digits = re.sub(r'^[+]|^\d+\.\d+\.', '', number)
    # BCD encode: each byte = two digits swapped; pad with F if odd
    if len(digits) % 2: digits += 'F'
    bcd = bytes(int(digits[i+1],16)<<4 | int(digits[i],16)
                for i in range(0, len(digits), 2))
    # length = number of USEFUL digits (before padding)
    n_digits = len(re.sub(r'^[+]|^\d+\.\d+\.', '', re.sub(r'F$','',digits.rstrip('F'))))
    return bytes([n_digits, ton_npi]) + bcd


def decode_address(data, pos):
    """Decode address field. Returns (number_string, new_pos)."""
    if pos >= len(data): return '', pos
    length = data[pos]; pos += 1   # length in semi-octets (digits)
    if pos >= len(data): return '', pos
    ton_npi = data[pos]; pos += 1
    num_bytes = (length + 1) // 2
    digits = ''
    for i in range(num_bytes):
        if pos+i < len(data):
            b = data[pos+i]
            lo = b & 0x0F; hi = (b >> 4) & 0x0F
            digits += str(lo)
            if hi != 0xF: digits += str(hi)
    pos += num_bytes
    return digits, pos


# ── 3GPP TS 23.040 TPDU (SMS-SUBMIT) ─────────────────────────────────────

def encode_sms_submit(dst_number, text, tp_mr=0, tp_srr=0):
    """
    Build a raw SMS-SUBMIT TPDU (3GPP TS 23.040 §9.2.2.2).
    Returns bytes.
    """
    # Byte 0: MTI=0x01 (SMS-SUBMIT), RD=0, VPF=00 (no VP), SRR, UDHI=0, RP=0
    byte0 = 0x01
    if tp_srr: byte0 |= 0x20
    # TP-MR (message reference)
    # TP-DA (destination address)
    da = encode_address(dst_number, 0x91)
    # TP-PID = 0x00
    # TP-DCS = 0x00 (GSM7)
    ud_bytes = gsm7_encode(text)
    ud_len   = len(text)  # in septets
    tpdu = bytes([byte0, tp_mr]) + da + bytes([0x00, 0x00, ud_len]) + ud_bytes
    return tpdu


def decode_tpdu(data):
    """
    Minimal TPDU decoder. Returns dict with keys:
      op (deliver/submit/status-rep/unknown), oa/da, ud, st, mti
    """
    if not data: return {'op': 'unknown'}
    mti = data[0] & 0x03
    result = {'mti_byte': data[0]}

    if mti == 0x00:  # SMS-DELIVER
        result['op'] = 'deliver'
        # OA
        oa, pos = decode_address(data, 1)
        result['oa'] = oa
        if pos+1 < len(data):
            pos += 1  # PID
        if pos < len(data):
            dcs = data[pos]; pos += 1
        else:
            dcs = 0
        # SCTS (7 bytes)
        pos += 7
        if pos < len(data):
            udl = data[pos]; pos += 1
            ud_raw = data[pos:]
            try:
                result['ud'] = gsm7_decode(ud_raw, udl)
            except Exception:
                result['ud'] = ud_raw.hex()

    elif mti == 0x01:  # SMS-SUBMIT
        result['op'] = 'submit'
        pos = 2  # skip byte0 + MR
        da, pos = decode_address(data, pos)
        result['da'] = da
        # TP-PID, TP-DCS
        if pos < len(data): pos += 1  # PID
        dcs = 0
        if pos < len(data): dcs = data[pos]; pos += 1
        # TP-VP (if present) – VPF in bits 3-4 of byte0
        vpf = (data[0] >> 3) & 0x03
        if vpf == 0x02: pos += 1    # relative VP (1 byte)
        elif vpf in (0x01, 0x03): pos += 7  # enhanced/absolute VP (7 bytes)
        # TP-UDL + TP-UD
        if pos < len(data):
            udl = data[pos]; pos += 1
            ud_raw = data[pos:]
            try: result['ud'] = gsm7_decode(ud_raw, udl)
            except: result['ud'] = ud_raw.hex()

    elif mti == 0x02:  # SMS-STATUS-REPORT
        result['op'] = 'status-rep'
        pos = 2  # MR
        ra, pos = decode_address(data, pos)
        result['da'] = ra
        # SCTS (7 bytes) + DT (7 bytes) + ST
        pos += 14
        result['st'] = hex(data[pos]) if pos < len(data) else '?'

    else:
        result['op'] = 'unknown'

    return result


# ── 3GPP TS 24.011 RP layer ───────────────────────────────────────────────

def encode_rp_data_mo(rp_ref, sc_addr, tpdu):
    """
    Build RP-DATA (MS→Network, MTI=0) carrying an SMS-SUBMIT.
    Returns bytes.
    """
    # RP-OA: empty (2 bytes: length=0, then nothing... actually: 1 byte len=0)
    rp_oa  = bytes([0x00])          # RP-Origination-Address length=0
    # RP-DA: SC address
    sc_enc = encode_address(sc_addr, 0x91)
    rp_da  = bytes([len(sc_enc)]) + sc_enc
    # RP-User-Data
    rp_ud  = bytes([len(tpdu)]) + tpdu
    return bytes([0x00, rp_ref]) + rp_oa + rp_da + rp_ud


def decode_rp(data):
    """
    Decode RP layer. Returns dict:
      mti, ref, (ud_tpdu for RP-DATA-MT)
    """
    if len(data) < 2: return {'mti': -1}
    mti = data[0] & 0x07
    ref = data[1]
    result = {'mti': mti, 'ref': ref}

    if mti in (0, 1):  # RP-DATA (MO or MT) – both carry a TPDU
        pos = 2
        # RP-OA: skip
        oa_len = data[pos] if pos < len(data) else 0; pos += 1 + oa_len
        # RP-DA: skip
        da_len = data[pos] if pos < len(data) else 0; pos += 1 + da_len
        # RP-UD
        if pos < len(data):
            ud_len = data[pos]; pos += 1
            result['tpdu'] = bytes(data[pos:pos+ud_len])
    elif mti == 3:  # RP-ACK (Network→MS)
        result['op'] = 'rp-ack'
    elif mti == 5:  # RP-ERROR (Network→MS)
        result['op'] = 'rp-error'

    return result


def encode_rp_ack_mo(rp_ref, ud_bytes=None):
    """
    Build RP-ACK (MS→Network, MTI=2).
    ud_bytes: optional SMS-DELIVER-REPORT TPDU.
    """
    payload = bytes([0x02, rp_ref])
    if ud_bytes:
        payload += bytes([0x41, len(ud_bytes)]) + ud_bytes  # IEI=0x41 RP-User-Data
    return payload


# ── 3GPP TS 24.011 CP layer ───────────────────────────────────────────────
# CP-DATA=1, CP-ACK=4, TI in upper nibble of first byte, PD=9

def encode_cp_data(tid, rpdu):
    """Build CP-DATA frame: [TI<<4|PD, 0x01, len, rpdu...]"""
    return bytes([(tid & 0x07) << 4 | 0x09, 0x01, len(rpdu)]) + rpdu


def encode_cp_ack(tid):
    """Build CP-ACK frame: [TI<<4|PD, 0x04]"""
    return bytes([(tid & 0x07) << 4 | 0x09, 0x04])


def decode_cp(data):
    """
    Decode CP frame. Returns dict: tid, pd, message_type, rpdu (if CP-DATA).
    """
    if len(data) < 2: return {}
    tid  = (data[0] >> 4) & 0x07
    pd   = data[0] & 0x0F
    mtype = data[1]
    result = {'tid': tid, 'pd': pd, 'message_type': mtype}
    if mtype == 1 and len(data) >= 3:  # CP-DATA
        rpdu_len = data[2]
        result['rpdu'] = bytes(data[3:3+rpdu_len])
    return result


# ─────────────────────────────────────────────
# Multipart body builder
# ─────────────────────────────────────────────
BOUNDARY = '111111111111111'


def build_multipart_sendsms(supi, gpsi, cp_bytes, include_location=True,
                             pei=None, access_type=None):
    """
    Build the multipart/related body for POST /nsmsf-sms/.../sendsms.
    cp_bytes: raw CP-layer bytes to embed as application/vnd.3gpp.5gnas.
    Mirrors the Lua content construction exactly.
    """
    # Strip msisdn- prefix if present - Lua sends bare number e.g. "61418700016"
    gpsi_val = gpsi[7:] if gpsi.startswith('msisdn-') else gpsi
    json_part = {
        "smsRecordId": "123456",
        "gpsi": gpsi_val,
        "smsPayloads": {"contentId": "mime-id-2"},
        "ueLocation": {
            "n2agLocation": {"msc": SC_ADDRESS}
        }
    }
    if pei:
        json_part["pei"] = pei
    if access_type:
        json_part["accessType"] = access_type

    json_str = json.dumps(json_part, indent=4)

    # Build raw bytes for the SMS part (binary)
    # In Python we represent the binary payload as raw bytes
    body = (
        'Mime-Version: 1.0\r\n'
        'Content-Type: multipart/related; boundary={boundary}\r\n'
        '\r\n'
        '--{boundary}\r\n'
        'Content-Type: application/json\r\n'
        '\r\n'
        '{json}\r\n'
        '\r\n'
        '--{boundary}\r\n'
        'Content-Type: application/vnd.3gpp.sms\r\n'
        'Content-ID: mime-id-2\r\n'
        '\r\n'
    ).format(boundary=BOUNDARY, json=json_str)

    body_bytes = body.encode('latin-1') + cp_bytes + b'\r\n--' + \
                 BOUNDARY.encode() + b'--'
    return body_bytes


def extract_cp_from_multipart(content_bytes):
    """
    Extract the raw CP/NAS bytes from a multipart/related body.
    Looks for 'Content-ID: sms' part (mirrors Lua content_id = 'Content%-ID: sms').
    Returns bytes or None.
    """
    if isinstance(content_bytes, str):
        content_bytes = content_bytes.encode('latin-1', errors='replace')

    marker = b'Content-ID: sms'
    idx = content_bytes.find(marker)
    if idx < 0:
        # try case-insensitive
        idx = content_bytes.lower().find(b'content-id: sms')
    if idx < 0:
        return None

    # The marker may be preceded by \r\n on the same line or on next line.
    # We need to find the blank line (\r\n\r\n or \n\n) AFTER the header line
    # that contains the Content-ID marker.
    # First, find end of the line containing the marker.
    pos = idx + len(marker)
    # Find the blank-line separator that follows (separates headers from body)
    sep = content_bytes.find(b'\r\n\r\n', pos)
    if sep < 0:
        sep = content_bytes.find(b'\n\n', pos)
        if sep < 0:
            # No blank line after marker - try \r\n directly after marker
            eol = content_bytes.find(b'\r\n', pos)
            if eol < 0:
                return None
            pos = eol + 2
        else:
            pos = sep + 2
    else:
        pos = sep + 4

    # Find end boundary
    end = content_bytes.find(b'--' + BOUNDARY.encode(), pos)
    if end < 0:
        end = content_bytes.find(b'--kokodboundary', pos)
    raw = content_bytes[pos:end].strip(b'\r\n')  # only strip line endings, NOT binary payload bytes
    return raw if raw else None


# ─────────────────────────────────────────────
# SMS payload pretty-printer
# ─────────────────────────────────────────────

def log_sms_payload(cp_bytes, direction=''):
    """
    Decode CP->RP->TPDU and log a human-readable summary.
    direction: '>>' for inbound (received), '<<' for outbound (sent).
    """
    arrow = direction or '  '
    try:
        cp = decode_cp(cp_bytes)
        cp_type = cp.get('message_type', -1)
        tid     = cp.get('tid', 0)

        if cp_type == 4:
            log.info('{}  [SMS] CP-ACK  tid={}'.format(arrow, tid))
            return

        if cp_type != 1:
            log.info('{}  [SMS] CP type={} tid={} ({} bytes)'.format(
                arrow, cp_type, tid, len(cp_bytes)))
            return

        rpdu = cp.get('rpdu', b'')
        rp   = decode_rp(rpdu)
        mti  = rp.get('mti', -1)
        ref  = rp.get('ref', 0)

        MTI_NAMES = {0:'RP-DATA-MO', 1:'RP-DATA-MT',
                     2:'RP-ACK-MO',  3:'RP-ACK-MT',
                     4:'RP-ERR-MO',  5:'RP-ERR-MT'}
        rp_name = MTI_NAMES.get(mti, 'RP-?({})'.format(mti))

        if mti in (2, 3, 4, 5):   # ACK or ERROR – no TPDU
            log.info('{}  [SMS] CP-DATA tid={} | {} ref={}'.format(
                arrow, tid, rp_name, ref))
            return

        tpdu_bytes = rp.get('tpdu', b'')
        tpdu = decode_tpdu(tpdu_bytes)
        op   = tpdu.get('op', 'unknown')

        TP_NAMES = {'submit': 'SMS-SUBMIT', 'deliver': 'SMS-DELIVER',
                    'status-rep': 'SMS-STATUS-REPORT'}
        tp_name = TP_NAMES.get(op, op.upper())

        if op == 'submit':
            log.info('{}  [SMS] CP-DATA tid={} | {} ref={} | {} -> dst:{} | text: "{}"'.format(
                arrow, tid, rp_name, ref, tp_name,
                tpdu.get('da', '?'),
                tpdu.get('ud', '')))

        elif op == 'deliver':
            log.info('{}  [SMS] CP-DATA tid={} | {} ref={} | {} src:{} | text: "{}"'.format(
                arrow, tid, rp_name, ref, tp_name,
                tpdu.get('oa', '?'),
                tpdu.get('ud', '')))

        elif op == 'status-rep':
            log.info('{}  [SMS] CP-DATA tid={} | {} ref={} | {} dst:{} status:{}'.format(
                arrow, tid, rp_name, ref, tp_name,
                tpdu.get('da', '?'),
                tpdu.get('st', '?')))
        else:
            log.info('{}  [SMS] CP-DATA tid={} | {} ref={} | TPDU {} ({} bytes)'.format(
                arrow, tid, rp_name, ref, op, len(tpdu_bytes)))

    except Exception as e:
        log.debug('log_sms_payload error: {}'.format(e))


# ─────────────────────────────────────────────
# AMF Request handlers
# ─────────────────────────────────────────────

def handle_amf_request(method, path, content_bytes, send_to_smsf_cb):
    """
    Handle an inbound AMF request (from SMSF).
    send_to_smsf_cb(path, content_bytes) – callable to send outbound HTTP/2
    POST to the SMSF (for CP-ACK / CP-DATA responses).
    Returns (status_code, body_str, content_type, extra_headers).
    """
    log.info('------------------------------------------')
    log.info('req path={}'.format(path))
    if content_bytes:
        content_str = content_bytes.decode('latin-1', errors='replace') \
                      if isinstance(content_bytes, bytes) else content_bytes
        log.info('req content={}'.format(content_str))
    log.info('------------------------------------------')

    supi = re.search(r'imsi-\d+', path)
    supi = supi.group(0) if supi else 'imsi-unknown'

    log.info('---------- amf_req ---------------------------')
    log.info(' path={}'.format(path))
    log.info('----------  calling handle_amf_req --------------')

    # ── ue-reachind ────────────────────────────────────────────────────────
    if 'ue-reachind' in path:
        log.info('>> REACHABILITY req ({})'.format(supi))
        if REACH_ERROR:
            log.info('<< REACHABILITY resp (504)')
            return 504, '', '', {}
        body = '{"reachability":"REACHABLE"}'
        log.info('<< REACHABILITY resp (200)')
        return 200, body, 'application/json', {}

    # ── n1-n2-messages ─────────────────────────────────────────────────────
    if 'n1-n2-messages' in path or 'n1_n2_messages' in path:
        # Always respond 200 immediately
        resp_body = '{"cause":"N1_N2_TRANSFER_INITIATED"}'

        if not content_bytes:
            return 200, resp_body, 'application/json', {}

        cb = content_bytes if isinstance(content_bytes, bytes) \
             else content_bytes.encode('latin-1', errors='replace')

        cp_raw = extract_cp_from_multipart(cb)
        if cp_raw is None:
            log.info('n1-n2-messages: no CP payload found')
            return 200, resp_body, 'application/json', {}

        # Decode CP layer
        cp = decode_cp(cp_raw)
        cp_type = cp.get('message_type', -1)
        tid     = cp.get('tid', 0)
        log.debug('CP decoded: type={} tid={}'.format(cp_type, tid))
        log_sms_payload(cp_raw, '>>')   # human-readable inbound payload

        if cp_type == 4:  # CP-ACK
            log.info('>> CP-ACK ({})'.format(supi))
            log.info('<< RESP 200')
            return 200, resp_body, 'application/json', {}

        if cp_type == 1:  # CP-DATA
            log.info('>> CP-DATA ({})'.format(supi))
            log.info('<< RESP 200')

            rpdu = cp.get('rpdu', b'')

            # 1. Send CP-ACK back to SMSF
            cp_ack = encode_cp_ack(tid ^ 0x8)
            _send_sendsms(supi, DEFAULT_MSISDN, cp_ack, send_to_smsf_cb,
                          label='CP-ACK')
            log.info('<< CP-ACK')

            # 2. Decode RP layer
            rp = decode_rp(rpdu)
            rp_mti = rp.get('mti', -1)

            if rp_mti == 3:  # RP-ACK (Network→MS) = SMS-SUBMIT-REPORT
                log.info('>>   RP-ACK (SMS-SUBMIT-REPORT)')

            elif rp_mti == 5:  # RP-ERROR
                log.info('>>   RP-ERROR (SMS-SUBMIT-REPORT)')

            elif rp_mti == 1:  # RP-DATA (Network→MS) = incoming SMS-DELIVER or STATUS-REPORT
                tpdu_bytes = rp.get('tpdu', b'')
                tpdu       = decode_tpdu(tpdu_bytes)
                op         = tpdu.get('op', 'unknown')

                # Build RP-ACK TPDU payload
                if op == 'deliver':
                    log.info('>>   SMS-DELIVER (src msisdn: {}, ud: {})'.format(
                        tpdu.get('oa','?'), tpdu.get('ud','')))
                    log.info('<< CP-DATA (SMS-DELIVER-REPORT)')
                    # SMS-DELIVER-REPORT bytes (mirrors Lua string.char)
                    deliver_rep = bytes([0x00, 0x07, 0x00, 0x00, 0x00])
                    rp_ack_bytes = encode_rp_ack_mo(rp['ref'], deliver_rep)

                elif op == 'status-rep':
                    log.info('>>   SMS-STATUS-REPORT (dst msisdn: {}, status: {})'.format(
                        tpdu.get('da','?'), tpdu.get('st','?')))
                    log.info('<< CP-DATA (RP-ACK)')
                    rp_ack_bytes = encode_rp_ack_mo(rp['ref'])

                else:
                    log.warning('Unknown TPDU op: {}'.format(op))
                    rp_ack_bytes = encode_rp_ack_mo(rp.get('ref', 0))

                # Wrap RP-ACK in CP-DATA and send to SMSF
                cp_data = encode_cp_data(tid ^ 0x8, rp_ack_bytes)
                _send_sendsms(supi, DEFAULT_MSISDN, cp_data, send_to_smsf_cb,
                              label='CP-DATA (RP-ACK)',
                              pei='imeisv-3531371114021914',
                              access_type='3GPP_ACCESS')

            return 200, resp_body, 'application/json', {}

    log.warning('Unknown AMF path: {}'.format(path))
    return 404, '{"error":"not found"}', 'application/json', {}


def _send_sendsms(supi, gpsi, cp_bytes, send_cb, label='',
                  pei=None, access_type=None):
    """Helper: wrap cp_bytes in multipart and POST to SMSF /sendsms."""
    path = '/nsmsf-sms/v2/ue-contexts/{}/sendsms'.format(supi)
    body = build_multipart_sendsms(supi, gpsi, cp_bytes,
                                   pei=pei, access_type=access_type)
    log_sms_payload(cp_bytes, '<<')   # human-readable outbound payload
    send_cb(path, body,
            content_type='multipart/related; boundary={}'.format(BOUNDARY))


# ─────────────────────────────────────────────
# AMF outbound commands (activate / deactivate / submit)
# ─────────────────────────────────────────────

def build_activate_body(imsi, msisdn):
    supi = 'imsi-{}'.format(imsi)
    gpsi = msisdn if msisdn.startswith('msisdn-') else 'msisdn-{}'.format(msisdn)
    return json.dumps({
        "gpsi": gpsi,
        "accessType": "3GPP_ACCESS",
        "amfId": "amf-kokod",
        "supi": supi,
        "ueLocation": {
            "n2agLocation": {"msc": SC_ADDRESS}
        }
    }, indent=4)


def build_submit_body(imsi, src_msisdn, dst_msisdn):
    """Build the full multipart sendsms body for SMS-SUBMIT (mirrors submit() in Lua)."""
    supi     = 'imsi-{}'.format(imsi)
    dst_full = '1.1.{}'.format(dst_msisdn)

    # Build SMS-SUBMIT TPDU
    tpdu = encode_sms_submit(dst_full, 'Hello from 5G', tp_mr=0)

    # Wrap in RP-DATA-MO
    rp = encode_rp_data_mo(0, SC_ADDRESS, tpdu)

    # Wrap in CP-DATA
    cp = encode_cp_data(0, rp)

    body = build_multipart_sendsms(supi, src_msisdn, cp)

    log.info('<< SUBMIT src supi: {}, dst msisdn: {}'.format(supi, dst_full))
    path = '/nsmsf-sms/v1/ue-contexts/{}/sendsms'.format(supi)
    log.info('SUBMIT path={}'.format(path))
    log_sms_payload(cp, '<<')   # human-readable outbound payload
    return path, body


# ─────────────────────────────────────────────
# HTTP/2 Server connection  (inbound from SMSF)
# ─────────────────────────────────────────────

class Http2ServerConnection:

    def __init__(self, sock, addr, send_to_smsf_cb):
        self.sock     = sock
        self.addr     = addr
        self.send_cb  = send_to_smsf_cb   # callable(path, body_bytes, content_type)
        self.decoder  = HpackDecoder()
        self.encoder  = HpackEncoder()
        self.streams  = {}
        self._alive   = False

    def _fstr(self, ft, fl):
        p = []
        if fl&0x01: p.append('END_STREAM' if ft in(0,1) else 'ACK')
        if fl&0x04: p.append('END_HEADERS')
        return '|'.join(p) or '0'

    def _send(self, ft, fl, sid, payload=b''):
        frame = build_frame(ft, fl, sid, payload)
        tname = FRAME_TYPE_NAMES.get(ft,'?')
        log.debug('>> TX  {:13s} flags=[{:15s}] stream={:3d} len={}'.format(
            tname, self._fstr(ft,fl), sid, len(payload)))
        self.sock.sendall(frame)

    def send_response(self, stream_id, status, body='', ctype='', extra=None):
        hdrs = [(':status', str(status))]
        body_bytes = b''
        if body:
            body_bytes = body.encode('utf-8')
            hdrs += [('content-type', ctype),
                     ('content-length', str(len(body_bytes)))]
        if extra:
            for k,v in extra.items(): hdrs.append((k.lower(), str(v)))
        enc = self.encoder.encode(hdrs)
        self._send(FRAME_HEADERS, FLAG_END_HEADERS, stream_id, enc)
        self._send(FRAME_DATA,    FLAG_END_STREAM,  stream_id, body_bytes)
        log.info('>> RESP status={} stream={}'.format(status, stream_id))

    def _handle_settings(self, flags, payload):
        if flags & FLAG_ACK: log.info('got settings ack'); return
        log.info('got settings')
        for i in range(0,len(payload),6):
            pass  # parse but ignore
        self._send(FRAME_SETTINGS, FLAG_ACK, 0, b'')

    def _handle_window_update(self, sid, payload):
        inc = struct.unpack('>I',payload)[0] & 0x7FFFFFFF
        log.info('got window update (stream={} increment={})'.format(sid,inc))

    def _handle_headers(self, flags, sid, payload):
        pad=0; off=0
        if flags&FLAG_PADDED: pad=payload[0]; off=1
        if flags&FLAG_PRIORITY_F: off+=5
        decoded = self.decoder.decode(payload[off:len(payload)-pad])
        if sid not in self.streams:
            self.streams[sid] = {'headers':[], 'data':b''}
        self.streams[sid]['headers'].extend(decoded)
        if flags & FLAG_END_STREAM: self._dispatch(sid)

    def _handle_data(self, flags, sid, payload):
        if sid not in self.streams:
            self.streams[sid] = {'headers':[], 'data':b''}
        self.streams[sid]['data'] += payload
        if flags & FLAG_END_STREAM: self._dispatch(sid)

    def _dispatch(self, sid):
        s = self.streams.pop(sid, None)
        if not s: return
        hdrs   = dict(s['headers'])
        method = hdrs.get(':method','GET')
        path   = hdrs.get(':path','/')
        data   = s['data'] if s['data'] else None

        if 'namf' in path:
            status, body, ctype, extra = handle_amf_request(
                method, path, data, self.send_cb)
            self.send_response(sid, status, body, ctype, extra)
        else:
            log.warning('request not for AMF: {}'.format(path))
            self.send_response(sid, 404, '{"error":"not found"}', 'application/json')

    def _ping_loop(self):
        seq = 0
        while self._alive:
            time.sleep(20)
            if not self._alive: break
            try:
                self._send(FRAME_PING, 0, 0,
                    struct.pack('>Q', seq & 0xFFFFFFFFFFFFFFFF))
                seq += 1
            except Exception: break

    def run(self):
        log.info('[tcp] New connection from {}:{}'.format(*self.addr))
        self._alive = True
        threading.Thread(target=self._ping_loop, daemon=True).start()
        try:
            preface = recv_exact(self.sock, len(HTTP2_PREFACE))
            if preface != HTTP2_PREFACE:
                log.error('Bad HTTP/2 preface'); return
            log.info('http2 state ready')
            self._send(FRAME_SETTINGS, 0, 0, b'')
            inc = 65535
            wu = struct.pack('BBBB',(inc>>24)&0x7F,(inc>>16)&0xFF,
                             (inc>>8)&0xFF,inc&0xFF)
            self._send(FRAME_WINDOW_UPDATE, 0, 0, wu)

            while True:
                raw = recv_exact(self.sock, 9)
                length,ft,fl,sid = parse_frame_header(raw)
                payload = recv_exact(self.sock,length) if length else b''
                tname = FRAME_TYPE_NAMES.get(ft,'?')
                log.debug('<< RX  {:13s} flags=[{:15s}] stream={:3d} len={}'.format(
                    tname, self._fstr(ft,fl), sid, length))
                if   ft==FRAME_SETTINGS:     self._handle_settings(fl,payload)
                elif ft==FRAME_WINDOW_UPDATE:self._handle_window_update(sid,payload)
                elif ft==FRAME_HEADERS:      self._handle_headers(fl,sid,payload)
                elif ft==FRAME_DATA:         self._handle_data(fl,sid,payload)
                elif ft==FRAME_RST_STREAM:   self.streams.pop(sid,None)
                elif ft==FRAME_PING:
                    if not (fl&FLAG_ACK):
                        self._send(FRAME_PING,FLAG_ACK,0,payload)
                elif ft==FRAME_GOAWAY:       log.info('GOAWAY received'); break
                elif ft==FRAME_PRIORITY:     pass
        except ConnectionError as e:
            log.warning('!! SERVER CONNECTION CLOSED: {}'.format(e))
        except OSError as e:
            log.warning('!! SERVER SOCKET ERROR: {}'.format(e))
        except Exception:
            log.error('!! SERVER ERROR:\n{}'.format(traceback.format_exc()))
        finally:
            self._alive = False
            try: self.sock.close()
            except: pass
            log.info('Connection from {}:{} closed'.format(*self.addr))


# ─────────────────────────────────────────────
# HTTP/2 Client connection (outbound to SMSF)
# ─────────────────────────────────────────────

class Http2ClientConnection:
    """
    Outbound HTTP/2 connection to the SMSF.
    Exposes send(path, body_bytes, method, content_type) for AMF commands.
    """

    def __init__(self):
        self.sock        = None
        self._lock       = threading.Lock()
        self._alive      = False
        self._connected  = threading.Event()
        self._stream_id  = 1    # next stream ID (odd = client)
        self.decoder     = HpackDecoder()
        self.encoder     = HpackEncoder()

    def _fstr(self, ft, fl):
        p = []
        if fl&0x01: p.append('END_STREAM' if ft in(0,1) else 'ACK')
        if fl&0x04: p.append('END_HEADERS')
        return '|'.join(p) or '0'

    def _tx(self, ft, fl, sid, payload=b''):
        frame = build_frame(ft, fl, sid, payload)
        tname = FRAME_TYPE_NAMES.get(ft,'?')
        log.debug('>> CLI TX {:13s} flags=[{:15s}] stream={:3d} len={}'.format(
            tname, self._fstr(ft,fl), sid, len(payload)))
        self.sock.sendall(frame)

    def send(self, path, body_bytes, method='POST',
             content_type='multipart/related; boundary={}'.format(BOUNDARY)):
        """Send an outbound HTTP/2 request to the SMSF."""
        if not self._connected.wait(timeout=10):
            log.warning('[client] Not connected, cannot send {}'.format(path))
            return
        with self._lock:
            sid = self._stream_id; self._stream_id += 2

        # Build request headers
        req_hdrs = [
            (':method',    method),
            (':path',      path),
            (':scheme',    'http'),
            (':authority', '1.2.3.4'),
            ('content-type', content_type),
            ('content-length', str(len(body_bytes))),
        ]
        enc = self.encoder.encode(req_hdrs)

        with self._lock:
            self._tx(FRAME_HEADERS, FLAG_END_HEADERS, sid, enc)
            self._tx(FRAME_DATA,    FLAG_END_STREAM,  sid,
                     body_bytes if isinstance(body_bytes, bytes)
                     else body_bytes.encode('latin-1'))

    def run(self, sock, addr):
        """Called once connected. Blocks until disconnected."""
        self.sock   = sock
        self._alive = True
        log.info('[tcp] Established connection to {}:{}'.format(*addr))
        try:
            # Send client connection preface
            sock.sendall(HTTP2_PREFACE)
            self._tx(FRAME_SETTINGS, 0, 0, b'')
            inc=65535
            wu=struct.pack('BBBB',(inc>>24)&0x7F,(inc>>16)&0xFF,(inc>>8)&0xFF,inc&0xFF)
            self._tx(FRAME_WINDOW_UPDATE,0,0,wu)
            self._connected.set()

            while self._alive:
                raw = recv_exact(sock, 9)
                length,ft,fl,sid = parse_frame_header(raw)
                payload = recv_exact(sock,length) if length else b''
                tname = FRAME_TYPE_NAMES.get(ft,'?')
                log.debug('<< CLI RX {:13s} flags=[{:15s}] stream={:3d} len={}'.format(
                    tname, self._fstr(ft,fl), sid, length))

                if ft == FRAME_SETTINGS:
                    if fl & FLAG_ACK:
                        log.info('got settings ack')
                    else:
                        log.info('got settings')
                        sock.sendall(build_frame(FRAME_SETTINGS, FLAG_ACK, 0, b''))

                elif ft == FRAME_WINDOW_UPDATE:
                    inc2 = struct.unpack('>I',payload)[0] & 0x7FFFFFFF
                    log.info('got window update (stream={} increment={})'.format(sid,inc2))

                elif ft == FRAME_HEADERS:
                    pad=0; off=0
                    if fl&FLAG_PADDED: pad=payload[0]; off=1
                    if fl&FLAG_PRIORITY_F: off+=5
                    hdrs = dict(self.decoder.decode(payload[off:len(payload)-pad]))
                    status = hdrs.get(':status','?')
                    log.info('>> REQ {}'.format(status))   # mirrors http2c_event
                    # Log response content-type if present
                    ctype = hdrs.get('content-type','')
                    if ctype: log.debug('  content-type: {}'.format(ctype))

                elif ft == FRAME_DATA:
                    if payload:
                        try:
                            content_str = payload.decode('utf-8','replace')
                            log.info('REQ content={}'.format(content_str))
                        except Exception: pass

                elif ft == FRAME_PING:
                    if not (fl&FLAG_ACK):
                        sock.sendall(build_frame(FRAME_PING,FLAG_ACK,0,payload))

                elif ft == FRAME_GOAWAY:
                    log.info('[client] GOAWAY from SMSF'); break

        except ConnectionError as e:
            log.warning('[client] Connection closed: {}'.format(e))
        except OSError as e:
            log.warning('[client] Socket error: {}'.format(e))
        except Exception:
            log.error('[client] Error:\n{}'.format(traceback.format_exc()))
        finally:
            self._alive = False
            self._connected.clear()
            try: sock.close()
            except: pass
            log.info('[client] Disconnected from {}:{}'.format(*addr))


# Singleton client accessible from AMF handlers and CLI commands
_client = Http2ClientConnection()


def _send_to_smsf(path, body_bytes, content_type=None):
    """Callback passed to AMF request handler for outbound sends."""
    if content_type:
        _client.send(path, body_bytes, method='POST', content_type=content_type)
    else:
        _client.send(path, body_bytes)


def connect_to_smsf():
    """Outbound connector loop – retries forever like Lua http2cli."""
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
            except AttributeError: pass
            sock.connect((REMOTE_HOST, REMOTE_PORT))
            _client.run(sock, (REMOTE_HOST, REMOTE_PORT))
        except (ConnectionRefusedError, OSError) as e:
            log.warning('[client] Cannot connect: {} – retry in {}s'.format(
                e, CONNECT_RETRY_INTERVAL))
        time.sleep(CONNECT_RETRY_INTERVAL)


# ─────────────────────────────────────────────
# CLI commands  (activate / deactivate / submit)
# Callable from interactive prompt or test scripts
# ─────────────────────────────────────────────

def activate(imsi=None, msisdn=None):
    """PUT /nsmsf-sms/v1/ue-contexts/<supi>  – UE activation."""
    if imsi   is None: imsi   = DEFAULT_IMSI
    if msisdn is None: msisdn = DEFAULT_MSISDN
    supi = 'imsi-{}'.format(imsi)
    gpsi = msisdn if msisdn.startswith('msisdn-') else 'msisdn-{}'.format(msisdn)
    log.info('<< ACT msisdn={},imsi={}'.format(gpsi, imsi))
    body = build_activate_body(imsi, msisdn)
    log.info('activate content={}'.format(body))
    path = '/nsmsf-sms/v1/ue-contexts/{}'.format(supi)
    _client.send(path, body.encode('utf-8'),
                 method='PUT', content_type='application/json')


def deactivate(imsi=None):
    """DELETE /nsmsf-sms/v1/ue-contexts/<supi>  – UE deactivation."""
    if imsi is None: imsi = DEFAULT_IMSI
    supi = 'imsi-{}'.format(imsi)
    log.info('<< DEACT {}'.format(supi))
    path = '/nsmsf-sms/v1/ue-contexts/{}'.format(supi)
    _client.send(path, b'', method='DELETE', content_type='application/json')


def submit(simsi=None, smsisdn=None, dmsisdn=None):
    """POST /nsmsf-sms/v1/ue-contexts/<supi>/sendsms  – Send SMS-SUBMIT."""
    if simsi   is None: simsi   = DEFAULT_IMSI
    if smsisdn is None: smsisdn = DEFAULT_MSISDN
    if dmsisdn is None: dmsisdn = DEFAULT_DST
    path, body = build_submit_body(simsi, smsisdn, dmsisdn)
    _client.send(path, body, method='POST',
                 content_type='multipart/related; boundary={}'.format(BOUNDARY))


# ─────────────────────────────────────────────
# TCP Server
# ─────────────────────────────────────────────

def start_server():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((LISTEN_ADDR, LOCAL_PORT))
    srv.listen(10)
    log.info('5G AMF service listening on {}:{}'.format(LISTEN_ADDR, LOCAL_PORT))
    log.info('local_host={} local_port={}'.format(LOCAL_HOST, LOCAL_PORT))

    while True:
        try:
            client_sock, client_addr = srv.accept()
            client_sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            try:
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPIDLE,  60)
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 10)
                client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_KEEPCNT,    5)
            except AttributeError: pass
            conn = Http2ServerConnection(client_sock, client_addr, _send_to_smsf)
            threading.Thread(target=conn.run, daemon=True).start()
        except KeyboardInterrupt:
            log.info('Shutting down.')
            break
        except Exception:
            log.error(traceback.format_exc())
    srv.close()


# ─────────────────────────────────────────────
# Interactive command loop
# ─────────────────────────────────────────────

_PROMPT = '5G AMF> '

def _print_prompt():
    sys.stdout.write(_PROMPT)
    sys.stdout.flush()

def _print_help():
    print()
    print('Commands:')
    print('  activate   [imsi [msisdn]]               – register UE with SMSF')
    print('  deactivate [imsi]                         – deregister UE from SMSF')
    print('  submit     [imsi [src_msisdn [dst_msisdn]]] – send SMS-SUBMIT')
    print('  quit / exit                               – exit')
    print()
    print('  (defaults: imsi={} msisdn={} dst={})'.format(
        DEFAULT_IMSI, DEFAULT_MSISDN, DEFAULT_DST))

def interactive_loop():
    """
    REPL running in its own thread so log output and input do not race.
    All logging goes to stdout; we print a fresh prompt after each log line
    by installing a custom logging handler that reprints the prompt.
    """
    # Wait for SMSF connection
    _client._connected.wait(timeout=30)

    # Install a log handler that reprints the prompt after every log record
    # so log lines don't leave the cursor on a blank line mid-input.
    class PromptReprintHandler(logging.StreamHandler):
        def emit(self, record):
            super().emit(record)
            # Only reprint prompt if we are actually waiting for input
            if _prompt_active.is_set():
                sys.stdout.write(_PROMPT)
                sys.stdout.flush()

    root = logging.getLogger()
    # Remove existing handlers and replace with our prompt-aware one
    for h in root.handlers[:]:
        root.removeHandler(h)
    ph = PromptReprintHandler(sys.stdout)
    ph.setFormatter(logging.Formatter('%(asctime)s [%(levelname)s] %(message)s'))
    root.addHandler(ph)

    _print_help()

    while True:
        try:
            _prompt_active.set()
            sys.stdout.write(_PROMPT)
            sys.stdout.flush()
            line = sys.stdin.readline()
            _prompt_active.clear()

            if not line:           # EOF
                break
            line = line.strip()
            if not line:
                continue

            parts = line.split()
            cmd   = parts[0].lower()
            args  = parts[1:]

            print()   # blank line before output
            if cmd in ('quit', 'exit'):
                print('Bye.')
                break
            elif cmd == 'activate':
                activate(*args[:2]) if args else activate()
            elif cmd == 'deactivate':
                deactivate(args[0]) if args else deactivate()
            elif cmd == 'submit':
                submit(*args[:3]) if args else submit()
            elif cmd in ('help', '?', 'h'):
                _print_help()
            else:
                print('Unknown command: {!r}'.format(cmd))
                _print_help()
        except KeyboardInterrupt:
            print()
            break
        except Exception:
            log.error(traceback.format_exc())


# Event flag: True while waiting at the prompt (so handler can reprint it)
_prompt_active = threading.Event()


if __name__ == '__main__':
    # 1. Outbound connector thread (http2cli -> SMSF:8090)
    threading.Thread(target=connect_to_smsf, daemon=True, name='smsf-client').start()

    # 2. Interactive CLI on main thread's stdin (must be daemon=True so
    #    Ctrl-C on the server loop also kills this)
    threading.Thread(target=interactive_loop, daemon=True, name='cli').start()

    # 3. Inbound HTTP/2 server on :8091 (blocks main thread)
    start_server()
