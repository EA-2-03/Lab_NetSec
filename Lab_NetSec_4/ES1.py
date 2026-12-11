"""
Solver CTF: log di ENV-MeetingRoom da una cattura BLE (linktype 256, LE LL con pseudo-header).
"""
import struct
from collections import Counter

def read_pcap(path):
    d = open(path,'rb').read()
    off = 24
    pkts = []
    while off < len(d):
        ts_s, ts_us, cl, ol = struct.unpack('<IIII', d[off:off+16]); off += 16
        pkts.append(d[off:off+cl]); off += cl
    return pkts

def parse(pkt):
    # pseudo-header LE LL with PHDR: 10 bytes
    rf, sig, noise, aa_off = pkt[0], pkt[1], pkt[2], pkt[3]
    ref_aa = struct.unpack('<I', pkt[4:8])[0]
    flags = struct.unpack('<H', pkt[8:10])[0]
    ll = pkt[10:]
    aa = struct.unpack('<I', ll[0:4])[0]
    hdr = ll[4]; length = ll[5]
    payload = ll[6:6+length]
    return dict(chan=rf, aa=aa, hdr=hdr, len=length, payload=payload, flags=flags)


import struct, re

PCAP = 'capture.pcap'  
ADV_AA = 0x8E89BED6
TARGET_NAME = 'ENV-MeetingRoom'
LOG_UUID = '6e400001-b5a3-f393-e0a9-e50e24dc4179'

pk = [parse(p) for p in read_pcap(PCAP)]

# 1) nome -> AdvA
adva = None
for q in pk:
    if q['aa'] == ADV_AA and (q['hdr'] & 0xf) == 0:
        pl = q['payload']; ad = pl[6:]; j = 0
        while j < len(ad) and ad[j]:
            l = ad[j]; t = ad[j+1]
            if t in (8, 9) and ad[j+2:j+1+l].decode() == TARGET_NAME:
                adva = pl[:6]
            j += 1 + l
print('AdvA', adva[::-1].hex(':'))

# 2) CONNECT_IND verso AdvA -> access address
conn_aa = None
for q in pk:
    if q['aa'] == ADV_AA and (q['hdr'] & 0xf) == 5 and q['payload'][6:12] == adva:
        conn_aa = struct.unpack('<I', q['payload'][12:16])[0]
print('Connection AA', hex(conn_aa))


log_uuid_le = bytes.fromhex(LOG_UUID.replace('-', ''))[::-1]
handle = None
for q in pk:
    if q['aa'] != conn_aa or (q['hdr'] & 3) != 2: continue
    att = q['payload'][4:]
    if att and att[0] == 0x09 and att[1] == 21:       
        data = att[2:]
        for k in range(0, len(data), 21):
            e = data[k:k+21]
            if e[5:] == log_uuid_le:
                handle = struct.unpack('<H', e[3:5])[0]
print('Log Data value handle', hex(handle))

pieces = {}
total = dup = conflict = 0
for q in pk:
    if q['aa'] != conn_aa or (q['hdr'] & 3) != 2: continue
    att = q['payload'][4:]
    if len(att) >= 5 and att[0] == 0x1b and struct.unpack('<H', att[1:3])[0] == handle:
        seq = struct.unpack('<H', att[3:5])[0]; text = att[5:]
        total += 1
        if seq in pieces:
            dup += 1
            if pieces[seq] != text: conflict += 1
        else:
            pieces[seq] = text
print(f'notifiche={total} uniche={len(pieces)} duplicati={dup} conflitti={conflict}')
print('seq mancanti:', [s for s in range(max(pieces)+1) if s not in pieces])

log = b''.join(pieces[s] for s in sorted(pieces)).decode()
open('log.txt', 'w').write(log)
print('-----'); print(log)
