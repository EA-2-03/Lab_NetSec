import struct

def read_pcap(path):
    data = open(path, 'rb').read()
    off, pkts = 24, []
    while off < len(data):
        caplen = struct.unpack('<I', data[off+8:off+12])[0]
        off += 16
        pkts.append(data[off:off+caplen]); off += caplen
    return pkts

def dot11_payload(pkt):
    rt_len = struct.unpack('<H', pkt[2:4])[0]
    body = pkt[rt_len:]
    fc = struct.unpack('<H', body[0:2])[0]
    protected = (fc >> 14) & 1
    ta = body[10:16]
    hoff = 24  
    ccmp = body[hoff:hoff+8]
    pn = ccmp[0] | ccmp[1]<<8 | ccmp[4]<<16 | ccmp[5]<<24 | ccmp[6]<<32 | ccmp[7]<<40
    return ta.hex(), pn, body[hoff+8:]

pkts = read_pcap("capture-6.pcap")
by_idx = {i: dot11_payload(p) for i, p in enumerate(pkts) if len(p) > 24}

_, pn1, c_known = by_idx[147]   
_, pn2, c_target = by_idx[330] 
assert pn1 == pn2 == 8

filedata = open("expense-form.txt", "rb").read()
HDR = 8 + 20 + 20  

keystream = bytes(c_known[i] ^ filedata[i - HDR] for i in range(HDR, HDR + len(filedata)))
recovered = bytes(c_target[i] ^ keystream[i - HDR] for i in range(HDR, len(c_target) - 8))  

print(recovered.decode())
