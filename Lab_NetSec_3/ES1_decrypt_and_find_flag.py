"""
Passo 4: dato l'handshake (handshake.pkl da extract_handshake.py) e la
passphrase trovata, deriva la TK, decifra tutti i frame CCMP della stazione
coinvolta nell'handshake, ricostruisce i pacchetti IP/TCP e stampa i
payload HTTP in chiaro (dove in genere compare la flag netsec{...}).

Uso:
  python3 decrypt_and_find_flag.py capture.pcap handshake.pkl <passphrase> <SSID>
"""
import sys, struct
from parse_pcap import read_pcap
from dot11 import parse_radiotap, parse_80211_header, mac_str
from ccmp import decrypt_ccmp
from crack import load_handshake, make_checker

def parse_ip_tcp(pt):
    # pt = LLC/SNAP (8 byte, deve indicare EtherType 0x0800=IPv4) + header IP...
    if pt[:8] != bytes.fromhex('aaaa03000000') + b'\x08\x00':
        return None
    ip = pt[8:]
    ihl = (ip[0] & 0xf) * 4
    total_len = struct.unpack('>H', ip[2:4])[0]
    proto = ip[9]
    src = '.'.join(str(b) for b in ip[12:16])
    dst = '.'.join(str(b) for b in ip[16:20])
    return proto, src, dst, ip[ihl:total_len]

def main(pcap_path, pkl_path, passphrase, ssid):
    hs = load_handshake(pkl_path)
    check = make_checker(hs, ssid)
    ok, pmk, ptk = check(passphrase)
    if not ok:
        print("ATTENZIONE: la passphrase non verifica il MIC di questo handshake!")
        print("(controlla di aver usato l'SSID giusto e l'handshake giusto)")
        return
    tk = ptk[32:48]
    print(f"Passphrase OK. TK = {tk.hex()}\n")

    bssid = hs['AP_mac']
    sta = hs['STA_mac']

    network, packets = read_pcap(pcap_path)
    found_flag = False
    for idx, (ts_sec, ts_usec, pkt) in enumerate(packets):
        rt, frame = parse_radiotap(pkt)
        if not frame:
            continue
        info = parse_80211_header(frame)
        if info is None or info['ftype'] != 2 or not info['protected']:
            continue
        if not ((info['addr2'] == bssid and info['addr1'] == sta) or
                (info['addr1'] == bssid and info['addr2'] == sta)):
            continue
        try:
            pt, pn = decrypt_ccmp(tk, info['fc'], info['addr1'], info['addr2'], info['addr3'],
                                  info['seqctl'], info['body'],
                                  a4=info.get('addr4'), qos=info.get('qos'))
        except Exception as e:
            print(idx, "decrypt FAILED:", e)
            continue
        r = parse_ip_tcp(pt)
        if not r:
            continue
        proto, src, dst, payload = r
        if proto != 6 or len(payload) < 20:
            continue
        sport, dport = struct.unpack('>HH', payload[0:4])
        doff = (payload[12] >> 4) * 4
        tcp_payload = payload[doff:]
        if not tcp_payload:
            continue
        txt = tcp_payload.decode('utf-8', errors='replace')
        print(f"[{idx}] {src}:{sport} -> {dst}:{dport}  {txt[:200]!r}")
        if 'netsec{' in txt:
            flag = txt[txt.index('netsec{'):]
            flag = flag[:flag.index('}')+1]
            print("\n*** FLAG TROVATA:", flag, "***\n")
            found_flag = True
    if not found_flag:
        print("\nNessuna flag 'netsec{...}' trovata nel traffico di questa stazione.")
        print("Prova a ripetere l'estrazione/decifratura per l'altra stazione con handshake completo.")

if __name__ == '__main__':
    if len(sys.argv) != 5:
        print(__doc__); sys.exit(1)
    main(sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4])
