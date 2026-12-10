"""
Passo 1: analizza il pcap e mostra:
  - le reti viste (BSSID <-> SSID da beacon/probe-response)
  - tutti i frame EAPOL (handshake a 4 vie), indicando se sono completi (M1-M4)
    e a quale BSSID/stazione appartengono.

Uso:
  python3 scan.py capture.pcap
"""
import sys, struct
from parse_pcap import read_pcap
from dot11 import parse_radiotap, parse_80211_header, mac_str, parse_ssid_from_mgmt_body
from eapol_parse import parse_eapol_key, key_info_str

def main(path):
    network, packets = read_pcap(path)
    bssid_ssid = {}
    eapol_frames = []

    for idx, (ts_sec, ts_usec, pkt) in enumerate(packets):
        rt, frame = parse_radiotap(pkt)
        if not frame or len(frame) < 2:
            continue
        info = parse_80211_header(frame)
        if info is None:
            continue
        if info['ftype'] == 0 and info['subtype'] in (8, 5):  # beacon / probe-resp
            ssid = parse_ssid_from_mgmt_body(info['body'])
            if ssid is not None:
                bssid_ssid.setdefault(mac_str(info['addr3']), set()).add(ssid)
        elif info['ftype'] == 2 and not info['protected']:
            body = info['body']
            if len(body) >= 8 and body[:3] == b'\xaa\xaa\x03' and body[6:8] == b'\x88\x8e':
                eapol = body[8:]
                eapol_frames.append((idx, info, eapol))

    print("=== Reti viste (BSSID -> SSID) ===")
    for b, s in bssid_ssid.items():
        print(f"  {b} -> {[x.decode(errors='replace') for x in s]}")

    print("\n=== Frame EAPOL trovati ===")
    # raggruppa per (bssid, stazione)
    groups = {}
    for idx, info, eapol in eapol_frames:
        bssid = mac_str(info['addr3'])
        sta = mac_str(info['addr1']) if mac_str(info['addr2']) == bssid else mac_str(info['addr2'])
        groups.setdefault((bssid, sta), []).append((idx, info, eapol))

    for (bssid, sta), items in groups.items():
        ssids = bssid_ssid.get(bssid, set())
        print(f"\nBSSID {bssid} (SSID: {[x.decode(errors='replace') for x in ssids]})  <->  STA {sta}")
        msgs = []
        for idx, info, eapol in items:
            k = parse_eapol_key(eapol)
            msgs.append((idx, k))
            print(f"   idx={idx:5d}  {key_info_str(k['key_info'])}  replay={int.from_bytes(k['replay_counter'],'big')}  kdl={k['key_data_length']}")
        # handshake completo = presenza di M1 (ACK, no MIC), M2 (MIC, no install),
        # M3 (install+MIC+secure), M4 (MIC+secure, no install)
        has_m1 = any((k['key_info'] & 0x180) == 0x080 for _, k in msgs)
        has_m3 = any((k['key_info'] & 0x1C0) == 0x1C0 for _, k in msgs)
        has_m4 = any((k['key_info'] & 0x1C0) == 0x100 and (k['key_info'] & 0x200) for _, k in msgs)
        complete = has_m1 and has_m3 and has_m4
        print(f"   --> handshake COMPLETO: {complete}")

if __name__ == '__main__':
    main(sys.argv[1] if len(sys.argv) > 1 else 'capture-3.pcap')
