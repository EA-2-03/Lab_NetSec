"""
Passo 2: estrae da un handshake completo (M1 + M2) i dati necessari al crack:
  ANonce, SNonce, MIC di M2, indirizzi MAC di AP e stazione, e il frame EAPOL
  di M2 "azzerato" (MIC=0) su cui ricalcolare il MIC durante il brute-force.

Uso:
  python3 extract_handshake.py capture.pcap <idx_M1> <idx_M2> output.pkl

Gli indici (idx) si ottengono da scan.py.
"""
import sys, pickle
from parse_pcap import read_pcap
from dot11 import parse_radiotap, parse_80211_header, mac_str
from eapol_parse import parse_eapol_key

def main(path, idx_m1, idx_m2, out_path):
    network, packets = read_pcap(path)
    wanted = {idx_m1, idx_m2}
    frames = {}
    for idx, (ts_sec, ts_usec, pkt) in enumerate(packets):
        if idx not in wanted:
            continue
        rt, frame = parse_radiotap(pkt)
        info = parse_80211_header(frame)
        body = info['body']
        eapol = body[8:]
        k = parse_eapol_key(eapol)
        frames[idx] = {'info': info, 'eapol_raw': eapol, 'parsed': k}

    m1 = frames[idx_m1]['parsed']
    m2 = frames[idx_m2]['parsed']
    info_m1 = frames[idx_m1]['info']

    data = {
        'ANonce': m1['key_nonce'],
        'SNonce': m2['key_nonce'],
        'MIC_M2': m2['key_mic'],
        'AP_mac': info_m1['addr2'],   # mittente di M1 = AP
        'STA_mac': info_m1['addr1'],  # destinatario di M1 = stazione
        'eapol_M2_full': frames[idx_m2]['eapol_raw'][:4 + m2['length']],
        'mic_offset_in_eapol': 4 + 77,  # header 802.1x (4B) + offset MIC nel body (77B)
    }
    with open(out_path, 'wb') as f:
        pickle.dump(data, f)

    print("ANonce :", data['ANonce'].hex())
    print("SNonce :", data['SNonce'].hex())
    print("MIC M2 :", data['MIC_M2'].hex())
    print("AP MAC :", mac_str(data['AP_mac']))
    print("STA MAC:", mac_str(data['STA_mac']))
    print(f"Salvato in {out_path}")

if __name__ == '__main__':
    if len(sys.argv) != 5:
        print(__doc__)
        sys.exit(1)
    main(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4])
