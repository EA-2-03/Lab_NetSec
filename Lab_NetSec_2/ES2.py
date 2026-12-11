import subprocess, io
import pandas as pd

TSHARK = r"your_path_to_tshark.exe"
PCAP = r"your_path_to_pcap"   

cmd = [TSHARK, "-r", PCAP,
       "-Y", "tls.handshake.type == 1",              
       "-T", "fields", "-E", "separator=/t",
       "-e", "frame.number",
       "-e", "tcp.stream",
       "-e", "ip.src",
       "-e", "tls.handshake.extensions_server_name",
       "-e", "tls.handshake.ja4"]

res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
if res.returncode != 0:
    raise SystemExit("Errore tshark (serve Wireshark >= 4.2?):\n" + res.stderr)

df = pd.read_csv(io.StringIO(res.stdout), sep="\t",
                 names=["frame", "stream", "src", "sni", "ja4"],
                 dtype=str, keep_default_na=False)
df["frame"] = df.frame.astype(int)
df = df.sort_values("frame").drop_duplicates("stream")   
print("ClientHello:", len(df))

anchor = df[df.sni.str.contains("syncbridge")]
print(anchor.to_string(index=False))
ANCHOR_JA4 = anchor.ja4.iloc[0]

# 1) stesso JA4 COMPLETO dell'ancora (a, b e c insieme)
mal = df[df.ja4 == ANCHOR_JA4].sort_values("frame")
print(mal.to_string(index=False))
print("Connessioni:", len(mal), "| PC:", sorted(mal.src.unique()))

# 2) token: primo label di ogni SNI, in ordine di cattura
labels = [s.split(".")[0] for s in mal.sni]
token = "".join(labels)
print(len(token), f"netsec{{{token}}}")
