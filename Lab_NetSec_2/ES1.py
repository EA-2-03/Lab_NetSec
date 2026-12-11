import subprocess, io, re
import numpy as np
import pandas as pd

TSHARK = r"path_to_tshark.exe"
PCAP   = r"path_to_pcap"   
NAT_IP = "198.51.100.7"
THRESH = 1000        


def tshark(display_filter, fields):
    """Esegue tshark e restituisce un DataFrame (tutte le colonne come stringhe)."""
    cmd = [TSHARK, "-r", PCAP]
    if display_filter:
        cmd += ["-Y", display_filter]
    cmd += ["-T", "fields", "-E", "separator=/t"]
    for f in fields:
        cmd += ["-e", f]
    r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
    if r.returncode != 0:
        raise SystemExit("Errore tshark:\n" + r.stderr)
    return pd.read_csv(io.StringIO(r.stdout), sep="\t", names=fields,
                       dtype=str, keep_default_na=False)


# Ancora: lo stream del POST /admin/login
a = tshark('http.request.method == "POST" && http.request.uri contains "/admin/login"',
           ["frame.number", "tcp.stream", "http.request.line"])
ANCHOR = int(a["tcp.stream"].iloc[0])
print("Ancora: frame", a["frame.number"].iloc[0], "- stream", ANCHOR)

# TSval di tutti i pacchetti del client che hanno l'opzione timestamp
ts = tshark(f"ip.src == {NAT_IP} && tcp.options.timestamp.tsval",
            ["tcp.stream", "frame.time_epoch", "tcp.options.timestamp.tsval"])
ts.columns = ["stream", "t", "tsval"]
ts["stream"] = ts.stream.astype(int)
ts["t"] = ts.t.astype(float)
ts["tsval"] = ts.tsval.astype(np.int64)
t0 = ts.t.min()
print("Stream con TCP timestamps:", ts.stream.nunique())

anchor = ts[ts.stream == ANCHOR]
assert len(anchor) > 0, "L'ancora non ha TSval: controlla il numero di stream"

cands = [100, 128, 250, 1000, 1024]
HZ = min(cands, key=lambda hz: np.std(anchor.tsval - hz * (anchor.t - t0)))
print("hz stimato:", HZ)

offset = lambda g: np.median(g.tsval - HZ * (g.t - t0))
b0 = offset(anchor)
res = pd.DataFrame([(s, offset(g) - b0, len(g)) for s, g in ts.groupby("stream")],
                   columns=["stream", "delta", "n"])
srt = res.reindex(res.delta.abs().sort_values().index).reset_index(drop=True)
print(srt.head(30).to_string())         

mine = set(res[res.delta.abs() < THRESH].stream)
print("Stream del PC admin:", len(mine), sorted(mine))

# Pezzi X-Trace degli stream del cluster
req = tshark("http.request", ["tcp.stream", "http.request.line"])
req["stream"] = req["tcp.stream"].astype(int)
pieces, conflicts = {}, []
for _, r in req[req.stream.isin(mine)].iterrows():
    m = re.search(r"X-Trace:\s*(\d)-([0-9a-fA-F]{6})", r["http.request.line"])
    if m:
        n, h = int(m.group(1)), m.group(2).lower()
        if n in pieces and pieces[n] != h:
            conflicts.append((n, pieces[n], h))
        pieces[n] = h

print("Pezzi:", sorted(pieces.items()))
print("Conflitti:", conflicts)
token = "".join(pieces[n] for n in sorted(pieces))
print(len(token), token)
print(f"netsec{{{token}}}")

# Controlli incrociati (opzionali)
syn = tshark(f"ip.src == {NAT_IP} && tcp.flags.syn == 1 && tcp.flags.ack == 0",
             ["tcp.stream", "ip.ttl", "tcp.window_size_value", "tcp.options.mss_val",
              "tcp.options.wscale.shift", "tcp.option_kind"])
syn["stream"] = syn["tcp.stream"].astype(int)
syn["sig"] = syn[["ip.ttl", "tcp.window_size_value", "tcp.options.mss_val",
                  "tcp.options.wscale.shift", "tcp.option_kind"]].agg("|".join, axis=1)
anchor_sig = syn[syn.stream == ANCHOR].sig.iloc[0]
same = syn[syn.sig == anchor_sig]
print("\nFirma SYN dell'ancora:", anchor_sig)
print("SYN con la stessa firma:", len(same),
      "| di cui nel cluster:", same.stream.isin(mine).sum())

rtt = tshark(f"ip.src == {NAT_IP} && tcp.analysis.ack_rtt",
             ["tcp.stream", "tcp.analysis.ack_rtt"])
rtt = rtt[rtt["tcp.analysis.ack_rtt"] != ""]
rtt["stream"] = rtt["tcp.stream"].astype(int)
rtt["ms"] = rtt["tcp.analysis.ack_rtt"].astype(float) * 1000
med = rtt.groupby("stream").ms.median()
print("RTT mediana cluster (ms): %.1f" % med[med.index.isin(mine)].median())
print("RTT mediana resto   (ms): %.1f" % med[~med.index.isin(mine)].median())
