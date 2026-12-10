
import pandas as pd, numpy as np, re

cols = ["stream","t","src","syn","ack","ttl","win","mss","wscale","tsval","req"]
df = pd.read_csv("out.tsv", sep="\t", names=cols, dtype=str, keep_default_na=False, encoding="utf-16")
df["t"] = df["t"].astype(float)
cli = df[(df.src == "198.51.100.7") & (df.tsval != "")].copy()
cli["tsval"] = cli["tsval"].astype(np.int64)
cli["stream"] = cli["stream"].astype(int)

ANCHOR = 64   # <-- metti qui il tcp.stream del POST /admin/login
t0 = cli.t.min()

def offset( g, hz):
    return np.median(g.tsval - hz * (g.t - t0))

a = cli[cli.stream == ANCHOR]
best = min([100, 250, 1000],
           key=lambda hz: np.std(a.tsval - hz * (a.t - t0)))
print("hz stimato:", best)

b_anchor = offset(a, best)
res = []
for s, g in cli.groupby("stream"):
    res.append((s, offset(g, best) - b_anchor, len(g)))
res = pd.DataFrame(res, columns=["stream", "delta", "n"])
print(res.sort_values("delta", key=abs).head(40))


hz = 1000
b_anchor = offset(cli[cli.stream == ANCHOR], hz)
res = pd.DataFrame(
    [(s, offset(g, hz) - b_anchor, len(g)) for s, g in cli.groupby("stream")],
    columns=["stream", "delta", "n"])

srt = res.sort_values("delta", key=abs).reset_index(drop=True)
srt["gap"] = srt.delta.abs().diff()
print(srt.sort_values("gap", ascending=False).head(3))   # il gap più grande = confine

mine = set(res[res.delta.abs() < 1000].stream)   # soglia tra 50 e 318000
print("stream del PC admin:", len(mine))

pieces = {}
conflict = False
for _, r in df[(df.req != "") & (df.stream.astype(int).isin(mine))].iterrows():
    m = re.search(r"X-Trace:\s*(\d)-([0-9a-fA-F]{6})", r.req)
    if m:
        n, h = int(m.group(1)), m.group(2).lower()
        if n in pieces and pieces[n] != h:
            conflict = True
            print("CONFLITTO su n =", n, pieces[n], h)
        pieces[n] = h

print(sorted(pieces.items()))
print("conflitti:", conflict)
token = "".join(pieces[n] for n in sorted(pieces))
print(len(token), token)
print(f"netsec{{{token}}}")
