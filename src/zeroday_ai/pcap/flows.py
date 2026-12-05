"""Extraction des flux d'un fichier pcap, avec les mêmes features que CICFlowMeter-V3.

Le modèle a été entraîné sur des flux calculés par CICFlowMeter-V3 (l'outil du CIC, en Java). Ce
module reproduit ses définitions, y compris ses particularités, pour que les flux d'un pcap
ressemblent à ceux de l'entraînement :

- un flux est bidirectionnel ; le sens « aller » (fwd) est celui du premier paquet ;
- un flux se termine au premier paquet FIN (inclus), ou 120 s après son premier paquet ;
- les flux d'un seul paquet ne sont pas exportés ;
- les tailles de paquet sont celles de la charge utile (sans en-têtes) ;
- les statistiques de taille sur l'ensemble du flux comptent deux fois le premier paquet ;
- les « compteurs » de flags ne regardent que le premier paquet du flux (0 ou 1), et sont écrits
  dans le désordre : CICFlowMeter les range dans une HashMap Java et les exporte dans l'ordre de
  parcours de cette table (FLAG_COLUMNS) ; « Fwd PSH Flags » et « Fwd URG Flags » recopient les
  colonnes « SYN Flag Count » et « CWE Flag Count » ;
- « Init_Win_bytes_backward » est la fenêtre TCP du dernier paquet retour, pas du premier ;
- périodes d'activité et d'inactivité : seuil de 5 s ;
- dans CIC-IDS2017 (et pas dans 2018), la longueur d'en-tête d'un paquet UDP est celle du dernier
  paquet TCP lu, et non 8 octets. udp_header="cic2017" reproduit ce comportement, pour coller aux
  données d'entraînement.

Ces règles ont été vérifiées en comparant les flux extraits des captures brutes de CSE-CIC-IDS2018
avec les flux officiels du dataset (voir docs/demo.md).
"""
import socket
from pathlib import Path

import dpkt
import numpy as np
import pandas as pd

FLOW_TIMEOUT = 120_000_000   # µs, depuis le premier paquet du flux
ACTIVITY_TIMEOUT = 5_000_000  # µs, au-delà : période d'inactivité
TCP, UDP = 6, 17
FIN, SYN, RST, PSH, ACK, URG, ECE, CWR = 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80
# Colonne CICFlowMeter -> flag réellement mesuré (ordre de parcours d'une HashMap Java de 16 cases)
FLAG_COLUMNS = {"FIN Flag Count": RST, "SYN Flag Count": PSH, "RST Flag Count": ECE, "PSH Flag Count": SYN,
                "ACK Flag Count": ACK, "URG Flag Count": FIN, "CWE Flag Count": URG, "ECE Flag Count": CWR}


class PcapError(ValueError):
    pass


def _safe_iter(reader):
    """Paquets du fichier ; s'arrête proprement sur une capture tronquée (enregistrement interrompu)."""
    it = iter(reader)
    while True:
        try:
            yield next(it)
        except StopIteration:
            return
        except (dpkt.dpkt.NeedData, ValueError):
            return


def read_packets(path) -> pd.DataFrame:
    """Un paquet IPv4/IPv6 TCP ou UDP par ligne. Les autres paquets sont ignorés."""
    path = Path(path)
    with open(path, "rb") as f:
        try:
            reader = dpkt.pcap.UniversalReader(f)
        except (ValueError, dpkt.dpkt.NeedData) as e:
            raise PcapError(f"{path.name} n'est pas un fichier pcap ou pcapng lisible ({e})") from e
        link = reader.datalink()
        rows = []
        ip_cache = {}
        last_tcp_hdr = 20

        def ip_str(raw):
            s = ip_cache.get(raw)
            if s is None:
                s = ip_cache[raw] = socket.inet_ntop(socket.AF_INET6 if len(raw) == 16 else socket.AF_INET, raw)
            return s

        for ts, buf in _safe_iter(reader):
            try:
                if link == dpkt.pcap.DLT_EN10MB:
                    ip = dpkt.ethernet.Ethernet(buf).data
                elif link == dpkt.pcap.DLT_LINUX_SLL:
                    ip = dpkt.sll.SLL(buf).data
                elif link in (dpkt.pcap.DLT_RAW, 101, 228, 229):
                    ip = dpkt.ip.IP(buf) if buf[0] >> 4 == 4 else dpkt.ip6.IP6(buf)
                elif link == dpkt.pcap.DLT_NULL:
                    ip = dpkt.loopback.Loopback(buf).data
                else:
                    raise PcapError(f"type de lien non pris en charge : {link}")
            except (dpkt.dpkt.UnpackError, IndexError):
                continue
            if not isinstance(ip, dpkt.ip.IP | dpkt.ip6.IP6):
                continue
            l4 = ip.data
            if isinstance(l4, dpkt.tcp.TCP):
                proto, hdr = TCP, l4.off * 4
                flags, win = l4.flags, l4.win
                last_tcp_hdr = hdr2017 = hdr
            elif isinstance(l4, dpkt.udp.UDP):
                proto, hdr, flags, win = UDP, 8, 0, -1
                hdr2017 = last_tcp_hdr
            else:
                continue
            if isinstance(ip, dpkt.ip.IP):   # longueur annoncée : ignore le bourrage Ethernet
                payload = max(ip.len - ip.hl * 4 - hdr, 0)
            else:
                payload = max(ip.plen - hdr, 0)
            rows.append((ts, ip_str(ip.src), ip_str(ip.dst), l4.sport, l4.dport, proto,
                         payload, hdr, hdr2017, flags, win))
    df = pd.DataFrame(rows, columns=["ts", "src", "dst", "sport", "dport", "proto",
                                     "payload", "hdr", "hdr2017", "tcp_flags", "win"])
    df["t"] = np.round(df.ts.to_numpy() * 1e6).astype(np.int64)
    return df.sort_values("t", kind="stable").reset_index(drop=True)


def assign_flows(p: pd.DataFrame) -> tuple[np.ndarray, np.ndarray]:
    """Numéro de flux et sens (True = aller) de chaque paquet, selon les règles de CICFlowMeter."""
    flow_id = np.empty(len(p), dtype=np.int64)
    fwd = np.empty(len(p), dtype=bool)
    active = {}   # clé non orientée -> (numéro, début, extrémité aller)
    n = 0
    cols = zip(p.src.to_numpy(), p.sport.to_numpy(), p.dst.to_numpy(), p.dport.to_numpy(),
               p.proto.to_numpy(), p.t.to_numpy(), p.tcp_flags.to_numpy(), strict=True)
    for i, (src, sport, dst, dport, proto, t, flags) in enumerate(cols):
        a, b = (src, sport), (dst, dport)
        key = (a, b, proto) if a <= b else (b, a, proto)
        cur = active.get(key)
        if cur is None or t - cur[1] > FLOW_TIMEOUT:
            cur = active[key] = (n, t, a)
            n += 1
        flow_id[i], fwd[i] = cur[0], cur[2] == a
        if flags & FIN:
            del active[key]
    return flow_id, fwd


def _stats(values: pd.Series, groups, prefix: str, index) -> pd.DataFrame:
    """max, min, mean, std (échantillon, 0 si moins de 2 valeurs) par groupe ; 0 si le groupe est vide."""
    g = values.groupby(groups)
    out = pd.DataFrame({f"{prefix} Max": g.max(), f"{prefix} Min": g.min(), f"{prefix} Mean": g.mean(),
                        f"{prefix} Std": g.std(ddof=1)})
    return out.reindex(index).fillna(0.0)


def _active_idle(p: pd.DataFrame) -> pd.DataFrame:
    """Périodes d'activité et d'inactivité (seuil 5 s), comme CICFlowMeter-V3.

    Une inactivité est un écart de plus de 5 s entre deux paquets du flux. La période d'activité
    qui la précède n'est retenue que si elle dure plus de 0 µs ; la dernière n'est pas comptée.
    """
    gap = p.groupby("flow").t.diff()
    idle_rows = np.flatnonzero((gap > ACTIVITY_TIMEOUT).to_numpy())
    if len(idle_rows) == 0:
        return pd.DataFrame()
    flows = p.flow.to_numpy()
    t = p.t.to_numpy()
    first_row = p.groupby("flow").cumcount().to_numpy() == 0
    seg_start = np.where(first_row, np.arange(len(p)), 0)
    seg_start[idle_rows] = idle_rows
    seg_start = np.maximum.accumulate(seg_start)      # début de la période d'activité en cours
    act, idl = {}, {}
    for r in idle_rows:
        f = flows[r]
        idl.setdefault(f, []).append(t[r] - t[r - 1])
        a = t[r - 1] - t[seg_start[r - 1]]
        if a > 0:
            act.setdefault(f, []).append(a)

    def summarize(d, name):
        rows = {f: (max(v), min(v), np.mean(v), np.std(v, ddof=1) if len(v) > 1 else 0.0) for f, v in d.items()}
        return pd.DataFrame.from_dict(rows, orient="index",
                                      columns=[f"{name} Max", f"{name} Min", f"{name} Mean", f"{name} Std"])

    return summarize(act, "Active").join(summarize(idl, "Idle"), how="outer")


def compute_features(p: pd.DataFrame, udp_header: str = "cic2017") -> pd.DataFrame:
    """Une ligne par flux (au moins 2 paquets), colonnes au format TrafficLabelling de CIC-IDS2017.

    udp_header : "cic2017" (comme les données d'entraînement) ou "real" (8 octets, comme 2018).
    """
    if udp_header not in ("cic2017", "real"):
        raise ValueError(udp_header)
    if p.empty:
        raise PcapError("aucun paquet TCP ou UDP dans le fichier")
    flow, fwd = assign_flows(p)
    p = p.assign(flow=flow, fwd=fwd)
    size = p.groupby("flow").size()
    keep = size.index[size > 1]
    p = p[p.flow.isin(keep)].sort_values(["flow", "t"], kind="stable").reset_index(drop=True)
    if udp_header == "cic2017":
        p["hdr"] = p.hdr2017
    if p.empty:
        raise PcapError("aucun flux d'au moins 2 paquets dans le fichier")
    idx = pd.Index(np.sort(p.flow.unique()), name="flow")
    g = p.groupby("flow")
    first = g.first()
    t0, t1 = g.t.min(), g.t.max()
    dur = (t1 - t0).astype(float)
    pf, pb = p[p.fwd], p[~p.fwd]
    n_f = pf.groupby("flow").size().reindex(idx, fill_value=0)
    n_b = pb.groupby("flow").size().reindex(idx, fill_value=0)
    len_f = pf.groupby("flow").payload.sum().reindex(idx, fill_value=0)
    len_b = pb.groupby("flow").payload.sum().reindex(idx, fill_value=0)
    dur_s = dur / 1e6
    with np.errstate(divide="ignore", invalid="ignore"):
        rate = lambda x: np.where(dur_s > 0, x / dur_s, np.inf)  # noqa: E731
    f = pd.DataFrame(index=idx)
    f["Source IP"], f["Source Port"] = first.src, first.sport
    f["Destination IP"], f["Destination Port"] = first.dst, first.dport
    f["Protocol"] = first.proto
    f["Timestamp"] = pd.to_datetime(t0, unit="us", utc=True).dt.strftime("%d/%m/%Y %H:%M:%S")
    f["Flow Duration"] = dur
    f["Total Fwd Packets"], f["Total Backward Packets"] = n_f, n_b
    f["Total Length of Fwd Packets"], f["Total Length of Bwd Packets"] = len_f, len_b
    fs = _stats(pf.payload, pf.flow, "Fwd Packet Length", idx)
    bs = _stats(pb.payload, pb.flow, "Bwd Packet Length", idx)
    f = f.join(fs).join(bs)
    f["Flow Bytes/s"] = rate(len_f + len_b)
    f["Flow Packets/s"] = rate(n_f + n_b)
    iat = g.t.diff()
    f = f.join(_stats(iat, p.flow, "Flow IAT", idx))
    for name, part in (("Fwd", pf), ("Bwd", pb)):
        d = part.groupby("flow").t.diff()
        st = _stats(d, part.flow, f"{name} IAT", idx)
        st.insert(0, f"{name} IAT Total", d.groupby(part.flow).sum().reindex(idx).fillna(0.0))
        f = f.join(st)
    flags = {col: ((first.tcp_flags & bit) > 0).astype(float) for col, bit in FLAG_COLUMNS.items()}
    f["Fwd PSH Flags"] = flags["SYN Flag Count"]      # particularité de CICFlowMeter-V3
    f["Bwd PSH Flags"] = 0.0
    f["Fwd URG Flags"] = flags["CWE Flag Count"]      # idem
    f["Bwd URG Flags"] = 0.0
    f["Fwd Header Length"] = pf.groupby("flow").hdr.sum().reindex(idx, fill_value=0)
    f["Bwd Header Length"] = pb.groupby("flow").hdr.sum().reindex(idx, fill_value=0)
    f["Fwd Packets/s"], f["Bwd Packets/s"] = rate(n_f), rate(n_b)
    # Statistiques sur tout le flux : CICFlowMeter compte deux fois le premier paquet
    dup = pd.concat([first.payload.rename("payload").reset_index(), p[["flow", "payload"]]], ignore_index=True)
    ls = dup.groupby("flow").payload
    f["Min Packet Length"], f["Max Packet Length"] = ls.min(), ls.max()
    f["Packet Length Mean"], f["Packet Length Std"] = ls.mean(), ls.std(ddof=1).fillna(0.0)
    f["Packet Length Variance"] = ls.var(ddof=1).fillna(0.0)
    for col, v in flags.items():
        f[col] = v
    f["Down/Up Ratio"] = np.where(n_f > 0, n_b // n_f.clip(lower=1), 0)
    f["Average Packet Size"] = ls.sum() / (n_f + n_b)
    f["Avg Fwd Segment Size"] = f["Fwd Packet Length Mean"]
    f["Avg Bwd Segment Size"] = f["Bwd Packet Length Mean"]
    for c in ("Fwd Avg Bytes/Bulk", "Fwd Avg Packets/Bulk", "Fwd Avg Bulk Rate",
              "Bwd Avg Bytes/Bulk", "Bwd Avg Packets/Bulk", "Bwd Avg Bulk Rate"):
        f[c] = 0.0                                   # constantes dans CIC-IDS2017, non utilisées
    f["Subflow Fwd Packets"], f["Subflow Fwd Bytes"] = n_f, len_f
    f["Subflow Bwd Packets"], f["Subflow Bwd Bytes"] = n_b, len_b
    tcp_f, tcp_b = pf[pf.proto == TCP], pb[pb.proto == TCP]
    f["Init_Win_bytes_forward"] = tcp_f.groupby("flow").win.first().reindex(idx).fillna(-1)
    f["Init_Win_bytes_backward"] = tcp_b.groupby("flow").win.last().reindex(idx).fillna(-1)   # sic
    f["act_data_pkt_fwd"] = (pf.payload > 0).groupby(pf.flow).sum().reindex(idx, fill_value=0)
    f["min_seg_size_forward"] = pf.groupby("flow").hdr.min().reindex(idx, fill_value=0)
    ai = _active_idle(p)
    for c in ("Active Mean", "Active Std", "Active Max", "Active Min", "Idle Mean", "Idle Std", "Idle Max", "Idle Min"):
        f[c] = ai[c].reindex(idx).fillna(0.0) if c in ai else 0.0
    return f.reset_index(drop=True)


def pcap_to_flows(path, udp_header: str = "cic2017") -> pd.DataFrame:
    return compute_features(read_packets(path), udp_header)
