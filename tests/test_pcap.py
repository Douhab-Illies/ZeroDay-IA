"""Flow extraction from a pcap: CICFlowMeter-V3 rules (checked on CSE-CIC-IDS2018)."""
import socket

import dpkt
import numpy as np
import pytest

from zeroday_ai.pcap.flows import PcapError, compute_features, pcap_to_flows, read_packets

A, B, C = "10.0.0.1", "10.0.0.2", "10.0.0.3"
F = dpkt.tcp


def tcp(src, dst, sport, dport, flags, payload=b"", win=1000, opts=b""):
    seg = dpkt.tcp.TCP(sport=sport, dport=dport, flags=flags, win=win, opts=opts, data=payload)
    seg.off = (20 + len(opts)) // 4
    return _ip(src, dst, dpkt.ip.IP_PROTO_TCP, seg)


def udp(src, dst, sport, dport, payload=b""):
    d = dpkt.udp.UDP(sport=sport, dport=dport, data=payload)
    d.ulen = 8 + len(payload)
    return _ip(src, dst, dpkt.ip.IP_PROTO_UDP, d)


def _ip(src, dst, proto, l4):
    ip = dpkt.ip.IP(src=socket.inet_aton(src), dst=socket.inet_aton(dst), p=proto, data=l4)
    ip.len = 20 + len(bytes(l4))
    eth = dpkt.ethernet.Ethernet(src=b"\x00" * 6, dst=b"\x00" * 6, type=dpkt.ethernet.ETH_TYPE_IP, data=ip)
    return bytes(eth)


def write_pcap(path, packets):
    with open(path, "wb") as f:
        w = dpkt.pcap.Writer(f)
        for ts, buf in packets:
            w.writepkt(buf, ts)
    return path


T0 = 1_500_000_000.0


@pytest.fixture
def capture(tmp_path):
    pk = [
        # TCP connection A -> B:80, closed by FIN; the final ACK opens a new flow (like CICFlowMeter)
        (T0 + 0.000000, tcp(A, B, 5000, 80, F.TH_SYN, win=111, opts=b"\x01" * 12)),
        (T0 + 0.000010, tcp(B, A, 80, 5000, F.TH_SYN | F.TH_ACK, win=222)),
        (T0 + 0.000020, tcp(A, B, 5000, 80, F.TH_ACK | F.TH_PUSH, b"x" * 100, win=112)),
        (T0 + 0.000050, tcp(B, A, 80, 5000, F.TH_ACK | F.TH_PUSH, b"y" * 300, win=333)),
        (T0 + 6.000050, tcp(A, B, 5000, 80, F.TH_FIN | F.TH_ACK, win=113)),       # after 6 s of idle time
        (T0 + 6.000060, tcp(B, A, 80, 5000, F.TH_ACK, win=444)),
        (T0 + 6.000070, tcp(A, B, 5000, 80, F.TH_ACK, win=114)),
        # UDP flow C -> B:53 (2 packets) and an isolated packet (not exported)
        (T0 + 1.0, udp(C, B, 4000, 53, b"q" * 40)),
        (T0 + 1.5, udp(B, C, 53, 4000, b"r" * 80)),
        (T0 + 2.0, udp(C, A, 4001, 123, b"z")),
    ]
    return write_pcap(tmp_path / "cap.pcap", sorted(pk, key=lambda x: x[0]))


def flows_by_port(path, **kw):
    f = pcap_to_flows(path, **kw)
    return f, {(r["Source IP"], r["Destination Port"]): r for _, r in f.iterrows()}


def test_flow_split_and_single_packet_flows(capture):
    f, by = flows_by_port(capture)
    # main TCP flow (5 packets up to the FIN), residual flow (2 packets), UDP flow; isolated packet ignored
    assert len(f) == 3
    main = by[(A, 80)]
    assert (main["Total Fwd Packets"], main["Total Backward Packets"]) == (3, 2)
    assert main["Flow Duration"] == 6_000_050
    rest = by[(B, 5000)]          # the residual flow starts with B's ACK: B becomes the source
    assert rest["Total Fwd Packets"] == 1 and rest["Total Backward Packets"] == 1


def test_sizes_and_cicflowmeter_quirks(capture):
    _, by = flows_by_port(capture)
    m = by[(A, 80)]
    assert m["Total Length of Fwd Packets"] == 100 and m["Total Length of Bwd Packets"] == 300
    assert m["Fwd Packet Length Max"] == 100 and m["Fwd Packet Length Min"] == 0
    # the first packet (SYN, 0 bytes) counts twice in the statistics over the whole flow
    lengths = [0, 0, 0, 100, 300, 0]
    assert m["Packet Length Mean"] == pytest.approx(np.mean(lengths))
    assert m["Packet Length Std"] == pytest.approx(np.std(lengths, ddof=1))
    assert m["Average Packet Size"] == pytest.approx(sum(lengths) / 5)
    assert m["Init_Win_bytes_forward"] == 111
    assert m["Init_Win_bytes_backward"] == 333           # last backward packet, not the first
    assert m["Fwd Header Length"] == 32 + 20 + 20 and m["min_seg_size_forward"] == 20
    assert m["act_data_pkt_fwd"] == 1
    assert m["Down/Up Ratio"] == 0                         # integer division 2 // 3


def test_flags_first_packet_and_column_shift(capture):
    _, by = flows_by_port(capture)
    m = by[(A, 80)]                     # first packet: SYN only
    assert m["PSH Flag Count"] == 1     # the "PSH" column holds the SYN
    assert m["SYN Flag Count"] == 0 and m["ACK Flag Count"] == 0 and m["URG Flag Count"] == 0
    assert m["Fwd PSH Flags"] == m["SYN Flag Count"]
    rest = by[(B, 5000)]                # first packet: ACK
    assert rest["ACK Flag Count"] == 1 and rest["PSH Flag Count"] == 0


def test_active_idle(capture):
    _, by = flows_by_port(capture)
    m = by[(A, 80)]
    assert m["Idle Max"] == m["Idle Min"] == 6_000_000      # idle time of more than 5 s
    assert m["Active Mean"] == 50                           # activity before the idle time


def test_udp_header_modes(capture):
    _, real = flows_by_port(capture, udp_header="real")
    assert real[(C, 53)]["Fwd Header Length"] == 8
    assert real[(C, 53)]["Init_Win_bytes_forward"] == -1
    _, cic = flows_by_port(capture, udp_header="cic2017")
    # CIC-IDS2017: the UDP header takes that of the last TCP packet read (here 20 bytes)
    assert cic[(C, 53)]["Fwd Header Length"] == 20


def test_flow_timeout(tmp_path):
    pk = [(T0 + t, udp(A, B, 1, 2, b"a")) for t in (0, 1, 125, 126)]   # 120 s after the start: new flow
    f = pcap_to_flows(write_pcap(tmp_path / "t.pcap", pk))
    assert len(f) == 2 and (f["Total Fwd Packets"] == 2).all()


def test_truncated_and_invalid_files(capture, tmp_path):
    data = capture.read_bytes()
    cut = tmp_path / "cut.pcap"
    cut.write_bytes(data[: len(data) - 30])                 # enregistrement interrompu
    assert 0 < len(read_packets(cut)) < len(read_packets(capture))
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"not a pcap" * 10)
    with pytest.raises(PcapError):
        read_packets(bad)
    with pytest.raises(PcapError):
        compute_features(read_packets(write_pcap(tmp_path / "empty.pcap", [])))


def test_timestamp_format_matches_context(capture):
    from zeroday_ai.context import parse_timestamp

    f = pcap_to_flows(capture)
    date, minute = parse_timestamp(f["Timestamp"], cic_hour_fix=False)
    assert (minute >= 0).all() and len(set(date)) == 1
