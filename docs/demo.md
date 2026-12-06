# Web demo: analysis of a pcap file

`zeroday-ai demo` opens a web application in the browser. You load a network capture (`.pcap` or
`.pcapng`, recorded with Wireshark or tcpdump) and the application shows the attacks it contains.

![Demo](figures/demo.png)

## Running the demo

```bash
make setup        # also installs the demo dependencies (Streamlit)
make demo-data    # once: two example captures (~75 MB, ~8 min)
make demo         # opens http://localhost:8501 (Ctrl+C to stop it)
```

The trained model must be present in `models/ZeroDay-AI/` (`make train`). A direct link opens an
example: `http://localhost:8501/?example=ddos_hoic_2018-02-21.pcap`.

| Example | Content | Result |
|---|---|---|
| `ddos_hoic_2018-02-21.pcap` (60 MB) | web server, 3 normal minutes then a HOIC DDoS by 10 hosts | 100% of the attack connections detected, "DDoS" profile |
| `ssh_bruteforce_2018-02-14.pcap` (14 MB) | server, 4 normal minutes then an SSH brute force | 99.7% detected, "SSH brute force" profile |

The examples are excerpts of the raw CSE-CIC-IDS2018 captures, freely available on AWS.
`zeroday-ai demo --download-examples` reads the day's zip remotely (HTTP Range requests) and only
downloads the start of the capture, up to the end of the kept window (about 1 min for the HOIC
example, 7 min for the SSH example, whose attack is further into the capture).

The interface is deliberately sober: light theme, a single accent color, 1 px rules rather than
cards, aligned figures, stroke icons (Lucide). `zeroday-ai demo` starts Streamlit without the
"Deploy" button, without developer options, without external links and without sending usage
statistics. The style is in `src/zeroday_ai/demo/ui.py`.

## What the application shows

1. **Overview**: period, packets, connections, connections in alert, incidents.
2. **Detected attacks**: one row per profile, with the targeted hosts and the period.
3. **Timeline**: normal connections and connections in alert, minute by minute (log scale).
4. **Incidents**: one row per source targeting a host, with the profile, the period, the share of
   this pair's connections in alert and the reason.
5. **Incident details**: the characteristics that deviate most from normal traffic, compared with
   their usual value, and the surprise of each model component.
6. **Export** of the scored connections as CSV.

Without a file, the page explains the approach and offers the examples. During the analysis, a
skeleton of the page is shown; an unreadable file gives a message that says what to check.

**The model does not name attacks**: it flags anomalous connections, which lets it detect
never-seen attacks. The displayed profile (port scan, network sweep, brute force, DoS, DDoS,
possible bot communication, possible web attack, anomaly) is deduced from simple rules on the
context features (`src/zeroday_ai/demo/analysis.py`).

**Sensitivity**: target false alert rate, 0.1%, 1% or 5%. It is measured on the normal reference
traffic.

**Adaptive threshold** (toggle in the sidebar): the threshold is recomputed every minute from the
previous 3 hours of the capture, to follow changes in normal traffic during the day. At least 30
minutes of history are needed: on a shorter capture (like the two examples), the threshold stays
fixed and the page says so. A massive attack does not raise the threshold: the quarter of minutes
with the most alerts is ignored, and the rise of the threshold is limited
(`src/zeroday_ai/detector/adaptive.py`; measurements in the
[results, section 1c](results.md#1c-a-whole-day-held-out)).

**Adapting to the network**: you can load a capture of normal traffic from the analyzed network.
The threshold is then set on this traffic, instead of CIC-IDS2017's. This is what the cross-network
tests recommend ([results, section 6](results.md#6-test-on-another-network-cse-cic-ids2018)):
without this setting, part of the normal traffic of another network is wrongly flagged.

## From pcap to flows: reproducing CICFlowMeter

The model was trained on flows computed by **CICFlowMeter-V3**, the CIC's Java tool. So that the
flows of a pcap look like the training flows, `src/zeroday_ai/pcap/flows.py` reproduces its
definitions, **bugs included**:

| CICFlowMeter-V3 rule | Consequence |
|---|---|
| A flow ends at the first FIN (included) or 120 s after its first packet | the final ACK opens a new small flow |
| Single-packet flows are not exported | |
| The first packet counts twice in the flow's size statistics | `Packet Length Mean/Std/Variance`, `Average Packet Size` |
| The flag "counters" only look at the first packet | values 0 or 1 |
| The flags are stored in a Java HashMap and written in the table's iteration order | the `PSH Flag Count` column holds the SYN, `SYN Flag Count` the PSH, `URG Flag Count` the FIN, etc. |
| `Init_Win_bytes_backward` is overwritten at each backward packet | it is the window of the last backward packet |
| In CIC-IDS2017 only, the UDP header takes the length of the last TCP header read | reproduced by default (`udp_header="cic2017"`) |

The order of the flags was predicted from the Java hash codes of the flag names (`"FIN"`,
`"SYN"`...) in a 16-bucket table, then confirmed on the data.

**Validation**: the flows extracted from the raw CSE-CIC-IDS2018 captures were compared with the
official flows of the dataset, computed by CICFlowMeter on the same captures. On the 7,278 flows
matched without ambiguity (same port, protocol, duration to the microsecond and packet counts),
**all features agree for at least 99.6% of the flows**, most of them for 100%. With the "natural"
definitions (flags counted over the whole flow, window of the first backward packet), the flags and
the TCP window only agreed for 0 to 59% of the flows, and the autoencoder found every capture
anomalous: its median surprise on a normal host went from 4.6 to 2.7 after the fix.

Speed: about 35,000 flows per second (2.2 million flows, a 2 GB capture, in 62 s on Apple M5).

The command `zeroday-ai flows capture.pcap` exports these flows as CSV, in the CIC-IDS2017 format.

## Limits

- **Change of network**: without reference traffic, the threshold comes from CIC-IDS2017. On
  another network, expect false alerts.
- **Unsolicited internet traffic**: an exposed server constantly receives probes (SMB, Telnet,
  SSH...). CSE-CIC-IDS2018 labels them "normal", but they are scans, and the model flags them.
- **Capture point of view**: the context features only count the connections present in the file.
  A capture taken on a single host does not see the rest of the network.
- **Real time**: the application analyzes a complete file, not a live stream. The adaptive
  threshold only uses the past of each minute, though: it would work as is on a live stream.
