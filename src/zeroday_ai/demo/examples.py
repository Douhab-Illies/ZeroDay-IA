"""Exemples de la démo : extraits de vraies captures de CSE-CIC-IDS2018.

Les captures brutes du dataset sont en accès libre sur AWS, dans un zip par jour (jusqu'à 50 Go).
Un zip se lit à distance par requêtes HTTP Range : on ouvre seulement la capture voulue, et on lit
le début du flux jusqu'à la fin de la fenêtre de temps gardée. Seuls quelques dizaines de Mo
sont téléchargés.

Usage : zeroday-ai demo --download-examples
"""
import io
import urllib.parse
import urllib.request
import zipfile
from dataclasses import dataclass
from pathlib import Path

import dpkt

BUCKET = "https://cse-cic-ids2018.s3.ca-central-1.amazonaws.com/"


@dataclass(frozen=True)
class Example:
    filename: str
    day: str          # dossier du jour dans le bucket
    member: str       # capture dans pcap.zip
    start: float      # début de la fenêtre gardée (horodatage Unix, UTC)
    minutes: float
    description: str

    @property
    def url(self) -> str:
        return BUCKET + urllib.parse.quote(f"Original Network Traffic and Log data/{self.day}/pcap.zip")


EXAMPLES = [
    Example("ddos_hoic_2018-02-21.pcap", "Wednesday-21-02-2018", "pcap/UCAP172.31.69.28 part 2",
            1519236480.0, 4.5,
            "DDoS HOIC contre un serveur web (172.31.69.28), 10 machines attaquantes, 21/02/2018"),
    Example("ssh_bruteforce_2018-02-14.pcap", "Wednesday-14-02-2018", "pcap/UCAP172.31.69.25",
            1518631020.0, 6.5,
            "Force brute SSH contre un serveur (172.31.69.25), une machine attaquante, 14/02/2018"),
]


class _HttpRangeFile(io.RawIOBase):
    """Fichier distant en lecture seule, lu par requêtes HTTP Range."""

    def __init__(self, url: str):
        self.url, self.pos = url, 0
        head = urllib.request.urlopen(urllib.request.Request(url, method="HEAD"), timeout=60)
        self.size = int(head.headers["Content-Length"])

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=io.SEEK_SET):
        self.pos = {io.SEEK_SET: offset, io.SEEK_CUR: self.pos + offset, io.SEEK_END: self.size + offset}[whence]
        return self.pos

    def readinto(self, b):
        n = min(len(b), self.size - self.pos)
        if n <= 0:
            return 0
        req = urllib.request.Request(self.url, headers={"Range": f"bytes={self.pos}-{self.pos + n - 1}"})
        data = urllib.request.urlopen(req, timeout=120).read()
        b[: len(data)] = data
        self.pos += len(data)
        return len(data)


def open_remote_zip(url: str) -> zipfile.ZipFile:
    return zipfile.ZipFile(io.BufferedReader(_HttpRangeFile(url), buffer_size=4 << 20))


def trim_pcap(src, dst, start: float, end: float) -> int:
    """Copie les paquets de [start, end[ dans un pcap ; s'arrête au premier paquet après end (capture triée).

    La source peut être un pcap ou un pcapng. Une capture qui se termine au milieu d'un paquet (fichier
    coupé) est lue jusqu'au dernier paquet complet.
    """
    reader = dpkt.pcap.UniversalReader(src)
    writer = dpkt.pcap.Writer(dst, snaplen=reader.snaplen, linktype=reader.datalink())
    n = 0
    try:
        for ts, buf in reader:
            if ts >= end:
                break
            if ts >= start:
                writer.writepkt(buf, ts)
                n += 1
    except (dpkt.NeedData, dpkt.UnpackError):
        print(f"  capture coupée au milieu d'un paquet : lue jusqu'au paquet {n:,}")
    return n


def download(example: Example, out_dir: Path) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / example.filename
    tmp = out.with_suffix(".part")
    with open_remote_zip(example.url) as z, z.open(example.member) as src, open(tmp, "wb") as dst:
        n = trim_pcap(src, dst, example.start, example.start + 60 * example.minutes)
    if n == 0:
        tmp.unlink()
        raise RuntimeError(f"aucun paquet dans la fenêtre demandée pour {example.filename}")
    tmp.rename(out)
    return out


def download_all(out_dir: Path) -> None:
    for ex in EXAMPLES:
        if (out_dir / ex.filename).exists():
            print(f"  {ex.filename} : déjà présent")
            continue
        print(f"  {ex.filename} : {ex.description}…", flush=True)
        path = download(ex, out_dir)
        print(f"    -> {path} ({path.stat().st_size / 1e6:.0f} Mo)")
