"""
Downloads only the log files this project needs (~50 MB) from the
AIT Log Data Set V2.0, scenario "russellmitchell" (a 7 GB zip on Zenodo).

    python scripts/download_data.py

How: a zip file has a table of contents at its end. Python's zipfile module
only needs to "seek" to that table and then to the files we want. The
RemoteFile class below pretends to be a normal file, but every read() asks
the server for just those bytes (an HTTP "Range" request), so the other
6.9 GB are never downloaded.

Dataset: Landauer et al., "Maintainable Log Datasets for Evaluation of
Intrusion Detection Systems", IEEE TDSC 2022.  https://zenodo.org/records/5789064
"""
import io
import shutil
import zipfile
from pathlib import Path

import requests

URL = "https://zenodo.org/records/5789064/files/russellmitchell.zip?download=1"
WANTED = [
    "labels/",
    "gather/intranet_server/logs/apache2/",
    "gather/intranet_server/logs/auth.log",
    "gather/inet-firewall/logs/dnsmasq.log",
    "gather/attacker_0/logs/attacks.log",
]
OUT = Path("data/ait")


class RemoteFile(io.RawIOBase):
    """A read-only file object that reads from a URL with HTTP range requests."""

    def __init__(self, url):
        self.session = requests.Session()
        head = self.session.head(url, allow_redirects=True)
        self.url = head.url
        self.size = int(head.headers["Content-Length"])
        self.pos = 0

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        if whence == 0:          # from the start
            self.pos = offset
        elif whence == 1:        # from the current position
            self.pos += offset
        else:                    # from the end
            self.pos = self.size + offset
        return self.pos

    def readinto(self, buffer):
        if self.pos >= self.size:
            return 0
        end = min(self.pos + len(buffer), self.size) - 1
        r = self.session.get(self.url, headers={"Range": f"bytes={self.pos}-{end}"})
        r.raise_for_status()
        data = r.content
        buffer[:len(data)] = data
        self.pos += len(data)
        return len(data)


def main():
    # the 1 MB buffer means fewer, bigger HTTP requests
    remote = io.BufferedReader(RemoteFile(URL), buffer_size=1024 * 1024)
    zf = zipfile.ZipFile(remote)
    for info in zf.infolist():
        if info.is_dir():
            continue
        if not any(w in info.filename for w in WANTED):
            continue
        if ".." in info.filename:      # never write outside data/ait
            continue
        target = OUT / info.filename
        target.parent.mkdir(parents=True, exist_ok=True)
        print(f"{info.filename} ({info.file_size / 1e6:.1f} MB)")
        with zf.open(info) as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst)


if __name__ == "__main__":
    main()
