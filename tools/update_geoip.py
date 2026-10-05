#!/usr/bin/env python3
"""Download and atomically install the current DB-IP Country Lite MMDB."""

import argparse
import gzip
import os
import shutil
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


def download(url):
    request = urllib.request.Request(url, headers={"User-Agent": "bbp-relay-geoip/1.0"})
    return urllib.request.urlopen(request, timeout=60)


def update_database(destination, *, opener=download, open_database=None, now=None):
    now = datetime.now(timezone.utc) if now is None else now
    url = ("https://download.db-ip.com/free/"
           f"dbip-country-lite-{now:%Y-%m}.mmdb.gz")
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(dir=destination.parent, delete=False) as output:
            temporary = Path(output.name)
            with opener(url) as response, gzip.GzipFile(fileobj=response) as archive:
                shutil.copyfileobj(archive, output)
            output.flush()
            os.fsync(output.fileno())
        if open_database is None:
            import maxminddb
            open_database = maxminddb.open_database
        reader = open_database(temporary)
        reader.close()
        temporary.chmod(0o644)
        os.replace(temporary, destination)
        temporary = None
        return url
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--destination", default="/var/lib/bbp-relay-geoip/dbip-country-lite.mmdb")
    args = parser.parse_args()
    print(update_database(args.destination))


if __name__ == "__main__":
    main()
