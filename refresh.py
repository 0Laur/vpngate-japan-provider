"""Build a Mihomo provider from Japanese VPN Gate nodes verified over HTTPS."""

import base64
import csv
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

DIRECTORY = "https://www.vpngate.net/api/iphone/"
CHECK_URLS = ("https://api.ipify.org", "https://ifconfig.me/ip")
MAX_POOL = 12


def make_proxy(row):
    host, address = row["HostName"], row["IP"]
    if (
        host.startswith("public-vpn")
        or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", host)
        or not ipaddress.IPv4Address(address).is_global
    ):
        return None
    raw = base64.b64decode(row["OpenVPN_ConfigData_Base64"], validate=True).decode("ascii")
    raw = raw.replace("\r\n", "\n")
    remote = re.search(r"(?m)^remote[ \t]+(\S+)[ \t]+([0-9]{1,5})(?:[ \t]+(\S+))?[ \t]*$", raw)
    protocol = re.search(r"(?m)^proto[ \t]+(\S+)", raw)
    if (
        not remote
        or remote[1] != address
        or not 1 <= int(remote[2]) <= 65535
        or (remote[3] or (protocol[1] if protocol else "")) not in {"tcp", "tcp-client"}
        or re.search(r"(?im)^\s*(?:tls-auth|tls-crypt|secret)\b|<tls-(?:auth|crypt)>", raw)
    ):
        return None

    cipher = re.search(r"(?m)^cipher[ \t]+(\S+)", raw)
    auth = re.search(r"(?m)^auth[ \t]+(\S+)", raw)
    cipher = cipher[1].upper() if cipher else "AES-128-CBC"
    auth = auth[1].upper() if auth else "SHA1"
    ciphers = {"AES-128-CBC", "AES-256-CBC", "AES-128-GCM", "AES-256-GCM", "CHACHA20-POLY1305"}
    if cipher not in ciphers or auth not in {"SHA1", "SHA256", "SHA384", "SHA512"}:
        return None

    proxy = {
        "name": f"JP-{host}-{address}",
        "type": "openvpn",
        "server": address,
        "port": int(remote[2]),
        "proto": "tcp",
        "udp": False,
        "username": "vpn",
        "password": "vpn",
        "cipher": cipher,
        "auth": auth,
        "data-ciphers": list(dict.fromkeys(["AES-128-GCM", "AES-256-GCM", cipher])),
        "data-ciphers-fallback": cipher,
        "comp-lzo": "no",
    }
    for field, labels in {
        "ca": ("CERTIFICATE",),
        "cert": ("CERTIFICATE",),
        "key": ("PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY"),
    }.items():
        block = re.search(rf"<{field}>\s*(.*?)\s*</{field}>", raw, re.S)
        if block:
            pem = re.fullmatch(
                r"-----BEGIN ([A-Z ]+)-----\n[A-Za-z0-9+/=\n]+\n-----END \1-----",
                block[1].replace("\r", ""),
            )
            if not pem or pem[1] not in labels:
                return None
            proxy[field] = pem[0] + "\n"
    return proxy if "ca" in proxy else None


def candidates():
    with urllib.request.urlopen(DIRECTORY, timeout=25) as response:
        lines = response.read(8_000_000).decode("utf-8-sig").splitlines()
    rows = csv.DictReader(line.lstrip("#") for line in lines if line and not line.startswith("*"))
    by_ip = {}
    for row in rows:
        if row.get("CountryShort") != "JP":
            continue
        try:
            proxy = make_proxy(row)
            score = int(row["Score"])
        except (ValueError, KeyError, TypeError):
            continue
        if proxy and score > by_ip.get(proxy["server"], (-1, None))[0]:
            by_ip[proxy["server"]] = (score, proxy)
    return [proxy for _, proxy in sorted(by_ip.values(), key=lambda item: -item[0])[:45]]


def japanese_isp_flags(proxies):
    body = json.dumps([proxy["server"] for proxy in proxies]).encode()
    request = urllib.request.Request(
        "http://ip-api.com/batch?fields=status,query,countryCode,as,hosting,proxy",
        data=body,
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(request, timeout=15) as response:
        return {
            entry["query"]: entry["proxy"]
            for entry in json.load(response)
            if entry.get("status") == "success"
            and entry.get("countryCode") == "JP"
            and entry.get("hosting") is False
            and isinstance(entry.get("proxy"), bool)
            and not entry.get("as", "").startswith("AS38074 ")
        }


def probe(binary, proxy):
    with tempfile.TemporaryDirectory(prefix="vpngate-check-") as directory:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        config = Path(directory, "probe.yaml")
        config.write_text(json.dumps({
            "mixed-port": port, "allow-lan": False, "ipv6": False, "log-level": "error",
            "proxies": [proxy], "rules": [f"MATCH,{proxy['name']}"],
        }), encoding="utf-8")
        with subprocess.Popen(
            [binary, "-d", directory, "-f", str(config)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ) as child:
            try:
                for _ in range(12):
                    if child.poll() is not None:
                        return False
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            break
                    except OSError:
                        time.sleep(0.2)
                else:
                    return False
                verified = False
                for url in CHECK_URLS:
                    result = subprocess.run(
                        ["curl", "-fsS", "--noproxy", "", "--max-time", "10",
                         "--proxy", f"socks5h://127.0.0.1:{port}", url],
                        capture_output=True, text=True,
                    )
                    if result.returncode == 0:
                        if result.stdout.strip() != proxy["server"]:
                            return False
                        verified = True
                return verified
            finally:
                if child.poll() is None:
                    child.kill()


def main():
    proxies = candidates()
    if not proxies:
        raise SystemExit("No compatible Japanese TCP nodes in the directory.")
    flags = japanese_isp_flags(proxies)
    ranked = sorted(
        (proxy for proxy in proxies if proxy["server"] in flags),
        key=lambda proxy: flags[proxy["server"]],
    )
    binary = str(Path(sys.argv[1]).resolve())
    with ThreadPoolExecutor(max_workers=6) as pool:
        verified = [proxy for proxy, ok in zip(ranked, pool.map(lambda p: probe(binary, p), ranked)) if ok]
    print(f"Candidates: {len(proxies)}, JP non-hosting: {len(ranked)}, verified: {len(verified)}")
    if not verified:
        raise SystemExit("Zero usable exits. Preserving the last successful pool.")
    target = Path(sys.argv[2])
    target.parent.mkdir(parents=True, exist_ok=True)
    staging = target.with_suffix(".tmp")
    staging.write_text(json.dumps({"proxies": verified[:MAX_POOL]}, indent=2) + "\n", encoding="utf-8")
    os.replace(staging, target)


if __name__ == "__main__":
    main()
