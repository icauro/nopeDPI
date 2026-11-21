"""Compare verified HTTPS requests to sites using Windows DNS and encrypted DNS."""

import http.client
import ipaddress
import json
import socket
import ssl
import sys
import time
import urllib.parse
import urllib.request

TIMEOUT = 5
# Used when no hostnames are given.
DEFAULT_ENDPOINTS = (
    ("discord.com", "/api/v10/gateway"),
    ("gateway.discord.gg", "/"),
)


def ipv4_addresses(host):
    entries = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    return list(dict.fromkeys(address[0] for _, _, _, _, address in entries))


def encrypted_addresses(host):
    query = urllib.parse.urlencode({"name": host, "type": "A"})
    request = urllib.request.Request(
        f"https://1.1.1.1/dns-query?{query}",
        headers={"Accept": "application/dns-json"},
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=TIMEOUT) as response:
        answer = json.load(response)
    if answer["Status"] != 0:
        raise OSError(f"DNS response code {answer['Status']}")
    return list(
        dict.fromkeys(
            str(ipaddress.IPv4Address(record["data"]))
            for record in answer.get("Answer", ())
            if record["type"] == 1
        )
    )


def https_status(host, path, address, context):
    with socket.create_connection((address, 443), timeout=TIMEOUT) as tcp:
        with context.wrap_socket(tcp, server_hostname=host) as tls:
            tls.sendall(http_request(host, path))
            response = http.client.HTTPResponse(tls)
            try:
                response.begin()
                return f"{tls.version()}, HTTP {response.status}"
            finally:
                response.close()


def http_request(host, path):
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode("ascii")


def fragmented_https_status(host, path, address, context):
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=host)
    try:
        tls.do_handshake()
    except ssl.SSLWantReadError:
        pass
    hello = outgoing.read()
    name = host.encode("ascii")
    offset = hello.find(name, 5)
    if (
        len(hello) < 9
        or hello[0] != 22
        or hello[5] != 1
        or len(hello) != 5 + int.from_bytes(hello[3:5], "big")
        or offset < 0
    ):
        raise ValueError("expected one TLS ClientHello record with the target hostname")

    # The handshake message stays byte-for-byte identical across the two records.
    boundary = offset + len(name) // 2
    records = b"".join(
        hello[:3] + len(fragment).to_bytes(2, "big") + fragment
        for fragment in (hello[5:boundary], hello[boundary:])
    )

    with socket.create_connection((address, 443), timeout=TIMEOUT) as tcp:
        tcp.sendall(records)
        deadline = time.monotonic() + TIMEOUT

        def receive():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("TLS or HTTP response timed out")
            tcp.settimeout(remaining)
            data = tcp.recv(16384)
            if not data:
                raise ConnectionError("peer closed the connection")
            incoming.write(data)

        while True:
            try:
                tls.do_handshake()
                break
            except ssl.SSLWantReadError:
                tcp.sendall(outgoing.read())
                receive()

        tls.write(http_request(host, path))
        tcp.sendall(outgoing.read())
        line = bytearray()
        while b"\r\n" not in line and len(line) < 1024:
            try:
                data = tls.read(1024 - len(line))
                if not data:
                    break
                line.extend(data)
            except ssl.SSLWantReadError:
                receive()
        status_line, separator, _ = line.partition(b"\r\n")
        fields = status_line.split(b" ", 2)
        if not separator or len(fields) < 2 or not fields[0].startswith(b"HTTP/"):
            raise http.client.BadStatusLine(repr(status_line))
        return f"{tls.version()}, HTTP {int(fields[1])}"


def main():
    context = ssl.create_default_context()
    endpoints = [(host, "/") for host in sys.argv[1:]] or DEFAULT_ENDPOINTS
    for host, path in endpoints:
        print(host)
        for label, resolve, probes in (
            ("Windows DNS", ipv4_addresses, (("HTTPS", https_status),)),
            (
                "Encrypted DNS",
                encrypted_addresses,
                (("HTTPS", https_status), ("Two TLS records", fragmented_https_status)),
            ),
        ):
            try:
                addresses = resolve(host)
            except (OSError, ValueError, KeyError) as error:
                print(f"  {label}: {error}")
                continue

            print(f"  {label}: {', '.join(addresses) or 'no IPv4 answer'}")
            if not addresses:
                continue
            for name, probe in probes:
                try:
                    status = probe(host, path, addresses[0], context)
                except (OSError, ValueError, http.client.HTTPException) as error:
                    print(f"    {name} to {addresses[0]}: {error}")
                else:
                    print(f"    {name} to {addresses[0]}: {status}")


if __name__ == "__main__":
    main()
