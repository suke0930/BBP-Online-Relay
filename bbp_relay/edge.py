#!/usr/bin/env python3
"""Byte-exact UDP edge for BBP Proxy v4."""

import argparse
import errno
import select
import socket
import time


MAX_DATAGRAM = 1240
MAX_MAPPINGS = 64
IDLE_TIMEOUT = 60.0


class EdgeMappings:
    def __init__(self, relay, socket_factory=None):
        self.relay = relay
        self.socket_factory = socket_factory or (lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        self.by_endpoint = {}
        self.by_socket = {}

    def forward(self, endpoint, data, now):
        if not data or len(data) > MAX_DATAGRAM:
            return False
        self.expire(now)
        entry = self.by_endpoint.get(endpoint)
        if entry is None:
            if len(self.by_endpoint) >= MAX_MAPPINGS:
                return False
            upstream = None
            try:
                upstream = self.socket_factory()
                upstream.setblocking(False)
                upstream.connect(self.relay)
            except OSError:
                if upstream is not None:
                    upstream.close()
                return False
            entry = [upstream, now]
            self.by_endpoint[endpoint] = entry
            self.by_socket[upstream] = endpoint
        entry[1] = now
        try:
            entry[0].send(data)
        except BlockingIOError as error:
            if error.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                return False
            self.drop_socket(entry[0])
            return False
        except OSError:
            self.drop_socket(entry[0])
            return False
        return True

    def destination(self, upstream):
        return self.by_socket.get(upstream)

    def note_reply(self, upstream, now):
        endpoint = self.by_socket.get(upstream)
        if endpoint is not None:
            self.by_endpoint[endpoint][1] = now

    def sockets(self):
        return list(self.by_socket)

    def drop_socket(self, upstream):
        endpoint = self.by_socket.pop(upstream, None)
        if endpoint is not None:
            self.by_endpoint.pop(endpoint, None)
        upstream.close()

    def expire(self, now):
        for endpoint, (upstream, last_seen) in list(self.by_endpoint.items()):
            if now - last_seen >= IDLE_TIMEOUT:
                upstream.close()
                self.by_endpoint.pop(endpoint, None)
                self.by_socket.pop(upstream, None)


def _endpoint(value):
    host, port = value.rsplit(":", 1)
    return host, int(port)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--listen", default="0.0.0.0:24873")
    parser.add_argument("--relay", required=True)
    args = parser.parse_args()

    downstream = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    downstream.setblocking(False)
    downstream.bind(_endpoint(args.listen))
    mappings = EdgeMappings(_endpoint(args.relay))
    while True:
        ready, _, _ = select.select([downstream] + mappings.sockets(), [], [], 1.0)
        now = time.monotonic()
        for source in ready:
            if source is downstream:
                try:
                    data, endpoint = downstream.recvfrom(MAX_DATAGRAM + 1)
                except BlockingIOError:
                    continue
                except OSError:
                    continue
                mappings.forward(endpoint, data, now)
            else:
                try:
                    data = source.recv(MAX_DATAGRAM + 1)
                except BlockingIOError:
                    continue
                except OSError:
                    mappings.drop_socket(source)
                    continue
                endpoint = mappings.destination(source)
                if endpoint is not None and 0 < len(data) <= MAX_DATAGRAM:
                    try:
                        downstream.sendto(data, endpoint)
                    except BlockingIOError as error:
                        if error.errno not in (errno.EAGAIN, errno.EWOULDBLOCK):
                            mappings.drop_socket(source)
                        continue
                    except OSError:
                        mappings.drop_socket(source)
                        continue
                    mappings.note_reply(source, now)
        mappings.expire(now)


if __name__ == "__main__":
    main()
