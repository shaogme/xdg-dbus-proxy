import os
import select
import socket
import struct
import sys
import threading


def decode_string_field(frame, fields_end, wanted_code, byte_order):
    offset = 16
    while offset < fields_end:
        offset = (offset + 7) & ~7
        code = frame[offset]
        signature_length = frame[offset + 1]
        signature_start = offset + 2
        signature = frame[signature_start : signature_start + signature_length]
        value_offset = signature_start + signature_length + 1
        if signature in (b"s", b"o"):
            value_offset = (value_offset + 3) & ~3
            value_length = struct.unpack_from(byte_order + "I", frame, value_offset)[0]
            value = frame[value_offset + 4 : value_offset + 4 + value_length]
            if code == wanted_code:
                return value.decode()
            offset = value_offset + 5 + value_length
        elif signature == b"g":
            value_length = frame[value_offset]
            if code == wanted_code:
                return frame[value_offset + 1 : value_offset + 1 + value_length].decode()
            offset = value_offset + 2 + value_length
        elif signature == b"u":
            value_offset = (value_offset + 3) & ~3
            offset = value_offset + 4
        else:
            raise ValueError(f"unexpected header field type: {signature!r}")
    return None


def owner_match_call(frame):
    if frame[1] != 1:
        return False
    byte_order = "<" if frame[0:1] == b"l" else ">"
    fields_length = struct.unpack_from(byte_order + "I", frame, 12)[0]
    fields_end = 16 + fields_length
    destination = decode_string_field(frame, fields_end, 6, byte_order)
    member = decode_string_field(frame, fields_end, 3, byte_order)
    if destination != "org.freedesktop.DBus" or member != "AddMatch":
        return False
    body_offset = 16 + ((fields_length + 7) & ~7)
    if body_offset + 4 > len(frame):
        return False
    body_length = struct.unpack_from(byte_order + "I", frame, body_offset)[0]
    body = frame[body_offset + 4 : body_offset + 4 + body_length]
    if not body:
        return False
    rule_length = struct.unpack_from(byte_order + "I", body, 0)[0]
    return b"NameOwnerChanged" in body[4 : 4 + rule_length]


class FrameObserver:
    def __init__(self, output_path):
        self.output_path = output_path
        self.binary = False
        self.pending = bytearray()

    def feed(self, data):
        was_binary = self.binary
        if was_binary:
            self.pending.extend(data)
        else:
            self.pending.extend(data)
            marker = self.pending.find(b"BEGIN\r\n")
            if marker < 0:
                return
            del self.pending[: marker + len(b"BEGIN\r\n")]
            self.binary = True
        while len(self.pending) >= 16:
            byte_order = "<" if self.pending[0:1] == b"l" else ">"
            body_length = struct.unpack_from(byte_order + "I", self.pending, 4)[0]
            fields_length = struct.unpack_from(byte_order + "I", self.pending, 12)[0]
            total_length = 16 + ((fields_length + 7) & ~7) + body_length
            if total_length < 16 or total_length > 134_217_728:
                self.pending.clear()
                return
            if len(self.pending) < total_length:
                return
            frame = bytes(self.pending[:total_length])
            del self.pending[:total_length]
            if owner_match_call(frame):
                with open(self.output_path, "ab") as output:
                    output.write(b"owner-match\n")


def bridge_connection(client, target_path, output_path):
    target = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        target.connect(target_path)
        observer = FrameObserver(output_path)
        selector = select.poll()
        selector.register(client, select.POLLIN | select.POLLHUP | select.POLLERR)
        selector.register(target, select.POLLIN | select.POLLHUP | select.POLLERR)
        sockets = {client.fileno(): client, target.fileno(): target}
        while sockets:
            for descriptor, event in selector.poll(1000):
                source = sockets.get(descriptor)
                if source is None:
                    continue
                destination = target if source is client else client
                try:
                    data = source.recv(65536)
                except OSError:
                    data = b""
                if not data:
                    try:
                        destination.shutdown(socket.SHUT_WR)
                    except OSError:
                        pass
                    selector.unregister(source)
                    sockets.pop(descriptor, None)
                    continue
                destination.sendall(data)
                if source is client:
                    observer.feed(data)
    finally:
        client.close()
        target.close()


def main():
    target_path, listener_path, output_path = sys.argv[1:4]
    ready_fd = int(sys.argv[4])
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(listener_path)
    server.listen()
    os.write(ready_fd, b"x")
    os.close(ready_fd)
    while True:
        client, _address = server.accept()
        threading.Thread(
            target=bridge_connection,
            args=(client, target_path, output_path),
            daemon=True,
        ).start()


if __name__ == "__main__":
    main()
