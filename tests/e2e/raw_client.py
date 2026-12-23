import socket
import struct
import time


def read_line(connection, deadline):
    result = bytearray()
    while time.monotonic() < deadline:
        chunk = connection.recv(1)
        if not chunk:
            raise ConnectionError("peer closed during D-Bus authentication")
        result.extend(chunk)
        if result.endswith(b"\r\n"):
            return bytes(result)
    raise TimeoutError("D-Bus authentication deadline expired")


class RawClient:
    def __init__(self, path):
        self.connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.connection.settimeout(2)
        self.connection.connect(str(path))

    def authenticate(self, user_id, negotiate_unix_fd=True, fragment_size=None):
        request = b"\0AUTH EXTERNAL " + str(user_id).encode().hex().upper().encode() + b"\r\n"
        self.send_fragmented(request, fragment_size)
        reply = read_line(self.connection, time.monotonic() + 2)
        if not reply.startswith(b"OK ") or len(reply.split()) != 2 or len(reply.split()[1].strip()) != 32:
            raise AssertionError(f"unexpected AUTH response: {reply!r}")
        if negotiate_unix_fd:
            self.send_fragmented(b"NEGOTIATE_UNIX_FD\r\n", fragment_size)
            reply = read_line(self.connection, time.monotonic() + 2)
            if reply not in (b"AGREE_UNIX_FD\r\n", b"ERROR\r\n"):
                raise AssertionError(f"unexpected UNIX_FD response: {reply!r}")
        self.send_fragmented(b"BEGIN\r\n", fragment_size)

    def authenticate_with_challenge(self, user_id):
        self.connection.sendall(
            b"\0AUTH EXTERNAL " + str(user_id).encode().hex().upper().encode() + b"\r\n"
        )
        challenge = read_line(self.connection, time.monotonic() + 2)
        if not challenge.startswith(b"DATA"):
            raise AssertionError(f"expected AUTH challenge, got {challenge!r}")
        self.connection.sendall(b"DATA 30\r\n")
        reply = read_line(self.connection, time.monotonic() + 2)
        if not reply.startswith(b"OK "):
            raise AssertionError(f"unexpected AUTH challenge response: {reply!r}")
        self.connection.sendall(b"BEGIN\r\n")

    def send_fragmented(self, payload, fragment_size):
        if fragment_size is None:
            self.connection.sendall(payload)
            return
        for offset in range(0, len(payload), fragment_size):
            self.connection.sendall(payload[offset : offset + fragment_size])
            time.sleep(0.001)

    def send_invalid_message_type(self):
        fixed_header = b"l\x00\x00\x01" + struct.pack("<III", 0, 1, 0)
        self.connection.sendall(fixed_header)

    def call_hello(self):
        self.connection.sendall(self.hello_message())
        reply = self.read_message()
        return self.message_string_field(reply, 6), self.message_body_string(reply)

    @staticmethod
    def hello_message():
        fields = bytearray()
        for code, signature, value in (
            (1, b"o", "/org/freedesktop/DBus"),
            (2, b"s", "org.freedesktop.DBus"),
            (3, b"s", "Hello"),
            (6, b"s", "org.freedesktop.DBus"),
        ):
            while (16 + len(fields)) % 8:
                fields.append(0)
            fields.extend(bytes((code, len(signature))))
            fields.extend(signature + b"\0")
            while (16 + len(fields)) % 4:
                fields.append(0)
            encoded = value.encode()
            fields.extend(struct.pack("<I", len(encoded)))
            fields.extend(encoded + b"\0")
        fields_length = len(fields)
        message = bytearray(b"l\x01\x00\x01")
        message.extend(struct.pack("<III", 0, 1, fields_length))
        message.extend(fields)
        while len(message) % 8:
            message.append(0)
        return bytes(message)

    @staticmethod
    def method_call_message(
        destination,
        member,
        signature="",
        body=b"",
        unix_fds=0,
        serial=2,
        path="/org/example/Fixture",
        interface="org.example.Fixture",
    ):
        fields = bytearray()
        for code, value in (
            (1, path),
            (2, interface),
            (3, member),
            (6, destination),
        ):
            while (16 + len(fields)) % 8:
                fields.append(0)
            fields.extend(bytes((code, 1)))
            fields.extend(b"s\0")
            while (16 + len(fields)) % 4:
                fields.append(0)
            encoded = value.encode()
            fields.extend(struct.pack("<I", len(encoded)))
            fields.extend(encoded + b"\0")
        if signature:
            while (16 + len(fields)) % 8:
                fields.append(0)
            fields.extend(bytes((8, 1)))
            fields.extend(b"g\0")
            fields.extend(bytes((len(signature),)) + signature.encode() + b"\0")
        if unix_fds:
            while (16 + len(fields)) % 8:
                fields.append(0)
            fields.extend(bytes((9, 1)))
            fields.extend(b"u\0")
            while (16 + len(fields)) % 4:
                fields.append(0)
            fields.extend(struct.pack("<I", unix_fds))
        message = bytearray(b"l\x01\x00\x01")
        message.extend(struct.pack("<III", len(body), serial, len(fields)))
        message.extend(fields)
        while len(message) % 8:
            message.append(0)
        message.extend(body)
        return bytes(message)

    def send_with_fd(self, message, descriptor):
        import array

        sent = self.connection.sendmsg(
            [message], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [descriptor]))]
        )
        if sent != len(message):
            raise AssertionError(f"short D-Bus sendmsg: {sent}/{len(message)} bytes")

    def read_exact(self, length):
        result = bytearray()
        while len(result) < length:
            chunk = self.connection.recv(length - len(result))
            if not chunk:
                raise ConnectionError("peer closed during D-Bus message")
            result.extend(chunk)
        return bytes(result)

    def read_message(self):
        fixed = self.read_exact(16)
        fields_length = struct.unpack_from("<I", fixed, 12)[0]
        body_length = struct.unpack_from("<I", fixed, 4)[0]
        header_length = (fields_length + 7) & ~7
        return fixed + self.read_exact(header_length + body_length)

    @staticmethod
    def message_string_field(message, wanted_code):
        fields_length = struct.unpack_from("<I", message, 12)[0]
        offset = 16
        end = 16 + fields_length
        while offset < end:
            offset = (offset + 7) & ~7
            code = message[offset]
            signature_length = message[offset + 1]
            signature_start = offset + 2
            signature = message[signature_start:signature_start + signature_length]
            value_offset = signature_start + signature_length + 1
            if signature in (b"s", b"o"):
                value_offset = (value_offset + 3) & ~3
                value_length = struct.unpack_from("<I", message, value_offset)[0]
                if code == wanted_code:
                    return message[value_offset + 4:value_offset + 4 + value_length].decode()
                offset = value_offset + 5 + value_length
            elif signature == b"u":
                value_offset = (value_offset + 3) & ~3
                offset = value_offset + 4
            elif signature == b"g":
                value_length = message[value_offset]
                offset = value_offset + 2 + value_length
            else:
                raise AssertionError(f"unexpected header value signature {signature!r}")
        return None

    @staticmethod
    def message_body_string(message):
        fields_length = struct.unpack_from("<I", message, 12)[0]
        body_offset = 16 + ((fields_length + 7) & ~7)
        value_length = struct.unpack_from("<I", message, body_offset)[0]
        return message[body_offset + 4:body_offset + 4 + value_length].decode()

    def wait_closed(self):
        self.connection.settimeout(2)
        while True:
            try:
                data = self.connection.recv(64)
            except ConnectionResetError:
                return
            if not data:
                return

    def close(self):
        self.connection.close()

