import os
import socket
import sys


GUID = b"0123456789abcdef0123456789abcdef"


def read_line(connection):
    result = bytearray()
    while not result.endswith(b"\r\n"):
        chunk = connection.recv(1)
        if not chunk:
            raise ConnectionError("proxy disconnected during AUTH challenge fixture")
        result.extend(chunk)
        if len(result) > 8194:
            raise ValueError("oversized AUTH fixture line")
    return bytes(result)


def main():
    path = sys.argv[1]
    ready_fd = int(sys.argv[2])
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind(path)
    server.listen(1)
    os.write(ready_fd, b"x")
    os.close(ready_fd)
    connection, _address = server.accept()
    with connection:
        if connection.recv(1) != b"\0":
            raise ValueError("missing initial NUL authentication marker")
        if not read_line(connection).startswith(b"AUTH EXTERNAL "):
            raise ValueError("proxy did not use EXTERNAL authentication")
        connection.sendall(b"DATA 6368616c6c656e6765\r\n")
        if read_line(connection) != b"DATA 30\r\n":
            raise ValueError("unexpected AUTH challenge response")
        connection.sendall(b"OK " + GUID + b"\r\n")
        if read_line(connection) != b"BEGIN\r\n":
            raise ValueError("proxy did not send BEGIN")
        print("challenge exchange completed", flush=True)
        connection.shutdown(socket.SHUT_RDWR)
    server.close()


if __name__ == "__main__":
    main()
