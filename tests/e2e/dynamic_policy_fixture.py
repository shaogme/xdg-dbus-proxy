import array
import os
import socket
import struct
import sys
import time


def read_optional_text(packet, offset):
    length = struct.unpack_from("<H", packet, offset)[0]
    offset += 2
    if length == 0xFFFF:
        return None, offset
    value = packet[offset : offset + length].decode()
    return value, offset + length


def decode_request(packet):
    if packet[:6] != b"XDP1\x01\x01":
        raise ValueError("bad request header")
    request_id = struct.unpack_from("<Q", packet, 6)[0]
    serial = struct.unpack_from("<I", packet, 16)[0]
    offset = 20
    destination, offset = read_optional_text(packet, offset)
    _, offset = read_optional_text(packet, offset)
    _, offset = read_optional_text(packet, offset)
    _, offset = read_optional_text(packet, offset)
    member, offset = read_optional_text(packet, offset)
    return request_id, serial, destination, member


def response_packet(request_id, serial, destination, decision, signature=None, body=b""):
    packet = bytearray(b"XDP1\x01\x02")
    packet.extend(struct.pack("<QI", request_id, serial))
    if destination is None:
        packet.extend(struct.pack("<H", 0xFFFF))
    else:
        encoded_destination = destination.encode()
        packet.extend(struct.pack("<H", len(encoded_destination)))
        packet.extend(encoded_destination)
    packet.append(decision)
    if decision == 2:
        encoded_signature = signature.encode()
        packet.append(len(encoded_signature))
        packet.extend(encoded_signature)
        packet.extend(struct.pack("<I", len(body)))
        packet.extend(body)
    return bytes(packet)


def dynamic_reply(connection, member, request_id, serial, destination):
    if member == "DynamicAllow":
        return response_packet(request_id, serial, destination, 1)
    if member == "DynamicDeny":
        return response_packet(request_id, serial, destination, 0)
    if member == "DynamicSynthetic":
        value = b"synthetic-from-policy"
        body = struct.pack("<I", len(value)) + value + b"\0"
        return response_packet(request_id, serial, destination, 2, "s", body)
    if member == "DynamicMismatch":
        return response_packet(request_id + 1, serial, destination, 1)
    if member == "DynamicSerialMismatch":
        return response_packet(request_id, serial + 1, destination, 1)
    if member == "DynamicDestinationMismatch":
        return response_packet(request_id, serial, "org.example.Other", 1)
    if member == "DynamicTimeout":
        time.sleep(0.5)
        return response_packet(request_id, serial, destination, 1)
    if member == "DynamicTrailing":
        return response_packet(request_id, serial, destination, 1) + b"trailing"
    if member == "DynamicFd":
        return response_packet(request_id, serial, destination, 1)
    if member == "DynamicClosed":
        return None
    if member == "DynamicBadSignature":
        return response_packet(
            request_id, serial, destination, 2, "u", struct.pack("<I", 7)
        )
    raise ValueError(f"unexpected dynamic policy call: {member}")


def main():
    socket_path = sys.argv[1]
    ready_fd = int(sys.argv[2])
    server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    server.bind(socket_path)
    server.listen()
    os.write(ready_fd, b"x")
    os.close(ready_fd)
    while True:
        connection, _address = server.accept()
        with connection:
            packet = connection.recv(65536)
            request_id, serial, destination, member = decode_request(packet)
            response = dynamic_reply(connection, member, request_id, serial, destination)
            if response is None:
                continue
            try:
                if member == "DynamicFd":
                    descriptor = os.open("/dev/null", os.O_RDONLY)
                    try:
                        connection.sendmsg(
                            [response],
                            [
                                (
                                    socket.SOL_SOCKET,
                                    socket.SCM_RIGHTS,
                                    array.array("i", [descriptor]),
                                )
                            ],
                        )
                    finally:
                        os.close(descriptor)
                else:
                    connection.sendall(response)
            except OSError:
                pass


if __name__ == "__main__":
    main()
