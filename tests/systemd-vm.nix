let
  sources = import ../npins;
  pkgs = import sources.nixpkgs { };
  testPython = pkgs.python3.withPackages (pythonPackages: [
    pythonPackages.dbus-next
  ]);
  proxy = pkgs.rustPlatform.buildRustPackage {
    pname = "xdg-dbus-proxy";
    version = "0.1.0";
    src = ../.;
    cargoLock.lockFile = ../Cargo.lock;
    doCheck = false;
    installPhase = ''
      install -Dm755 target/${pkgs.stdenv.hostPlatform.rust.rustcTarget}/release/xdg-dbus-proxy \
        $out/bin/xdg-dbus-proxy
    '';
  };
  proxyConfig = pkgs.writeText "xdg-dbus-proxy-test-config.json" (
    builtins.toJSON {
      version = 1;
      backends = [
        {
          name = "system";
          address = "unix:path=/run/user/1000/bus";
        }
      ];
      proxies = [
        {
          name = "systemd-test";
          listener = {
            kind = "systemd";
            fd_name = "proxy";
          };
          mode = "filter";
          default_backend = "system";
          log = {
            level = "debug";
            format = "text";
            categories = [ "lifecycle" "connection" "authentication" "backend" "routing" "policy" "protocol" "resource" ];
          };
          policy = {
            see = [
              { kind = "exact"; base = "org.example.VMFixture"; }
            ];
            client_calls = [
              {
                name = { kind = "exact"; base = "org.example.VMFixture"; };
                path = { kind = "exact"; value = "/org/example/VMFixture"; };
                interface = "org.example.VMFixture";
                member = "Allowed";
              }
            ];
          };
        }
        {
          name = "peer-auth-test";
          listener = {
            kind = "path";
            path = "/run/user/1000/xdg-dbus-proxy-peer.sock";
          };
          mode = "filter";
          default_backend = "system";
          auth_identity = "peer";
          policy = {
            see = [
              { kind = "exact"; base = "org.example.VMFixture"; }
            ];
          };
        }
      ];
    }
  );
  fixtureService = pkgs.writeText "systemd-vm-dbus-fixture.py" ''
    import asyncio
    from pathlib import Path

    from dbus_next.aio import MessageBus
    from dbus_next.service import ServiceInterface, method

    class Fixture(ServiceInterface):
        def __init__(self):
            super().__init__("org.example.VMFixture")

        @method()
        def Allowed(self) -> "s":
            return "allowed-by-proxy"

        @method()
        def Denied(self) -> "s":
            return "must-not-be-forwarded"

    async def run():
        bus = await MessageBus(
            bus_address="unix:path=/run/user/1000/bus"
        ).connect()
        await bus.request_name("org.example.VMFixture")
        bus.export("/org/example/VMFixture", Fixture())
        Path("/run/user/1000/e2e-fixture.ready").write_text("ready")
        await bus.wait_for_disconnect()

    asyncio.run(run())
  '';
  businessClient = pkgs.writeText "systemd-vm-business-client.py" ''
    import asyncio
    import sys

    from dbus_next import Message, MessageType
    from dbus_next.aio import MessageBus

    NAME = "org.example.VMFixture"
    PATH = "/org/example/VMFixture"
    INTERFACE = "org.example.VMFixture"

    async def run(expected):
        bus = await MessageBus(
            bus_address="unix:path=/run/user/1000/xdg-dbus-proxy.sock"
        ).connect()
        try:
            async def call(message):
                return await asyncio.wait_for(bus.call(message), 3)

            async def has_owner():
                reply = await call(Message(
                    destination="org.freedesktop.DBus",
                    path="/org/freedesktop/DBus",
                    interface="org.freedesktop.DBus",
                    member="NameHasOwner",
                    signature="s",
                    body=[NAME],
                ))
                assert reply.message_type is MessageType.METHOD_RETURN
                return reply.body[0]

            deadline = asyncio.get_running_loop().time() + 5
            while await has_owner() != expected:
                if asyncio.get_running_loop().time() >= deadline:
                    raise AssertionError("proxy did not report fixture owner transition")
                await asyncio.sleep(0.05)

            if expected:
                allowed = await call(Message(
                    destination=NAME,
                    path=PATH,
                    interface=INTERFACE,
                    member="Allowed",
                ))
                assert allowed.message_type is MessageType.METHOD_RETURN, allowed
                assert allowed.body == ["allowed-by-proxy"], allowed.body

                denied = await call(Message(
                    destination=NAME,
                    path=PATH,
                    interface=INTERFACE,
                    member="Denied",
                ))
                assert denied.message_type is MessageType.ERROR, denied
        finally:
            bus.disconnect()

    asyncio.run(run(sys.argv[1] == "owned"))
  '';
  intruderClient = pkgs.writeText "systemd-vm-peer-auth-intruder.py" ''
    import asyncio

    from dbus_next.aio import MessageBus

    async def run():
        try:
            bus = await asyncio.wait_for(
                MessageBus(
                    bus_address="unix:path=/run/user/1000/xdg-dbus-proxy-peer.sock"
                ).connect(),
                3,
            )
        except Exception:
            return
        bus.disconnect()
        raise AssertionError("peer authentication accepted another UID")

    asyncio.run(run())
  '';
  activationClient = pkgs.writeText "systemd-activation-client.py" ''
    import socket
    import struct

    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.connect("/run/user/1000/xdg-dbus-proxy.sock")
    connection.sendall(b"\0AUTH EXTERNAL 31303030\r\n")
    def read_exact(length):
        result = bytearray()
        while len(result) < length:
            chunk = connection.recv(length - len(result))
            if not chunk:
                raise AssertionError("connection closed during D-Bus reply")
            result.extend(chunk)
        return bytes(result)

    def read_line():
        reply = bytearray()
        while not reply.endswith(b"\r\n"):
            byte = connection.recv(1)
            if not byte:
                raise AssertionError("connection closed during D-Bus authentication")
            reply.extend(byte)
        return bytes(reply)

    assert read_line().startswith(b"OK ")
    connection.sendall(b"NEGOTIATE_UNIX_FD\r\n")
    assert read_line() == b"AGREE_UNIX_FD\r\n"
    connection.sendall(b"BEGIN\r\n")

    def method_call(serial, member):
        fields = bytearray()
        for code, signature, value in (
            (1, b"o", "/org/freedesktop/DBus"),
            (2, b"s", "org.freedesktop.DBus"),
            (3, b"s", member),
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
        message.extend(struct.pack("<III", 0, serial, fields_length))
        message.extend(fields)
        while len(message) % 8:
            message.append(0)
        return bytes(message)

    def read_message():
        fixed = read_exact(16)
        fields_length = struct.unpack_from("<I", fixed, 12)[0]
        body_length = struct.unpack_from("<I", fixed, 4)[0]
        total_length = 16 + ((fields_length + 7) // 8) * 8 + body_length
        return fixed + read_exact(total_length - 16)

    def reply_serial(message):
        fields_length = struct.unpack_from("<I", message, 12)[0]
        fields = message[16:16 + fields_length]
        offset = 0
        while offset < len(fields):
            offset = (offset + 7) & ~7
            code = fields[offset]
            signature_length = fields[offset + 1]
            signature_start = offset + 2
            signature = fields[signature_start:signature_start + signature_length]
            value_offset = signature_start + signature_length + 1
            alignment = 4 if signature in (b"s", b"o", b"u") else 1
            value_offset = ((16 + value_offset + alignment - 1) & ~(alignment - 1)) - 16
            if code == 5:
                assert signature == b"u"
                return struct.unpack_from("<I", fields, value_offset)[0]
            if signature in (b"s", b"o"):
                value_length = struct.unpack_from("<I", fields, value_offset)[0]
                offset = value_offset + 4 + value_length + 1
            elif signature == b"u":
                offset = value_offset + 4
            elif signature == b"g":
                offset = value_offset + fields[value_offset] + 2
            else:
                raise AssertionError(f"unexpected reply header field type: {signature!r}")
        raise AssertionError("reply has no reply_serial")

    def read_string_reply(expected_serial):
        message = read_message()
        while message[1] == 4:
            message = read_message()
        assert message[1] == 2, message[:16]
        assert reply_serial(message) == expected_serial
        fields_length = struct.unpack_from("<I", message, 12)[0]
        body_offset = 16 + ((fields_length + 7) // 8) * 8
        body_length = struct.unpack_from("<I", message, 4)[0]
        value_length = struct.unpack_from("<I", message, body_offset)[0]
        assert body_length == value_length + 5
        assert message[body_offset + 4 + value_length] == 0
        return message[body_offset + 4:body_offset + 4 + value_length].decode()

    connection.sendall(method_call(1, "Hello"))
    unique_name = read_string_reply(1)
    assert unique_name.startswith(":")
    connection.sendall(method_call(2, "GetId"))
    bus_id = read_string_reply(2)
    assert len(bus_id) == 32 and all(character in "0123456789abcdef" for character in bus_id)
    connection.close()
  '';
in
pkgs.testers.runNixOSTest {
  name = "xdg-dbus-proxy-systemd-user-socket-activation";

  nodes.machine = { pkgs, ... }: {
    services.dbus.enable = true;

    users.users.proxy = {
      isNormalUser = true;
      uid = 1000;
      createHome = true;
    };
    users.users.intruder = {
      isNormalUser = true;
      uid = 1001;
      createHome = true;
    };

    environment.systemPackages = [
      pkgs.dbus
      testPython
      proxy
    ];

    systemd.user.units."xdg-dbus-proxy.service".text =
      builtins.readFile ../examples/systemd/xdg-dbus-proxy.service;
    systemd.user.units."xdg-dbus-proxy.socket".text =
      builtins.replaceStrings
        [ "SocketMode=0600" ]
        [ "SocketMode=0666" ]
        (builtins.readFile ../examples/systemd/xdg-dbus-proxy.socket);
    systemd.user.units."e2e-fixture.service".text = ''
      [Unit]
      Description=E2E D-Bus service fixture
      After=default.target

      [Service]
      Type=simple
      Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/1000/bus
      ExecStart=${testPython}/bin/python3 ${fixtureService}
      ExecStopPost=${pkgs.coreutils}/bin/rm -f /run/user/1000/e2e-fixture.ready
    '';

    systemd.tmpfiles.rules = [
      "d /usr/bin 0755 root root -"
      "L+ /usr/bin/xdg-dbus-proxy - - - - ${proxy}/bin/xdg-dbus-proxy"
    ];
  };

  testScript = ''
    start_all()
    machine.wait_for_unit("dbus.service")
    machine.succeed("loginctl enable-linger proxy")
    machine.wait_for_unit("user@1000.service")
    machine.succeed("chmod 0711 /run/user/1000")

    user_systemctl = "runuser -u proxy -- env HOME=/home/proxy XDG_RUNTIME_DIR=/run/user/1000 systemctl --user"
    machine.succeed("install -D -o proxy -g users -m 0600 ${proxyConfig} /home/proxy/.config/xdg-dbus-proxy/config.json")
    machine.succeed(f"{user_systemctl} daemon-reload")
    machine.succeed(f"{user_systemctl} start e2e-fixture.service")
    machine.wait_until_succeeds("test -f /run/user/1000/e2e-fixture.ready")
    machine.succeed(f"{user_systemctl} start xdg-dbus-proxy.socket")
    machine.wait_until_succeeds("test -S /run/user/1000/xdg-dbus-proxy.sock")
    machine.succeed(f"{user_systemctl} is-active --quiet xdg-dbus-proxy.socket")
    machine.fail(f"{user_systemctl} is-active --quiet xdg-dbus-proxy.service")

    machine.succeed("runuser -u proxy -- env HOME=/home/proxy XDG_RUNTIME_DIR=/run/user/1000 python3 ${activationClient}")
    machine.wait_until_succeeds(f"{user_systemctl} is-active --quiet xdg-dbus-proxy.service")
    machine.succeed(f"{user_systemctl} show --property=MainPID --value xdg-dbus-proxy.service | grep -Eq '^[1-9][0-9]*$'")
    machine.succeed("test -S /run/user/1000/xdg-dbus-proxy-peer.sock")
    machine.succeed("chmod 0666 /run/user/1000/xdg-dbus-proxy-peer.sock")
    machine.succeed("runuser -u proxy -- env HOME=/home/proxy XDG_RUNTIME_DIR=/run/user/1000 ${testPython}/bin/python3 ${businessClient} owned")
    machine.succeed("runuser -u intruder -- env HOME=/home/intruder XDG_RUNTIME_DIR=/run/user/1001 ${testPython}/bin/python3 ${intruderClient}")
    machine.succeed("runuser -u proxy -- env HOME=/home/proxy XDG_RUNTIME_DIR=/run/user/1000 ${testPython}/bin/python3 ${businessClient} owned")
    machine.succeed(f"{user_systemctl} stop e2e-fixture.service")
    machine.wait_until_succeeds("test ! -e /run/user/1000/e2e-fixture.ready")
    machine.succeed("runuser -u proxy -- env HOME=/home/proxy XDG_RUNTIME_DIR=/run/user/1000 ${testPython}/bin/python3 ${businessClient} absent")
    machine.succeed(f"{user_systemctl} start e2e-fixture.service")
    machine.wait_until_succeeds("test -f /run/user/1000/e2e-fixture.ready")
    machine.succeed("runuser -u proxy -- env HOME=/home/proxy XDG_RUNTIME_DIR=/run/user/1000 ${testPython}/bin/python3 ${businessClient} owned")
    machine.succeed(f"{user_systemctl} stop xdg-dbus-proxy.socket xdg-dbus-proxy.service e2e-fixture.service")
    machine.wait_until_succeeds("test ! -e /run/user/1000/xdg-dbus-proxy.sock")
    machine.wait_until_succeeds("test ! -e /run/user/1000/xdg-dbus-proxy-peer.sock")
  '';
}
