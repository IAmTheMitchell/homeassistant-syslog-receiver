import asyncio
import sys
import types
import unittest
from unittest.mock import AsyncMock, patch


homeassistant_module = types.ModuleType("homeassistant")
config_entries_module = types.ModuleType("homeassistant.config_entries")
core_module = types.ModuleType("homeassistant.core")


class ConfigEntry:
    pass


class HomeAssistant:
    pass


config_entries_module.ConfigEntry = ConfigEntry
core_module.HomeAssistant = HomeAssistant

sys.modules.setdefault("homeassistant", homeassistant_module)
sys.modules.setdefault("homeassistant.config_entries", config_entries_module)
sys.modules.setdefault("homeassistant.core", core_module)

from custom_components.syslog_receiver.server import (  # noqa: E402
    TCP_BACKLOG,
    TCP_CLIENT_LIMIT,
    TCP_IDLE_TIMEOUT,
    TCP_READ_LIMIT,
    SyslogServer,
)


class FakeBus:
    def __init__(self) -> None:
        self.events = []

    def async_fire(self, event_type, event_data) -> None:
        self.events.append((event_type, event_data))


class FakeHass:
    def __init__(self) -> None:
        self.bus = FakeBus()


class FakeReader:
    def __init__(self, responses, delay=0) -> None:
        self._responses = list(responses)
        self._delay = delay
        self.calls = 0

    async def readline(self):
        self.calls += 1
        if self._delay:
            await asyncio.sleep(self._delay)
        if self._responses:
            return self._responses.pop(0)
        return b""


class FakeWriter:
    def __init__(self, peername=("127.0.0.1", 5514)) -> None:
        self._peername = peername
        self.closed = False
        self.wait_closed_calls = 0

    def get_extra_info(self, name):
        if name == "peername":
            return self._peername
        return None

    def close(self) -> None:
        self.closed = True

    async def wait_closed(self) -> None:
        self.wait_closed_calls += 1


class FakeSocket:
    def __init__(self, *args, **kwargs) -> None:
        self.bound = None

    def setblocking(self, flag) -> None:
        pass

    def setsockopt(self, *args) -> None:
        pass

    def bind(self, sockaddr) -> None:
        self.bound = sockaddr

    def close(self) -> None:
        pass


class FakeTcpServer:
    def close(self) -> None:
        pass

    async def wait_closed(self) -> None:
        pass


class SyslogServerTcpTests(unittest.IsolatedAsyncioTestCase):
    async def test_handle_tcp_processes_a_complete_line(self) -> None:
        server = SyslogServer(FakeHass(), {}, {})
        reader = FakeReader([b"<14>hello world\n", b""])
        writer = FakeWriter()

        with patch.object(server, "process_message") as process_message:
            await server.handle_tcp(reader, writer)

        process_message.assert_called_once_with(
            b"<14>hello world\n",
            ("127.0.0.1", 5514),
        )
        self.assertEqual(server.active_tcp_clients, 0)
        self.assertTrue(writer.closed)

    async def test_handle_tcp_times_out_idle_clients(self) -> None:
        server = SyslogServer(FakeHass(), {}, {})
        reader = FakeReader([], delay=0.05)
        writer = FakeWriter()

        with (
            patch("custom_components.syslog_receiver.server.TCP_IDLE_TIMEOUT", 0.01),
            patch.object(server, "process_message") as process_message,
            patch("custom_components.syslog_receiver.server._LOGGER.warning") as log_warning,
        ):
            await server.handle_tcp(reader, writer)

        process_message.assert_not_called()
        log_warning.assert_called_once_with(
            "Closing idle TCP client %s after %s seconds",
            ("127.0.0.1", 5514),
            0.01,
        )
        self.assertEqual(server.active_tcp_clients, 0)
        self.assertTrue(writer.closed)

    async def test_handle_tcp_rejects_clients_over_limit(self) -> None:
        server = SyslogServer(FakeHass(), {}, {})
        server.active_tcp_clients = TCP_CLIENT_LIMIT
        reader = FakeReader([b"<14>should not be read\n"])
        writer = FakeWriter()

        with patch("custom_components.syslog_receiver.server._LOGGER.warning") as log_warning:
            await server.handle_tcp(reader, writer)

        self.assertEqual(reader.calls, 0)
        self.assertEqual(server.active_tcp_clients, TCP_CLIENT_LIMIT)
        self.assertTrue(writer.closed)
        log_warning.assert_called_once_with(
            "Rejecting TCP client %s: client limit reached (%s)",
            ("127.0.0.1", 5514),
            TCP_CLIENT_LIMIT,
        )

    async def test_start_tcp_server_sets_backlog_and_read_limit(self) -> None:
        server = SyslogServer(
            FakeHass(),
            {"host": "127.0.0.1", "port": 5514, "protocol": "tcp", "use_tls": False},
            {},
        )
        fake_server = FakeTcpServer()

        with (
            patch(
                "custom_components.syslog_receiver.server.socket.getaddrinfo",
                return_value=[
                    (
                        2,
                        1,
                        6,
                        "",
                        ("127.0.0.1", 5514),
                    )
                ],
            ),
            patch(
                "custom_components.syslog_receiver.server.socket.socket",
                side_effect=FakeSocket,
            ),
            patch(
                "custom_components.syslog_receiver.server.asyncio.start_server",
                new=AsyncMock(return_value=fake_server),
            ) as start_server,
        ):
            await server.start()

        start_server.assert_awaited_once()
        self.assertIs(start_server.await_args.kwargs["sock"].__class__, FakeSocket)
        self.assertEqual(start_server.await_args.kwargs["backlog"], TCP_BACKLOG)
        self.assertEqual(start_server.await_args.kwargs["limit"], TCP_READ_LIMIT)
        self.assertIsNone(start_server.await_args.kwargs["ssl_handshake_timeout"])
