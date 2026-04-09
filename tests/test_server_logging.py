import sys
import types
import unittest
from unittest.mock import patch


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

from custom_components.syslog_receiver.server import SyslogServer


class FakeBus:
    def __init__(self) -> None:
        self.events = []

    def async_fire(self, event_type, event_data) -> None:
        self.events.append((event_type, event_data))


class FakeHass:
    def __init__(self) -> None:
        self.bus = FakeBus()


class SyslogServerLoggingTests(unittest.TestCase):
    def test_process_message_logs_payload_for_legacy_entries(self) -> None:
        hass = FakeHass()
        server = SyslogServer(hass, {}, {})

        with patch("custom_components.syslog_receiver.server._LOGGER.info") as log_info:
            server.process_message(b"<14>legacy payload", ("192.0.2.10", 5514))

        self.assertEqual(
            hass.bus.events,
            [
                (
                    "syslog_receiver_message",
                    {
                        "message": "legacy payload",
                        "source_ip": "192.0.2.10",
                        "severity": 6,
                    },
                )
            ],
        )
        log_info.assert_called_once_with(
            "Received %s",
            {
                "message": "legacy payload",
                "source_ip": "192.0.2.10",
                "severity": 6,
            },
        )

    def test_process_message_logs_payload_when_enabled(self) -> None:
        hass = FakeHass()
        server = SyslogServer(hass, {"log_messages_to_ha": True}, {})

        with patch("custom_components.syslog_receiver.server._LOGGER.info") as log_info:
            server.process_message(b"<14>configured payload", ("192.0.2.11", 5514))

        log_info.assert_called_once_with(
            "Received %s",
            {
                "message": "configured payload",
                "source_ip": "192.0.2.11",
                "severity": 6,
            },
        )

    def test_process_message_skips_logging_when_disabled(self) -> None:
        hass = FakeHass()
        server = SyslogServer(hass, {"log_messages_to_ha": False}, {})

        with patch("custom_components.syslog_receiver.server._LOGGER.info") as log_info:
            server.process_message(b"<14>hidden payload", ("192.0.2.12", 5514))

        self.assertEqual(
            hass.bus.events,
            [
                (
                    "syslog_receiver_message",
                    {
                        "message": "hidden payload",
                        "source_ip": "192.0.2.12",
                        "severity": 6,
                    },
                )
            ],
        )
        log_info.assert_not_called()
