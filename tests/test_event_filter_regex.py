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

from custom_components.syslog_receiver.server import SyslogServer  # noqa: E402


class FakeBus:
    def __init__(self) -> None:
        self.events = []

    def async_fire(self, event_type, event_data) -> None:
        self.events.append((event_type, event_data))


class FakeHass:
    def __init__(self) -> None:
        self.bus = FakeBus()


class RecordingSensor:
    def __init__(self) -> None:
        self.calls = 0

    def async_schedule_update_ha_state(self) -> None:
        self.calls += 1


class EventFilterRegexTests(unittest.TestCase):
    def test_matching_messages_still_emit_events(self) -> None:
        hass = FakeHass()
        server = SyslogServer(
            hass,
            {"event_filter_regex": "error", "log_messages_to_ha": False},
            {},
        )
        sensor = RecordingSensor()
        server.sensors.append(sensor)

        with patch("custom_components.syslog_receiver.server._LOGGER.info") as log_info:
            server.process_message(b"<14>router error detected", ("192.0.2.30", 5514))

        self.assertEqual(
            hass.bus.events,
            [
                (
                    "syslog_receiver_message",
                    {
                        "message": "router error detected",
                        "source_ip": "192.0.2.30",
                        "severity": 6,
                    },
                )
            ],
        )
        self.assertEqual(sensor.calls, 1)
        log_info.assert_not_called()

    def test_non_matching_messages_do_not_emit_events(self) -> None:
        hass = FakeHass()
        server = SyslogServer(
            hass,
            {"event_filter_regex": "error", "log_messages_to_ha": False},
            {},
        )
        sensor = RecordingSensor()
        server.sensors.append(sensor)

        with patch("custom_components.syslog_receiver.server._LOGGER.info") as log_info:
            server.process_message(b"<14>router status ok", ("192.0.2.31", 5514))

        self.assertEqual(hass.bus.events, [])
        self.assertEqual(sensor.calls, 1)
        log_info.assert_not_called()

    def test_invalid_regex_fails_server_creation(self) -> None:
        with self.assertRaisesRegex(ValueError, "Invalid event filter regex"):
            SyslogServer(FakeHass(), {"event_filter_regex": "("}, {})
