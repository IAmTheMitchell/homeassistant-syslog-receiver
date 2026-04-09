import sys
import types
import unittest


homeassistant_module = types.ModuleType("homeassistant")
components_module = types.ModuleType("homeassistant.components")
sensor_component_module = types.ModuleType("homeassistant.components.sensor")
config_entries_module = types.ModuleType("homeassistant.config_entries")
core_module = types.ModuleType("homeassistant.core")
entity_platform_module = types.ModuleType("homeassistant.helpers.entity_platform")


class SensorEntity:
    pass


class ConfigEntry:
    pass


class HomeAssistant:
    pass


class AddEntitiesCallback:
    pass


sensor_component_module.SensorEntity = SensorEntity
config_entries_module.ConfigEntry = ConfigEntry
core_module.HomeAssistant = HomeAssistant
entity_platform_module.AddEntitiesCallback = AddEntitiesCallback

sys.modules.setdefault("homeassistant", homeassistant_module)
sys.modules.setdefault("homeassistant.components", components_module)
sys.modules.setdefault("homeassistant.components.sensor", sensor_component_module)
sys.modules.setdefault("homeassistant.config_entries", config_entries_module)
sys.modules.setdefault("homeassistant.core", core_module)
sys.modules.setdefault("homeassistant.helpers.entity_platform", entity_platform_module)

from custom_components.syslog_receiver.sensor import SyslogSensor  # noqa: E402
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
    def __init__(self, server, remove_on_update=False) -> None:
        self.server = server
        self.remove_on_update = remove_on_update
        self.calls = 0

    def async_schedule_update_ha_state(self) -> None:
        self.calls += 1
        if self.remove_on_update and self in self.server.sensors:
            self.server.sensors.remove(self)


class SensorLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def test_sensor_unregisters_on_remove(self) -> None:
        server = SyslogServer(FakeHass(), {}, {})
        sensor = SyslogSensor(server, "entry-1", "Syslog")

        await sensor.async_added_to_hass()
        self.assertEqual(server.sensors, [sensor])

        await sensor.async_will_remove_from_hass()
        self.assertEqual(server.sensors, [])

    async def test_process_message_iterates_over_sensor_snapshot(self) -> None:
        server = SyslogServer(FakeHass(), {}, {})
        first = RecordingSensor(server, remove_on_update=True)
        second = RecordingSensor(server)
        server.sensors.extend([first, second])

        server.process_message(b"<14>message", ("192.0.2.20", 5514))

        self.assertEqual(first.calls, 1)
        self.assertEqual(second.calls, 1)
        self.assertEqual(server.sensors, [second])
