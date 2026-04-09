import voluptuous as vol
import re
from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.helpers import config_validation as cv
from .const import (
    DOMAIN,
    DEFAULT_HOST,
    DEFAULT_PORT,
    DEFAULT_PROTOCOL,
    DEFAULT_USE_TLS,
    DEFAULT_ALLOWED_IPS,
    DEFAULT_MIN_SEVERITY,
    DEFAULT_INSTANCE_NAME,
    DEFAULT_CERTFILE,
    DEFAULT_KEYFILE,
    DEFAULT_LOG_MESSAGES_TO_HA,
    DEFAULT_EVENT_FILTER_REGEX,
    MIN_SEVERITY_LEVELS,
    DEFAULT_ENCODING,
    COMMON_ENCODINGS,
)


def validate_event_filter_regex(value: str) -> str:
    """Validate that the event filter regex compiles."""
    if not value:
        return ""
    try:
        re.compile(value)
    except re.error as err:
        raise vol.Invalid(f"Invalid regex: {err}") from err
    return value

STEP_USER_DATA_SCHEMA = vol.Schema(
    {
        vol.Required("instance_name", default=DEFAULT_INSTANCE_NAME): str,
        vol.Required("host", default=DEFAULT_HOST): str,
        vol.Required("port", default=DEFAULT_PORT): int,
        vol.Required("protocol", default=DEFAULT_PROTOCOL): vol.In(("UDP", "TCP")),
        vol.Required("use_tls", default=DEFAULT_USE_TLS): bool,
        vol.Optional("certfile", default=DEFAULT_CERTFILE): cv.string,
        vol.Optional("keyfile", default=DEFAULT_KEYFILE): cv.string,
        vol.Required("allowed_ips", default=DEFAULT_ALLOWED_IPS): str,
        vol.Required("min_severity", default=DEFAULT_MIN_SEVERITY): vol.In(tuple(MIN_SEVERITY_LEVELS.keys())),
        vol.Required("enable_sensors", default=False): bool,
        vol.Required("log_messages_to_ha", default=DEFAULT_LOG_MESSAGES_TO_HA): bool,
        vol.Optional("event_filter_regex", default=DEFAULT_EVENT_FILTER_REGEX): cv.string,
        vol.Optional("encoding", default=DEFAULT_ENCODING): vol.In(COMMON_ENCODINGS),
    }
)

CUSTOM_ENCODING_SCHEMA = vol.Schema({
    vol.Required("custom_encoding"): str,
})

class SyslogConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 2

    async def async_step_user(self, user_input=None):
        errors = {}
        if user_input is not None:
            try:
                user_input["event_filter_regex"] = validate_event_filter_regex(
                    user_input.get("event_filter_regex", "")
                )
            except vol.Invalid:
                errors["event_filter_regex"] = "invalid_event_filter_regex"

            if errors:
                return self.async_show_form(
                    step_id="user",
                    data_schema=self._build_user_schema(user_input),
                    errors=errors,
                )
            if user_input.get("encoding") == "Other…":
                self._temp_user_input = user_input  # stash for next step
                return await self.async_step_custom_encoding()
            return self.async_create_entry(
                title=user_input["instance_name"],
                data=user_input
            )
        return self.async_show_form(
            step_id="user",
            data_schema=self._build_user_schema(),
            errors=errors
        )

    def _build_user_schema(self, user_input=None):
        """Build the config form schema with optional user-provided defaults."""
        user_input = user_input or {}
        return vol.Schema(
            {
                vol.Required("instance_name", default=user_input.get("instance_name", DEFAULT_INSTANCE_NAME)): str,
                vol.Required("host", default=user_input.get("host", DEFAULT_HOST)): str,
                vol.Required("port", default=user_input.get("port", DEFAULT_PORT)): int,
                vol.Required("protocol", default=user_input.get("protocol", DEFAULT_PROTOCOL)): vol.In(("UDP", "TCP")),
                vol.Required("use_tls", default=user_input.get("use_tls", DEFAULT_USE_TLS)): bool,
                vol.Optional("certfile", default=user_input.get("certfile", DEFAULT_CERTFILE)): cv.string,
                vol.Optional("keyfile", default=user_input.get("keyfile", DEFAULT_KEYFILE)): cv.string,
                vol.Required("allowed_ips", default=user_input.get("allowed_ips", DEFAULT_ALLOWED_IPS)): str,
                vol.Required(
                    "min_severity",
                    default=user_input.get("min_severity", DEFAULT_MIN_SEVERITY),
                ): vol.In(tuple(MIN_SEVERITY_LEVELS.keys())),
                vol.Required("enable_sensors", default=user_input.get("enable_sensors", False)): bool,
                vol.Required(
                    "log_messages_to_ha",
                    default=user_input.get("log_messages_to_ha", DEFAULT_LOG_MESSAGES_TO_HA),
                ): bool,
                vol.Optional(
                    "event_filter_regex",
                    default=user_input.get("event_filter_regex", DEFAULT_EVENT_FILTER_REGEX),
                ): cv.string,
                vol.Optional(
                    "encoding",
                    default=user_input.get("encoding", DEFAULT_ENCODING),
                ): vol.In(COMMON_ENCODINGS),
            }
        )

    async def async_step_custom_encoding(self, user_input=None):
        errors = {}
        if user_input is not None:
            encoding = user_input["custom_encoding"]
            data = self._temp_user_input
            data["encoding"] = encoding
            return self.async_create_entry(
                title=data["instance_name"],
                data=data
            )

        return self.async_show_form(
            step_id="custom_encoding",
            data_schema=CUSTOM_ENCODING_SCHEMA,
            errors=errors
        )

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        from .options_flow import SyslogOptionsFlowHandler
        return SyslogOptionsFlowHandler(config_entry)
