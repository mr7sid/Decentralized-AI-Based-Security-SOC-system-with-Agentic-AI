"""User-Agent parsing and Device-Type encoding for the Authentication model."""


DEVICE_TYPE_MAPPING = {
    "bot": 0,
    "mobile": 1,
    "desktop": 2,
    "tablet": 3,
}


def parse_device_category(user_agent):
    value = user_agent.lower()

    if any(token in value for token in ("bot", "crawler", "spider", "slurp")):
        return "bot"
    if "tablet" in value or "ipad" in value:
        return "tablet"
    if any(token in value for token in ("mobile", "android", "iphone", "ipod")):
        return "mobile"
    return "desktop"


def device_type_value(user_agent):
    category = parse_device_category(user_agent)
    return DEVICE_TYPE_MAPPING[category]
