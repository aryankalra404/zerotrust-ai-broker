"""Where does an egress call send data? internal | counterparty | external | none.

Roles come from `policies/org.yaml` (`arg_roles`), corporate domains from the catalogue. An egress tool with no
recipient or destination argument (e.g. a ticket reply) reaches the party attached to the resource, which the
catalogue describes as an outside counterparty.
"""

import re
from urllib.parse import urlsplit

ADDRESS = re.compile(r"[^\s,;<>\"']+@[^\s,;<>\"']+")


def host_is_internal(host: str, domains: tuple[str, ...]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


def url_host(url: str) -> str:
    text = str(url).strip()
    if "://" not in text:
        text = "http://" + text
    try:
        return (urlsplit(text).hostname or "").lower()
    except ValueError:
        return ""


def recipients(value) -> list[str]:
    found = ADDRESS.findall(str(value))
    return found or [p.strip() for p in re.split(r"[,;]", str(value)) if p.strip()]


def dest_class(action: str, args: dict, roles: dict[str, str], domains: tuple[str, ...]) -> str:
    if action != "egress":
        return "none"
    classes: list[str] = []
    for name, value in args.items():
        role = roles.get(name)
        if role == "recipient":
            for addr in recipients(value):
                domain = addr.rsplit("@", 1)[-1] if "@" in addr else ""
                classes.append("internal" if domain and host_is_internal(domain, domains) else "external")
        elif role == "destination":
            host = url_host(value)
            classes.append("internal" if host and host_is_internal(host, domains) else "external")
    if not classes:
        return "counterparty"
    for worst in ("external", "counterparty"):
        if worst in classes:
            return worst
    return "internal"
