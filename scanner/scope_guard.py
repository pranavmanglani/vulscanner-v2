import ipaddress
import socket
from urllib.parse import urlparse


class ScopeError(ValueError):
    """Raised when a target fails VULNEX scope and safety checks."""


def validate_target(raw_url: str, allow_local_lab: bool = False) -> str:
    url = raw_url.strip()
    if not url:
        raise ScopeError("Enter a target URL.")

    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ScopeError("Only http:// and https:// URLs are supported.")
    if not parsed.hostname:
        raise ScopeError("The URL must contain a valid hostname.")
    if parsed.username or parsed.password:
        raise ScopeError("URLs containing embedded credentials are not allowed.")
    if parsed.port and not (1 <= parsed.port <= 65535):
        raise ScopeError("Invalid port.")

    host = parsed.hostname.rstrip(".")
    if host.lower() in {"localhost", "localhost.localdomain"}:
        addresses = {ipaddress.ip_address("127.0.0.1")}
    else:
        try:
            records = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80),
                                         type=socket.SOCK_STREAM)
            addresses = {ipaddress.ip_address(record[4][0]) for record in records}
        except socket.gaierror:
            raise ScopeError("The hostname could not be resolved.")

    if not addresses:
        raise ScopeError("The hostname did not resolve to an IP address.")

    # Never allow link-local addresses, including cloud metadata endpoints.
    if any(addr.is_link_local for addr in addresses):
        raise ScopeError("Link-local and cloud metadata addresses are blocked.")

    all_public = all(addr.is_global for addr in addresses)
    all_local = all(addr.is_private or addr.is_loopback for addr in addresses)

    if not all_public:
        if not (allow_local_lab and all_local):
            raise ScopeError(
                "This target resolves to a private or non-public address. "
                "For a lab you own, enable 'Local lab target' and try again."
            )
    elif allow_local_lab:
        # The local-lab switch is deliberately restricted to private/loopback targets.
        raise ScopeError("'Local lab target' is only for private or loopback lab hosts.")

    # Remove fragments; retain path and query because they are part of the supplied target.
    return url.split("#", 1)[0]
