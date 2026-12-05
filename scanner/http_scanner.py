
from datetime import datetime, timezone
import requests

from core.models import Finding, ScanResult
from scanner.scope_guard import validate_target
from scanner.hosting import identify_hosting


SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "severity": "Medium",
        "description": "The response does not include a Content-Security-Policy header. A suitable policy can reduce the impact of some content-injection attacks.",
        "recommendation": "Design a policy for the application's actual scripts, styles, images and other resources. Test it with Content-Security-Policy-Report-Only before enforcing it."
    },
    "X-Content-Type-Options": {
        "severity": "Low",
        "description": "The response does not include X-Content-Type-Options. Browsers may perform MIME-type sniffing in some circumstances.",
        "recommendation": "Set X-Content-Type-Options: nosniff and ensure responses use correct Content-Type values."
    },
    "Referrer-Policy": {
        "severity": "Low",
        "description": "The response does not define a Referrer-Policy header.",
        "recommendation": "Choose a policy appropriate to the application, commonly strict-origin-when-cross-origin."
    },
    "Permissions-Policy": {
        "severity": "Informational",
        "description": "The response does not define a Permissions-Policy header.",
        "recommendation": "Consider explicitly restricting browser features that the application does not need."
    },
    "X-Frame-Options": {
        "severity": "Low",
        "description": "The response does not include X-Frame-Options. This may leave framing protection dependent on other controls.",
        "recommendation": "Use a suitable frame-ancestors directive in Content-Security-Policy. Consider X-Frame-Options for legacy browser compatibility."
    }
}


def scan_http_target(raw_url: str, authorized: bool, allow_local_lab: bool = False) -> ScanResult:
    if not authorized:
        raise PermissionError("Confirm that you own or are authorized to assess this target.")

    target = validate_target(raw_url, allow_local_lab=allow_local_lab)

    try:
        response = requests.get(
            target,
            timeout=(5, 12),
            allow_redirects=False,
            verify=True,
            headers={"User-Agent": "VULNEX-AI/0.2 (authorized defensive assessment)"},
            stream=True
        )
    except requests.exceptions.SSLError as exc:
        raise RuntimeError(f"TLS certificate verification failed: {exc}") from exc
    except requests.RequestException as exc:
        raise RuntimeError(f"HTTP request failed: {exc}") from exc

    try:
        headers = response.headers
        findings = []

        for header, info in SECURITY_HEADERS.items():
            if header not in headers:
                findings.append(Finding(
                    title=f"Missing {header} header",
                    severity=info["severity"],
                    confidence="High",
                    description=info["description"],
                    evidence=f"{header} was not present in the HTTP response headers.",
                    recommendation=info["recommendation"],
                    affected_url=target
                ))

        if target.lower().startswith("https://") and "Strict-Transport-Security" not in headers:
            findings.append(Finding(
                title="Missing Strict-Transport-Security header",
                severity="Medium",
                confidence="High",
                description="The HTTPS response does not include HSTS. HSTS instructs supported browsers to use HTTPS for future connections.",
                evidence="Strict-Transport-Security was not present in the HTTP response headers.",
                recommendation="After confirming HTTPS is correctly deployed across the intended hostnames, configure an appropriate Strict-Transport-Security policy. Avoid includeSubDomains or preload until their implications have been reviewed.",
                affected_url=target
            ))

        if response.status_code in (301, 302, 303, 307, 308):
            findings.append(Finding(
                title="Redirect returned; destination not followed",
                severity="Informational",
                confidence="High",
                description="The server returned a redirect. VULNEX did not follow it, to avoid silently scanning a different host.",
                evidence=f"HTTP status: {response.status_code}; Location: {headers.get('Location', '(not supplied)')}",
                recommendation="Review the redirect destination and add it as a separately authorized target if it is in scope.",
                affected_url=target
            ))

        server = headers.get("Server", "Not disclosed")
        hosting_fingerprint = identify_hosting(target, server)

        return ScanResult(
            target=target,
            status_code=response.status_code,
            server=server,
            findings=findings,
            scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            hosting_fingerprint=hosting_fingerprint
        )

    finally:
        response.close()

