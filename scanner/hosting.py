
def identify_hosting(target: str, server: str) -> dict:
    host = target.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0].lower()
    value = (server or "").strip()
    low = value.lower()

    if "github.io" in host or "github.com" in low:
        provider = "GitHub Pages (likely)"
        confidence = "Medium"
        config = "Standard GitHub Pages does not provide normal per-site custom HTTP response-header configuration at the origin."

    elif "cloudflare" in low or host.endswith(".pages.dev"):
        provider = "Cloudflare (possible)"
        confidence = "Medium"
        config = "Check Cloudflare response-header rules and the actual origin architecture."

    elif "vercel" in low or host.endswith(".vercel.app"):
        provider = "Vercel (possible)"
        confidence = "Medium"
        config = "Check the project's deployment response-header configuration."

    elif "netlify" in low or host.endswith(".netlify.app"):
        provider = "Netlify (possible)"
        confidence = "Medium"
        config = "Check the site's Netlify header configuration."

    elif "nginx" in low:
        provider = "Nginx software (origin host unknown)"
        confidence = "Low"
        config = "Verify the server and deployment architecture."

    elif "apache" in low:
        provider = "Apache software (origin host unknown)"
        confidence = "Low"
        config = "Verify the server and deployment architecture."

    elif value and value != "Not disclosed":
        provider = f"Unclassified server: {value}"
        confidence = "Low"
        config = "Verify the hosting platform before choosing remediation."

    else:
        provider = "Unknown"
        confidence = "None"
        config = "No hosting-specific remediation can be inferred."

    evidence = []

    if value and value != "Not disclosed":
        evidence.append(f"Server header: {value}")

    if host.endswith((".pages.dev", ".vercel.app", ".netlify.app")) or "github.io" in host:
        evidence.append(f"Hostname clue: {host}")

    return {
        "provider": provider,
        "confidence": confidence,
        "evidence": evidence,
        "header_configuration": config,
        "limitations": (
            "Server headers and hostnames are clues, not definitive "
            "proof of the origin or intermediary proxy."
        )
    }

