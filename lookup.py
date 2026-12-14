import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path

import requests

BASE_DIR = Path(__file__).resolve().parent
CACHE_FILE = BASE_DIR / "cache.json"
FIELDS = ["country", "city", "network", "latitude", "longitude"]


def validate_ip(ip):
    """Return whether an IP is a globally routable public address."""
    try:
        address = ipaddress.ip_address(str(ip).strip())
        if not address.is_global or address.is_multicast:
            return False, "Non-public IP"
        return True, "Valid"
    except ValueError:
        return False, "Invalid IP"


def load_cache():
    """Load previously saved lookup results."""
    if not CACHE_FILE.exists():
        return {}

    try:
        cache = json.loads(CACHE_FILE.read_text(encoding="utf-8"))
        if isinstance(cache, dict):
            return cache
        print("Cache unavailable: expected a JSON object.")
    except (json.JSONDecodeError, OSError) as error:
        print("Cache unavailable:", error)

    return {}


def save_cache(cache):
    """Save lookup results so repeated requests can be avoided."""
    try:
        CACHE_FILE.write_text(
            json.dumps(cache, indent=2),
            encoding="utf-8"
        )
    except OSError as error:
        print("Could not save cache:", error)


def unknown(ip, status):
    result = {"ip": ip}
    result.update({field: None for field in FIELDS})
    result["status"] = status
    result["lookup_time"] = datetime.now(timezone.utc).isoformat()
    return result


def lookup_ip(ip, cache):
    """Look up a public IP using ipwho.is, using the local cache first."""
    ip = str(ip).strip()
    valid, status = validate_ip(ip)

    if not valid:
        return unknown(ip, status)

    cached = cache.get(ip)
    if isinstance(cached, dict) and cached.get("status") == "Success":
        print("Cache hit:", ip)
        return cached

    try:
        print("API lookup:", ip)
        response = requests.get(
            f"https://ipwho.is/{ip}",
            timeout=10
        )

        if response.status_code == 429:
            return unknown(ip, "Rate limited")

        response.raise_for_status()
        data = response.json()

        if not data.get("success"):
            return unknown(ip, "API rejected lookup")

        connection = data.get("connection") or {}
        result = {
            "ip": ip,
            "country": data.get("country"),
            "city": data.get("city"),
            "network": connection.get("org") or connection.get("isp"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
            "status": "Success",
            "lookup_time": datetime.now(timezone.utc).isoformat()
        }

        cache[ip] = result
        save_cache(cache)
        return result

    except requests.exceptions.Timeout:
        return unknown(ip, "Timeout")
    except requests.exceptions.RequestException as error:
        print("Network/API error:", error)
        return unknown(ip, "Lookup failed")
    except (ValueError, TypeError):
        return unknown(ip, "Invalid API response")
