"""
core/geo.py — Professional IP geolocation service with caching and resilience.
"""

import requests
import threading
import time
from typing import Dict, Optional, Tuple
from dataclasses import dataclass

try:
    from .config import config
except ImportError:
    # Fallback for testing
    class FallbackConfig:
        def get_str(self, key, default=""): return default
        def get_int(self, key, default=0): return default
        def get_bool(self, key, default=False): return default
    config = FallbackConfig()

try:
    from .logger import logger
except ImportError:
    import logging
    logger = logging.getLogger(__name__)


@dataclass
class GeoData:
    """Geolocation data structure."""
    country: str = ""
    city: str = ""
    lat: float = 0.0
    lon: float = 0.0
    isp: str = ""
    org: str = ""
    cached_at: float = 0.0

    def is_expired(self, ttl_seconds: int) -> bool:
        """Check if cached data has expired."""
        return time.time() - self.cached_at > ttl_seconds

    def to_dict(self) -> dict:
        """Convert to dictionary format."""
        return {
            "country": self.country,
            "city": self.city,
            "lat": self.lat,
            "lon": self.lon,
            "isp": self.isp,
            "org": self.org
        }


class GeoCache:
    """Thread-safe geolocation cache with TTL."""

    def __init__(self, ttl_seconds: int = 3600):
        self._cache: Dict[str, GeoData] = {}
        self._lock = threading.RLock()
        self._ttl = ttl_seconds

    def get(self, ip: str) -> Optional[GeoData]:
        """Get cached geolocation data."""
        with self._lock:
            data = self._cache.get(ip)
            if data and not data.is_expired(self._ttl):
                return data
            elif data:
                # Remove expired entry
                del self._cache[ip]
            return None

    def put(self, ip: str, data: GeoData) -> None:
        """Store geolocation data in cache."""
        with self._lock:
            data.cached_at = time.time()
            self._cache[ip] = data

    def clear(self) -> None:
        """Clear all cached data."""
        with self._lock:
            self._cache.clear()

    def size(self) -> int:
        """Get cache size."""
        with self._lock:
            return len(self._cache)


# Global cache instance
_cache = GeoCache(ttl_seconds=config.get_int('external.geo_api.cache_ttl_seconds', 3600))

PRIVATE_RANGES = ("127.", "10.", "192.168.", "::1", "localhost")


def is_private(ip: str) -> bool:
    """Check if IP address is private/local."""
    return any(ip.startswith(prefix) for prefix in PRIVATE_RANGES)


def _make_api_request(ip: str, retry_attempts: int = 3) -> Optional[dict]:
    """Make API request with retry logic."""
    api_url = config.get_str('external.geo_api.url', 'https://ip-api.com/json/')
    timeout = config.get_int('external.geo_api.timeout_seconds', 5)

    for attempt in range(retry_attempts):
        try:
            resp = requests.get(
                f"{api_url.rstrip('/')}/{ip}",
                timeout=timeout,
                params={"fields": "status,country,city,lat,lon,isp,org"},
                headers={"User-Agent": "AH-AIDD-Honeypot/1.0"}
            )
            resp.raise_for_status()
            data = resp.json()

            if data.get("status") == "success":
                return data
            else:
                logger.warning(f"Geolocation API returned error status for {ip}",
                             extra={'extra_data': {'status': data.get('status')}})

        except requests.RequestException as e:
            logger.warning(f"Geolocation API request failed (attempt {attempt + 1}/{retry_attempts}): {e}",
                         extra={'extra_data': {'ip': ip, 'error': str(e)}})

            if attempt < retry_attempts - 1:
                time.sleep(1)  # Brief delay before retry

        except Exception as e:
            logger.error(f"Unexpected error in geolocation API call: {e}",
                        extra={'extra_data': {'ip': ip, 'error': str(e)}})
            break

    return None


def lookup(ip: str) -> dict:
    """
    Lookup geolocation for IP address with caching and error handling.

    Returns dict with: country, city, lat, lon, isp, org.
    Returns default values on failure or private IP.
    """
    default = GeoData(country="Local", city="Localhost", lat=0.0, lon=0.0)

    if is_private(ip):
        return default.to_dict()

    # Check cache first
    cached = _cache.get(ip)
    if cached:
        logger.debug(f"Geolocation cache hit for {ip}")
        return cached.to_dict()

    # Make API request
    api_data = _make_api_request(ip, config.get_int('external.geo_api.retry_attempts', 3))

    if api_data:
        geo_data = GeoData(
            country=api_data.get("country", ""),
            city=api_data.get("city", ""),
            lat=float(api_data.get("lat", 0.0)),
            lon=float(api_data.get("lon", 0.0)),
            isp=api_data.get("isp", ""),
            org=api_data.get("org", "")
        )

        # Cache the result
        _cache.put(ip, geo_data)

        logger.debug(f"Geolocation lookup successful for {ip}",
                    extra={'extra_data': {'country': geo_data.country, 'city': geo_data.city}})

        return geo_data.to_dict()
    else:
        # Cache negative result to avoid repeated failed lookups
        negative_result = GeoData(country="Unknown", city="Unknown")
        _cache.put(ip, negative_result)

        logger.warning(f"Geolocation lookup failed for {ip}")
        return negative_result.to_dict()


def get_cache_stats() -> dict:
    """Get cache statistics for monitoring."""
    return {
        "cache_size": _cache.size(),
        "cache_ttl_seconds": _cache._ttl
    }


def clear_cache() -> None:
    """Clear the geolocation cache."""
    _cache.clear()
    logger.info("Geolocation cache cleared")

    return default
