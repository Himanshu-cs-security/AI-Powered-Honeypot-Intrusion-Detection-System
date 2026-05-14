"""
tests/test_geo.py — Unit tests for geolocation service
"""

import unittest
from unittest.mock import patch, MagicMock

from core.geo import lookup, is_private, GeoCache, GeoData


class TestGeo(unittest.TestCase):
    """Test cases for geolocation functionality."""

    def setUp(self):
        """Set up test fixtures."""
        # Clear cache before each test
        from core.geo import _cache
        _cache.clear()

    def test_is_private_ip(self):
        """Test private IP detection."""
        self.assertTrue(is_private('127.0.0.1'))
        self.assertTrue(is_private('10.0.0.1'))
        self.assertTrue(is_private('192.168.1.1'))
        self.assertTrue(is_private('::1'))
        self.assertTrue(is_private('localhost'))
        self.assertFalse(is_private('8.8.8.8'))
        self.assertFalse(is_private('1.1.1.1'))

    @patch('core.geo.requests.get')
    def test_successful_lookup(self, mock_get):
        """Test successful geolocation lookup."""
        mock_response = MagicMock()
        mock_response.json.return_value = {
            'status': 'success',
            'country': 'United States',
            'city': 'New York',
            'lat': 40.7128,
            'lon': -74.0060,
            'isp': 'Google LLC',
            'org': 'Google'
        }
        mock_get.return_value = mock_response

        result = lookup('8.8.8.8')

        self.assertEqual(result['country'], 'United States')
        self.assertEqual(result['city'], 'New York')
        self.assertAlmostEqual(result['lat'], 40.7128)
        self.assertAlmostEqual(result['lon'], -74.0060)

    @patch('core.geo.requests.get')
    def test_failed_lookup(self, mock_get):
        """Test failed geolocation lookup."""
        mock_get.side_effect = Exception("Connection failed")

        result = lookup('8.8.8.8')

        self.assertEqual(result['country'], 'Unknown')
        self.assertEqual(result['city'], 'Unknown')

    def test_private_ip_lookup(self):
        """Test lookup for private IP addresses."""
        result = lookup('127.0.0.1')

        self.assertEqual(result['country'], 'Local')
        self.assertEqual(result['city'], 'Localhost')

    def test_cache_functionality(self):
        """Test geolocation caching."""
        from core.geo import _cache

        # Initially empty
        self.assertEqual(_cache.size(), 0)

        # Add to cache
        geo_data = GeoData(country='Test', city='City', lat=1.0, lon=2.0)
        _cache.put('1.2.3.4', geo_data)

        self.assertEqual(_cache.size(), 1)

        # Retrieve from cache
        cached = _cache.get('1.2.3.4')
        self.assertIsNotNone(cached)
        self.assertEqual(cached.country, 'Test')

    def test_geo_data_expiration(self):
        """Test cache expiration."""
        from core.geo import _cache

        # Create cache with very short TTL
        short_cache = GeoCache(ttl_seconds=0)
        geo_data = GeoData(country='Test', city='City')

        short_cache.put('1.2.3.4', geo_data)

        # Immediately expired
        self.assertIsNone(short_cache.get('1.2.3.4'))


class TestGeoData(unittest.TestCase):
    """Test cases for GeoData class."""

    def test_geo_data_creation(self):
        """Test GeoData object creation."""
        data = GeoData(
            country='USA',
            city='NYC',
            lat=40.7,
            lon=-74.0,
            isp='Test ISP',
            org='Test Org'
        )

        self.assertEqual(data.country, 'USA')
        self.assertEqual(data.city, 'NYC')
        self.assertEqual(data.lat, 40.7)
        self.assertEqual(data.lon, -74.0)

    def test_geo_data_to_dict(self):
        """Test conversion to dictionary."""
        data = GeoData(country='USA', city='NYC', lat=40.7, lon=-74.0)
        result = data.to_dict()

        expected = {
            'country': 'USA',
            'city': 'NYC',
            'lat': 40.7,
            'lon': -74.0,
            'isp': '',
            'org': ''
        }
        self.assertEqual(result, expected)

    def test_expiration_logic(self):
        """Test expiration detection."""
        import time

        data = GeoData()
        data.cached_at = time.time() - 100  # 100 seconds ago

        self.assertTrue(data.is_expired(50))  # TTL of 50 seconds
        self.assertFalse(data.is_expired(200))  # TTL of 200 seconds


if __name__ == '__main__':
    unittest.main()