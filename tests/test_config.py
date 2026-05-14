"""
tests/test_config.py — Unit tests for configuration management
"""

import unittest
import os
import tempfile
from unittest.mock import patch

from core.config import Config


class TestConfig(unittest.TestCase):
    """Test cases for Config class."""

    def setUp(self):
        """Set up test fixtures."""
        self.test_config = {
            'database': {
                'type': 'sqlite',
                'sqlite': {'path': 'test.db'}
            },
            'logging': {
                'level': 'INFO',
                'format': 'json'
            }
        }

    def test_config_loading(self):
        """Test configuration loading from YAML."""
        with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
            import yaml
            yaml.dump(self.test_config, f)
            config_path = f.name

        try:
            config = Config(config_path)
            self.assertEqual(config.get('database.type'), 'sqlite')
            self.assertEqual(config.get('logging.level'), 'INFO')
        finally:
            os.unlink(config_path)

    def test_environment_override(self):
        """Test environment variable overrides."""
        with patch.dict(os.environ, {'AIDD_DATABASE_TYPE': 'postgresql'}):
            config = Config()
            # Environment variable should override config
            self.assertEqual(config.get('database.type'), 'postgresql')

    def test_type_conversion(self):
        """Test automatic type conversion."""
        config = Config()
        config._config = {
            'test_bool': True,
            'test_int': 42,
            'test_float': 3.14,
            'test_str': 'hello'
        }

        self.assertTrue(config.get_bool('test_bool'))
        self.assertEqual(config.get_int('test_int'), 42)
        self.assertAlmostEqual(config.get_float('test_float'), 3.14)
        self.assertEqual(config.get_str('test_str'), 'hello')

    def test_default_values(self):
        """Test default value handling."""
        config = Config()
        self.assertEqual(config.get('nonexistent.key', 'default'), 'default')
        self.assertFalse(config.get_bool('nonexistent.bool', False))
        self.assertEqual(config.get_int('nonexistent.int', 100), 100)


if __name__ == '__main__':
    unittest.main()