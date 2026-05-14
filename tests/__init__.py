"""
tests/__init__.py — Test package initialization
"""

# Test configuration
import os
import sys

# Add project root to path
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

# Set test environment
os.environ.setdefault('AIDD_DEVELOPMENT_DEBUG_MODE', 'true')
os.environ.setdefault('AIDD_DATABASE_SQLITE_PATH', ':memory:')  # Use in-memory DB for tests