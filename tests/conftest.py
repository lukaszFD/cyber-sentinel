"""Shared test setup (#58, #59).

The DNS log processor lives in config/dns as a plain script (no package):
its directory goes on sys.path, as in its container (/app). It imports
psycopg2 at module level; the unit tests never touch a database, so a stub
is used when psycopg2 is not installed (local runs, CI). Inside the real
images (dev/UAT test runs) the real psycopg2 is used.
"""
import os
import sys
import types

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(ROOT, "config/dns"))
sys.path.insert(0, os.path.join(ROOT, "config/ai_config_ui"))  # link_reduce.py (#171), standard library only

try:
    import psycopg2  # noqa: F401
except ImportError:
    pg = types.ModuleType("psycopg2")
    pg.Error = type("Error", (Exception,), {})
    pg.OperationalError = type("OperationalError", (pg.Error,), {})
    pg.InterfaceError = type("InterfaceError", (pg.Error,), {})
    pg.connect = lambda **kw: (_ for _ in ()).throw(pg.OperationalError("stub: no database in unit tests"))
    extras = types.ModuleType("psycopg2.extras")
    extras.execute_values = lambda *a, **kw: None
    extras.Json = lambda obj: obj
    pg.extras = extras
    sys.modules["psycopg2"] = pg
    sys.modules["psycopg2.extras"] = extras
