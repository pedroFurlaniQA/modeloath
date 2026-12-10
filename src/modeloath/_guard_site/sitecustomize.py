"""Put on PYTHONPATH by `modeloath guard -- COMMAND`: turns the guard on in every Python it starts.

Python imports the first sitecustomize it finds, so this one runs the
program's own sitecustomize afterwards, if there is one.
"""

import importlib.machinery
import importlib.util
import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))

try:
    from modeloath.loadguard import install_from_env

    install_from_env()
except Exception as exc:  # noqa: BLE001 - refuse to run unguarded, whatever went wrong
    sys.stderr.write(f"modeloath guard: could not turn the guard on in {sys.executable} ({exc}); not running unguarded.\n")
    sys.stderr.flush()
    os._exit(3)

_rest = [p for p in sys.path if os.path.abspath(p or os.curdir) != _HERE]
_spec = importlib.machinery.PathFinder.find_spec("sitecustomize", _rest)
if _spec is not None and _spec.loader is not None:
    _module = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(_module)
