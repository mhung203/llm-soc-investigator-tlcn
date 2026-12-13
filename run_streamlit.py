"""Start the Streamlit UI with the current project's Python environment."""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
os.chdir(ROOT)
os.execv(sys.executable, [
    sys.executable, '-m', 'streamlit', 'run', str(ROOT / 'streamlit_app.py'), *sys.argv[1:]
])
