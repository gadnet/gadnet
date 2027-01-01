from pathlib import Path

API_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = API_DIR.parent
if PROJECT_ROOT.name == "router" and (PROJECT_ROOT / "system").is_dir():
    PROJECT_ROOT = PROJECT_ROOT.parent
