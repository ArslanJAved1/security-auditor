"""Start the auditor on localhost: python main.py"""

import os
from pathlib import Path

import uvicorn
from dotenv import dotenv_values

from app.config import Settings

ENV_FILE = Path(__file__).resolve().parent / ".env"


def load_env_file() -> None:
    """Use the .env beside this file for settings the terminal does not give."""
    try:
        # utf-8-sig: Windows editors may start the file with a marker.
        values = dotenv_values(ENV_FILE, interpolate=False, encoding="utf-8-sig")
    except (OSError, UnicodeError):
        raise SystemExit("The .env file could not be read. Save it as UTF-8 text.") from None
    for name, value in values.items():
        ours = name == "ANTHROPIC_API_KEY" or name.startswith("AUDITOR_")
        if ours and value and value.strip() and name not in os.environ:
            os.environ[name] = value


def main() -> None:
    load_env_file()
    settings = Settings.from_env()
    print(f"AI review: {'on' if settings.ai_review else 'off'}", flush=True)
    uvicorn.run("app.main:app", host=settings.host, port=settings.port)


if __name__ == "__main__":
    main()
