"""Documentation that is generated from the code must match the code."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_api_documentation_is_up_to_date(client):
    sys.path.insert(0, str(ROOT / "scripts"))
    import api_docs

    expected = api_docs.render(client.app.openapi())
    assert api_docs.TARGET.read_text(encoding="utf-8") == expected, (
        "Run: uv run python scripts/api_docs.py"
    )
