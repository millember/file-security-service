import argparse
import json
from pathlib import Path

from file_security.main import create_app

DEFAULT_OUTPUT = Path(__file__).resolve().parents[1] / "openapi.json"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true", help="Compare with the committed contract.")
    args = parser.parse_args()
    app = create_app()
    # The mounting prefix comes from deployment. The contract describes the service paths.
    app.root_path = ""
    snapshot = json.dumps(app.openapi(), ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    if args.check:
        if not DEFAULT_OUTPUT.is_file() or DEFAULT_OUTPUT.read_text(encoding="utf-8") != snapshot:
            raise SystemExit("OpenAPI snapshot is outdated. Review and regenerate openapi.json.")
    else:
        DEFAULT_OUTPUT.write_text(snapshot, encoding="utf-8")


if __name__ == "__main__":
    main()
