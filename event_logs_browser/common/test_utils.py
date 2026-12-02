
from datetime import datetime
from pathlib import Path


def create_unique_output_dir(parent_dir: Path, name: str) -> Path:
    """Create a uniquely named directory inside the given parent."""

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")

    directory = Path(parent_dir) / f"{name}_{timestamp}"
    directory.mkdir(parents=True, exist_ok=False)

    return directory


def create_test_output_dir(test_name: str) -> Path:
    """Create a unique test directory inside the project output folder."""

    project_root = Path(__file__).resolve().parents[2]
    output_root = project_root / "output"

    output_root.mkdir(parents=True, exist_ok=True)

    return create_unique_output_dir(output_root, test_name)
