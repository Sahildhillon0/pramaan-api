import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import apps


def main():
    apps.fetch("crapi")


if __name__ == "__main__":
    main()
