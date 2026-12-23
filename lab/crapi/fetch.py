import io
import re
import tarfile
import urllib.request
from pathlib import Path

COMMIT = "700f03d12a392d9e408260b4beae72ed02a4a1a4"
ROOT = Path(__file__).resolve().parents[2]
WANTED = re.compile(r"^(services/identity/src/main/.*\.java|services/community/(?!vendor/).*\.go|services/workshop/.*\.py|openapi-spec/.*|LICENSE[^/]*)$")


def main():
    out = ROOT / "datasets/crapi/src"
    done = out.parent / "COMMIT"
    if done.exists() and done.read_text().strip() == COMMIT and out.exists():
        return
    with urllib.request.urlopen(f"https://codeload.github.com/OWASP/crAPI/tar.gz/{COMMIT}", timeout=60) as r:
        archive = tarfile.open(fileobj=io.BytesIO(r.read()))
    for member in archive:
        name = member.name.partition("/")[2]
        if member.isfile() and WANTED.match(name) and ".." not in name:
            path = out / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(archive.extractfile(member).read())
    (ROOT / "datasets/go.mod").write_text("module datasets\n")
    done.write_text(COMMIT + "\n")


if __name__ == "__main__":
    main()
