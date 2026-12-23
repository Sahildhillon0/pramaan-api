import io
import re
import sys
import tarfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APPS = {
    "crapi": ("OWASP/crAPI", "700f03d12a392d9e408260b4beae72ed02a4a1a4",
              r"services/identity/src/main/.*\.java|services/community/(?!vendor/).*\.go|services/workshop/.*\.py|services/web/nginx[^/]*|openapi-spec/.*|deploy/k8s/.*\.ya?ml|deploy/docker/docker-compose\.yml"),
    "boutique": ("GoogleCloudPlatform/microservices-demo", "097f332bca595d1fa12c1550cf993467bbf5dab3",
                 r"src/.*\.go|kubernetes-manifests/.*\.yaml|istio-manifests/.*\.yaml"),
    "juiceshop": ("juice-shop/juice-shop", "2ce4a9b3f6eabb27affe2cdb80cee71958142ac2", r"server\.ts|swagger\.yml|routes/.*\.ts|infrastructure/docker-compose\.yml"),
    "vampi": ("erev0s/VAmPI", "9d79f9dc3cdab2ed27028d52586bf2368cff3aa6", r".*\.py|openapi_specs/.*|docker-compose\.yaml"),
}


# only text files we asked for, from a pinned commit, never run
def fetch(name):
    repo, commit, wanted = APPS[name]
    wanted = rf"({wanted}|LICENSE[^/]*)"
    out, mark = ROOT / f"datasets/{name}/src", f"{commit} {wanted}\n"
    done = out.parent / "COMMIT"
    if done.exists() and done.read_text(encoding="utf-8") == mark and out.exists():
        return out
    with urllib.request.urlopen(f"https://codeload.github.com/{repo}/tar.gz/{commit}", timeout=120) as r:
        archive = tarfile.open(fileobj=io.BytesIO(r.read()))
    for member in archive:
        inside = member.name.partition("/")[2]
        if member.isfile() and re.fullmatch(wanted, inside) and ".." not in inside:
            path = out / inside
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(archive.extractfile(member).read())
    (ROOT / "datasets/go.mod").write_text("module datasets\n")
    done.write_text(mark, encoding="utf-8")
    return out


if __name__ == "__main__":
    for app in sys.argv[1:] or APPS:
        print(app, fetch(app))
