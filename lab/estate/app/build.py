import subprocess
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
IMAGE = "maven@sha256:99e61abcff91a9b1333463bd8451fb18495d6eba9250ac66a338b518f8278320"
STEPS = """set -e
mvn -q -B -f /src/pom.xml dependency:copy-dependencies -DoutputDirectory=/w/jars
cd /w && mv jars/r8-*.jar r8.jar
javac -nowarn --release 17 -cp 'jars/*' -d classes $(find /src/src -name '*.java')
mkdir -p dex && java -cp r8.jar com.android.tools.r8.R8 --release --min-api 26 --lib "$JAVA_HOME" --pg-conf /src/rules.pro --output dex $(find classes -name '*.class') jars/*.jar
cat dex/classes.dex
"""


# compiled and shrunk like a store release, but without screens, so it cannot be installed
def main():
    dex = subprocess.run(["docker", "run", "--rm", "-v", f"{HERE}:/src:ro", "-w", "/w", IMAGE, "bash", "-c", STEPS], capture_output=True)
    if dex.returncode or not dex.stdout.startswith(b"dex\n"):
        raise SystemExit(dex.stderr.decode()[-3000:])
    with zipfile.ZipFile(HERE.parent / "paisabank.apk", "w", zipfile.ZIP_DEFLATED) as apk:
        apk.writestr(zipfile.ZipInfo("classes.dex", (2026, 1, 1, 0, 0, 0)), dex.stdout, zipfile.ZIP_DEFLATED)
    print(f"{len(dex.stdout)} bytes of app code")


if __name__ == "__main__":
    main()
