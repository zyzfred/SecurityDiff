"""Build a platform-specific IntelliJ plugin with only JDK 17+, Python and Go.

The small compile classpath is fetched on explicit request and SHA-256 pinned.
No Maven code generation, remote build scripts or IDE installation is needed.
"""
import hashlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from urllib.request import urlopen
from zipfile import ZipFile

BASE = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(BASE.parent))
from editor_package import Engine, ROOT, entry, parser

VERSION = "233.15619.7"
JB = "https://www.jetbrains.com/intellij-repository/releases/com/jetbrains/intellij/platform/"
MAVEN = "https://repo.maven.apache.org/maven2/"
SDK = {
    "analysis": "6a2386720c5c77ae84b7e2b7484e4cc2c162f8de0d671930b0aa14d6f0dffc88",
    "core": "317987328ebadfdc8a317e14a9bc1b3a6107849122a9ddf4049c3821104bd75c",
    "core-ui": "b2ae4635b2e548167f429a00dc0a78032d0623a72eaeb9e290ed840cdf4e9168",
    "editor": "472f50e3b4a4d82113398dbde40834fb65dc9603b2f4de300cb08bc3325e2fa5",
    "extensions": "f8a69d154fc27bdd9ec43532db1553a92f79ecb8e91eb65d68da23ccac2305a4",
    "ide-core": "de1858364e5e9d59fd9209e3a606e0b94f5c4c6961963607adba5a3d626c2b28",
    "ide-impl": "a63ed4de94d2c24bacb759595b6f8a80206f3703164e3347076bbfe74cfe5693",
    "ide": "26ee21e8e66bed9bd45809faac616579550d929978841b18c8f649f04ce95bcd",
    "util-ui": "6b8f4dcc26d44ea285b3ba52858e1045c46d0da832ddb5fb990998313af79e19",
    "util-base": "50dbe62a749b8b12cf164ae0e4e5b5dbe49ef91541bcb3c239b4dc13e7b8e680",
    "util": "61a3a619a24b1c6ff6412401061ebcfadc22c9384a27ee7cd78c0dcb00b428a6",
}
DEPS = {
    "annotations": ("org/jetbrains/annotations/24.1.0/annotations-24.1.0",
                    "27a770dc7ce50500918bb8c3c0660c98290630ec796b5e3cf6b90f403b3033c6"),
    "kotlin": ("org/jetbrains/kotlin/kotlin-stdlib/1.9.21/kotlin-stdlib-1.9.21",
               "3b479313ab6caea4e5e25d3dee8ca80c302c89ba73e1af4dafaa100f6ef9296a"),
    "coroutines": ("org/jetbrains/kotlinx/kotlinx-coroutines-core-jvm/1.7.3/kotlinx-coroutines-core-jvm-1.7.3",
                   "1ab3acc38f3e7355c4f9d1ec62107a46fa73c899f3070d055e5d4373dfe67e12"),
    "gson": ("com/google/code/gson/gson/2.13.2/gson-2.13.2",
             "dd0ce1b55a3ed2080cb70f9c655850cda86c206862310009dcb5e5c95265a5e0"),
}


def dependency(sdk, name, url, digest, fetch):
    dest = sdk / f"{name}.jar"
    if not dest.exists():
        if not fetch:
            raise SystemExit(f"No {dest}. Use --fetch-sdk once to cache pinned build dependencies.")
        sdk.mkdir(parents=True, exist_ok=True)
        with urlopen(url, timeout=90) as response:
            data = response.read(128 * 1024 * 1024)
            if hashlib.sha256(data).hexdigest() != digest:
                raise SystemExit("Checksum failed for " + name)
            dest.write_bytes(data)
    if hashlib.sha256(dest.read_bytes()).hexdigest() != digest:
        raise SystemExit(f"Invalid SDK checksum for {dest}")
    return dest


def jdk(name):
    if os.environ.get("JAVA_HOME"):
        return Path(os.environ["JAVA_HOME"]) / "bin" / name
    brew = Path("/opt/homebrew/opt/openjdk@17/bin") / name
    return brew if brew.exists() else shutil.which(name) or name


def build(args, tmp):
    deps = [dependency(args.sdk, k, JB + f"{k}/{VERSION}/{k}-{VERSION}.jar", sha, args.fetch_sdk)
            for k, sha in SDK.items()]
    deps += [dependency(args.sdk, k, MAVEN + p + ".jar", sha, args.fetch_sdk)
             for k, (p, sha) in DEPS.items()]
    compiled = tmp / "classes"
    tests = tmp / "tests"
    for source, dest in [("main", compiled), ("test", tests)]:
        dest.mkdir()
        cmd = [jdk("javac"), "--release", "17", "-proc:none", "-encoding", "UTF-8",
               "-cp", os.pathsep.join(map(str, [compiled, *deps])), "-d", dest]
        subprocess.run([*cmd, *sorted((BASE / "src" / source / "java").rglob("*.java"))], check=True)

    jar_bytes = io.BytesIO()
    with ZipFile(jar_bytes, "w") as jar:
        icon = (ROOT / "docs/assets/mark.svg").read_text()
        icon = icon.replace('width="120" height="128"', 'width="40" height="40"')
        entry(jar, "META-INF/pluginIcon.svg", icon)
        for folder in [compiled, BASE / "src/main/resources"]:
            for f in sorted(folder.rglob("*")):
                if f.is_file():
                    entry(jar, f.relative_to(folder).as_posix(), f.read_bytes())
    jar_path = tmp / "security-diff.jar"
    jar_path.write_bytes(jar_bytes.getvalue())
    gson = args.sdk / "gson.jar"
    java = [jdk("java"), "-ea", "-Dfile.encoding=UTF-8", "-cp", os.pathsep.join(map(str, [tests, jar_path, gson]))]
    subprocess.run([*java, "dev.securitydiff.idea.BridgeTest", tmp], check=True)
    subprocess.run([jdk("java"), "-ea", "-Xverify:all", "-cp", os.pathsep.join(map(str, [tests, jar_path, *deps])),
                    "dev.securitydiff.idea.DescriptorTest"], check=True)
    if args.test_only:
        return

    binary = Engine(args.binary)
    args.out.mkdir(parents=True, exist_ok=True)
    dest = args.out / f"security-diff-idea-{binary.target}.zip"
    with ZipFile(dest, "w") as archive:
        entry(archive, "security-diff/lib/security-diff.jar", jar_bytes.getvalue())
        entry(archive, "security-diff/lib/gson-2.13.2.jar", gson.read_bytes())
        entry(archive, "security-diff/THIRD_PARTY.txt",
              "Google Gson 2.13.2 | Copyright Google Inc. | Apache License 2.0 (see LICENSE.txt)\n"
              "https://github.com/google/gson\n")
        binary.add(archive, "security-diff")
    if args.smoke:
        with ZipFile(dest) as archive:
            archive.extractall(tmp)
        env = dict(os.environ, SECURITY_DIFF_HOME=str(tmp / "private"))
        subprocess.run([*java, "dev.securitydiff.idea.LiveTest", tmp / "security-diff", tmp], check=True, env=env)
    print(dest)


if __name__ == "__main__":
    p = parser("IntelliJ IDEA")
    p.add_argument("--sdk", type=Path, default=Path(os.environ.get("SECURITY_DIFF_IDEA_SDK",
                                                                  Path.home() / ".cache/security-diff-idea")))
    p.add_argument("--fetch-sdk", action="store_true", help="fetch missing, hash-pinned compile jars")
    group = p.add_mutually_exclusive_group()
    group.add_argument("--test-only", action="store_true", help="compile and test without a native binary")
    group.add_argument("--smoke", action="store_true", help="run the bundled local binary on a temporary fixture")
    with tempfile.TemporaryDirectory(prefix="security-diff-idea-") as tmp:
        build(p.parse_args(), Path(tmp))
