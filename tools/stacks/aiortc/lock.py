"""Writes requirements.txt: aiortc at the version oracles.tsv pins and every package it needs, each at one version,
with the sha256 of every file PyPI holds for that version, so that pip --require-hashes installs exactly this set
on any runner.

The set is resolved for the environment the stacks job runs in (CPython at the version oracles.tsv pins for python,
Linux x86-64): each requirement takes the newest release that every constraint met so far allows, and the
resolution fails if a later constraint excludes a version already taken. A release that PyPI yanked is never taken.

Usage: python3 tools/stacks/aiortc/lock.py [--verify]
  --verify  writes nothing; fails unless requirements.txt pins the aiortc of oracles.tsv, every package a pinned one
            needs in that environment is pinned at a version its constraint allows, nothing else is pinned, and every
            hash it lists is the sha256 of a file PyPI holds for that release
Needs the network (pypi.org) and the packaging module.
"""
import argparse
import json
import os
import sys
import urllib.request

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import Version

HERE = os.path.dirname(os.path.abspath(__file__))
ORACLES = os.path.join(HERE, "..", "oracles.tsv")
OUTPUT = os.path.join(HERE, "requirements.txt")


def pinned(tool):
    """Returns the version oracles.tsv pins for a tool on linux-x64."""
    with open(ORACLES, encoding="utf-8") as table:
        for line in table:
            if not line.strip() or line.startswith("#"):
                continue
            cells = line.rstrip("\n").split("\t")
            if cells[0] == "linux-x64" and cells[1] == tool:
                return cells[2]
    sys.exit(f"oracles.tsv pins no {tool} for linux-x64")


def environment(python):
    """Returns the marker environment of the stacks job: Linux x86-64, CPython at `python`."""
    env = default_environment()
    major, minor = python.split(".")[:2]
    env.update({
        "implementation_name": "cpython",
        "platform_python_implementation": "CPython",
        "implementation_version": python,
        "python_version": f"{major}.{minor}",
        "python_full_version": python,
        "os_name": "posix",
        "sys_platform": "linux",
        "platform_system": "Linux",
        "platform_machine": "x86_64",
    })
    return env


def project(name):
    """Returns PyPI's JSON description of a project."""
    with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/json", timeout=60) as response:
        return json.load(response)


def release(name, version):
    """Returns PyPI's JSON description of one release."""
    with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json", timeout=60) as response:
        return json.load(response)


def resolve(root, python):
    env = environment(python)
    constraints = {}
    chosen = {}
    queue = [Requirement(root)]
    while queue:
        requirement = queue.pop(0)
        if requirement.marker is not None and not requirement.marker.evaluate(env | {"extra": ""}):
            continue
        name = canonicalize_name(requirement.name)
        constraints.setdefault(name, SpecifierSet())
        constraints[name] &= requirement.specifier
        if name in chosen:
            if chosen[name][0] not in constraints[name]:
                sys.exit(f"{name} {chosen[name][0]} was taken before the constraint {requirement} excluded it")
            continue
        data = project(name)
        versions = []
        for text, files in data["releases"].items():
            try:
                version = Version(text)
            except ValueError:
                continue
            if version.is_prerelease or not files or all(item.get("yanked") for item in files):
                continue
            if version in constraints[name]:
                versions.append(version)
        if not versions:
            sys.exit(f"no release of {name} meets {constraints[name]}")
        version = max(versions)
        info = release(name, str(version))
        requires_python = info["info"].get("requires_python")
        if requires_python and Version(python) not in SpecifierSet(requires_python):
            sys.exit(f"{name} {version} needs Python {requires_python}")
        hashes = sorted({item["digests"]["sha256"] for item in info["urls"] if not item.get("yanked")})
        chosen[name] = (version, hashes)
        for dependency in info["info"].get("requires_dist") or []:
            queue.append(Requirement(dependency))
    return chosen


def render(chosen, aiortc, python):
    lines = [
        f"# aiortc {aiortc} and every package it needs on CPython {python}, Linux x86-64, with the sha256 of every",
        "# file PyPI holds for each version. Written by tools/stacks/aiortc/lock.py from tools/stacks/oracles.tsv;",
        "# install with pip install --require-hashes --only-binary=:all: -r tools/stacks/aiortc/requirements.txt",
    ]
    for name in sorted(chosen):
        version, hashes = chosen[name]
        lines.append(f"{name}=={version} \\")
        for index, digest in enumerate(hashes):
            lines.append(f"    --hash=sha256:{digest}" + (" \\" if index < len(hashes) - 1 else ""))
    return "\n".join(lines) + "\n"


def read_requirements():
    """Returns the versions and hashes requirements.txt pins, by canonical name."""
    pins = {}
    current = None
    with open(OUTPUT, encoding="utf-8") as requirements:
        for line in requirements:
            line = line.strip().rstrip("\\").strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("--hash=sha256:"):
                pins[current][1].append(line[len("--hash=sha256:"):])
                continue
            name, _, version = line.partition("==")
            current = canonicalize_name(name)
            pins[current] = (Version(version), [])
    return pins


def verify(aiortc, python):
    env = environment(python)
    pins = read_requirements()
    problems = []
    root = canonicalize_name("aiortc")
    if root not in pins or pins[root][0] != Version(aiortc):
        problems.append(f"aiortc is not pinned at {aiortc}")
    needed = {root}
    for name, (version, hashes) in pins.items():
        info = release(name, str(version))
        files = {item["digests"]["sha256"] for item in info["urls"]}
        unknown = sorted(set(hashes) - files)
        if unknown:
            problems.append(f"{name} {version}: hashes PyPI does not hold: {unknown}")
        if not hashes:
            problems.append(f"{name} {version}: no hash")
        for dependency in info["info"].get("requires_dist") or []:
            requirement = Requirement(dependency)
            if requirement.marker is not None and not requirement.marker.evaluate(env | {"extra": ""}):
                continue
            dependency_name = canonicalize_name(requirement.name)
            needed.add(dependency_name)
            if dependency_name not in pins:
                problems.append(f"{name} needs {requirement}, which is not pinned")
            elif pins[dependency_name][0] not in requirement.specifier:
                problems.append(f"{name} needs {requirement}, pinned at {pins[dependency_name][0]}")
    for name in sorted(set(pins) - needed):
        problems.append(f"{name} is pinned but nothing needs it")
    if problems:
        sys.exit("requirements.txt does not hold:\n  " + "\n  ".join(problems))
    print(f"requirements.txt pins aiortc {aiortc} and the {len(pins) - 1} packages it needs on CPython {python}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--verify", action="store_true")
    arguments = parser.parse_args()
    aiortc = pinned("aiortc")
    python = pinned("python")
    if arguments.verify:
        verify(aiortc, python)
        return
    text = render(resolve(f"aiortc=={aiortc}", python), aiortc, python)
    with open(OUTPUT, "w", encoding="utf-8", newline="\n") as output:
        output.write(text)
    print(f"wrote {OUTPUT}")


if __name__ == "__main__":
    main()
