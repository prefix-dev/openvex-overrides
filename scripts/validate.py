#!/usr/bin/env python3
"""Validate every override document in this repository.

Usage:
    pixi run validate [--fix] [--check-conda-forge] [FILE ...]

Without FILE arguments every conda-forge/**/*.json document is checked.
--fix rewrites formatting and product PURLs into their canonical form.
--check-conda-forge also checks that each package and listed version exists
on conda-forge, using its sharded repodata on conda.anaconda.org (needs
network access).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import re
import sys
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker
from packageurl import PackageURL
from rattler import Channel, Gateway, Platform

ROOT = Path(__file__).resolve().parent.parent
SCHEMA = json.loads((ROOT / "schema" / "override.schema.json").read_text())
ID_PREFIX = "https://github.com/prefix-dev/openvex-overrides/blob/main/"

# CEP 26 package names, subdirs and build strings.
PACKAGE_NAME = re.compile(r"^[a-z0-9_][a-z0-9_.-]*$")
SUBDIR = re.compile(r"^(noarch|[a-z0-9]+-[a-z0-9]+)$")
BUILD = re.compile(r"^[a-zA-Z0-9_.+]+$")
VERSION = re.compile(r"^([0-9]+!)?[0-9a-z_.+]+$")
VERS_CONSTRAINT = re.compile(r"^(>=|<=|!=|<|>|=)?(.+)$")
QUALIFIERS = {"build", "build_number", "subdir", "vers"}
CONDA_FORGE_SUBDIRS = [
    "noarch", "linux-64", "linux-aarch64", "linux-ppc64le",
    "osx-64", "osx-arm64", "win-64", "win-arm64",
]


def format_document(doc: dict) -> str:
    return json.dumps(doc, indent=2, ensure_ascii=False) + "\n"


def check_vers(vers: str) -> list[str]:
    if not vers.startswith("vers:conda/"):
        return [f"vers must use the conda scheme (vers:conda/...), got {vers!r}"]
    body = vers.removeprefix("vers:conda/")
    if body == "*":
        return []
    errors = []
    for constraint in body.split("|"):
        match = VERS_CONSTRAINT.match(constraint)
        if not match or not VERSION.match(match.group(2)):
            errors.append(f"invalid vers constraint {constraint!r} in {vers!r}")
    return errors


def check_product(purl: str, package: str) -> tuple[list[str], str | None]:
    """Return errors and the canonical PURL string."""
    try:
        parsed = PackageURL.from_string(purl)
    except ValueError as error:
        return [f"invalid PURL {purl!r}: {error}"], None
    errors = []
    if parsed.type != "conda" or parsed.namespace != "conda-forge":
        errors.append(f"{purl}: must start with pkg:conda/conda-forge/ (CEP 49)")
    if parsed.name != package:
        errors.append(f"{purl}: package name must be {package!r}, the document's directory")
    if parsed.subpath:
        errors.append(f"{purl}: subpaths are not supported")
    qualifiers = parsed.qualifiers or {}
    unknown = set(qualifiers) - QUALIFIERS
    if unknown:
        errors.append(f"{purl}: unsupported qualifiers {sorted(unknown)}; use {sorted(QUALIFIERS)}")
    if parsed.version and not VERSION.match(parsed.version):
        errors.append(f"{purl}: invalid conda version {parsed.version!r}")
    if "vers" in qualifiers:
        if parsed.version:
            errors.append(f"{purl}: a version and the vers qualifier are mutually exclusive (CEP 49)")
        errors.extend(f"{purl}: {e}" for e in check_vers(qualifiers["vers"]))
    if ("build" in qualifiers or "build_number" in qualifiers) and not parsed.version:
        errors.append(f"{purl}: build and build_number need an exact version")
    if "build_number" in qualifiers and not qualifiers["build_number"].isdigit():
        errors.append(f"{purl}: build_number must be a non-negative integer")
    if "build" in qualifiers and not BUILD.match(qualifiers["build"]):
        errors.append(f"{purl}: invalid build string {qualifiers['build']!r}")
    if "subdir" in qualifiers and not SUBDIR.match(qualifiers["subdir"]):
        errors.append(f"{purl}: invalid subdir {qualifiers['subdir']!r}")
    return errors, parsed.to_string()


def conda_forge_versions(packages: set[str]) -> dict[str, set[str]]:
    """Map each package to its versions on conda-forge; packages absent from it map to an empty set.

    Reads conda-forge's sharded repodata from conda.anaconda.org with py-rattler, so
    only the shards of the requested packages are downloaded.
    """
    gateway = Gateway()
    platforms = [Platform(subdir) for subdir in CONDA_FORGE_SUBDIRS]
    per_platform = asyncio.run(
        gateway.query([Channel("conda-forge")], platforms, sorted(packages), recursive=False)
    )
    versions: dict[str, set[str]] = {package: set() for package in packages}
    for records in per_platform:
        for record in records:
            name = record.name.normalized
            if name in versions:
                versions[name].add(str(record.version))
    return versions


def validate(path: Path, fix: bool, conda_forge: dict[str, set[str]] | None) -> list[str]:
    relative = path.resolve().relative_to(ROOT).as_posix()
    parts = relative.split("/")
    if len(parts) != 4 or parts[0] != "conda-forge":
        return [f"documents must live at conda-forge/<first character>/<package>/<VULN-ID>.json"]
    _, bucket, package, filename = parts
    vulnerability = filename.removesuffix(".json")
    errors = []
    if not PACKAGE_NAME.match(package):
        errors.append(f"{package!r} is not a valid conda package name")
    if bucket != package[:1]:
        errors.append(f"directory {bucket!r} must be the package's first character {package[:1]!r}")

    text = path.read_text()
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as error:
        return errors + [f"invalid JSON: {error}"]

    validator = Draft202012Validator(SCHEMA, format_checker=FormatChecker())
    for error in sorted(validator.iter_errors(doc), key=lambda e: list(e.absolute_path)):
        location = "/".join(str(p) for p in error.absolute_path) or "(document)"
        errors.append(f"{location}: {error.message}")
    if errors:
        return errors

    if doc["@id"] != ID_PREFIX + relative:
        errors.append(f"@id must be {ID_PREFIX + relative}")
    seen = set()
    for index, statement in enumerate(doc["statements"]):
        if statement["vulnerability"]["name"] != vulnerability:
            errors.append(f"statements/{index}: vulnerability.name must be {vulnerability!r}, the file name")
        for product in statement["products"]:
            product_errors, canonical = check_product(product["@id"], package)
            errors.extend(f"statements/{index}: {e}" for e in product_errors)
            if canonical and canonical != product["@id"]:
                if fix:
                    product["@id"] = canonical
                else:
                    errors.append(f"statements/{index}: write {product['@id']!r} canonically as {canonical!r}")
            if canonical in seen:
                errors.append(f"statements/{index}: product {canonical} appears more than once")
            seen.add(canonical)
            if conda_forge is not None and canonical and not product_errors:
                versions = conda_forge.get(package, set())
                version = PackageURL.from_string(canonical).version
                if not versions:
                    errors.append(f"{package!r} is not a conda-forge package")
                elif version and version not in versions:
                    errors.append(f"statements/{index}: conda-forge has no {package} {version}")

    formatted = format_document(doc)
    if formatted != text:
        if fix:
            path.write_text(formatted)
        else:
            errors.append("not canonically formatted; run `pixi run validate --fix`")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("files", nargs="*", type=Path)
    parser.add_argument("--fix", action="store_true")
    parser.add_argument("--check-conda-forge", action="store_true")
    args = parser.parse_args()

    files = args.files or sorted((ROOT / "conda-forge").glob("**/*.json"))
    stray = [p for p in (ROOT / "conda-forge").glob("**/*") if p.is_file() and p.suffix != ".json"]
    failed = False
    for path in stray:
        print(f"{path.relative_to(ROOT)}: only .json documents belong under conda-forge/")
        failed = True
    conda_forge = None
    if args.check_conda_forge:
        packages = {path.resolve().parent.name for path in files}
        conda_forge = conda_forge_versions(packages)
    for path in files:
        errors = validate(path, args.fix, conda_forge)
        for error in errors:
            print(f"{path.resolve().relative_to(ROOT)}: {error}")
        failed |= bool(errors)
    print(f"checked {len(files)} document(s): {'FAILED' if failed else 'ok'}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
