# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""Regression tests enforcing minimum versions of security-sensitive deps.

These tests guard against accidentally pinning a dependency to a version
with a known published CVE. They parse project metadata directly rather
than importing the package, so they can run without the dependency being
installed.
"""

from __future__ import annotations

import re
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python < 3.11
    import tomli as tomllib  # type: ignore[no-redef]

from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import Version

REPO_ROOT = Path(__file__).resolve().parents[2]
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
BASE_REQUIREMENTS_PATH = REPO_ROOT / "requirements" / "base.txt"


def _load_dependencies() -> dict[str, SpecifierSet]:
    with PYPROJECT_PATH.open("rb") as f:
        data = tomllib.load(f)
    deps: dict[str, SpecifierSet] = {}
    for dep in data["project"]["dependencies"]:
        req = Requirement(dep)
        deps[req.name.lower()] = req.specifier
    return deps


def _minimum_allowed(specifier: SpecifierSet) -> Version | None:
    """Return the lowest version allowed by a specifier with a `>=` bound."""
    for spec in specifier:
        if spec.operator in (">=", "=="):
            return Version(spec.version)
    return None


def test_pyarrow_minimum_version_excludes_cve_pysec_2024_161() -> None:
    """pyarrow < 17.0.0 is vulnerable to PYSEC-2024-161 (IPC/Parquet RCE).

    Ensure both the declared lower bound in pyproject.toml and the pinned
    version in requirements/base.txt are at or above the patched release.
    """
    patched = Version("17.0.0")

    specifier = _load_dependencies()["pyarrow"]
    declared_minimum = _minimum_allowed(specifier)
    assert declared_minimum is not None, (
        "pyarrow must declare a lower bound in pyproject.toml"
    )
    assert declared_minimum >= patched, (
        f"pyarrow lower bound {declared_minimum} is below the patched version "
        f"{patched} for PYSEC-2024-161"
    )

    pin_pattern = re.compile(r"^pyarrow==([^\s;]+)", re.MULTILINE)
    match = pin_pattern.search(BASE_REQUIREMENTS_PATH.read_text())
    assert match is not None, "pyarrow must be pinned in requirements/base.txt"
    pinned_version = Version(match.group(1))
    assert pinned_version >= patched, (
        f"pyarrow pinned version {pinned_version} in requirements/base.txt is "
        f"below the patched version {patched} for PYSEC-2024-161"
    )
