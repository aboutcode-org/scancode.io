# SPDX-License-Identifier: Apache-2.0
#
# http://nexb.com and https://github.com/aboutcode-org/scancode.io
# The ScanCode.io software is licensed under the Apache License version 2.0.
# Data generated with ScanCode.io is provided as-is without warranties.
# ScanCode is a trademark of nexB Inc.
#
# You may not use this software except in compliance with the License.
# You may obtain a copy of the License at: http://apache.org/licenses/LICENSE-2.0
# Unless required by applicable law or agreed to in writing, software distributed
# under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
# CONDITIONS OF ANY KIND, either express or implied. See the License for the
# specific language governing permissions and limitations under the License.
#
# Data Generated with ScanCode.io is provided on an "AS IS" BASIS, WITHOUT WARRANTIES
# OR CONDITIONS OF ANY KIND, either express or implied. No content created from
# ScanCode.io should be considered or used as legal advice. Consult an Attorney
# for any legal advice.
#
# ScanCode.io is a free software code scanning tool from nexB Inc. and others.
# Visit https://github.com/aboutcode-org/scancode.io for support and download.

import json
import logging
import os
import shutil
import subprocess
from pathlib import Path

import tomllib
from packageurl import PackageURL

from scanpipe.pipes import fetch
from scanpipe.pipes import run_command_safely

logger = logging.getLogger(__name__)

# Pinned Rust toolchain image to make builds reproducible across releases.
RUST_DOCKER_IMAGE = "rust:1.99"
RUST_DOCKER_MEMORY_LIMIT = "4g"
RUST_DOCKER_CPU_LIMIT = "2"
CONTAINER_CODEBASE_DIR = "/codebase"
CONTAINER_CARGO_HOME = "/tmp/cargo"  # noqa: S108


def build_crates(codebase_dir, cargo_toml_path):
    """
    Build the Rust crate from source in an isolated Docker container.
    Use the official Rust image for the build process.
    The image version is defined in RUST_DOCKER_IMAGE.

    Return a 3-tuple ``(success, cargo_toml_path, devel_codebase_dir)``.
    """
    to_dir = codebase_dir / "to"
    cargo_toml_path = Path(cargo_toml_path)
    build_dir = Path(to_dir)

    # Get the relative paths
    relative_cargo_toml = cargo_toml_path.relative_to(codebase_dir).as_posix()
    relative_build_dir = build_dir.relative_to(codebase_dir).as_posix()

    container_cargo_toml = f"{CONTAINER_CODEBASE_DIR}/{relative_cargo_toml}"
    container_build_dir = f"{CONTAINER_CODEBASE_DIR}/{relative_build_dir}"

    # Since we will use the .d file for deployment and development file
    # mapping, we will not require building with DWARF debug symbols. If we
    # later decide to include DWARF, we can add the following to the
    # command:
    # "--env=RUSTFLAGS=-C debuginfo=2",
    cmd = [
        shutil.which("docker"),
        "run",
        "--rm",
        f"--memory={RUST_DOCKER_MEMORY_LIMIT}",
        f"--cpus={RUST_DOCKER_CPU_LIMIT}",
    ]
    if hasattr(os, "getuid"):
        cmd.append(f"--user={os.getuid()}:{os.getgid()}")

    cmd.extend(
        [
            f"--env=CARGO_HOME={CONTAINER_CARGO_HOME}",
            f"--volume={codebase_dir}:{CONTAINER_CODEBASE_DIR}",
            f"--workdir={CONTAINER_CODEBASE_DIR}",
            RUST_DOCKER_IMAGE,
            "cargo",
            "build",
            "--release",
            f"--manifest-path={container_cargo_toml}",
            f"--target-dir={container_build_dir}",
        ]
    )

    # Conditionally add --locked if Cargo.lock exists alongside Cargo.toml
    # Many published crates don't ship a Cargo.lock. Having `--locked`
    # makes cargo fail if the lock file is missing or stale.
    cargo_lock_path = cargo_toml_path.with_name("Cargo.lock")
    if cargo_lock_path.exists():
        cmd.append("--locked")

    try:
        run_command_safely(cmd)
    except subprocess.SubprocessError as error:
        logger.warning(f"Failed to build the Rust crate in Docker: {error}")
        shutil.rmtree(to_dir, ignore_errors=True)
        return False, cargo_toml_path, codebase_dir

    # Move the development code under the /codebase/from/
    from_dir = codebase_dir / "from"
    from_dir.mkdir(exist_ok=True)
    for item in codebase_dir.iterdir():
        if item != to_dir and item != from_dir:
            shutil.move(str(item), str(from_dir / item.name))

    new_cargo_toml_path = from_dir / cargo_toml_path.relative_to(codebase_dir)
    return True, new_cargo_toml_path, from_dir


def get_repository_value_from_cargo_toml(cargo_toml_path):
    """Get the repository value from Cargo.toml."""
    with Path(cargo_toml_path).open("rb") as cargo_toml_file:
        cargo_toml = tomllib.load(cargo_toml_file)

    return cargo_toml.get("package", {}).get("repository", "")


def get_vcs_info(cargo_toml_path):
    """
    Read the ``.cargo_vcs_info.json`` file next to ``cargo_toml_path`` and
    return ``(commit_sha1, path_in_vcs)``.

    Cargo generates ``.cargo_vcs_info.json`` when publishing a crate from a
    Git repository to record the exact commit hash (``git.sha1``) and the
    crate's folder inside the repository (``path_in_vcs``).

    Return ``(None, None)`` if the file is missing or cannot be parsed.
    """
    vcs_info_path = Path(cargo_toml_path).with_name(".cargo_vcs_info.json")
    if not vcs_info_path.is_file():
        return None, None

    try:
        vcs_info = json.loads(vcs_info_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        logger.warning("Failed to parse %s", vcs_info_path)
        return None, None

    commit_sha1 = vcs_info.get("git", {}).get("sha1") or None
    path_in_vcs = vcs_info.get("path_in_vcs")
    return commit_sha1, path_in_vcs


def fetch_inputs(purl, download_directory=None):
    """Fetch the source for the given input purl."""
    purl_str = PackageURL.to_string(purl)
    purl_src_path = fetch.fetch_path(purl_str, to=download_directory)
    if not purl_src_path:
        err_msg = f"No source could be resolved for {purl}."
        raise ValueError(err_msg)
    return Path(purl_src_path)


def get_cargo_toml_path(codebase_dir, purl):
    """Return the root Cargo.toml path of the extracted ``purl`` crate."""
    path = Path(codebase_dir) / f"{purl.name}-{purl.version}" / "Cargo.toml"
    if path.exists():
        return path


def get_relative_rlib_path(rlib_path, codebase_path):
    """
    Return ``rlib_path`` relative to ``codebase_path`` or the Docker container
    mount point, or None if it cannot be resolved.
    """
    path = Path(rlib_path)
    for base in (CONTAINER_CODEBASE_DIR, codebase_path):
        try:
            return str(path.relative_to(base))
        except ValueError:
            continue


def get_rust_file_paths(location):
    """Retrieve Rust file paths from a ``.d`` dep-info file."""
    file_paths = {}
    rust_lib_path, rust_file_paths = parse_d_file(location)
    if rust_file_paths:
        file_paths["rust_file_paths"] = rust_file_paths
    return rust_lib_path, file_paths


def parse_d_file(path):
    """Parse the .d file from rust package."""
    try:
        context = Path(path).read_text()
    except OSError:
        return "", []

    cleaned_context = context.replace("\\\n", " ")

    # Invalid .d file
    if ":" not in cleaned_context:
        return "", []

    rust_lib, dep_paths = cleaned_context.split(":", 1)
    return rust_lib.strip(), dep_paths.split()


def find_crate_subdirectory(source_repo_path, purl):
    """
    Return the path to the crate subdirectory within a monorepo archive,
    or None if the crate lives at the archive root.

    The search looks for a ``Cargo.toml`` whose parent directory is named
    after the crate or the crate-version pair.
    """
    source_repo_path = Path(source_repo_path)

    # Archives usually have a single top-level directory named after the
    # repo and version, e.g. ``uselesskey-0.2.0/``. Use it as the new
    # search root when present.
    top_level_dirs = [entry for entry in source_repo_path.iterdir() if entry.is_dir()]
    if len(top_level_dirs) == 1:
        source_repo_path = top_level_dirs[0]

    # Look for a directory named after the crate, either with just the
    # crate name (``uselesskey-hmac``) or with the version added
    # (``uselesskey-hmac-0.2.0``).
    expected_crate_dir_names = {
        purl.name,
        f"{purl.name}-{purl.version}",
    }

    for cargo_toml in source_repo_path.rglob("Cargo.toml"):
        candidate_crate_dir = cargo_toml.parent
        if candidate_crate_dir.name in expected_crate_dir_names:
            return candidate_crate_dir
