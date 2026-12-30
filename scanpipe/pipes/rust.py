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

import hashlib
import json
import re
import tempfile
from pathlib import Path

from django.db.models import Q

import git
from extractcode import EXTRACT_SUFFIX

from scanpipe.pipes import compliance
from scanpipe.pipes import fetch
from scanpipe.pipes.input import is_archive

COMMIT_REGEX = re.compile(r"[0-9a-f]{40}")

# The end of a URL that is not part of the repository URL: a query, a fragment, or the
# path of a directory on GitHub, GitLab, and Gitea.
REPOSITORY_URL_SUFFIX_REGEX = re.compile(r"([?#]|/(-/)?(tree|src/branch)/).*")

# The files written by cargo in the published crates, not part of the repository.
CARGO_GENERATED_FILES = {".cargo_vcs_info.json", "Cargo.lock", "Cargo.toml"}

# Maximum number of characters read in a .cargo_vcs_info.json file.
VCS_INFO_MAX_LENGTH = 1000

# Number of bytes read at once to compute the checksum of a file.
CHUNK_SIZE = 1024 * 1024

# Maximum number of crates compared with their repository, as each one is a clone.
ORIGIN_CHECK_MAX_COUNT = 50


class CrateOriginError(Exception):
    """The files of a crate cannot be compared with its source repository."""


def get_published_crates(project):
    """
    Return the ``project`` crates as (package, directory path) tuples. The packages
    of a Rust repository are not included: only cargo adds a ``Cargo.toml.orig`` file,
    when a crate is published.
    """
    original_manifests = project.codebaseresources.files().filter(
        name="Cargo.toml.orig"
    )
    original_manifest_paths = set(original_manifests.values_list("path", flat=True))

    published_crates = [
        (package, datafile_path.removesuffix("Cargo.toml"))
        for package in project.discoveredpackages.filter(type="cargo")
        for datafile_path in package.datafile_paths
        if f"{datafile_path}.orig" in original_manifest_paths
    ]
    if not published_crates:
        project.add_warning(
            description="No published Rust crate found in the project.",
            model="get_published_crates",
        )
    return published_crates


def check_crate_licenses(project, published_crates):
    """
    Store in the extra data of each crate package the licenses detected in its files
    but not declared in its ``Cargo.toml``.
    """
    for package, crate_path in published_crates:
        # Without a license in Cargo.toml, the declared license expression comes from
        # the license files.
        if not package.extracted_license_statement:
            project.add_warning(
                description=(
                    f"No license field in the Cargo.toml of {package}, "
                    f"license check skipped."
                ),
                model="check_crate_licenses",
                object_instance=package,
            )
            continue

        # The manifests declare the license, and a README also describes the licenses
        # of the dependencies and contributions.
        crate_resources = project.codebaseresources.filter(path__startswith=crate_path)
        resources = crate_resources.exclude(
            Q(name__in=["Cargo.toml", "Cargo.toml.orig"]) | Q(is_readme=True)
        )
        uncovered_licenses = compliance.get_uncovered_license_keys(
            resources, package.declared_license_expression
        )
        package.update_extra_data({"uncovered_licenses": uncovered_licenses})


def check_crate_origins(project, published_crates, logger=None):
    """
    Store in the extra data of each crate package the paths of its files that are not
    in its source repository, at the commit the crate was published from.
    """
    if len(published_crates) > ORIGIN_CHECK_MAX_COUNT:
        project.add_warning(
            description=(
                f"Origin check limited to the first {ORIGIN_CHECK_MAX_COUNT} crates."
            ),
            model="check_crate_origins",
        )

    for package, crate_path in published_crates[:ORIGIN_CHECK_MAX_COUNT]:
        if logger:
            logger(f"Comparing {package} with its source repository")

        try:
            files_not_in_repository = get_files_not_in_repository(
                project, package, crate_path
            )
        except CrateOriginError as error:
            project.add_warning(
                description=f"{error} Origin check of {package} skipped.",
                model="check_crate_origins",
                object_instance=package,
            )
            continue

        package.update_extra_data({"files_not_in_repository": files_not_in_repository})


def get_files_not_in_repository(project, package, crate_path):
    """
    Return the sorted paths of the ``package`` crate files without a file of the same
    name and content in its source repository.
    """
    if not package.vcs_url:
        raise CrateOriginError("No repository in Cargo.toml.")

    commit = get_crate_commit(project, crate_path)
    crate_files = get_crate_files(project, crate_path)
    file_names = {name for name, _ in crate_files.values()}

    with tempfile.TemporaryDirectory(dir=project.tmp_path) as temp_directory:
        try:
            download = fetch.fetch_git_repo(
                url=get_repository_url(package.vcs_url),
                to=temp_directory,
                fetch_submodules=True,
                commit=commit,
            )
        except (ValueError, git.GitCommandError) as error:
            # The error can include the credentials of the URL.
            raise CrateOriginError(
                f"Commit {commit} is not in a branch or tag of the repository, "
                f"or cannot be fetched with its submodules."
            ) from error

        repository_files = get_repository_files(download.path, file_names)

    return sorted(
        path
        for path, name_and_sha256 in crate_files.items()
        if name_and_sha256 not in repository_files
    )


def get_crate_commit(project, crate_path):
    """Return the Git commit recorded by cargo when the crate was published."""
    vcs_info_path = project.codebase_path / crate_path / ".cargo_vcs_info.json"
    if not vcs_info_path.is_file() or not project.is_in_codebase(vcs_info_path):
        raise CrateOriginError("No commit recorded in the crate.")

    try:
        with vcs_info_path.open() as vcs_info_file:
            vcs_info = json.loads(vcs_info_file.read(VCS_INFO_MAX_LENGTH))
        commit = vcs_info["git"]["sha1"]
    except (OSError, ValueError, KeyError, TypeError):
        commit = ""

    if not COMMIT_REGEX.fullmatch(str(commit)):
        raise CrateOriginError("Invalid commit recorded in the crate.")
    return commit


def get_repository_url(vcs_url):
    """Return the repository URL of a ``vcs_url`` that can target a directory."""
    return REPOSITORY_URL_SUFFIX_REGEX.sub("", vcs_url)


def get_files(directory):
    """Yield the files of a directory, without the symlinks to a file outside of it."""
    resolved_directory = directory.resolve()
    for path in directory.rglob("*"):
        if path.is_file() and path.resolve().is_relative_to(resolved_directory):
            yield path


def get_content_sha256(path):
    """
    Return the SHA256 of a file content, regardless of its line endings: Git can convert
    them on Windows, and the crate is published with the converted files.
    """
    content_hash = hashlib.sha256()
    with path.open("rb") as file:
        while chunk := file.read(CHUNK_SIZE):
            is_split_line_ending = chunk.endswith(b"\r") and file.peek(1)[:1] == b"\n"
            if is_split_line_ending:
                chunk = chunk.removesuffix(b"\r")
            content_hash.update(chunk.replace(b"\r\n", b"\n"))
    return content_hash.hexdigest()


def is_extracted_from_archive(crate_directory, file_path):
    """
    Return True if the file was extracted from an archive of the crate. The name of the
    directory is not enough, as a crate can include a ``src-extract`` directory.
    """
    archive_paths = [
        crate_directory / str(parent).removesuffix(EXTRACT_SUFFIX)
        for parent in file_path.parents
        if parent.name.endswith(EXTRACT_SUFFIX)
    ]
    return any(path.is_file() and is_archive(path) for path in archive_paths)


def get_crate_files(project, crate_path):
    """
    Return the crate files as a mapping of path to (name, SHA256), without the files
    generated by cargo, nor the ones extracted from the archives of the crate.
    """
    crate_directory = project.codebase_path / crate_path
    crate_files = {}
    # Not using the resources, as a scan ignores some files, such as a CVS directory.
    for path in get_files(crate_directory):
        file_path = path.relative_to(crate_directory)
        is_generated = str(file_path) in CARGO_GENERATED_FILES
        if is_generated or is_extracted_from_archive(crate_directory, file_path):
            continue

        # The Cargo.toml of the repository, renamed by cargo.
        is_original_manifest = str(file_path) == "Cargo.toml.orig"
        name = "Cargo.toml" if is_original_manifest else path.name
        crate_files[f"{crate_path}{file_path}"] = (name, get_content_sha256(path))
    return crate_files


def get_repository_files(repository_path, file_names):
    """
    Return the (name, SHA256) of the repository files having one of the ``file_names``.
    The location is not compared: cargo moves some files, such as the README and
    license of a workspace, to the root of the crate.
    """
    return {
        (path.name, get_content_sha256(path))
        for path in get_files(Path(repository_path))
        if path.name in file_names
    }
