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
import logging
import tempfile
from pathlib import Path
from urllib.parse import quote

import requests
from packageurl.contrib import url2purl
from packageurl.contrib.purl2url import get_repo_download_url_by_package_type

from scanpipe.pipes import fetch
from scanpipe.pipes import scancode
from scanpipe.settings import scanpipe_settings

logger = logging.getLogger(__name__)

# Version tag prefixes to try, in order.
VERSION_TAG_PREFIXES = ["", "v", "V", "release-", "RELEASE-", "v-", "V-"]


def get_src_repo_download_url(repository_url, version, commit_sha1=None):
    """Return a 2-tuple ``(download_url, warning)``."""
    if not repository_url:
        return None, "No source repository URL found in Cargo.toml."

    download_url = get_download_url(repository_url, version, commit_sha1)
    if not download_url:
        return None, (
            "Not able to determine the source repository download URL from Cargo.toml."
        )

    return download_url, None


def download_src_repo(download_url, download_directory=None):
    """Download the source repository archive and return its local path."""
    try:
        return fetch.fetch_url(url=download_url, to=download_directory).path
    except (ValueError, requests.RequestException):
        logger.warning("Failed to download source repository: %s", download_url)


def get_download_url(homepage_url, version, commit_sha1=None):
    """Return the source repository archive download URL for ``homepage_url``."""
    purl = url2purl.get_purl(homepage_url)
    if not purl or purl.type not in ("github", "gitlab", "bitbucket"):
        return

    if commit_sha1:
        version = commit_sha1
    else:
        # There is an issue where the version may have a different prefix.
        # For example, version can have the following prefixes:
        # ["v", "V", "release-", "RELEASE-", "v-", "V-"]
        clarified_version = clarify_version_tag(
            purl.type, purl.namespace, purl.name, version
        )
        if clarified_version:
            version = clarified_version

    return get_repo_download_url_by_package_type(
        type=purl.type,
        namespace=purl.namespace,
        name=purl.name,
        version=version,
    )


def _build_tag_api_url(repo_type, namespace, name, tag):
    """Build the API URL to verify the version tag."""
    encoded_tag = quote(str(tag), safe="")
    if repo_type == "github":
        encoded_namespace = quote(str(namespace), safe="")
        encoded_name = quote(str(name), safe="")
        return (
            f"https://api.github.com/repos/{encoded_namespace}/{encoded_name}"
            f"/git/ref/tags/{encoded_tag}"
        )
    if repo_type == "gitlab":
        ns = namespace or ""
        project_path = quote(f"{ns}/{name}".strip("/"), safe="")
        return (
            f"https://gitlab.com/api/v4/projects/{project_path}"
            f"/repository/tags/{encoded_tag}"
        )


def clarify_version_tag(repo_type, namespace, name, version):
    """Use github/gitlab API to verify the version tag."""
    headers = {}
    if repo_type == "github":
        github_token = scanpipe_settings.GITHUB_TOKEN
        if github_token:
            headers["Authorization"] = f"token {github_token}"
    elif repo_type == "gitlab":
        gitlab_token = scanpipe_settings.GITLAB_TOKEN
        if gitlab_token:
            headers["PRIVATE-TOKEN"] = gitlab_token
    else:
        return

    for prefix in VERSION_TAG_PREFIXES:
        potential_tag = f"{prefix}{version}"
        url = _build_tag_api_url(repo_type, namespace, name, potential_tag)

        try:
            response = requests.get(url, headers=headers, timeout=10)
        except requests.RequestException:
            continue
        if response.status_code == 200:
            return potential_tag
        if response.status_code in (403, 429):
            logger.warning(
                "Rate limited by %s API while checking tag %s.",
                repo_type,
                potential_tag,
            )
            return


def compute_sha1(file_path):
    """Compute the SHA1 hash of a file."""
    try:
        with open(file_path, "rb") as f:
            return hashlib.file_digest(f, "sha1").hexdigest()
    except OSError:
        return


def get_all_files(base_dir):
    """
    Walk a directory and returns a dictionary mapping relative paths
    to their filename and SHA1 hash.
    """
    file_map = {}
    base_dir = Path(base_dir)
    for full_path in base_dir.rglob("*"):
        if not full_path.is_file():
            continue
        hash = compute_sha1(full_path)
        rel_path = Path(full_path).relative_to(base_dir).as_posix()
        file_map[rel_path] = {"name": full_path.name, "hash": hash}
    return file_map


def get_all_files_from_resources(resources, base_path_prefix=""):
    """
    Build a file map from a ``CodebaseResource`` queryset using the SHA1
    already stored in the database.

    Return the same structure as get_all_files().
    """
    file_map = {}
    for resource in resources:
        if not resource.sha1:
            continue
        rel_path = resource.path.removeprefix(base_path_prefix)
        file_map[rel_path] = {
            "name": Path(resource.path).name,
            "hash": resource.sha1,
        }
    return file_map


def consolidate_unmatched(all_files, unmatched_files):
    """
    Consolidate the unmatched files. If all files in a directory are
    unmatched, report the directory instead of individual files.
    Returns a list of tuples: (path, is_directory)
    """
    matched_files = set(all_files) - set(unmatched_files)

    # Find every parent directory that contains at least one matched file.
    directories_with_matches = set()
    for file_path in matched_files:
        for parent in Path(file_path).parents:
            parent_str = parent.as_posix()
            if parent_str != ".":
                directories_with_matches.add(parent_str)

    consolidated_results = set()

    # For each unmatched file, check if it belongs to a fully unmatched directory.
    for file_path in unmatched_files:
        path_obj = Path(file_path)
        target_path = file_path
        is_directory = False

        # Check from top to bottom
        for parent in reversed(path_obj.parents):
            current_dir = parent.as_posix()
            if current_dir == ".":
                continue

            if current_dir not in directories_with_matches:
                target_path = current_dir
                is_directory = True
                break  # Stop at the highest possible unmatched directory level

        consolidated_results.add((target_path, is_directory))

    # Convert the set to a list and sort it
    results_list = list(consolidated_results)
    results_list.sort()

    return results_list


def compare_directories(input_files, source_repo):
    """Compare the ``input_files`` mapping against the ``source_repo`` directory."""
    repo_files = get_all_files(source_repo)

    matched_count = 0

    mismatches = {"mismatches": [], "input_source_only": [], "source_repo_only": []}

    repo_unmatched = {path: data for path, data in repo_files.items()}
    input_unmatched = {}

    for input_path, input_data in input_files.items():
        if input_path in repo_files:
            if input_data["hash"] == repo_files[input_path]["hash"]:
                matched_count += 1
            else:
                mismatches["mismatches"].append(f"[File] {input_path}")
            del repo_unmatched[input_path]
        else:
            input_unmatched[input_path] = input_data

    repo_by_hash_name = {}
    for path, data in repo_unmatched.items():
        key = (data["hash"], data["name"])
        if key not in repo_by_hash_name:
            repo_by_hash_name[key] = []
        repo_by_hash_name[key].append(path)

    still_unmatched_input = {}

    for input_path, input_data in input_unmatched.items():
        hash_name_key = (input_data["hash"], input_data["name"])

        if hash_name_key in repo_by_hash_name and repo_by_hash_name[hash_name_key]:
            repo_match_path = repo_by_hash_name[hash_name_key].pop(0)
            matched_count += 1
            del repo_unmatched[repo_match_path]
        else:
            still_unmatched_input[input_path] = input_data

    input_consolidated = consolidate_unmatched(
        input_files.keys(), still_unmatched_input.keys()
    )
    for path, is_directory in input_consolidated:
        item_type = "Directory" if is_directory else "File"
        mismatches["input_source_only"].append(f"[{item_type}] {path}")

    repo_consolidated = consolidate_unmatched(repo_files.keys(), repo_unmatched.keys())
    for path, is_directory in repo_consolidated:
        item_type = "Directory" if is_directory else "File"
        mismatches["source_repo_only"].append(f"[{item_type}] {path}")

    return matched_count, mismatches


def get_source_crate_resources(project, purl):
    """
    Return a 2-tuple ``(resources, base_path_prefix)`` for the crate source
    files in ``project``.
    """
    crate_dir = f"{purl.name}-{purl.version}/"
    from_resources = project.codebaseresources.files().from_codebase()
    if from_resources.exists():
        return from_resources, f"from/{crate_dir}"
    return project.codebaseresources.files(), crate_dir


def _unwrap_single_root_dir(directory):
    """
    If ``directory`` contains only one subfolder (for example, the top-level
    folder created when extracting a GitHub archive), return that subfolder.
    Otherwise, return ``directory`` as-is.
    """
    directory = Path(directory)
    entries = list(directory.iterdir())
    if len(entries) == 1 and entries[0].is_dir():
        return entries[0]
    return directory


def compare_src_repo_with_codebase(
    project,
    purl,
    src_repo_path,
    path_in_vcs=None,
    find_crate_subdir=None,
):
    """
    Extract ``src_repo_path`` into a temporary directory, narrow to the crate
    directory when applicable, and compare it against the crate source files
    stored in ``project``.

    Return ``(matched_count, mismatches)``.
    """
    source_resources, base_path_prefix = get_source_crate_resources(project, purl)
    input_files = get_all_files_from_resources(
        source_resources.has_value("sha1"),
        base_path_prefix,
    )

    with tempfile.TemporaryDirectory() as tmp_dir:
        extract_errors = scancode.extract_archive(src_repo_path, tmp_dir)
        for resource_location, errors in extract_errors.items():
            project.add_error(
                description="\n".join(errors),
                model="extract_archive",
                details={"filename": str(Path(resource_location).name)},
            )

        repo_dir = _unwrap_single_root_dir(tmp_dir)

        if path_in_vcs:
            candidate = (repo_dir / path_in_vcs).resolve()
            if candidate.is_relative_to(repo_dir.resolve()) and candidate.is_dir():
                repo_dir = candidate
        elif path_in_vcs is None and find_crate_subdir:
            if crate_subdir := find_crate_subdir(repo_dir, purl):
                repo_dir = crate_subdir

        return compare_directories(input_files, repo_dir)


def update_comparison_summary(
    project,
    purl,
    src_repo_url,
    matched_count,
    mismatches,
):
    package = project.discoveredpackages.filter(
        name=purl.name, version=purl.version
    ).first()
    if not package:
        project.add_warning(
            description=(
                f"Could not find a discovered package matching {purl.name} "
                f"{purl.version} to attach the summary."
            ),
            model="source_repo",
        )
        return

    source_resources, _ = get_source_crate_resources(project, purl)
    summary_dict = {
        "input_source": str(purl),
        "compare_source_repository_url": str(src_repo_url),
        "total_matching_files": matched_count,
        "total_files_in_source_crate": source_resources.count(),
        "mismatches": mismatches,
    }
    package.update_extra_data({"comparison_summary": summary_dict})
