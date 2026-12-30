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

import gzip
import json
import shutil
import tempfile
from pathlib import Path
from unittest import mock

from django.test import TestCase

import git

from scanpipe.pipes import rust
from scanpipe.tests import make_package
from scanpipe.tests import make_project
from scanpipe.tests import make_resource_file

COMMIT = "7bcb37cdb3399977658c8b52d2441d37e42e48f2"


class ScanPipeRustPipesTest(TestCase):
    def setUp(self):
        self.project = make_project()
        self.package = make_package(
            self.project,
            "pkg:cargo/demo@1.0.0",
            extracted_license_statement="MIT OR Apache-2.0",
            declared_license_expression="mit OR apache-2.0",
            vcs_url="https://github.com/org/demo/tree/main/demo",
            datafile_paths=["demo-1.0.0/Cargo.toml"],
        )
        self.published_crates = [(self.package, "demo-1.0.0/")]

    def make_crate_file(self, path, content):
        """Create a file of the crate."""
        location = self.project.codebase_path / "demo-1.0.0" / path
        location.parent.mkdir(parents=True, exist_ok=True)
        location.write_text(content)

    def make_vcs_info(self, commit=COMMIT):
        vcs_info = {"git": {"sha1": commit}, "path_in_vcs": "demo"}
        self.make_crate_file(".cargo_vcs_info.json", json.dumps(vcs_info))

    def assert_origin_check_skipped(self, expected_reason):
        with mock.patch("scanpipe.pipes.fetch.git.Repo.clone_from") as mock_clone_from:
            rust.check_crate_origins(self.project, self.published_crates)
        mock_clone_from.assert_not_called()

        self.package.refresh_from_db()
        self.assertEqual({}, self.package.extra_data)
        message = self.project.projectmessages.get()
        self.assertEqual("warning", message.severity)
        self.assertEqual(
            f"{expected_reason} Origin check of pkg:cargo/demo@1.0.0 skipped.",
            message.description,
        )

    def test_scanpipe_rust_get_published_crates(self):
        make_package(
            self.project,
            "pkg:cargo/workspace-member@1.0.0",
            datafile_paths=["repository/member/Cargo.toml"],
        )
        make_resource_file(self.project, "demo-1.0.0/Cargo.toml")
        make_resource_file(self.project, "repository/member/Cargo.toml")
        self.assertEqual([], rust.get_published_crates(self.project))
        message = self.project.projectmessages.get()
        self.assertEqual(
            "No published Rust crate found in the project.", message.description
        )

        make_resource_file(self.project, "demo-1.0.0/Cargo.toml.orig")
        self.assertEqual(self.published_crates, rust.get_published_crates(self.project))
        self.assertEqual(1, self.project.projectmessages.count())

    def test_scanpipe_rust_check_crate_licenses(self):
        detected_licenses = [
            ("demo-1.0.0/LICENSE-MIT", "mit"),
            ("demo-1.0.0/Cargo.toml", "unicode"),
            ("demo-1.0.0/Cargo.toml.orig", "unicode"),
            ("demo-1.0.0/tables/LICENSE-UNICODE", "unicode-dfs-2016"),
            ("other-1.0.0/LICENSE", "gpl-3.0"),
        ]
        for path, license_expression in detected_licenses:
            make_resource_file(
                self.project, path, detected_license_expression=license_expression
            )
        make_resource_file(
            self.project,
            "demo-1.0.0/README.md",
            is_readme=True,
            detected_license_expression="bsd-new",
        )

        rust.check_crate_licenses(self.project, self.published_crates)
        self.package.refresh_from_db()
        self.assertEqual(
            {"uncovered_licenses": ["unicode-dfs-2016"]}, self.package.extra_data
        )

    def test_scanpipe_rust_check_crate_licenses_no_declared_license(self):
        # The declared license expression comes from the LICENSE file.
        self.package.update(extracted_license_statement="")
        rust.check_crate_licenses(self.project, self.published_crates)

        self.assertEqual({}, self.package.extra_data)
        message = self.project.projectmessages.get()
        self.assertEqual(
            "No license field in the Cargo.toml of pkg:cargo/demo@1.0.0, "
            "license check skipped.",
            message.description,
        )

    @mock.patch("scanpipe.pipes.rust.fetch.fetch_git_repo")
    def test_scanpipe_rust_check_crate_origins(self, mock_fetch_git_repo):
        self.make_vcs_info()
        self.make_crate_file("Cargo.toml", "generated by cargo")
        self.make_crate_file("Cargo.lock", "generated by cargo")
        self.make_crate_file("Cargo.toml.orig", "manifest")
        self.make_crate_file("LICENSE", "license")
        self.make_crate_file("src/empty.rs", "")
        self.make_crate_file("src/lib.rs", "code")
        self.make_crate_file("src/windows.rs", "first\r\nsecond\r\n")
        self.make_crate_file("src/modified.rs", "code with a payload")
        self.make_crate_file("build.rs", "added")
        self.make_crate_file("linked.txt", "outside")
        self.make_crate_file("COPYING", "license")
        archive_path = self.project.codebase_path / "demo-1.0.0/tests/data.tar.gz"
        archive_path.parent.mkdir()
        archive_path.write_bytes(gzip.compress(b"archive"))
        self.make_crate_file("tests/data.tar.gz-extract/a/data.txt", "extracted")
        # Not extracted from an archive, and not part of a scan.
        self.make_crate_file("src-extract/payload.rs", "added")
        self.make_crate_file("LICENSE-extract/payload.rs", "added")
        self.make_crate_file("vendor-extract/payload.rs", "added")
        self.make_crate_file("src/CVS/mod.rs", "added")

        repository_files = {
            "demo/Cargo.toml": "manifest",
            "demo/src/lib.rs": "code",
            "demo/src/empty.rs": "",
            "demo/src/modified.rs": "code",
            "demo/src/windows.rs": "first\nsecond\n",
            # The same content with another name.
            "demo/tests/data.txt": "added",
            # Moved by cargo to the root of the crate.
            "LICENSE": "license",
        }

        with tempfile.TemporaryDirectory() as temp_dir:
            outside_file = Path(temp_dir) / "outside.txt"
            outside_file.write_text("outside")
            repository_path = Path(temp_dir) / "repository"
            for path, content in repository_files.items():
                location = repository_path / path
                location.parent.mkdir(parents=True, exist_ok=True)
                location.write_text(content)
            shutil.copy(archive_path, repository_path)
            (repository_path / "linked.txt").symlink_to(outside_file)
            (repository_path / "COPYING").symlink_to("LICENSE")

            mock_fetch_git_repo.return_value = mock.Mock(path=repository_path)
            rust.check_crate_origins(self.project, self.published_crates)

        fetch_kwargs = mock_fetch_git_repo.call_args.kwargs
        self.assertEqual("https://github.com/org/demo", fetch_kwargs["url"])
        self.assertEqual(COMMIT, fetch_kwargs["commit"])
        self.assertTrue(fetch_kwargs["fetch_submodules"])
        self.assertEqual([], list(self.project.tmp_path.iterdir()))

        self.package.refresh_from_db()
        expected = [
            "demo-1.0.0/LICENSE-extract/payload.rs",
            "demo-1.0.0/build.rs",
            "demo-1.0.0/linked.txt",
            "demo-1.0.0/src-extract/payload.rs",
            "demo-1.0.0/src/CVS/mod.rs",
            "demo-1.0.0/src/modified.rs",
            "demo-1.0.0/vendor-extract/payload.rs",
        ]
        self.assertEqual({"files_not_in_repository": expected}, self.package.extra_data)

    # The first chunk ends between the "\r" and the "\n".
    @mock.patch("scanpipe.pipes.rust.CHUNK_SIZE", 6)
    def test_scanpipe_rust_get_content_sha256(self):
        path = self.project.tmp_path / "file.rs"
        path.write_bytes(b"first\nsecond\n")
        expected = rust.get_content_sha256(path)

        path.write_bytes(b"first\r\nsecond\r\n")
        self.assertEqual(expected, rust.get_content_sha256(path))
        path.write_bytes(b"first\rsecond\r")
        self.assertNotEqual(expected, rust.get_content_sha256(path))

    @mock.patch("scanpipe.pipes.rust.ORIGIN_CHECK_MAX_COUNT", 1)
    @mock.patch("scanpipe.pipes.rust.get_files_not_in_repository", return_value=[])
    def test_scanpipe_rust_check_crate_origins_max_count(self, mock_get_files):
        rust.check_crate_origins(self.project, self.published_crates * 2)
        mock_get_files.assert_called_once()
        message = self.project.projectmessages.get()
        self.assertEqual(
            "Origin check limited to the first 1 crates.", message.description
        )

    def test_scanpipe_rust_check_crate_origins_no_repository(self):
        self.package.update(vcs_url="")
        self.assert_origin_check_skipped("No repository in Cargo.toml.")

    def test_scanpipe_rust_check_crate_origins_no_commit(self):
        self.assert_origin_check_skipped("No commit recorded in the crate.")

    def test_scanpipe_rust_check_crate_origins_invalid_commit(self):
        self.make_vcs_info(commit="--upload-pack=touch /tmp/payload")
        self.assert_origin_check_skipped("Invalid commit recorded in the crate.")

    def test_scanpipe_rust_check_crate_origins_invalid_vcs_info(self):
        self.make_crate_file(".cargo_vcs_info.json", "[]")
        self.assert_origin_check_skipped("Invalid commit recorded in the crate.")

    def test_scanpipe_rust_check_crate_origins_nested_vcs_info(self):
        self.make_crate_file(".cargo_vcs_info.json", "[" * 200_000)
        self.assert_origin_check_skipped("Invalid commit recorded in the crate.")

    def test_scanpipe_rust_check_crate_origins_private_repository_host(self):
        self.make_vcs_info()
        self.package.update(vcs_url="http://127.0.0.1/org/demo")
        self.assert_origin_check_skipped(
            f"Commit {COMMIT} is not in a branch or tag of the repository, "
            f"or cannot be fetched with its submodules."
        )

    @mock.patch("scanpipe.pipes.rust.fetch.fetch_git_repo")
    def test_scanpipe_rust_check_crate_origins_fetch_error(self, mock_fetch_git_repo):
        self.make_vcs_info()
        mock_fetch_git_repo.side_effect = git.GitCommandError("fetch", 128, "SECRET")
        self.assert_origin_check_skipped(
            f"Commit {COMMIT} is not in a branch or tag of the repository, "
            f"or cannot be fetched with its submodules."
        )

    def test_scanpipe_rust_get_repository_url(self):
        expected_url_by_vcs_url = {
            "https://github.com/org/repo": "https://github.com/org/repo",
            "https://github.com/org/repo.git": "https://github.com/org/repo.git",
            "https://github.com/org/repo/tree/main/a/b": "https://github.com/org/repo",
            "https://github.com/org/repo?token=a#readme": "https://github.com/org/repo",
            "https://gitlab.com/a/b/c/-/tree/main/d": "https://gitlab.com/a/b/c",
            "https://codeberg.org/org/repo/src/branch/main/a": (
                "https://codeberg.org/org/repo"
            ),
        }
        for vcs_url, expected_url in expected_url_by_vcs_url.items():
            self.assertEqual(expected_url, rust.get_repository_url(vcs_url))
