# SPDX-License-Identifier: Apache-2.0
#
# http://nexb.com and https://github.com/nexB/scancode.io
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
# Visit https://github.com/nexB/scancode.io for support and download.

import hashlib
import tarfile
import tempfile
from pathlib import Path
from unittest import mock

from django.test import TestCase
from django.test import override_settings

from packageurl import PackageURL

from scanpipe.pipes import rust
from scanpipe.pipes import source_repo
from scanpipe.tests import make_package
from scanpipe.tests import make_project
from scanpipe.tests import make_resource_file


class ScanPipeSourceRepoTest(TestCase):
    def _write(self, base, rel_path, content):
        path = Path(base) / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        return path

    def _make_tar_gz(self, archive_path, files):
        with tempfile.TemporaryDirectory() as staging:
            staging_dir = Path(staging)
            for rel_path, content in files.items():
                self._write(staging_dir, rel_path, content)
            with tarfile.open(archive_path, "w:gz") as tar:
                for item in staging_dir.iterdir():
                    tar.add(item, arcname=item.name)

    @mock.patch("scanpipe.pipes.source_repo.fetch.fetch_url")
    def test_scanpipe_pipes_source_repo_download_src_repo_success(self, mock_fetch):
        mock_fetch.return_value.path = "/test/downloaded_repo"
        result = source_repo.download_src_repo(
            "https://example.com/repo.zip", "/downloads"
        )
        self.assertEqual(result, "/test/downloaded_repo")

    @mock.patch("scanpipe.pipes.source_repo.fetch.fetch_url")
    def test_scanpipe_pipes_source_repo_download_src_repo_failure(self, mock_fetch):
        mock_fetch.side_effect = ValueError("Invalid URL")
        result = source_repo.download_src_repo("invalid_url")
        self.assertIsNone(result)

    @mock.patch("scanpipe.pipes.source_repo.get_repo_download_url_by_package_type")
    @mock.patch("scanpipe.pipes.source_repo.clarify_version_tag")
    def test_scanpipe_pipes_source_repo_get_download_url(
        self, mock_clarify, mock_get_repo_url
    ):
        mock_clarify.return_value = "v1.0.0"
        mock_get_repo_url.return_value = (
            "https://github.com/namespace/repo_name/archive/v1.0.0.zip"
        )

        url = "https://github.com/namespace/repo_name"
        result = source_repo.get_download_url(url, "1.0.0")
        self.assertEqual(
            result, "https://github.com/namespace/repo_name/archive/v1.0.0.zip"
        )

    @mock.patch("scanpipe.pipes.source_repo.clarify_version_tag")
    def test_scanpipe_pipes_source_repo_get_download_url_with_commit_sha1(
        self, mock_clarify
    ):
        sha1 = "aac209a68b2d56f36b17f6d247f1610751225750"
        result = source_repo.get_download_url(
            "https://github.com/rust-random/rand",
            "0.7.2",
            commit_sha1=sha1,
        )
        self.assertEqual(
            result,
            f"https://github.com/rust-random/rand/archive/{sha1}.tar.gz",
        )
        mock_clarify.assert_not_called()

    @override_settings(SCANPIPE={"GITHUB_TOKEN": "gh-secret"})
    @mock.patch("scanpipe.pipes.source_repo.requests.get")
    def test_scanpipe_pipes_source_repo_clarify_version_tag(self, mock_get):
        # Simulate 2 requests which the first returns 404 and the second
        # returns 200
        mock_get.side_effect = [
            mock.Mock(status_code=404),
            mock.Mock(status_code=200),
        ]

        result = source_repo.clarify_version_tag("github", "namespace", "name", "1.0.0")
        self.assertEqual(result, "v1.0.0")
        self.assertEqual(mock_get.call_count, 2)
        self.assertEqual(
            mock_get.call_args_list[0].kwargs["headers"],
            {"Authorization": "token gh-secret"},
        )

    def test_scanpipe_pipes_source_repo_get_all_files(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            self._write(tmp_dir, "file1.txt", b"hello")
            self._write(tmp_dir, "tmp/file2.txt", b"world")

            file_map = source_repo.get_all_files(tmp_dir)
            self.assertIn("file1.txt", file_map)
            self.assertIn("tmp/file2.txt", file_map)
            self.assertEqual(file_map["file1.txt"]["name"], "file1.txt")
            self.assertIsNotNone(file_map["file1.txt"]["hash"])

    def test_scanpipe_pipes_source_repo_get_all_files_from_resources(self):
        resource_1 = mock.Mock(path="from/rand-0.7.2/src/lib.rs", sha1="aaa111")
        resource_2 = mock.Mock(path="from/rand-0.7.2/Cargo.toml", sha1="bbb222")

        file_map = source_repo.get_all_files_from_resources(
            [resource_1, resource_2],
            base_path_prefix="from/rand-0.7.2/",
        )

        self.assertEqual(
            file_map,
            {
                "src/lib.rs": {"name": "lib.rs", "hash": "aaa111"},
                "Cargo.toml": {"name": "Cargo.toml", "hash": "bbb222"},
            },
        )

    def test_scanpipe_pipes_source_repo_consolidate_unmatched(self):
        all_files = ["src/main.py", "src/utils.py", "docs/readme.md", "docs/install.md"]
        unmatched_files = ["docs/readme.md", "docs/install.md", "src/utils.py"]

        result = source_repo.consolidate_unmatched(all_files, unmatched_files)

        # 'docs' directory is entirely unmatched.
        # 'src/utils.py' is unmatched, but 'src' has a matched file ('main.py').
        expected = [("docs", True), ("src/utils.py", False)]
        self.assertEqual(result, sorted(expected))

    def test_scanpipe_pipes_source_repo_compare_directories_prebuilt_input_files(self):
        with tempfile.TemporaryDirectory() as repo_dir:
            self._write(repo_dir, "a.txt", b"hello")
            self._write(repo_dir, "sub/b.txt", b"world")

            repo_hash_a = hashlib.sha1(b"hello", usedforsecurity=False).hexdigest()
            repo_hash_b = hashlib.sha1(b"world", usedforsecurity=False).hexdigest()

            input_files = {
                "a.txt": {"name": "a.txt", "hash": repo_hash_a},
                "sub/b.txt": {"name": "b.txt", "hash": repo_hash_b},
            }

            matched_count, mismatches = source_repo.compare_directories(
                input_files, repo_dir
            )

        self.assertEqual(matched_count, 2)
        self.assertEqual(mismatches["mismatches"], [])
        self.assertEqual(mismatches["input_source_only"], [])
        self.assertEqual(mismatches["source_repo_only"], [])

    def test_scanpipe_pipes_source_repo_compare_directories_reports_content_mismatch(
        self,
    ):
        with tempfile.TemporaryDirectory() as repo_dir:
            self._write(repo_dir, "a.txt", b"different")

            input_files = {
                "a.txt": {
                    "name": "a.txt",
                    "hash": hashlib.sha1(b"hello", usedforsecurity=False).hexdigest(),
                },
            }

            matched_count, mismatches = source_repo.compare_directories(
                input_files, repo_dir
            )

        self.assertEqual(matched_count, 0)
        self.assertEqual(mismatches["mismatches"], ["[File] a.txt"])

    def test_scanpipe_pipes_source_repo_compare_directories_reports_input_only(self):
        with tempfile.TemporaryDirectory() as repo_dir:
            input_files = {
                "only_in_input.txt": {
                    "name": "only_in_input.txt",
                    "hash": hashlib.sha1(b"x", usedforsecurity=False).hexdigest(),
                },
            }
            matched_count, mismatches = source_repo.compare_directories(
                input_files, repo_dir
            )

        self.assertEqual(matched_count, 0)
        self.assertIn("[File] only_in_input.txt", mismatches["input_source_only"])

    def test_scanpipe_pipes_source_repo_compare_directories_reports_repo_only(self):
        with tempfile.TemporaryDirectory() as repo_dir:
            self._write(repo_dir, "only_in_repo.txt", b"hello")

            matched_count, mismatches = source_repo.compare_directories({}, repo_dir)

        self.assertEqual(matched_count, 0)
        self.assertIn("[File] only_in_repo.txt", mismatches["source_repo_only"])

    def test_scanpipe_pipes_source_repo_compare_with_codebase_real_layout(self):
        project = make_project()
        purl = PackageURL.from_string("pkg:cargo/rand@0.7.2")

        cargo_bytes = b'[package]\nname = "rand"\nversion = "0.7.2"\n'
        crate_lib_bytes = b"pub fn crate_version() {}\n"
        repo_lib_bytes = b"pub fn repo_version() {}\n"

        make_resource_file(
            project,
            path="from/rand-0.7.2/Cargo.toml",
            sha1=hashlib.sha1(cargo_bytes, usedforsecurity=False).hexdigest(),
        )
        make_resource_file(
            project,
            path="from/rand-0.7.2/src/lib.rs",
            sha1=hashlib.sha1(crate_lib_bytes, usedforsecurity=False).hexdigest(),
        )

        make_resource_file(
            project,
            path="to/release/librand.rlib",
            sha1=hashlib.sha1(b"rlib", usedforsecurity=False).hexdigest(),
        )

        with tempfile.TemporaryDirectory() as tmp_dir:
            archive_path = Path(tmp_dir) / "rand.tar.gz"
            self._make_tar_gz(
                archive_path,
                {
                    "rand-aac209/Cargo.toml": cargo_bytes,
                    "rand-aac209/src/lib.rs": repo_lib_bytes,
                    "rand-aac209/benches/bench.rs": b"fn bench() {}\n",
                },
            )

            matched_count, mismatches = source_repo.compare_src_repo_with_codebase(
                project=project,
                purl=purl,
                src_repo_path=archive_path,
                path_in_vcs="",
                find_crate_subdir=rust.find_crate_subdirectory,
            )

        self.assertEqual(matched_count, 1)
        self.assertEqual(mismatches["mismatches"], ["[File] src/lib.rs"])
        self.assertEqual(mismatches["input_source_only"], [])
        self.assertEqual(mismatches["source_repo_only"], ["[Directory] benches"])

    def test_scanpipe_pipes_source_repo_compare_with_codebase_without_from_tag(self):
        project = make_project()
        purl = PackageURL.from_string("pkg:cargo/rand@0.7.2")
        lib_bytes = b"pub fn same() {}\n"

        make_resource_file(
            project,
            path="rand-0.7.2/src/lib.rs",
            sha1=hashlib.sha1(lib_bytes, usedforsecurity=False).hexdigest(),
        )

        with tempfile.TemporaryDirectory() as tmp_dir:
            archive_path = Path(tmp_dir) / "rand.tar.gz"
            self._make_tar_gz(
                archive_path,
                {"rand-0.7.2/src/lib.rs": lib_bytes},
            )

            matched_count, mismatches = source_repo.compare_src_repo_with_codebase(
                project=project,
                purl=purl,
                src_repo_path=archive_path,
                path_in_vcs="",
            )

        self.assertEqual(matched_count, 1)
        self.assertEqual(mismatches["mismatches"], [])
        self.assertEqual(mismatches["input_source_only"], [])
        self.assertEqual(mismatches["source_repo_only"], [])

    def test_scanpipe_pipes_source_repo_compare_with_codebase_monorepo_path_in_vcs(
        self,
    ):
        project = make_project()
        purl = PackageURL.from_string("pkg:cargo/uselesskey-hmac@0.2.0")
        lib_bytes = b"pub fn hmac() {}\n"

        make_resource_file(
            project,
            path="from/uselesskey-hmac-0.2.0/src/lib.rs",
            sha1=hashlib.sha1(lib_bytes, usedforsecurity=False).hexdigest(),
        )

        with tempfile.TemporaryDirectory() as tmp_dir:
            archive_path = Path(tmp_dir) / "uselesskey.tar.gz"
            self._make_tar_gz(
                archive_path,
                {
                    "uselesskey-abc123/Cargo.toml": b"[workspace]\n",
                    "uselesskey-abc123/crates/other/src/lib.rs": b"// other\n",
                    "uselesskey-abc123/crates/uselesskey-hmac/src/lib.rs": lib_bytes,
                },
            )

            matched_count, mismatches = source_repo.compare_src_repo_with_codebase(
                project=project,
                purl=purl,
                src_repo_path=archive_path,
                path_in_vcs="crates/uselesskey-hmac",
            )

        self.assertEqual(matched_count, 1)
        self.assertEqual(mismatches["mismatches"], [])
        self.assertEqual(mismatches["input_source_only"], [])
        self.assertEqual(mismatches["source_repo_only"], [])

    def test_scanpipe_pipes_source_repo_update_comparison_summary_found(self):
        project = make_project()
        purl = PackageURL.from_string("pkg:cargo/rand@0.7.2")
        package = make_package(project, package_url=str(purl))
        make_resource_file(project, path="from/rand-0.7.2/Cargo.toml")
        make_resource_file(project, path="from/rand-0.7.2/src/lib.rs")
        make_resource_file(project, path="to/release/librand.rlib")

        source_repo.update_comparison_summary(
            project=project,
            purl=purl,
            src_repo_url="https://github.com/rust-random/rand/archive/0.7.2.tar.gz",
            matched_count=2,
            mismatches={
                "mismatches": [],
                "input_source_only": [],
                "source_repo_only": [],
            },
        )

        package.refresh_from_db()
        summary = package.extra_data["comparison_summary"]
        self.assertEqual(summary["input_source"], "pkg:cargo/rand@0.7.2")
        self.assertEqual(summary["total_matching_files"], 2)
        self.assertEqual(summary["total_files_in_source_crate"], 2)

    def test_scanpipe_pipes_source_repo_update_comparison_summary_missing_package(self):
        project = make_project()
        purl = PackageURL.from_string("pkg:cargo/rand@0.7.2")

        source_repo.update_comparison_summary(
            project=project,
            purl=purl,
            src_repo_url="https://github.com/rust-random/rand/archive/0.7.2.tar.gz",
            matched_count=0,
            mismatches={},
        )

        self.assertEqual(project.projectmessages.count(), 1)
        self.assertIn(
            "Could not find a discovered package",
            project.projectmessages.get().description,
        )

    def test_scanpipe_pipes_source_repo_get_src_repo_download_url_missing_repo_url(
        self,
    ):
        url, warning = source_repo.get_src_repo_download_url(
            repository_url="", version="1.0.0"
        )
        self.assertIsNone(url)
        self.assertEqual(warning, "No source repository URL found in Cargo.toml.")

    @mock.patch("scanpipe.pipes.source_repo.get_download_url")
    def test_scanpipe_pipes_source_repo_get_src_repo_download_url_unresolvable(
        self, mock_get_download_url
    ):
        mock_get_download_url.return_value = None
        url, warning = source_repo.get_src_repo_download_url(
            repository_url="https://example.com/unknown",
            version="1.0.0",
        )
        self.assertIsNone(url)
        self.assertIn("Not able to determine", warning)

    @mock.patch("scanpipe.pipes.source_repo.get_download_url")
    def test_scanpipe_pipes_source_repo_get_src_repo_download_url_success(
        self, mock_get_download_url
    ):
        mock_get_download_url.return_value = "https://example.com/archive.zip"
        url, warning = source_repo.get_src_repo_download_url(
            repository_url="https://github.com/ns/repo",
            version="1.0.0",
            commit_sha1="deadbeef",
        )
        self.assertEqual(url, "https://example.com/archive.zip")
        self.assertIsNone(warning)
