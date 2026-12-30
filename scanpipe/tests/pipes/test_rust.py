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

import json
import os
import subprocess
import tempfile
from pathlib import Path
from unittest import mock

from django.test import TestCase

from packageurl import PackageURL

from scanpipe.pipes import rust


class ScanPipeRustPipesTest(TestCase):
    def test_scanpipe_pipes_rust_get_cargo_toml_path_found(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            base = Path(tmp_dir)
            crate_dir = base / "test-1.0.0"
            crate_dir.mkdir()
            cargo_toml = crate_dir / "Cargo.toml"
            cargo_toml.touch()

            purl = PackageURL.from_string("pkg:cargo/test@1.0.0")
            found_path = rust.get_cargo_toml_path(base, purl)
            self.assertEqual(found_path, cargo_toml)

    def test_scanpipe_pipes_rust_get_cargo_toml_path_not_found(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            base = Path(tmp_dir)
            purl = PackageURL.from_string("pkg:cargo/test@1.0.0")
            found_path = rust.get_cargo_toml_path(base, purl)
            self.assertIsNone(found_path)

    @mock.patch("pathlib.Path.open", new_callable=mock.mock_open)
    @mock.patch("scanpipe.pipes.rust.tomllib.load")
    def test_scanpipe_pipes_rust_get_repository_value_from_cargo_toml_success(
        self, mock_tomllib_load, mock_file_open
    ):
        mock_tomllib_load.return_value = {
            "package": {"repository": "https://github.com/owner/repo"}
        }
        repo_url = rust.get_repository_value_from_cargo_toml("Cargo.toml")
        self.assertEqual(repo_url, "https://github.com/owner/repo")

    def test_scanpipe_pipes_rust_get_repository_value_from_cargo_toml_missing(self):
        with self.assertRaises(FileNotFoundError):
            rust.get_repository_value_from_cargo_toml("/nonexistent/Cargo.toml")

    def test_scanpipe_pipes_rust_get_vcs_info_present(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            crate_dir = Path(tmp_dir)
            cargo_toml = crate_dir / "Cargo.toml"
            cargo_toml.touch()
            (crate_dir / ".cargo_vcs_info.json").write_text(
                json.dumps(
                    {
                        "git": {"sha1": "aac209a68b2d56f36b17f6d247f1610751225750"},
                        "path_in_vcs": "crates/uselesskey-hmac",
                    }
                )
            )
            sha1, path_in_vcs = rust.get_vcs_info(cargo_toml)
            self.assertEqual(sha1, "aac209a68b2d56f36b17f6d247f1610751225750")
            self.assertEqual(path_in_vcs, "crates/uselesskey-hmac")

    def test_scanpipe_pipes_rust_get_vcs_info_missing_and_invalid(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            crate_dir = Path(tmp_dir)
            cargo_toml = crate_dir / "Cargo.toml"
            cargo_toml.touch()
            self.assertEqual(rust.get_vcs_info(cargo_toml), (None, None))

            (crate_dir / ".cargo_vcs_info.json").write_text("{not valid json")
            self.assertEqual(rust.get_vcs_info(cargo_toml), (None, None))

    @mock.patch("scanpipe.pipes.rust.shutil.which", return_value="/usr/bin/docker")
    @mock.patch("scanpipe.pipes.rust.run_command_safely")
    def test_scanpipe_pipes_rust_build_crates_success(self, mock_run_cmd, mock_which):
        with tempfile.TemporaryDirectory() as temp_dir:
            base_path = Path(temp_dir)
            cargo_path = base_path / "Cargo.toml"
            cargo_path.touch()
            other_file = base_path / "src_file.rs"
            other_file.touch()

            # Since run_command_safely is mocked, Cargo won't create the
            # 'to' dir automatically
            (base_path / "to").mkdir()

            success, new_cargo_toml_path, new_devel_dir = rust.build_crates(
                base_path, cargo_path
            )
            self.assertTrue(success)
            self.assertTrue((base_path / "to").exists())
            self.assertTrue((base_path / "from").exists())
            self.assertTrue((base_path / "from" / "src_file.rs").exists())
            self.assertEqual(new_devel_dir, base_path / "from")
            self.assertEqual(new_cargo_toml_path, base_path / "from" / "Cargo.toml")

            cmd = mock_run_cmd.call_args.args[0]
            self.assertEqual(cmd[0], "/usr/bin/docker")
            self.assertIn(f"--memory={rust.RUST_DOCKER_MEMORY_LIMIT}", cmd)
            self.assertIn(f"--cpus={rust.RUST_DOCKER_CPU_LIMIT}", cmd)
            self.assertIn(f"--env=CARGO_HOME={rust.CONTAINER_CARGO_HOME}", cmd)
            self.assertIn(f"--volume={base_path}:/codebase", cmd)
            self.assertIn("--workdir=/codebase", cmd)
            self.assertIn("--manifest-path=/codebase/Cargo.toml", cmd)
            self.assertIn("--target-dir=/codebase/to", cmd)
            if hasattr(os, "getuid"):
                self.assertIn(f"--user={os.getuid()}:{os.getgid()}", cmd)
            self.assertNotIn("--locked", cmd)

    @mock.patch("scanpipe.pipes.rust.shutil.which", return_value="/usr/bin/docker")
    @mock.patch("scanpipe.pipes.rust.run_command_safely")
    def test_scanpipe_pipes_rust_build_crates_with_cargo_lock(
        self, mock_run_cmd, mock_which
    ):
        with tempfile.TemporaryDirectory() as temp_dir:
            base_path = Path(temp_dir)
            cargo_path = base_path / "Cargo.toml"
            cargo_path.touch()
            (base_path / "Cargo.lock").touch()

            success, _, _ = rust.build_crates(base_path, cargo_path)
            self.assertTrue(success)
            cmd = mock_run_cmd.call_args.args[0]
            self.assertIn("--locked", cmd)

    @mock.patch("scanpipe.pipes.rust.shutil.which", return_value="/usr/bin/docker")
    @mock.patch("scanpipe.pipes.rust.run_command_safely")
    def test_scanpipe_pipes_rust_build_crates_failure(self, mock_run_cmd, mock_which):
        mock_run_cmd.side_effect = subprocess.SubprocessError("build failed")

        with tempfile.TemporaryDirectory() as temp_dir:
            base_path = Path(temp_dir)
            cargo_path = base_path / "Cargo.toml"
            cargo_path.touch()
            (base_path / "to").mkdir()

            success, returned_cargo_toml, returned_devel_dir = rust.build_crates(
                base_path, cargo_path
            )
            self.assertFalse(success)
            self.assertEqual(returned_cargo_toml, cargo_path)
            self.assertEqual(returned_devel_dir, base_path)

    def test_scanpipe_pipes_rust_get_relative_rlib_path(self):
        codebase = Path("/workspace/project/codebase")
        self.assertEqual(
            rust.get_relative_rlib_path("/codebase/to/release/librand.rlib", codebase),
            "to/release/librand.rlib",
        )
        self.assertEqual(
            rust.get_relative_rlib_path(
                "/workspace/project/codebase/to/release/librand.rlib", codebase
            ),
            "to/release/librand.rlib",
        )
        self.assertIsNone(
            rust.get_relative_rlib_path("/other/path/librand.rlib", codebase)
        )

    def test_scanpipe_pipes_rust_parse_d_file_valid(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            d_file = Path(tmp_dir) / "test.d"
            d_file.write_text("/codebase/to/release/libtest.rlib: /src/a.rs /src/b.rs")
            rust_lib_path, file_paths = rust.parse_d_file(d_file)
            self.assertEqual(rust_lib_path, "/codebase/to/release/libtest.rlib")
            self.assertEqual(file_paths, ["/src/a.rs", "/src/b.rs"])

    def test_scanpipe_pipes_rust_parse_d_file_invalid_no_colon(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            d_file = Path(tmp_dir) / "test.d"
            d_file.write_text("not a valid .d file")
            rust_lib_path, file_paths = rust.parse_d_file(d_file)
            self.assertEqual(rust_lib_path, "")
            self.assertEqual(file_paths, [])

    def test_scanpipe_pipes_rust_parse_d_file_missing_file(self):
        rust_lib_path, file_paths = rust.parse_d_file("/nonexistent/file.d")
        self.assertEqual(rust_lib_path, "")
        self.assertEqual(file_paths, [])

    def test_scanpipe_pipes_rust_get_rust_file_paths(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            d_file = Path(tmp_dir) / "test.d"
            d_file.write_text("/codebase/lib.rlib: /src/a.rs /src/b.rs")
            rust_lib_path, paths = rust.get_rust_file_paths(d_file)
            self.assertEqual(rust_lib_path, "/codebase/lib.rlib")
            self.assertEqual(paths, {"rust_file_paths": ["/src/a.rs", "/src/b.rs"]})

    def test_scanpipe_pipes_rust_get_rust_file_paths_empty(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            d_file = Path(tmp_dir) / "test.d"
            d_file.write_text("")
            rust_lib_path, paths = rust.get_rust_file_paths(d_file)
            self.assertEqual(rust_lib_path, "")
            self.assertEqual(paths, {})

    def test_scanpipe_pipes_rust_find_crate_subdirectory_at_root(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo = Path(tmp_dir) / "repo-0.2.0"
            crate_dir = repo / "uselesskey-hmac"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").touch()

            purl = PackageURL.from_string("pkg:cargo/uselesskey-hmac@0.2.0")
            result = rust.find_crate_subdirectory(repo, purl)
            self.assertEqual(result, crate_dir)

    def test_scanpipe_pipes_rust_find_crate_subdirectory_monorepo(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo = Path(tmp_dir) / "repo-0.2.0"
            crate_dir = repo / "crates" / "uselesskey-hmac"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").touch()
            # Workspace manifest
            (repo / "Cargo.toml").touch()

            purl = PackageURL.from_string("pkg:cargo/uselesskey-hmac@0.2.0")
            result = rust.find_crate_subdirectory(repo, purl)
            self.assertEqual(result, crate_dir)

    def test_scanpipe_pipes_rust_find_crate_subdirectory_not_found(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo = Path(tmp_dir) / "repo-0.2.0"
            repo.mkdir()
            (repo / "unrelated").mkdir()

            purl = PackageURL.from_string("pkg:cargo/uselesskey-hmac@0.2.0")
            result = rust.find_crate_subdirectory(repo, purl)
            self.assertIsNone(result)

    def test_scanpipe_pipes_rust_find_crate_subdirectory_crate_name_with_version(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            repo = Path(tmp_dir) / "repo"
            crate_dir = repo / "uselesskey-hmac-0.2.0"
            crate_dir.mkdir(parents=True)
            (crate_dir / "Cargo.toml").touch()

            purl = PackageURL.from_string("pkg:cargo/uselesskey-hmac@0.2.0")
            result = rust.find_crate_subdirectory(repo, purl)
            self.assertEqual(result, crate_dir)

    @mock.patch("scanpipe.pipes.rust.fetch.fetch_path")
    def test_scanpipe_pipes_rust_fetch_inputs_success(self, mock_fetch_path):
        purl = PackageURL.from_string("pkg:cargo/rand@0.7.2")
        mock_fetch_path.return_value = "/safe/rand-0.7.2.crate"

        result = rust.fetch_inputs(purl, "/downloads")

        self.assertEqual(Path("/safe/rand-0.7.2.crate"), result)
        mock_fetch_path.assert_called_once_with("pkg:cargo/rand@0.7.2", to="/downloads")

    @mock.patch("scanpipe.pipes.rust.fetch.fetch_path")
    def test_scanpipe_pipes_rust_fetch_inputs_fail(self, mock_fetch_path):
        purl = PackageURL.from_string("pkg:cargo/does-not-exist@1.0")
        mock_fetch_path.return_value = None

        with self.assertRaises(ValueError) as err:
            rust.fetch_inputs(purl)

        expected = "No source could be resolved for pkg:cargo/does-not-exist@1.0."
        self.assertEqual(expected, str(err.exception))
