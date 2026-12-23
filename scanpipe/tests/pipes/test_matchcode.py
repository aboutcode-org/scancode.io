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
from collections import defaultdict
from pathlib import Path
from unittest import mock

from django.core.management import call_command
from django.test import TestCase

from scanpipe.models import AbstractTaskFieldsModel
from scanpipe.models import CodebaseResource
from scanpipe.models import OriginMatch
from scanpipe.models import Project
from scanpipe.pipes import matchcode
from scanpipe.pipes.input import copy_input
from scanpipe.tests import make_resource_directory
from scanpipe.tests import make_resource_file

SIX_16_SHA1 = "d2b72496fefbd26201ecc94881e42bb0ac6e3374"


class MatchCodePipesTest(TestCase):
    data = Path(__file__).parent.parent / "data"

    def setUp(self):
        self.project1 = Project.objects.create(name="Analysis")

    def make_scheduler_resource(self, path):
        """Create a resource at ``path`` with the scheduler.js fixture content."""
        resource = make_resource_file(self.project1, path)
        resource.location_path.parent.mkdir(parents=True, exist_ok=True)
        scheduler_location = self.data / "find-origins" / "scheduler.js"
        resource.location_path.write_text(scheduler_location.read_text())
        return resource

    def test_scanpipe_pipes_matchcode_fingerprint_codebase_directories(self):
        fixtures = self.data / "asgiref" / "asgiref-3.3.0_fixtures.json"
        call_command("loaddata", fixtures, **{"verbosity": 0})
        project = Project.objects.get(name="asgiref")

        matchcode.fingerprint_codebase_directories(project)
        directory = project.codebaseresources.get(
            path="asgiref-3.3.0-py3-none-any.whl-extract"
        )
        expected_directory_fingerprints = {
            "directory_content": "0000000ef11d2819221282031466c11a367bba72",
            "directory_structure": "0000000e0e30a50b5eb8c495f880c087325e6062",
        }
        self.assertEqual(expected_directory_fingerprints, directory.extra_data)

    @mock.patch("scanpipe.pipes.matchcode.request_post")
    @mock.patch("scanpipe.pipes.matchcode.is_available")
    def test_scanpipe_pipes_matchcode_send_project_json_to_matchcode(
        self, mock_is_available, mock_request_post
    ):
        mock_is_available.return_value = True

        def mock_request_post_return(url, files, timeout):
            request_post_response_loc = (
                self.data
                / "matchcode"
                / "match_to_matchcode"
                / "request_post_response.json"
            )
            with open(request_post_response_loc) as f:
                return json.load(f)

        mock_request_post.side_effect = mock_request_post_return

        # The returned links are requested with the credentials: they are rebuilt on
        # the configured host, not on the host of the response.
        api_url = "https://matchcode.example/api/"
        match_url, run_url = matchcode.send_project_json_to_matchcode(
            self.project1, api_url=api_url
        )
        expected_match_url = f"{api_url}matching/65bf1e6d-6bff-4841-9c9b-db5cf25edfa7/"
        expected_run_url = f"{api_url}runs/52b2930d-6e85-4b3e-ba3e-17dd9a618650/"
        self.assertEqual(expected_match_url, match_url)
        self.assertEqual(expected_run_url, run_url)

    @mock.patch("scanpipe.pipes.matchcode.request_post")
    def test_scanpipe_pipes_matchcode_send_project_json_to_matchcode_failed_request(
        self, mock_request_post
    ):
        mock_request_post.return_value = None
        with self.assertRaises(matchcode.MatchCodeIOException) as context:
            matchcode.send_project_json_to_matchcode(self.project1)
        self.assertEqual("Invalid response from MatchCode.io", str(context.exception))

    @mock.patch("scanpipe.pipes.matchcode.request_post")
    def test_scanpipe_pipes_matchcode_send_project_json_to_matchcode_outside_link(
        self, mock_request_post
    ):
        outside_url = "https://matchcode.example/api/../admin/"
        mock_request_post.return_value = {
            "url": outside_url,
            "runs": [{"url": "https://matchcode.example/api/runs/1/"}],
        }
        expected = f"Link outside of the service API: {outside_url}"
        with self.assertRaisesMessage(matchcode.MatchCodeIOException, expected):
            matchcode.send_project_json_to_matchcode(
                self.project1, api_url="https://matchcode.example/api/"
            )

    @mock.patch("scanpipe.pipes.matchcode.request_get")
    @mock.patch("scanpipe.pipes.matchcode.is_available")
    def test_scanpipe_pipes_matchcode_get_run_url_status(
        self, mock_is_available, mock_request_get
    ):
        mock_is_available.return_value = True

        request_get_check_response_loc = (
            self.data
            / "matchcode"
            / "match_to_matchcode"
            / "request_get_check_response.json"
        )
        with open(request_get_check_response_loc) as f:
            mock_request_get_check_return = json.load(f)

        mock_request_get.side_effect = [
            mock_request_get_check_return,
        ]

        run_url = "http://192.168.1.12/api/runs/52b2930d-6e85-4b3e-ba3e-17dd9a618650/"
        status = matchcode.get_run_url_status(run_url)

        self.assertEqual("success", status)

    @mock.patch("scanpipe.pipes.matchcode.request_get")
    @mock.patch("scanpipe.pipes.matchcode.is_available")
    def test_scanpipe_pipes_matchcode_poll_run_url_status(
        self, mock_is_available, mock_request_get
    ):
        run_status = AbstractTaskFieldsModel.Status

        mock_is_available.return_value = True

        # Success
        run_url = "http://192.168.1.12/api/runs/52b2930d-6e85-4b3e-ba3e-17dd9a618650/"
        mock_request_get.side_effect = [
            {
                "url": run_url,
                "status": run_status.NOT_STARTED,
            },
            {
                "url": run_url,
                "status": run_status.QUEUED,
            },
            {
                "url": run_url,
                "status": run_status.RUNNING,
            },
            {
                "url": run_url,
                "status": run_status.SUCCESS,
            },
        ]
        return_value = matchcode.poll_run_url_status(run_url, sleep=0)
        self.assertEqual(True, return_value)

        # Failure
        mock_request_get.side_effect = [
            {
                "url": run_url,
                "status": run_status.NOT_STARTED,
            },
            {
                "url": run_url,
                "status": run_status.QUEUED,
            },
            {
                "url": run_url,
                "status": run_status.RUNNING,
            },
            {
                "url": run_url,
                "status": run_status.FAILURE,
                "log": "failure message",
            },
            {
                "url": run_url,
                "status": run_status.FAILURE,
                "log": "failure message",
            },
        ]
        with self.assertRaises(matchcode.MatchCodeIOException) as context:
            matchcode.poll_run_url_status(run_url, sleep=0)
        self.assertTrue("failure message" in str(context.exception))

        # Stopped
        mock_request_get.side_effect = [
            {
                "url": run_url,
                "status": run_status.NOT_STARTED,
            },
            {
                "url": run_url,
                "status": run_status.QUEUED,
            },
            {
                "url": run_url,
                "status": run_status.RUNNING,
            },
            {
                "url": run_url,
                "status": run_status.STOPPED,
                "log": "stop message",
            },
            {
                "url": run_url,
                "status": run_status.STOPPED,
                "log": "stop message",
            },
        ]
        with self.assertRaises(matchcode.MatchCodeIOException) as context:
            matchcode.poll_run_url_status(run_url, sleep=0)
        self.assertTrue("stop message" in str(context.exception))

        # Stale
        mock_request_get.side_effect = [
            {
                "url": run_url,
                "status": run_status.NOT_STARTED,
            },
            {
                "url": run_url,
                "status": run_status.QUEUED,
            },
            {
                "url": run_url,
                "status": run_status.RUNNING,
            },
            {
                "url": run_url,
                "status": run_status.STALE,
                "log": "stale message",
            },
            {
                "url": run_url,
                "status": run_status.STALE,
                "log": "stale message",
            },
        ]
        with self.assertRaises(matchcode.MatchCodeIOException) as context:
            matchcode.poll_run_url_status(run_url, sleep=0)
        self.assertTrue("stale message" in str(context.exception))

    def test_scanpipe_pipes_matchcode_map_match_results(self):
        request_post_response_loc = (
            self.data
            / "matchcode"
            / "match_to_matchcode"
            / "request_get_results_response.json"
        )
        with open(request_post_response_loc) as f:
            match_results = json.load(f)

        resource_paths_by_package_uids = matchcode.map_match_results(match_results)
        expected = defaultdict(list)
        expected_package_uid = (
            "pkg:maven/org.elasticsearch/elasticsearch-x-content@7.17.9"
            "?classifier=sources&uuid=a8814800-8120-4f50-ba4f-08c443ccda8e"
        )
        expected[expected_package_uid].append(
            "elasticsearch-x-content-7.17.9-sources.jar"
        )
        self.assertEqual(expected, resource_paths_by_package_uids)

    def test_scanpipe_pipes_matchcode_create_packages_from_match_results(self):
        r1 = make_resource_file(
            self.project1,
            path="elasticsearch-x-content-7.17.9-sources.jar",
            sha1="30d21add57abe04beece3f28a079671dbc9043e4",
        )
        r2 = make_resource_file(
            self.project1,
            path="something-else.json",
            sha1="deadbeef",
        )

        request_get_results_response_loc = (
            self.data
            / "matchcode"
            / "match_to_matchcode"
            / "request_get_results_response.json"
        )
        with open(request_get_results_response_loc) as f:
            match_results = json.load(f)

        self.assertEqual(0, self.project1.discoveredpackages.all().count())
        self.assertFalse(0, len(r1.for_packages))
        self.assertFalse(0, len(r2.for_packages))

        matchcode.create_packages_from_match_results(self.project1, match_results)

        self.assertEqual(1, self.project1.discoveredpackages.all().count())
        package = self.project1.discoveredpackages.first()
        self.assertEqual([package.package_uid], r1.for_packages)
        # This resource should not have a Package match
        self.assertFalse(0, len(r2.for_packages))

    def test_scanpipe_pipes_matchcode_create_packages_from_match_results_line_by_pos(
        self,
    ):
        snippet_file = make_resource_file(self.project1, "words.txt")
        snippet_file.location_path.write_text("alpha beta\ngamma\n")
        binary_file = make_resource_file(self.project1, "lib.so")
        binary_file.location_path.write_bytes(b"\x7fELF\xff\xfe")

        matched_snippets = [{"package": "pkg:npm/ms@2.1.3", "resource": "index.js"}]
        match_results = {
            "files": [
                {
                    "path": "words.txt",
                    "type": "file",
                    "extra_data": {"matched_snippets": matched_snippets},
                },
                {
                    "path": "lib.so",
                    "type": "file",
                    "extra_data": {"dwarf_compiled_paths": ["lib.c"]},
                },
            ]
        }
        matchcode.create_packages_from_match_results(self.project1, match_results)

        snippet_file.refresh_from_db()
        expected = {"0": 1, "1": 1, "2": 2}
        self.assertEqual(expected, snippet_file.extra_data["line_by_pos"])
        binary_file.refresh_from_db()
        expected = {"dwarf_compiled_paths": ["lib.c"]}
        self.assertEqual(expected, binary_file.extra_data)

    def test_scanpipe_pipes_matchcode_create_match_results_url(self):
        match_url = (
            "http://192.168.1.12/api/matching/65bf1e6d-6bff-4841-9c9b-db5cf25edfa7/"
        )
        expected_match_url = "http://192.168.1.12/api/matching/65bf1e6d-6bff-4841-9c9b-db5cf25edfa7/results/"
        self.assertEqual(
            expected_match_url, matchcode.create_match_results_url(match_url)
        )

    @mock.patch("scanpipe.pipes.matchcode.request_get")
    @mock.patch("scanpipe.pipes.matchcode.is_available")
    def test_scanpipe_pipes_matchcode_get_match_results(
        self, mock_is_available, mock_request_get
    ):
        mock_is_available.return_value = True
        request_get_results_response_loc = (
            self.data
            / "matchcode"
            / "match_to_matchcode"
            / "request_get_results_response.json"
        )
        with open(request_get_results_response_loc) as f:
            mock_request_get_results_return = json.load(f)
        mock_request_get.side_effect = [
            mock_request_get_results_return,
        ]

        match_url = (
            "http://192.168.1.12/api/matching/65bf1e6d-6bff-4841-9c9b-db5cf25edfa7/"
        )
        match_results = matchcode.get_match_results(match_url)
        self.assertEqual(mock_request_get_results_return, match_results)

    def test_scanpipe_pipes_matchcode_fingerprint_codebase_resources(self):
        copy_input(
            self.data / "aboutcode" / "notice.NOTICE", self.project1.codebase_path
        )
        codebase_resource1 = CodebaseResource.objects.create(
            project=self.project1, path="notice.NOTICE", is_text=True
        )

        # This resource should not have a fingerprint
        copy_input(
            self.data / "scancode" / "is-npm-1.0.0.tgz", self.project1.codebase_path
        )
        codebase_resource2 = CodebaseResource.objects.create(
            project=self.project1, path="is-npm-1.0.0.tgz"
        )

        matchcode.fingerprint_codebase_resources(self.project1)
        codebase_resource1.refresh_from_db()
        codebase_resource2.refresh_from_db()

        expected_extra_data = {
            "halo1": "000000bd01ba9b3efa2eb59171a2d18e676446ed",
            "snippets": [
                {"snippet": "39dbd09a2ddf558189217996fece8358", "position": 0},
                {"snippet": "0dade9bc4cd19f61d530ef1157c31ab9", "position": 9},
                {"snippet": "e5abf488d986f25d3de1bcbbef4b51a6", "position": 13},
                {"snippet": "de2c6a569b9b2bb8465bfee051198610", "position": 28},
                {"snippet": "9d406cbede0f5656e9e206c48b2b9706", "position": 29},
                {"snippet": "d45754ec18c24a4d598d8ad82606cbff", "position": 30},
                {"snippet": "6b3f26c03647ea3b278b545d86bf05ea", "position": 45},
                {"snippet": "c0bb0e522f0148fd64ddf024d3bd7011", "position": 50},
                {"snippet": "3600ad4853cbcb1df467d53db5c16bd7", "position": 64},
                {"snippet": "21a4946fda5c3fa0a8eaf926860f11ae", "position": 79},
                {"snippet": "f810ec1f64235fcd2b25ad96415fc4ee", "position": 87},
                {"snippet": "b534e5e3867ba340df1f6e525205e0aa", "position": 102},
                {"snippet": "0ecde2653b775c17ab3ac657fc99cb1b", "position": 103},
                {"snippet": "75a3cec7239416c7dde11c1142a0fe87", "position": 118},
                {"snippet": "edaa60b3d6bceed9cfb1f0e9684d690e", "position": 124},
                {"snippet": "f2de939f879b7ab7490a25e83e0ca0df", "position": 139},
                {"snippet": "6a37eed93df6eab45335471ffdf45e4e", "position": 154},
                {"snippet": "03eee824319f4a9d37e1f77791767978", "position": 155},
                {"snippet": "8907fe2bac6b5ab7bd777d5f4dd38c89", "position": 160},
                {"snippet": "b4191cd30ca5a2f8affdf89fa83eca55", "position": 164},
                {"snippet": "461593aade38247ccf7146a387e0bbf6", "position": 176},
                {"snippet": "8c6105680426b30083e5f5e23b189b3a", "position": 177},
            ],
        }
        self.assertEqual(expected_extra_data, codebase_resource1.extra_data)
        self.assertFalse(codebase_resource2.extra_data)

    def test_scanpipe_pipes_matchcode_fingerprint_stemmed_codebase_resources(self):
        # This resource should not have a fingerprint
        copy_input(
            self.data / "aboutcode" / "notice.NOTICE", self.project1.codebase_path
        )
        codebase_resource1 = CodebaseResource.objects.create(
            project=self.project1, path="notice.NOTICE", is_text=True
        )

        # This resource should not have a fingerprint
        copy_input(
            self.data / "scancode" / "is-npm-1.0.0.tgz", self.project1.codebase_path
        )
        codebase_resource2 = CodebaseResource.objects.create(
            project=self.project1, path="is-npm-1.0.0.tgz"
        )

        # This resource should have a fingerprint
        copy_input(
            self.data / "matchcode" / "fingerprinting" / "inherits.js",
            self.project1.codebase_path,
        )
        codebase_resource3 = CodebaseResource.objects.create(
            project=self.project1,
            path="inherits.js",
            is_text=True,
            programming_language="JavaScript",
        )

        matchcode.fingerprint_stemmed_codebase_resources(self.project1)
        codebase_resource1.refresh_from_db()
        codebase_resource2.refresh_from_db()
        codebase_resource3.refresh_from_db()

        expected_extra_data = {
            "stemmed_halo1": "000000240a64b6c8aae4625491a8aa77ffd9b2a6",
            "stemmed_snippets": [
                {"snippet": "8e5f6fead6d0469a9af967bd3b3c823c", "position": 0},
                {"snippet": "3b4fb17158ed94e2babd49970af94d06", "position": 2},
                {"snippet": "b0607c96667235727aa1e4212e907f7b", "position": 3},
                {"snippet": "65aecd343e17c78db5cfca34a8a4fa02", "position": 4},
                {"snippet": "89a7bf1c4ead7854f274e6f41b7654da", "position": 5},
                {"snippet": "8c38b55be87ffec2c0b91d6085f12e69", "position": 6},
                {"snippet": "5e0ddfbe6eeaa0bbe00f0a3bcb4183a8", "position": 7},
                {"snippet": "f8a7cabd43fb2d8a40a23d83217e3d8b", "position": 8},
                {"snippet": "fdc4910fe720d6b9f20196d306e7aedc", "position": 9},
                {"snippet": "7a5ee56ca82edc1c76e0b0b9322129dd", "position": 10},
                {"snippet": "6b93bb4ea1623dd6946a21f99418a3fa", "position": 11},
                {"snippet": "8f2a211b1a10cbd28fb8f1ad21dbf5fb", "position": 12},
                {"snippet": "c3c82df4de85b1c9dbf69b2b5a45935c", "position": 13},
                {"snippet": "216e662345dd2969bff90aefdae76672", "position": 14},
                {"snippet": "24d9e003c332e26e2cae1263d18e0ef6", "position": 15},
                {"snippet": "7210020de6bfe60b69ca8ec908845a15", "position": 17},
                {"snippet": "667f800b10c105c2418effd6035e6763", "position": 18},
                {"snippet": "c18caedb3daf59b210278b2b6d1d0db5", "position": 19},
                {"snippet": "a19fe989f63161a76526933a34593741", "position": 20},
                {"snippet": "f782389ac40b56bc81a7c92f40d87a83", "position": 21},
                {"snippet": "4ed61cd372dcc7d88c95d899271fd138", "position": 22},
                {"snippet": "e9c74c50192eb95bc4595254fc253427", "position": 23},
                {"snippet": "5a908af743b549f1f0ef8ab02c9053eb", "position": 24},
            ],
        }
        self.assertEqual(expected_extra_data, codebase_resource3.extra_data)
        self.assertFalse(codebase_resource1.extra_data)
        self.assertFalse(codebase_resource2.extra_data)

    @mock.patch("scanpipe.pipes.matchcode.get_match_results")
    @mock.patch("scanpipe.pipes.matchcode.poll_run_url_status")
    @mock.patch("scanpipe.pipes.matchcode.send_project_json_to_matchcode")
    @mock.patch("scanpipe.pipes.matchcode.fingerprint_codebase_directories")
    @mock.patch("scanpipe.pipes.matchcode.fingerprint_codebase_resources")
    def test_scanpipe_pipes_matchcode_match_codebase(
        self,
        mock_fingerprint_resources,
        mock_fingerprint_directories,
        mock_send_project_json,
        mock_poll_run_url_status,
        mock_get_match_results,
    ):
        mock_send_project_json.return_value = ("match_url", "run_url")
        mock_poll_run_url_status.return_value = True
        mock_get_match_results.return_value = {"files": []}
        make_resource_file(self.project1, "fingerprinted.js", extra_data={"halo1": "0"})
        new_file = make_resource_file(self.project1, "new.js")

        match_results = matchcode.match_codebase(self.project1)
        self.assertEqual({"files": []}, match_results)
        fingerprint_call = mock_fingerprint_resources.call_args
        self.assertEqual((self.project1,), fingerprint_call.args)
        self.assertQuerySetEqual(fingerprint_call.kwargs["resource_qs"], [new_file])
        mock_fingerprint_directories.assert_called_once_with(self.project1)
        mock_send_project_json.assert_called_once_with(self.project1)
        mock_poll_run_url_status.assert_called_once_with("run_url")
        mock_get_match_results.assert_called_once_with("match_url")

        mock_get_match_results.return_value = None
        with self.assertRaises(matchcode.MatchCodeIOException):
            matchcode.match_codebase(self.project1)

    def test_scanpipe_pipes_matchcode_save_match_results(self):
        match_results = {"files": [{"path": "six.py"}]}
        matchcode.save_match_results(self.project1, match_results)

        output_file = next(self.project1.output_path.glob("matchcode-*.json"))
        self.assertEqual(match_results, json.loads(output_file.read_text()))

    def test_scanpipe_pipes_matchcode_get_resource_line_by_pos(self):
        resource = make_resource_file(self.project1, "words.txt")
        resource.location_path.write_text("alpha beta\ngamma\n\ndelta\n")

        expected = {0: 1, 1: 1, 2: 2, 3: 4}
        self.assertEqual(expected, matchcode.get_resource_line_by_pos(resource))

    def test_scanpipe_pipes_matchcode_get_resource_line_by_pos_non_utf8(self):
        resource = make_resource_file(self.project1, "latin1.c")
        resource.location_path.write_bytes("Jürgen Müller\nadd\n".encode("latin-1"))

        expected = {0: 1, 1: 1, 2: 1, 3: 1, 4: 2}
        self.assertEqual(expected, matchcode.get_resource_line_by_pos(resource))

    def test_scanpipe_pipes_matchcode_get_resource_line_by_pos_outside_codebase(self):
        (self.project1.codebase_path / "outside_dir_link").symlink_to(
            Path(__file__).parent
        )
        resource = make_resource_file(
            self.project1, f"outside_dir_link/{Path(__file__).name}"
        )
        self.assertEqual({}, matchcode.get_resource_line_by_pos(resource))

        matched_snippets = [
            {
                "package": "pkg:npm/lodash@4.17.21",
                "resource": "package/debounce.js",
                "similarity": 0.005,
                "match_detections": [0, 1, 2],
            }
        ]
        origin_matches = matchcode.make_snippet_origin_matches(
            resource, matched_snippets, {}, "38.1.0"
        )
        self.assertEqual([], list(origin_matches))

    def test_scanpipe_pipes_matchcode_get_snippet_line_ranges(self):
        line_by_pos = {0: 1, 1: 1, 2: 2, 3: 2, 4: 3, 5: 4, 6: 5}
        line_ranges = matchcode.get_snippet_line_ranges([0, 1, 2, 5, 6], line_by_pos)
        self.assertEqual([(1, 2), (4, 5)], line_ranges)

    def test_scanpipe_pipes_matchcode_get_line_coverage(self):
        line_by_pos = {0: 1, 1: 2, 2: 4, 3: 5}
        self.assertEqual(50, matchcode.get_line_coverage([(1, 3)], line_by_pos))
        self.assertEqual(100, matchcode.get_line_coverage([(1, 5)], line_by_pos))

    def test_scanpipe_pipes_matchcode_is_legal_file_path(self):
        self.assertTrue(matchcode.is_legal_file_path("package/LICENSE"))
        self.assertTrue(matchcode.is_legal_file_path("crate-1.0/LICENSE-MIT"))
        self.assertTrue(matchcode.is_legal_file_path("COPYING.txt"))
        self.assertTrue(matchcode.is_legal_file_path("docs/mit.license"))
        self.assertFalse(matchcode.is_legal_file_path("package/debounce.js"))

    def test_scanpipe_pipes_matchcode_get_origin_match_extra_data(self):
        package_data = {
            "purl": "pkg:npm/ms@2.1.3",
            "package_uid": "pkg:npm/ms@2.1.3?uuid=1",
            "release_date": None,
            "declared_license_expression": "mit",
            "download_url": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
        }
        expected = {
            "package_uid": "pkg:npm/ms@2.1.3?uuid=1",
            "release_date": "",
            "declared_license_expression": "mit",
            "download_url": "https://registry.npmjs.org/ms/-/ms-2.1.3.tgz",
        }
        self.assertEqual(expected, matchcode.get_origin_match_extra_data(package_data))

    def test_scanpipe_pipes_matchcode_merge_matched_snippets(self):
        matched_snippets = [
            {
                "package": "pkg:pypi/six@1.16.0",
                "resource": "six-1.16.0/six.py",
                "similarity": 0.36,
                "match_detections": [9, 10, 11],
            },
            {
                "package": "pkg:pypi/pip@24.0",
                "resource": "pip-24.0/src/pip/_vendor/six.py",
                "similarity": 0.36,
                "match_detections": [9, 10, 11],
            },
            {
                "package": "pkg:pypi/six@1.16.0",
                "resource": "six-1.16.0/six.py",
                "similarity": 0.38,
                "match_detections": [11, 12, 13],
            },
        ]

        expected = [
            {
                "package": "pkg:pypi/six@1.16.0",
                "resource": "six-1.16.0/six.py",
                "similarity": 0.38,
                "match_detections": [9, 10, 11, 12, 13],
            },
            {
                "package": "pkg:pypi/pip@24.0",
                "resource": "pip-24.0/src/pip/_vendor/six.py",
                "similarity": 0.36,
                "match_detections": [9, 10, 11],
            },
        ]
        self.assertEqual(expected, matchcode.merge_matched_snippets(matched_snippets))
        # The input snippets are not modified.
        self.assertEqual([9, 10, 11], matched_snippets[0]["match_detections"])

    def test_scanpipe_pipes_matchcode_make_snippet_origin_matches(self):
        resource = self.make_scheduler_resource("scheduler.js")
        matched_snippets = [
            {
                "package": "pkg:npm/lodash@4.17.21",
                "resource": "package/debounce.js",
                "similarity": 0.005,
                "match_detections": [59, 60, 61],
            },
            {
                "package": "pkg:npm/lodash@4.17.21",
                "resource": "package/LICENSE",
                "similarity": 0.028,
                "match_detections": [0, 1, 2],
            },
        ]

        origin_matches = list(
            matchcode.make_snippet_origin_matches(
                resource, matched_snippets, {}, "38.1.0"
            )
        )
        self.assertEqual(1, len(origin_matches))
        origin_match = origin_matches[0]
        self.assertEqual(OriginMatch.MatchType.SNIPPET, origin_match.match_type)
        self.assertEqual("package/debounce.js", origin_match.origin_path)
        self.assertEqual(0.005, origin_match.extra_data["snippet_similarity"])
        self.assertEqual("38.1.0", origin_match.tool_version)

    def test_scanpipe_pipes_matchcode_make_snippet_origin_matches_same_origin_file(
        self,
    ):
        # Several snippets of the same origin file make a single origin match, as
        # the origin matches are unique by origin file.
        resource = self.make_scheduler_resource("scheduler.js")
        matched_snippets = [
            {
                "package": "pkg:npm/lodash@4.17.21",
                "resource": "package/debounce.js",
                "similarity": 0.005,
                "match_detections": [59, 60, 61],
            },
            {
                "package": "pkg:npm/lodash@4.17.21",
                "resource": "package/debounce.js",
                "similarity": 0.006,
                "match_detections": [300, 301, 302],
            },
        ]

        origin_matches = list(
            matchcode.make_snippet_origin_matches(
                resource, matched_snippets, {}, "38.1.0"
            )
        )
        self.assertEqual(1, len(origin_matches))
        origin_match = origin_matches[0]
        expected = [{"lines": [26, 28]}, {"lines": [111, 114]}]
        self.assertEqual(expected, origin_match.line_ranges)
        self.assertEqual(0.006, origin_match.extra_data["snippet_similarity"])

    def test_scanpipe_pipes_matchcode_make_package_origin_matches(self):
        resource = make_resource_file(self.project1, "index.js")
        package_data_by_uid = {
            "uid1": {"purl": "pkg:npm/ms@2.1.3", "package_uid": "uid1"},
            "uid2": {"purl": "pkg:npm/ms@2.1.3", "package_uid": "uid2"},
        }

        origin_matches = list(
            matchcode.make_package_origin_matches(
                resource,
                OriginMatch.MatchType.DIRECTORY,
                ["uid1", "uid2"],
                package_data_by_uid,
                "38.1.0",
                origin_paths={},
            )
        )
        self.assertEqual(1, len(origin_matches))
        self.assertEqual("pkg:npm/ms@2.1.3", origin_matches[0].purl)
        self.assertIsNone(origin_matches[0].similarity)

        origin_matches = list(
            matchcode.make_package_origin_matches(
                resource,
                OriginMatch.MatchType.FILE,
                ["uid1"],
                package_data_by_uid,
                "38.1.0",
                origin_paths={},
            )
        )
        self.assertEqual(100, origin_matches[0].similarity)
        self.assertEqual("", origin_matches[0].origin_path)

    def test_scanpipe_pipes_matchcode_make_package_origin_matches_origin_paths(self):
        resource = make_resource_file(self.project1, "six.py", sha1=SIX_16_SHA1)
        package_data_by_uid = {
            "uid1": {"purl": "pkg:pypi/six@1.16.0", "package_uid": "uid1"},
            "uid2": {"purl": "pkg:pypi/pip@24.0", "package_uid": "uid2"},
        }
        origin_paths = {
            ("pkg:pypi/pip@24.0", SIX_16_SHA1): "pip-24.0/src/pip/_vendor/six.py",
        }

        origin_matches = matchcode.make_package_origin_matches(
            resource,
            OriginMatch.MatchType.FILE,
            ["uid1", "uid2"],
            package_data_by_uid,
            "38.1.0",
            origin_paths,
        )
        values = [
            (origin_match.purl, origin_match.origin_path)
            for origin_match in origin_matches
        ]
        expected = [
            ("pkg:pypi/six@1.16.0", ""),
            ("pkg:pypi/pip@24.0", "pip-24.0/src/pip/_vendor/six.py"),
        ]
        self.assertEqual(expected, values)

    def test_scanpipe_pipes_matchcode_get_path_depth_and_path(self):
        purldb_resource = {"path": "pip-24.0/src/pip/_vendor/six.py"}
        expected = (4, "pip-24.0/src/pip/_vendor/six.py")
        self.assertEqual(expected, matchcode.get_path_depth_and_path(purldb_resource))

    @mock.patch("scanpipe.pipes.purldb.match_resources")
    @mock.patch("scanpipe.pipes.purldb.is_configured")
    def test_scanpipe_pipes_matchcode_get_origin_paths(
        self, mock_is_configured, mock_match_resources
    ):
        candidate_purls = {"pkg:pypi/six@1.16.0", "pkg:pypi/pip@24.0"}
        mock_is_configured.return_value = False
        origin_paths = matchcode.get_origin_paths([SIX_16_SHA1], candidate_purls)
        self.assertEqual({}, origin_paths)
        mock_match_resources.assert_not_called()

        mock_is_configured.return_value = True
        self.assertEqual({}, matchcode.get_origin_paths([], candidate_purls))
        mock_match_resources.assert_not_called()

        shared_copy_resources_location = (
            self.data / "code-genetics" / "shared-copy" / "purldb-resources.json"
        )
        purldb_resources = json.loads(shared_copy_resources_location.read_text())
        # A second copy of the file in the pip package, deeper.
        purldb_resources.append(
            {
                "purl": "pkg:pypi/pip@24.0",
                "sha1": SIX_16_SHA1,
                "path": "pip-24.0.tar.gz-extract/pip-24.0/tests/data/pkg/lib/six.py",
            }
        )
        # A copy of the file in a package that is not a candidate.
        purldb_resources.append(
            {
                "purl": "pkg:pypi/virtualenv@20.0.0",
                "sha1": SIX_16_SHA1,
                "path": "virtualenv-20.0.0/src/virtualenv/six.py",
            }
        )
        mock_match_resources.return_value = purldb_resources

        expected = {
            ("pkg:pypi/six@1.16.0", SIX_16_SHA1): (
                "six-1.16.0.tar.gz-extract/six-1.16.0/six.py"
            ),
            ("pkg:pypi/pip@24.0", SIX_16_SHA1): (
                "pip-24.0.tar.gz-extract/pip-24.0/src/pip/_vendor/six.py"
            ),
        }
        origin_paths = matchcode.get_origin_paths([SIX_16_SHA1], candidate_purls)
        self.assertEqual(expected, origin_paths)
        mock_match_resources.assert_called_once_with([SIX_16_SHA1])

    @mock.patch("scanpipe.pipes.purldb.match_resources")
    @mock.patch("scanpipe.pipes.purldb.is_configured")
    def test_scanpipe_pipes_matchcode_get_origin_paths_batches(
        self, mock_is_configured, mock_match_resources
    ):
        mock_is_configured.return_value = True
        mock_match_resources.side_effect = [
            [{"purl": "pkg:pypi/six@1.16.0", "sha1": "sha1_a", "path": "six.py"}],
            [{"purl": "pkg:npm/ms@2.1.3", "sha1": "sha1_c", "path": "index.js"}],
        ]

        origin_paths = matchcode.get_origin_paths(
            ["sha1_a", "sha1_b", "sha1_c"],
            {"pkg:pypi/six@1.16.0", "pkg:npm/ms@2.1.3"},
            batch_size=2,
        )
        expected = {
            ("pkg:pypi/six@1.16.0", "sha1_a"): "six.py",
            ("pkg:npm/ms@2.1.3", "sha1_c"): "index.js",
        }
        self.assertEqual(expected, origin_paths)
        expected_calls = [mock.call(["sha1_a", "sha1_b"]), mock.call(["sha1_c"])]
        self.assertEqual(expected_calls, mock_match_resources.call_args_list)

    def test_scanpipe_pipes_matchcode_get_matched_file_sha1s(self):
        make_resource_file(self.project1, "six.py", sha1=SIX_16_SHA1)
        make_resource_file(self.project1, "lib/six.py", sha1=SIX_16_SHA1)
        make_resource_file(self.project1, "index.js", sha1="ea869663")
        make_resource_file(self.project1, "empty.py")
        make_resource_file(self.project1, "LICENSE", sha1="2b8b815229aa8a61")
        results_by_path = {
            "six.py": {"status": "matched-to-purldb-resource"},
            "lib/six.py": {"status": "matched-to-purldb-resource"},
            "index.js": {"status": "matched-to-purldb-directory"},
            "empty.py": {"status": "matched-to-purldb-resource"},
            "LICENSE": {"status": "matched-to-purldb-resource"},
        }

        sha1s = matchcode.get_matched_file_sha1s(self.project1, results_by_path)
        self.assertEqual([SIX_16_SHA1], sha1s)

    def test_scanpipe_pipes_matchcode_make_origin_matches(self):
        resource = self.make_scheduler_resource("scheduler.js")
        package_data = {"purl": "pkg:npm/lodash@4.17.21", "package_uid": "uid1"}
        package_data_by_uid = {"uid1": package_data}
        package_data_by_purl = {"pkg:npm/lodash@4.17.21": package_data}

        file_results = {
            "status": "matched-to-purldb-resource",
            "for_packages": ["uid1"],
            "extra_data": {},
        }
        origin_matches = list(
            matchcode.make_origin_matches(
                resource,
                file_results,
                package_data_by_uid,
                package_data_by_purl,
                "38.1.0",
                origin_paths={},
            )
        )
        self.assertEqual(OriginMatch.MatchType.FILE, origin_matches[0].match_type)

        snippet_results = {
            "status": "scanned",
            "for_packages": ["uid1"],
            "extra_data": {
                "matched_snippets": [
                    {
                        "package": "pkg:npm/lodash@4.17.21",
                        "resource": "package/debounce.js",
                        "similarity": 0.005,
                        "match_detections": [59, 60, 61],
                    }
                ]
            },
        }
        origin_matches = list(
            matchcode.make_origin_matches(
                resource,
                snippet_results,
                package_data_by_uid,
                package_data_by_purl,
                "38.1.0",
                origin_paths={},
            )
        )
        self.assertEqual(OriginMatch.MatchType.SNIPPET, origin_matches[0].match_type)

        unknown_status_results = {**file_results, "status": "scanned"}
        origin_matches = matchcode.make_origin_matches(
            resource,
            unknown_status_results,
            package_data_by_uid,
            package_data_by_purl,
            "38.1.0",
            origin_paths={},
        )
        self.assertEqual([], list(origin_matches))

    def test_scanpipe_pipes_matchcode_load_matchcode_results(self):
        results_location = self.data / "find-origins" / "matchcode-results.json"
        match_results = json.loads(results_location.read_text())
        make_resource_directory(self.project1, "embedded-package/vendor/ms")
        make_resource_file(self.project1, "embedded-package/vendor/ms/index.js")
        make_resource_file(self.project1, "exact-copy/myapp/_vendor/six.py")
        make_resource_file(self.project1, "no-origin/src/greenhouse_watering.py")
        self.make_scheduler_resource("snippet/src/scheduler.js")

        origin_match_count = matchcode.load_matchcode_results(
            self.project1, match_results
        )
        self.assertEqual(5, origin_match_count)

        origin_matches = self.project1.originmatchs.order_by("resource__path", "purl")
        expected = [
            ("embedded-package/vendor/ms", "pkg:npm/ms@2.1.3", "directory", None),
            (
                "embedded-package/vendor/ms/index.js",
                "pkg:npm/ms@2.1.3",
                "directory",
                None,
            ),
            ("exact-copy/myapp/_vendor/six.py", "pkg:pypi/six@1.17.0", "file", 100),
            ("snippet/src/scheduler.js", "pkg:npm/lodash@4.17.21", "snippet", 75),
            ("snippet/src/scheduler.js", "pkg:npm/lodash@4.17.21", "snippet", 75),
        ]
        values = origin_matches.values_list(
            "resource__path", "purl", "match_type", "similarity"
        )
        self.assertEqual(expected, list(values))

        snippet_origin_match = origin_matches.get(origin_path__endswith="debounce.js")
        self.assertEqual([{"lines": [26, 140]}], snippet_origin_match.line_ranges)
        self.assertEqual("matchcode", snippet_origin_match.tool)
        self.assertEqual("38.1.0", snippet_origin_match.tool_version)

    @mock.patch("scanpipe.pipes.purldb.match_resources")
    @mock.patch("scanpipe.pipes.purldb.is_configured")
    def test_scanpipe_pipes_matchcode_load_matchcode_results_origin_paths(
        self, mock_is_configured, mock_match_resources
    ):
        case_path = self.data / "code-genetics" / "shared-copy"
        match_results = json.loads((case_path / "matchcode-results.json").read_text())
        purldb_resources_location = case_path / "purldb-resources.json"
        mock_is_configured.return_value = True
        mock_match_resources.return_value = json.loads(
            purldb_resources_location.read_text()
        )
        make_resource_directory(self.project1, "third_party")
        make_resource_file(self.project1, "third_party/six.py", sha1=SIX_16_SHA1)

        matchcode.load_matchcode_results(self.project1, match_results)
        mock_match_resources.assert_called_once_with([SIX_16_SHA1])

        origin_matches = self.project1.originmatchs.order_by("purl")
        expected = [
            (
                "pkg:pypi/pip@24.0",
                "pip-24.0.tar.gz-extract/pip-24.0/src/pip/_vendor/six.py",
            ),
            ("pkg:pypi/six@1.16.0", "six-1.16.0.tar.gz-extract/six-1.16.0/six.py"),
        ]
        self.assertEqual(
            expected, list(origin_matches.values_list("purl", "origin_path"))
        )
