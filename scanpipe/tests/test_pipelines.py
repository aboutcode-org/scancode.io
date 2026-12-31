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

import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile
from contextlib import redirect_stderr
from functools import partial
from pathlib import Path
from unittest import mock
from unittest import skipIf

from django.test import TestCase
from django.test import override_settings
from django.test import tag

import requests
from packageurl import PackageURL
from scancode.cli_test_utils import purl_with_fake_uuid
from scorecode.models import PackageScore

from aboutcode.pipeline import humanize_time
from scanpipe import pipes
from scanpipe.models import CodebaseResource
from scanpipe.models import DiscoveredPackage
from scanpipe.pipelines import CommonStepsMixin
from scanpipe.pipelines import InputFilesError
from scanpipe.pipelines import Pipeline
from scanpipe.pipelines import analyze_root_filesystem
from scanpipe.pipelines import deploy_to_develop
from scanpipe.pipelines import is_pipeline
from scanpipe.pipelines import scan_single_package
from scanpipe.pipelines.find_origins import FindOrigins
from scanpipe.pipelines.find_vulnerabilities import FindVulnerabilities
from scanpipe.pipelines.scan_and_match_with_yara import ScanAndMatchWithYara
from scanpipe.pipelines.scan_nix_package import ScanNixPackage
from scanpipe.pipes import d2d
from scanpipe.pipes import flag
from scanpipe.pipes import matchcode
from scanpipe.pipes import maven
from scanpipe.pipes import nix
from scanpipe.pipes import output
from scanpipe.pipes import purldb
from scanpipe.pipes import scancode
from scanpipe.pipes import yara
from scanpipe.pipes.input import copy_input
from scanpipe.settings import scanpipe_settings
from scanpipe.tests import FIXTURES_REGEN
from scanpipe.tests import make_mock_response
from scanpipe.tests import make_package
from scanpipe.tests import make_project
from scanpipe.tests import make_resource_file
from scanpipe.tests import package_data1
from scanpipe.tests.pipelines.do_nothing import DoNothing
from scanpipe.tests.pipelines.download_inputs import DownloadInput
from scanpipe.tests.pipelines.profile_step import ProfileStep
from scanpipe.tests.pipelines.steps_as_attribute import StepsAsAttribute
from scanpipe.tests.pipelines.with_groups import WithGroups
from scanpipe.tests.pipelines.with_post_steps import WithPostSteps

from_docker_image = os.environ.get("FROM_DOCKER_IMAGE")

# The MatchCode.io and PurlDB API URLs are not configured in the tests.
send_project_json_to_test_matchcode = partial(
    matchcode.send_project_json_to_matchcode, api_url="https://matchcode.example/api/"
)
match_resources_in_test_purldb = partial(
    purldb.match_resources, api_url="https://purldb.example/api/"
)


class ScanPipePipelinesTest(TestCase):
    data = Path(__file__).parent / "data"

    def test_scanpipe_pipeline_class_pipeline_name_attribute(self):
        project1 = make_project()
        run = project1.add_pipeline("do_nothing")
        pipeline_instance = DoNothing(run)
        self.assertEqual("do_nothing", pipeline_instance.pipeline_name)

    def test_scanpipe_pipeline_class_get_info(self):
        expected = {
            "description": "Description section of the doc string.",
            "summary": "Do nothing, in 2 steps.",
            "steps": [
                {"name": "step1", "doc": "Step1 doc.", "groups": []},
                {"name": "step2", "doc": "Step2 doc.", "groups": []},
            ],
            "available_groups": [],
            "is_addon": False,
            "is_available": True,
            "unavailable_reason": "",
        }
        self.assertEqual(expected, DoNothing.get_info())

        expected = {
            "summary": "Profile a step using the @profile decorator.",
            "description": "",
            "steps": [
                {"name": "step", "doc": "", "groups": []},
            ],
            "available_groups": [],
            "is_addon": False,
            "is_available": True,
            "unavailable_reason": "",
        }
        self.assertEqual(expected, ProfileStep.get_info())

    def test_scanpipe_pipeline_class_get_availability_default(self):
        self.assertIsNone(DoNothing.get_availability())
        info = DoNothing.get_info()
        self.assertTrue(info["is_available"])
        self.assertEqual("", info["unavailable_reason"])

    def test_scanpipe_pipeline_class_get_availability_unavailable(self):
        class UnavailablePipeline(DoNothing):
            @classmethod
            def get_availability(cls):
                return "Required service is not configured."

        self.assertEqual(
            "Required service is not configured.",
            UnavailablePipeline.get_availability(),
        )
        info = UnavailablePipeline.get_info()
        self.assertFalse(info["is_available"])
        self.assertEqual(
            "Required service is not configured.", info["unavailable_reason"]
        )

    def test_scanpipe_find_vulnerabilities_get_availability_not_configured(self):
        with mock.patch(
            "scanpipe.pipes.vulnerablecode.is_configured", return_value=False
        ):
            reason = FindVulnerabilities.get_availability()

        self.assertEqual("VulnerableCode is not configured.", reason)
        self.assertIsNotNone(reason)

    def test_scanpipe_find_vulnerabilities_get_availability_configured(self):
        with mock.patch(
            "scanpipe.pipes.vulnerablecode.is_configured", return_value=True
        ):
            reason = FindVulnerabilities.get_availability()

        self.assertIsNone(reason)

    def test_scanpipe_find_vulnerabilities_get_info_availability(self):
        with mock.patch(
            "scanpipe.pipes.vulnerablecode.is_configured", return_value=False
        ):
            info = FindVulnerabilities.get_info()

        self.assertFalse(info["is_available"])
        self.assertEqual(
            "VulnerableCode is not configured.", info["unavailable_reason"]
        )

        with mock.patch(
            "scanpipe.pipes.vulnerablecode.is_configured", return_value=True
        ):
            info = FindVulnerabilities.get_info()

        self.assertTrue(info["is_available"])
        self.assertEqual("", info["unavailable_reason"])

    @mock.patch("scanpipe.pipes.scanoss.is_configured")
    @mock.patch("scanpipe.pipes.matchcode.is_configured")
    def test_scanpipe_find_origins_get_availability(
        self, mock_matchcode_is_configured, mock_scanoss_is_configured
    ):
        mock_matchcode_is_configured.return_value = False
        mock_scanoss_is_configured.return_value = False
        self.assertEqual(
            "No origin detection tool is configured: MatchCode.io or SCANOSS.",
            FindOrigins.get_availability(),
        )

        mock_scanoss_is_configured.return_value = True
        self.assertIsNone(FindOrigins.get_availability())

    @mock.patch("scanpipe.pipes.nix.get_missing_commands")
    def test_scanpipe_scan_nix_package_get_availability(self, mock_missing_commands):
        mock_missing_commands.return_value = ["nix-build", "zstd"]
        self.assertEqual(
            "Missing commands: nix-build, zstd. Use the full ScanCode.io image.",
            ScanNixPackage.get_availability(),
        )

        mock_missing_commands.return_value = []
        self.assertIsNone(ScanNixPackage.get_availability())

    @mock.patch("scanpipe.pipes.yara.is_available")
    def test_scanpipe_scan_and_match_with_yara_get_availability(
        self, mock_is_available
    ):
        mock_is_available.return_value = False
        self.assertEqual(
            "yara-x is not installed.",
            ScanAndMatchWithYara.get_availability(),
        )

        mock_is_available.return_value = True
        self.assertIsNone(ScanAndMatchWithYara.get_availability())

    def test_scanpipe_scan_nix_package_selected_groups(self):
        project1 = make_project()
        run = project1.add_pipeline("scan_nix_package")
        self.assertEqual(["Elf"], run.make_pipeline_instance().selected_groups)

        run = project1.add_pipeline("scan_nix_package", selected_groups=["Python"])
        pipeline = run.make_pipeline_instance()
        self.assertEqual(["Python", "Elf"], pipeline.selected_groups)
        self.assertEqual(["Python"], run.selected_groups)

        steps = ScanNixPackage.get_steps(groups=pipeline.selected_groups)
        self.assertIn(ScanNixPackage.map_elf, steps)

        project2 = make_project()
        project2.add_input_source(
            download_url="pkg:nix/nixpkgs/hello@2.12.3?system=aarch64-darwin"
        )
        pipeline = project2.add_pipeline("scan_nix_package").make_pipeline_instance()
        self.assertEqual(["MacOS"], pipeline.selected_groups)
        steps = ScanNixPackage.get_steps(groups=pipeline.selected_groups)
        self.assertIn(ScanNixPackage.map_macho, steps)
        self.assertNotIn(ScanNixPackage.map_elf, steps)

    @mock.patch(
        "scanpipe.pipelines.inspect_elf_binaries.collect_dwarf_source_path_references"
    )
    def test_scanpipe_inspect_elf_binaries_outside_codebase(self, mock_collect):
        project1 = make_project()
        (project1.codebase_path / "outside_dir_link").symlink_to(Path(__file__).parent)
        file_type = "ELF 64-bit LSB shared object, x86-64"
        elf_resource = make_resource_file(project1, "lib.so", file_type=file_type)
        outside_resource = make_resource_file(
            project1, f"outside_dir_link/{Path(__file__).name}", file_type=file_type
        )

        run = project1.add_pipeline("inspect_elf_binaries")
        run.make_pipeline_instance().collect_dwarf_source_path_references()

        mock_collect.assert_called_once_with(elf_resource)
        outside_resource.refresh_from_db()
        self.assertEqual("ignored-outside-codebase", outside_resource.status)

    @mock.patch("scanpipe.pipes.nix.collect_garbage")
    @mock.patch("scanpipe.pipes.nix.get_nix_purl")
    def test_scanpipe_scan_nix_package_collect_garbage_after_failure(
        self, mock_get_nix_purl, mock_collect_garbage
    ):
        mock_get_nix_purl.side_effect = ValueError("Invalid Nix PURL")
        project1 = make_project()
        pipeline = project1.add_pipeline("scan_nix_package").make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(1, exitcode)
        self.assertTrue(out.startswith("Invalid Nix PURL"))
        mock_collect_garbage.assert_called_once_with(project1)

    @mock.patch("scanpipe.pipes.nix.add_metadata_warnings")
    @mock.patch("scanpipe.pipes.nix.get_package_metadata")
    def test_scanpipe_scan_nix_package_get_nix_package_metadata(
        self, mock_metadata, mock_warnings
    ):
        project1 = make_project()
        pipeline = project1.add_pipeline("scan_nix_package").make_pipeline_instance()
        pipeline.purl = PackageURL.from_string(
            "pkg:nix/nixpkgs/hello@2.12.3?system=x86_64-linux"
        )
        pipeline.commit = "55ba7f49ef2962b42cbd126522b7df5f95037679"
        outputs = {"out": "/nix/store/aaa-hello", "man": "/nix/store/bbb-man"}
        metadata = {"version": "2.12.3", "outputs": outputs, "source_provenance": []}
        mock_metadata.return_value = metadata

        pipeline.get_nix_package_metadata()
        self.assertEqual(metadata, pipeline.metadata)
        self.assertEqual({"out": "/nix/store/aaa-hello"}, pipeline.selected_outputs)
        mock_warnings.assert_called_once_with(
            project1, pipeline.purl, pipeline.commit, metadata
        )

        pipeline.purl = PackageURL.from_string(
            "pkg:nix/nixpkgs/hello@2.12.3?system=x86_64-linux&output=debug"
        )
        with self.assertRaisesMessage(ValueError, "The output 'debug' does not"):
            pipeline.get_nix_package_metadata()

    def test_scanpipe_pipeline_class_get_summary(self):
        expected = "Do nothing, in 2 steps."
        self.assertEqual(expected, DoNothing.get_summary())

        expected = "Profile a step using the @profile decorator."
        self.assertEqual(expected, ProfileStep.get_summary())

    def test_scanpipe_pipeline_class_log(self):
        project1 = make_project()
        run = project1.add_pipeline("do_nothing")
        pipeline = run.make_pipeline_instance()
        pipeline.log("Event1")
        pipeline.log("Event2")

        run.refresh_from_db()
        self.assertIn("Event1", run.log)
        self.assertIn("Event2", run.log)

    def test_scanpipe_pipeline_class_execute(self):
        project1 = make_project()
        run = project1.add_pipeline("do_nothing")
        pipeline = run.make_pipeline_instance()

        with mock.patch.object(project1, "update_counts") as mock_update_counts:
            pipeline.project = project1
            exitcode, out = pipeline.execute()

        self.assertEqual(0, exitcode)
        self.assertEqual("", out)
        mock_update_counts.assert_called_once()

        run.refresh_from_db()
        self.assertIn("Pipeline [do_nothing] starting", run.log)
        self.assertIn("Step [step1] starting", run.log)
        self.assertIn("Step [step1] completed", run.log)
        self.assertIn("Step [step2] starting", run.log)
        self.assertIn("Step [step2] completed", run.log)
        self.assertIn("Pipeline completed", run.log)

    def test_scanpipe_pipeline_class_execute_with_exception(self):
        project1 = make_project()
        run = project1.add_pipeline("raise_exception")
        pipeline = run.make_pipeline_instance()

        with mock.patch.object(project1, "update_counts") as mock_update_counts:
            pipeline.project = project1
            exitcode, out = pipeline.execute()

        self.assertEqual(1, exitcode)
        self.assertTrue(out.startswith("Error message"))
        self.assertIn("Traceback:", out)
        self.assertIn("in execute", out)
        self.assertIn("step(self)", out)
        self.assertIn("in raise_exception", out)
        self.assertIn("raise ValueError", out)
        mock_update_counts.assert_called_once()

        run.refresh_from_db()
        self.assertIn("Pipeline [raise_exception] starting", run.log)
        self.assertIn("Step [raise_exception_step] starting", run.log)
        self.assertIn("Pipeline failed", run.log)

    def test_scanpipe_pipeline_class_execute_with_post_steps(self):
        project1 = make_project()
        run = project1.add_pipeline("with_post_steps")
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(1, exitcode)
        self.assertTrue(out.startswith("Error in step1"))
        self.assertNotIn("Error in post_step1", out)

        run.refresh_from_db()
        self.assertIn("Step [step1] failed", run.log)
        self.assertNotIn("Step [step2] starting", run.log)
        self.assertIn("Step [post_step1] failed", run.log)
        self.assertIn("Step [post_step2] completed", run.log)
        self.assertIn("Pipeline failed", run.log)

    @mock.patch.object(WithPostSteps, "step1", autospec=True)
    def test_scanpipe_pipeline_class_execute_with_failing_post_step(self, mock_step1):
        project1 = make_project()
        run = project1.add_pipeline("with_post_steps")
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(1, exitcode)
        self.assertTrue(out.startswith("Error in post_step1"))
        mock_step1.assert_called_once_with(pipeline)

        run.refresh_from_db()
        self.assertIn("Step [step2] completed", run.log)
        self.assertIn("Step [post_step1] failed", run.log)
        self.assertIn("Step [post_step2] completed", run.log)
        self.assertIn("Pipeline failed", run.log)

    @mock.patch("scanpipe.tests.pipelines.do_nothing.DoNothing.step1")
    @mock.patch("scanpipe.tests.pipelines.do_nothing.DoNothing.step2")
    def test_scanpipe_pipeline_class_execute_with_selected_steps(self, step2, step1):
        step1.__name__ = "step1"
        step1.groups = []
        step2.__name__ = "step2"
        step2.groups = []

        project1 = make_project()
        run = project1.add_pipeline("do_nothing")
        run.update(selected_steps=["step2", "not_existing_step"])
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode)
        self.assertEqual("", out)

        step1.assert_not_called()
        step2.assert_called()

        run.refresh_from_db()
        self.assertIn("Pipeline [do_nothing] starting", run.log)
        self.assertIn("Step [step1] skipped", run.log)
        self.assertIn("Step [step2] starting", run.log)
        self.assertIn("Step [step2] completed", run.log)
        self.assertIn("Pipeline completed", run.log)

    def test_scanpipe_pipeline_class_download_inputs_attribute(self):
        project1 = make_project()
        run = project1.add_pipeline("download_inputs")
        pipeline = run.make_pipeline_instance()
        self.assertTrue(pipeline.download_inputs)
        expected = (CommonStepsMixin.download_missing_inputs,)
        self.assertEqual(expected, pipeline.get_initial_steps())
        self.assertEqual((), DoNothing.get_initial_steps())
        expected = (CommonStepsMixin.download_missing_inputs, DownloadInput.step1)
        self.assertEqual(expected, pipeline.get_steps())
        pipeline.execute()
        self.assertIn("Step [download_missing_inputs]", run.log)

        run = project1.add_pipeline("profile_step")
        pipeline = run.make_pipeline_instance()
        self.assertFalse(pipeline.download_inputs)
        pipeline.execute()
        self.assertNotIn("Step [download_missing_inputs]", run.log)

    @mock.patch("scanpipe.pipes.fetch.is_safe_url", return_value=True)
    @mock.patch("scanpipe.pipes.fetch.check_url")
    @mock.patch("requests.sessions.Session.get")
    def test_scanpipe_pipeline_class_download_missing_inputs(
        self, mock_get, mock_check_url, mock_is_safe_url
    ):
        mock_check_url.return_value = True
        project1 = make_project()
        run = project1.add_pipeline("do_nothing")
        pipeline = run.make_pipeline_instance()

        file_location = self.data / "aboutcode" / "notice.NOTICE"
        input_source = project1.add_input_source(
            filename=file_location.name, is_uploaded=True
        )
        self.assertFalse(input_source.exists())
        with self.assertRaises(InputFilesError) as error:
            pipeline.download_missing_inputs()
        error_msg = (
            "InputFilesError encountered with the following issues:\n\n"
            "Error 1: Uploaded file filename=notice.NOTICE [uploaded] not available."
            "\n\nNo traceback available."
        )
        self.assertEqual(error_msg, str(error.exception))
        self.assertIn(
            "Uploaded file filename=notice.NOTICE [uploaded] not available.", run.log
        )

        project1.copy_input_from(file_location)
        self.assertTrue(input_source.exists())
        run = project1.add_pipeline("do_nothing")
        pipeline = run.make_pipeline_instance()
        pipeline.download_missing_inputs()
        self.assertEqual("", run.log)

        download_url = "https://download.url/file.zip"
        mock_get.return_value = make_mock_response(url=download_url)
        input_source2 = project1.add_input_source(download_url=download_url)
        pipeline.download_missing_inputs()
        self.assertIn("Fetching input from https://download.url/file.zip", run.log)
        input_source2.refresh_from_db()
        self.assertEqual("file.zip", input_source2.filename)
        self.assertTrue(input_source2.exists())
        mock_get.assert_called_once()

    @mock.patch("scanpipe.models.InputSource.fetch")
    def test_scanpipe_pipeline_class_download_fetch_exception(self, mock_fetch):
        project1 = make_project()
        run = project1.add_pipeline("do_nothing")
        pipeline = run.make_pipeline_instance()

        mock_fetch.side_effect = Exception("File not found")
        download_url = "https://download.url/file.zip"
        project1.add_input_source(download_url=download_url)

        with self.assertRaises(InputFilesError) as error:
            pipeline.download_missing_inputs()
        self.assertIn(
            "InputFilesError encountered with the following issues:",
            str(error.exception),
        )
        self.assertIn("Error 1: File not found", str(error.exception))
        self.assertIn("Traceback (most recent call last):", str(error.exception))
        self.assertIn("Exception: File not found", str(error.exception))

        self.assertIn("Fetching input from https://download.url/file.zip", run.log)
        self.assertIn("https://download.url/file.zip could not be fetched.", run.log)

    @mock.patch("scanpipe.pipes.fetch.check_url", return_value=False)
    def test_scanpipe_pipeline_class_download_missing_inputs_removes_url_secrets(
        self, mock_check_url
    ):
        project1 = make_project()
        run = project1.add_pipeline("do_nothing")
        pipeline = run.make_pipeline_instance()
        download_url = (
            "https://user:PASSWORD@bucket.s3.amazonaws.com/archive.zip"
            "?X-Amz-Signature=QUERYSECRET#FRAGMENTSECRET"
        )
        project1.add_input_source(download_url=download_url)

        with self.assertLogs("scanpipe.pipelines", level="ERROR") as logs:
            with self.assertRaises(InputFilesError) as error:
                pipeline.download_missing_inputs()

        url_without_secrets = "https://bucket.s3.amazonaws.com/archive.zip"
        self.assertIn(f"Fetching input from {url_without_secrets}", run.log)
        self.assertIn(f"{url_without_secrets} could not be fetched.", run.log)
        expected_error = f"Error 1: ['Could not fetch: {url_without_secrets}']"
        self.assertIn(expected_error, str(error.exception))
        for url_secret in ["PASSWORD", "QUERYSECRET", "FRAGMENTSECRET"]:
            self.assertNotIn(url_secret, run.log)
            self.assertNotIn(url_secret, str(error.exception))
            self.assertNotIn(url_secret, logs.output[0])

    @mock.patch("git.repo.base.Repo.clone_from")
    @mock.patch("scanpipe.pipes.fetch.check_url", return_value=True)
    def test_scanpipe_pipeline_class_download_missing_inputs_git_repo(
        self, mock_check_url, mock_clone
    ):
        project1 = make_project()
        run = project1.add_pipeline("do_nothing")
        pipeline = run.make_pipeline_instance()

        download_url = "https://github.com/aboutcode-org/scancode.io.git"
        input_source = project1.add_input_source(download_url=download_url)

        def mock_make_to_path(**kwargs):
            to_path = kwargs.get("to_path")
            to_path.mkdir()

        mock_clone.side_effect = mock_make_to_path
        mock_clone.return_value = None

        pipeline.download_missing_inputs()
        self.assertIn(
            "Fetching input from https://github.com/aboutcode-org/scancode.io.git",
            run.log,
        )
        input_source.refresh_from_db()
        self.assertEqual("scancode.io.git", input_source.filename)
        self.assertTrue(input_source.exists())

    def test_scanpipe_pipeline_class_save_errors_context_manager(self):
        project1 = make_project()
        run = project1.add_pipeline("do_nothing")
        pipeline = run.make_pipeline_instance()
        self.assertEqual(project1, pipeline.project)

        with pipeline.save_errors(Exception):
            raise Exception("Error message")

        message = project1.projectmessages.get()
        self.assertEqual("do_nothing", message.model)
        self.assertEqual({}, message.details)
        self.assertEqual("Error message", message.description)
        self.assertIn('raise Exception("Error message")', message.traceback)

        resource1 = CodebaseResource.objects.create(project=project1, path="filename")
        with pipeline.save_errors(Exception, resource=resource1):
            raise Exception("Error message")
        message = project1.projectmessages.latest("created_date")
        self.assertEqual({"resource_path": str(resource1.path)}, message.details)

    def test_scanpipe_pipelines_is_pipeline(self):
        self.assertFalse(is_pipeline(None))
        self.assertFalse(is_pipeline(Pipeline))
        self.assertTrue(is_pipeline(DoNothing))

        class SubSubClass(DoNothing):
            pass

        self.assertTrue(is_pipeline(SubSubClass))

    def test_scanpipe_pipeline_class_get_graph(self):
        expected = [
            {"name": "step1", "doc": "Step1 doc.", "groups": []},
            {"name": "step2", "doc": "Step2 doc.", "groups": []},
        ]
        self.assertEqual(expected, DoNothing.get_graph())

    def test_scanpipe_pipelines_profile_decorator(self):
        project1 = make_project()
        run = project1.add_pipeline("profile_step")
        pipeline_instance = run.make_pipeline_instance()

        exitcode, out = pipeline_instance.execute()
        self.assertEqual(0, exitcode)

        run.refresh_from_db()
        self.assertIn("Profiling results at", run.log)
        self.assertIn("Pipeline completed", run.log)

        self.assertEqual(1, len(project1.output_root))
        output_file = project1.output_root[0]
        self.assertTrue(output_file.startswith("profile-"))
        self.assertTrue(output_file.endswith(".html"))

    def test_scanpipe_pipeline_class_get_steps(self):
        expected = (
            DoNothing.step1,
            DoNothing.step2,
        )
        self.assertEqual(expected, DoNothing.get_steps())

        with self.assertRaises(TypeError) as cm:
            StepsAsAttribute.get_steps()
        expected = "Use a ``steps(cls)`` classmethod to declare the steps."
        self.assertEqual(expected, str(cm.exception))

    def test_scanpipe_pipeline_class_get_steps_with_groups(self):
        expected = (WithGroups.no_groups,)
        self.assertEqual(expected, WithGroups.get_steps())
        self.assertEqual(expected, WithGroups.get_steps(groups=[]))
        self.assertEqual(expected, WithGroups.get_steps(groups=["not_defined"]))

        expected = (
            WithGroups.grouped_with_foo_and_bar,
            WithGroups.grouped_with_bar,
            WithGroups.no_groups,
        )
        self.assertEqual(expected, WithGroups.get_steps(groups=["bar"]))
        self.assertEqual(expected, WithGroups.get_steps(groups=["foo", "bar"]))

        expected = (
            WithGroups.grouped_with_foo_and_bar,
            WithGroups.no_groups,
        )
        self.assertEqual(expected, WithGroups.get_steps(groups=["foo"]))

    @mock.patch.object(DoNothing, "get_post_steps", return_value=None)
    @mock.patch.object(DoNothing, "get_initial_steps", return_value=None)
    def test_scanpipe_pipeline_class_get_steps_with_step_hooks_returning_none(
        self, mock_initial_steps, mock_post_steps
    ):
        expected = (DoNothing.step1, DoNothing.step2)
        self.assertEqual(expected, DoNothing.get_steps())

    @mock.patch(
        "scanpipe.tests.pipelines.raise_exception.RaiseException.get_post_steps",
        return_value=None,
    )
    def test_scanpipe_pipeline_class_execute_with_post_steps_returning_none(
        self, mock_post_steps
    ):
        project1 = make_project()
        run = project1.add_pipeline("raise_exception")
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(1, exitcode)
        self.assertTrue(out.startswith("Error message"))

    def test_scanpipe_pipeline_class_get_steps_with_post_steps(self):
        self.assertEqual((), DoNothing.get_post_steps())

        expected = (
            WithPostSteps.post_step1,
            WithPostSteps.post_step2,
            WithPostSteps.optional_post_step,
        )
        self.assertEqual(expected, WithPostSteps.get_post_steps())

        expected = (
            WithPostSteps.step1,
            WithPostSteps.step2,
            WithPostSteps.post_step1,
            WithPostSteps.post_step2,
        )
        self.assertEqual(expected, WithPostSteps.get_steps())

        expected = (*expected, WithPostSteps.optional_post_step)
        self.assertEqual(expected, WithPostSteps.get_steps(groups=["cleanup"]))

    def test_scanpipe_pipeline_class_get_available_groups(self):
        self.assertEqual(["bar", "excluded", "foo"], WithGroups.get_available_groups())
        self.assertEqual([], DoNothing.get_available_groups())
        self.assertEqual(["cleanup"], WithPostSteps.get_available_groups())

    def test_scanpipe_pipeline_class_get_all_steps(self):
        expected = (
            WithPostSteps.step1,
            WithPostSteps.step2,
            WithPostSteps.post_step1,
            WithPostSteps.post_step2,
            WithPostSteps.optional_post_step,
        )
        self.assertEqual(expected, WithPostSteps.get_all_steps())

    def test_scanpipe_pipeline_class_get_graph_with_optional_post_step(self):
        step_names = [step["name"] for step in WithPostSteps.get_graph()]
        self.assertIn("optional_post_step", step_names)

    def test_scanpipe_pipeline_humanize_time(self):
        self.assertEqual("30 seconds", humanize_time(30))
        self.assertEqual("90 seconds (1.5 minutes)", humanize_time(90))
        self.assertEqual("5400 seconds (1.5 hours)", humanize_time(5400))
        self.assertEqual("129600 seconds (1.5 days)", humanize_time(129600))

    def test_scanpipe_pipeline_class_env_loaded_from_config_file(self):
        project1 = make_project()
        run = project1.add_pipeline("do_nothing")
        pipeline = run.make_pipeline_instance()
        self.assertEqual({}, pipeline.env)

        config_file = project1.input_path / scanpipe_settings.CONFIG_FILE
        config_file.write_text("{*this is not valid yml*}")
        pipeline = run.make_pipeline_instance()
        self.assertEqual({}, pipeline.env)

        config_file.write_text("product_name: Product")
        pipeline = run.make_pipeline_instance()
        self.assertEqual({"product_name": "Product"}, pipeline.env)

    @override_settings(SCANPIPE={"TRUST_CODEBASE_CONFIG": True})
    def test_scanpipe_pipeline_class_env_reloaded_after_extraction(self):
        project1 = make_project()

        input_location = self.data / "settings" / "archived-scancode-config.zip"
        project1.copy_input_from(input_location)
        run = project1.add_pipeline("scan_codebase")
        pipeline = run.make_pipeline_instance()
        self.assertEqual({}, pipeline.env)

        # Manually run steps, env is reload from the scancode-config.yml contained in
        # the archive
        pipeline.copy_inputs_to_codebase_directory()
        pipeline.extract_archives()

        expected = {
            "product_name": "My Product Name",
            "product_version": "1.0",
            "ignored_patterns": ["*.tmp", "tests/*"],
        }
        self.assertEqual(expected, pipeline.env)
        self.assertEqual(0, project1.projectmessages.count())

    def test_scanpipe_pipeline_class_env_ignores_untrusted_archive_config(self):
        project1 = make_project()

        input_location = self.data / "settings" / "archived-scancode-config.zip"
        project1.copy_input_from(input_location)
        run = project1.add_pipeline("scan_codebase")
        pipeline = run.make_pipeline_instance()

        pipeline.copy_inputs_to_codebase_directory()
        pipeline.extract_archives()

        self.assertEqual({}, pipeline.env)
        warning = project1.projectmessages.get()
        self.assertIn("SCANCODEIO_TRUST_CODEBASE_CONFIG", warning.description)

    def test_scanpipe_pipeline_class_flag_ignored_resources(self):
        project1 = make_project()
        run = project1.add_pipeline("do_nothing")
        pipeline = run.make_pipeline_instance()
        self.assertIsNone(pipeline.env.get("ignored_patterns"))

        project1.settings.update({"ignored_patterns": "*.ext"})
        project1.save()
        pipeline = run.make_pipeline_instance()

        with mock.patch("scanpipe.pipes.flag.flag_ignored_patterns") as mock_flag:
            mock_flag.return_value = None
            pipeline.flag_ignored_resources()

        mock_flag.assert_called_once()
        patterns_args = ["*.ext", *flag.DEFAULT_IGNORED_PATTERNS]
        self.assertEqual(mock_flag.mock_calls[0].kwargs["patterns"], patterns_args)
        self.assertEqual(mock_flag.mock_calls[0].kwargs["codebaseresources"].count(), 0)

    def test_scanpipe_pipeline_class_extract_archive(self):
        project1 = make_project()
        run = project1.add_pipeline("do_nothing")
        pipeline = run.make_pipeline_instance()

        target = tempfile.mkdtemp()
        input_location = str(self.data / "scancode" / "corrupted.tar.gz")
        pipeline.extract_archive(input_location, target)

        projects_errors = project1.projectmessages.all()
        self.assertEqual(1, len(projects_errors))
        project_error = projects_errors.get()
        self.assertEqual("error", project_error.severity)
        self.assertIn("gzip decompression failed", project_error.description)
        self.assertEqual("extract_archive", project_error.model)
        self.assertEqual({"filename": "corrupted.tar.gz"}, project_error.details)
        self.assertEqual("", project_error.traceback)

    def test_scanpipe_pipeline_class_extract_archive_symlinks_in_target(self):
        project1 = make_project()
        pipeline = project1.add_pipeline("do_nothing").make_pipeline_instance()
        outside_dir = Path(tempfile.mkdtemp())
        outside_file = outside_dir / "file.txt"
        outside_file.write_text("original")
        (outside_dir / "outside_link").symlink_to("file.txt")

        archive_location = project1.input_path / "archive.zip"
        with zipfile.ZipFile(archive_location, "w") as archive:
            archive.writestr("file.txt", "from archive")

        # The target contains a symlink
        from_path = project1.codebase_path / "from"
        from_path.mkdir()
        (from_path / "file.txt").symlink_to(outside_file)
        pipeline.extract_archive(archive_location, from_path)
        self.assertEqual("from archive", (from_path / "file.txt").read_text())

        # The target is a symlink
        to_path = project1.codebase_path / "to"
        to_path.symlink_to(outside_dir)
        pipeline.extract_archive(archive_location, to_path)
        self.assertEqual("from archive", (to_path / "file.txt").read_text())

        self.assertEqual("original", outside_file.read_text())
        self.assertTrue((outside_dir / "outside_link").is_symlink())
        error1, error2 = project1.projectmessages.order_by("created_date")
        expected = "1 symlink(s) removed before extraction."
        self.assertEqual(expected, error1.description)
        self.assertEqual({"resource_path": "from"}, error1.details)
        self.assertEqual(expected, error2.description)
        self.assertEqual({"resource_path": "to"}, error2.details)

    def test_scanpipe_pipeline_class_extract_archives_symlinks_in_repository(self):
        project1 = make_project()
        pipeline = project1.add_pipeline("scan_codebase").make_pipeline_instance()
        outside_dir = Path(tempfile.mkdtemp())
        outside_file = outside_dir / "file.txt"
        outside_file.write_text("original")

        repository = project1.input_path / "repository.git"
        repository.mkdir()
        (repository / "link").symlink_to(outside_dir)
        for name in ("link", "file", "directory", "missing", "folder"):
            with zipfile.ZipFile(repository / f"{name}.zip", "w") as archive:
                archive.writestr("file.txt", "from archive")
                archive.writestr("directory/nested.txt", "from archive")

        # The extraction directory is a symlink
        (repository / "link.zip-extract").symlink_to(outside_dir)
        # The extraction directory contains a symlink
        (repository / "file.zip-extract").mkdir()
        (repository / "file.zip-extract" / "file.txt").symlink_to(outside_file)
        (repository / "file.zip-extract" / "a.zip-extract").symlink_to(outside_dir)
        (repository / "directory.zip-extract").mkdir()
        (repository / "directory.zip-extract" / "directory").symlink_to(outside_dir)
        (repository / "missing.zip-extract").mkdir()
        missing_link = repository / "missing.zip-extract" / "file.txt"
        missing_link.symlink_to(outside_dir / "missing.txt")
        # The extraction directory leads to a repository directory with a symlink
        (repository / "folder").mkdir()
        (repository / "folder" / "directory").symlink_to(outside_dir)
        (repository / "folder.zip-extract").symlink_to("folder")

        pipeline.copy_inputs_to_codebase_directory()
        pipeline.extract_archives()

        self.assertEqual([outside_file], list(outside_dir.rglob("*")))
        self.assertEqual("original", outside_file.read_text())
        codebase_repository = project1.codebase_path / "repository.git"
        extracted_files = codebase_repository.glob("*-extract/directory/nested.txt")
        self.assertEqual(5, len(list(extracted_files)))
        self.assertTrue((codebase_repository / "link").is_symlink())
        errors = project1.projectmessages.values_list("description", flat=True)
        expected = [
            "1 symlink(s) removed before extraction.",
            "1 symlink(s) removed before extraction.",
            "1 symlink(s) removed before extraction.",
            "1 symlink(s) removed before extraction.",
            "2 symlink(s) removed before extraction.",
        ]
        self.assertEqual(expected, sorted(errors))

    def test_scanpipe_pipeline_class_extract_archives_symlink_target_change(self):
        project1 = make_project()
        pipeline = project1.add_pipeline("scan_codebase").make_pipeline_instance()
        outside_dir = Path(tempfile.mkdtemp())

        repository = project1.input_path / "repository.git"
        deep_directory = repository / Path(*["deep"] * 30)
        deep_directory.mkdir(parents=True)
        (repository / "links").mkdir()
        back_link = repository / "links" / "back"
        back_link.symlink_to(
            "../../../codebase" / deep_directory.relative_to(project1.input_path)
        )
        with zipfile.ZipFile(repository / "first.zip", "w") as archive:
            archive.writestr("back/file.txt", "from archive")
        first_link = repository / "first.zip-extract"
        first_link.symlink_to("../../input/repository.git/links")

        # Leads to the codebase until the extraction of the first archive replaces
        # the first link, and to the outside directory afterwards.
        (repository / "sub").mkdir()
        with zipfile.ZipFile(repository / "sub" / "second.zip", "w") as archive:
            archive.writestr("file.txt", "from archive")
        second_link = repository / "sub" / "second.zip-extract"
        parents = "../" * 30
        second_link.symlink_to(f"../first.zip-extract/back/{parents}{outside_dir}")

        pipeline.copy_inputs_to_codebase_directory()
        pipeline.extract_archives()
        self.assertEqual([], list(outside_dir.iterdir()))
        codebase_repository = project1.codebase_path / "repository.git"
        self.assertEqual(
            ["file.txt"],
            os.listdir(codebase_repository / "sub" / "second.zip-extract"),
        )
        self.assertFalse((codebase_repository / "first.zip-extract").is_symlink())

    def test_scanpipe_pipeline_class_extract_archives(self):
        project1 = make_project()
        run = project1.add_pipeline("do_nothing")
        pipeline = run.make_pipeline_instance()

        input_location = str(self.data / "scancode" / "corrupted.tar.gz")
        resource_location = copy_input(input_location, project1.codebase_path)
        pipeline.extract_archives()

        projects_errors = project1.projectmessages.all()
        self.assertEqual(1, len(projects_errors))
        project_error = projects_errors.get()
        self.assertEqual("error", project_error.severity)
        self.assertIn("gzip decompression failed", project_error.description)
        self.assertEqual("extract_archives", project_error.model)
        self.assertEqual(
            {"resource_path": str(resource_location)}, project_error.details
        )
        self.assertEqual("", project_error.traceback)


class RootFSPipelineTest(TestCase):
    def test_scanpipe_rootfs_pipeline_extract_input_files_errors(self):
        project1 = make_project()
        run = project1.add_pipeline("analyze_root_filesystem_or_vm_image")
        pipeline_instance = analyze_root_filesystem.RootFS(run)

        # Create 2 files in the input/ directory to generate error twice
        project1.move_input_from(tempfile.mkstemp()[1])
        project1.move_input_from(tempfile.mkstemp()[1])
        self.assertEqual(2, len(project1.input_files))

        with mock.patch("scanpipe.pipes.scancode.extract_archive") as extract_archive:
            extract_archive.return_value = {"path/to/resource": ["error1", "error2"]}
            pipeline_instance.extract_input_files_to_codebase_directory()

        projects_errors = project1.projectmessages.all()
        self.assertEqual(2, len(projects_errors))
        project_error = projects_errors[0]
        self.assertEqual("error", project_error.severity)
        self.assertEqual("error1\nerror2", project_error.description)
        self.assertEqual("extract_archive", project_error.model)
        self.assertEqual({"filename": "resource"}, project_error.details)
        self.assertEqual("", project_error.traceback)


def sort_for_os_compatibility(scan_data):
    """Sort the ``scan_data`` files and relations in place. Return ``scan_data``."""
    if files := scan_data.get("files"):
        files.sort(key=lambda x: x["path"])

    if relations := scan_data.get("relations"):
        relations.sort(key=lambda x: x["to_resource"])

    return scan_data


@tag("slow")
class PipelinesIntegrationTest(TestCase):
    """Integration tests to ensure the proper output for each built-in Pipelines."""

    # Un-comment the following to display full diffs:
    # maxDiff = None
    data = Path(__file__).parent / "data"
    exclude_from_diff = [
        "start_timestamp",
        "end_timestamp",
        "date",
        "duration",
        "input",
        "compliance_alert",
        "policy",
        "tool_version",
        "other_tools",
        "created_date",
        "log",
        "uuid",
        "size",  # directory sizes are OS dependent
        "size_count",
        "--json-pp",
        "--processes",
        "--verbose",
        # system_environment differs between systems
        "system_environment",
        # the version number may change over time
        "spdx_license_list_version",
        "file_type",
        # mime type and is_script are inconsistent across systems
        "mime_type",
        "is_script",
        "notes",
        "settings",
        "description",
        "traceback",
    ]

    def _without_keys(self, data, exclude_keys):
        """Return the `data` excluding the provided `exclude_keys`."""
        if isinstance(data, list):
            return [self._without_keys(entry, exclude_keys) for entry in data]

        if isinstance(data, dict):
            return {
                key: (
                    self._without_keys(value, exclude_keys)
                    if type(value) in [list, dict]
                    else value
                )
                for key, value in data.items()
                if key not in exclude_keys
            }

        return data

    def purl_fields_with_fake_uuid(self, value, key):
        purl_fields = ["purl", "for_packages", "package_uid"]
        purl_name = "fixed-name-for-testing-5642512d1758"
        purl_namespace = "fixed-namespace-for-testing-5642512d1758"

        if key == "name":
            return purl_name
        elif key == "namespace":
            return purl_namespace
        elif key in purl_fields:
            purl_old = PackageURL.from_string(value)
            if purl_old.type != "local-files":
                return purl_with_fake_uuid(value)

            purl = PackageURL(
                name=purl_name,
                namespace=purl_namespace,
                type="local-files",
                version=purl_old.version,
                qualifiers=purl_old.qualifiers,
                subpath=purl_old.subpath,
            )
            return purl_with_fake_uuid(purl.to_string())

    def _normalize_package_uids(self, data):
        """
        Return the `data`, where any `package_uid` value has been normalized
        with `purl_with_fake_uuid()`
        """
        fields_with_package_uids = [
            "package_uid",
            "dependency_uid",
            "for_package_uid",
            "resolved_to_package_uid",
        ]
        if isinstance(data, list):
            return [self._normalize_package_uids(entry) for entry in data]

        if isinstance(data, dict):
            is_local_files = False
            if data.get("type") and data["type"] == "local-files":
                is_local_files = True
            normalized_data = {}
            for key, value in data.items():
                if isinstance(value, list | dict):
                    value = self._normalize_package_uids(value)
                if key in fields_with_package_uids and value:
                    value = purl_with_fake_uuid(value)
                if key == "for_packages" and value:
                    value = sorted(
                        [
                            self.purl_fields_with_fake_uuid(package_uid, key)
                            for package_uid in value
                        ]
                    )
                if (
                    is_local_files
                    and key in ("name", "namespace", "purl", "package_uid")
                    and value
                ):
                    value = self.purl_fields_with_fake_uuid(value, key)
                normalized_data[key] = value
            return normalized_data

        return data

    def _sort_dependencies(self, data):
        """
        Sort dependencies by their "for_package_uid".

        After dependency resolution in some cases we have multiple
        dependency requirements resolved to a same package, and they
        are not sorted the same way every time.
        """
        mappings = data.get("dependencies")
        if mappings:
            mappings_by_uid = {}
            for mapping in mappings:
                uid = mapping.get("for_package_uid") or ""
                mappings_by_uid[uid] = mapping
            data["dependencies"] = list(dict(sorted(mappings_by_uid.items())).values())
        return data

    def test_package_uids_normalized_in_pipeline_integration_tests(self):
        self.maxDiff = 1000
        data = {
            "type": "local-files",
            "package_uid": (
                "pkg:local-files/analysis-438ebaf4/42440f35-1091-4c03-8c96-a0ed3d3caf23"
                "?uuid=42440f35-1091-4c03-8c96-a0ed3d3caf24"
            ),
            "for_packages": [
                (
                    "pkg:local-files/analysis-438ebaf4/42440f35-1091-4c03-8c96-a0ed3d3caf23"
                    "?uuid=42440f35-1091-4c03-8c96-a0ed3d3caf24"
                )
            ],
        }
        normalized_data = self._normalize_package_uids(data=data)
        expected_data = {
            "type": "local-files",
            "package_uid": (
                "pkg:local-files/fixed-namespace-for-testing-5642512d1758/"
                "fixed-name-for-testing-5642512d1758?uuid=fixed-uid-done-for-testing-5642512d1758"
            ),
            "for_packages": [
                (
                    "pkg:local-files/fixed-namespace-for-testing-5642512d1758/"
                    "fixed-name-for-testing-5642512d1758?uuid=fixed-uid-done-for-testing-5642512d1758"
                )
            ],
        }
        self.assertEqual(normalized_data, expected_data)

    def assertPipelineResultEqual(
        self, expected_file, result_file, sort_dependencies=False, regen=FIXTURES_REGEN
    ):
        """Set `regen` to True to regenerate the expected results."""
        result_json = json.loads(Path(result_file).read_text())
        result_json = self._normalize_package_uids(result_json)
        result_data = self._without_keys(result_json, self.exclude_from_diff)
        if sort_dependencies:
            result_data = self._sort_dependencies(result_data)
        result_data = sort_for_os_compatibility(result_data)

        if regen:
            expected_file.write_text(json.dumps(result_data, indent=2))

        expected_json = json.loads(expected_file.read_text())
        expected_json = self._normalize_package_uids(expected_json)
        expected_data = self._without_keys(expected_json, self.exclude_from_diff)
        if sort_dependencies:
            expected_data = self._sort_dependencies(expected_data)
        expected_data = sort_for_os_compatibility(expected_data)
        self.assertEqual(expected_data, result_data)

    @skipIf(from_docker_image, "Random failure in the Docker context.")
    def test_scanpipe_scan_package_pipeline_integration(self):
        pipeline_name = "scan_single_package"
        project1 = make_project()

        input_location = self.data / "scancode" / "is-npm-1.0.0.tgz"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(4, project1.codebaseresources.count())
        self.assertEqual(1, project1.discoveredpackages.count())
        self.assertEqual(1, project1.discovereddependencies.count())

        scancode_file = project1.get_latest_output(filename="scancode")
        expected_file = self.data / "scancode" / "is-npm-1.0.0_scan_package.json"
        self.assertPipelineResultEqual(expected_file, scancode_file)

        summary_file = project1.get_latest_output(filename="summary")
        expected_file = (
            self.data / "scancode" / "is-npm-1.0.0_scan_package_summary.json"
        )
        self.assertPipelineResultEqual(expected_file, summary_file)

        # Ensure that we only have one instance of is-npm in `key_files_packages`
        summary_data = json.loads(Path(summary_file).read_text())
        key_files_packages = summary_data.get("key_files_packages", [])
        self.assertEqual(1, len(key_files_packages))
        key_file_package = key_files_packages[0]
        key_file_package_purl = key_file_package.get("purl", "")
        self.assertEqual("pkg:npm/is-npm@1.0.0", key_file_package_purl)

    @skipIf(from_docker_image, "Random failure in the Docker context.")
    def test_scanpipe_scan_package_pipeline_integration_multiple_packages(self):
        pipeline_name = "scan_single_package"
        project1 = make_project()

        input_location = self.data / "scancode" / "multiple-is-npm-1.0.0.tar.gz"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(9, project1.codebaseresources.count())
        self.assertEqual(2, project1.discoveredpackages.count())
        self.assertEqual(2, project1.discovereddependencies.count())

        scancode_file = project1.get_latest_output(filename="scancode")
        expected_file = (
            self.data / "scancode" / "multiple-is-npm-1.0.0_scan_package.json"
        )
        # Do not override the regen as this file is generated in regen_test_data
        self.assertPipelineResultEqual(expected_file, scancode_file)

        summary_file = project1.get_latest_output(filename="summary")
        expected_file = (
            self.data / "scancode" / "multiple-is-npm-1.0.0_scan_package_summary.json"
        )
        self.assertPipelineResultEqual(expected_file, summary_file)

    @mock.patch("scanpipe.pipelines.scan_single_package.is_archive")
    def test_scanpipe_scan_package_single_extract_input_to_codebase_directory(
        self, mock_is_archive
    ):
        project1 = make_project()
        run = project1.add_pipeline("scan_single_package")
        pipeline_instance = scan_single_package.ScanSinglePackage(run)

        project1.move_input_from(tempfile.mkstemp(suffix=".zip")[1])
        self.assertEqual(1, len(project1.input_files))

        mock_is_archive.return_value = True
        pipeline_instance.get_package_input()
        with mock.patch("scanpipe.pipes.scancode.extract_archive") as extract_archive:
            extract_archive.return_value = {"path/to/resource": ["error1", "error2"]}
            pipeline_instance.extract_input_to_codebase_directory()

        projects_errors = project1.projectmessages.all()
        self.assertEqual(1, len(projects_errors))
        project_error = projects_errors[0]
        self.assertEqual("error", project_error.severity)
        self.assertEqual("error1\nerror2", project_error.description)
        self.assertEqual("extract_archive", project_error.model)
        self.assertEqual({"filename": "resource"}, project_error.details)
        self.assertEqual("", project_error.traceback)

    def test_scanpipe_scan_package_single_file(self):
        pipeline_name = "scan_single_package"
        project1 = make_project()

        input_location = self.data / "manifests" / "openpdf-parent-1.3.11.pom.xml"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(1, project1.codebaseresources.count())
        self.assertEqual(1, project1.discoveredpackages.count())
        self.assertEqual(10, project1.discovereddependencies.count())

        scancode_file = project1.get_latest_output(filename="scancode")
        expected_file = (
            self.data / "manifests" / "openpdf-parent-1.3.11_scan_package.json"
        )
        self.assertPipelineResultEqual(expected_file, scancode_file)

    @mock.patch("git.repo.base.Repo.clone_from")
    @mock.patch("scanpipe.pipes.fetch.check_url", return_value=True)
    def test_scanpipe_scan_package_single_package_git_repo(
        self, mock_check_url, mock_clone
    ):
        pipeline_name = "scan_single_package"
        project1 = make_project()

        download_url = "https://github.com/aboutcode-org/scancode.io.git"
        project1.add_input_source(download_url=download_url)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        # Create the "fetched" git directory content
        def mock_make_git_directory(**kwargs):
            to_path = kwargs.get("to_path")  # scancode.io.git
            to_path.mkdir()
            file_location = self.data / "aboutcode" / "notice.NOTICE"
            copy_input(file_location, to_path)

        mock_clone.side_effect = mock_make_git_directory
        mock_clone.return_value = None

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(2, project1.codebaseresources.count())
        self.assertEqual(0, project1.discoveredpackages.count())

    @skipIf(sys.platform == "darwin", "Not supported on macOS")
    @mock.patch("scanpipe.pipelines.scan_maven_package.fetch_inputs")
    def test_scanpipe_scan_maven_package_single_file(self, mock_fetch_inputs):
        pipeline_name = "scan_maven_package"
        project1 = make_project()

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        download_url = "pkg:maven/args4j/args4j-tools@2.0.16"
        project1.add_input_source(download_url=download_url)

        jvm_data = self.data / "jvm"
        mock_fetch_inputs.return_value = (
            jvm_data / "args4j-tools-2.0.16-sources.jar",
            jvm_data / "args4j-tools-2.0.16.jar",
        )

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)
        mock_fetch_inputs.assert_called_once_with(pipeline.purl, project1.tmp_path)

        self.assertEqual(41, project1.codebaseresources.count())
        self.assertEqual(1, project1.discoveredpackages.count())
        self.assertEqual(3, project1.discovereddependencies.count())
        self.assertEqual(11, project1.codebaserelations.count())

        scancode_file = project1.get_latest_output(filename="scancode")
        expected_file = self.data / "jvm" / "args4j-tools-2.0.16-sctk.json"
        self.assertPipelineResultEqual(expected_file, scancode_file)

    @skipIf(sys.platform == "darwin", "Not supported on macOS")
    @mock.patch("scanpipe.pipelines.scan_maven_package.fetch_inputs")
    def test_scanpipe_scan_maven_package_d2d_shaded_classes(self, mock_fetch_inputs):

        pipeline_name = "scan_maven_package"
        project1 = make_project(name="Analysis")

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        download_url = "pkg:maven/org.apache.htrace/htrace-core@4.0.0-incubating"
        project1.add_input_source(download_url=download_url)

        tmpdir = tempfile.mkdtemp(prefix="scanpipe-mvn-")
        self.addCleanup(shutil.rmtree, tmpdir, True)

        src_path = Path(tmpdir) / "htrace-core-4.0.0-incubating-sources.jar"
        bin_path = Path(tmpdir) / "htrace-core-4.0.0-incubating.jar"

        with zipfile.ZipFile(src_path, "w") as jar_file:
            jar_file.writestr("Dummy.java", b"public class Dummy {}")

        with zipfile.ZipFile(bin_path, "w") as jar_file:
            jar_file.writestr(
                "org/apache/htrace/commons/logging/impl/AvalonLogger.class",
                b"aaaaaaa",
            )
            jar_file.writestr(
                "org/apache/htrace/fasterxml/jackson/annotation/JsonTypeId.class",
                b"bbbbbbb",
            )
            jar_file.writestr("org/apache/htrace/core/Span.class", b"ccccccc")
            jar_file.writestr(
                "META-INF/maven/org.apache.htrace/htrace-core/pom.xml",
                (self.data / "maven" / "shaded-pom.xml").read_bytes(),
            )

        mock_fetch_inputs.return_value = (src_path, bin_path)

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)
        self.assertTrue(
            pipeline.d2d_enabled,
            "D2D is enabled for a package with both source and binary",
        )

        not_shaded_class = project1.codebaseresources.get(
            path__endswith="org/apache/htrace/core/Span.class"
        )
        self.assertEqual(flag.REQUIRES_REVIEW, not_shaded_class.status)

        for name, version in [
            ("commons-logging", "1.1.1"),
            ("jackson-annotations", "2.4.0"),
        ]:
            self.assertTrue(
                project1.discovereddependencies.filter(
                    type="maven", name=name, version=version
                ).exists(),
                f"Expected DiscoveredDependency {name}@{version} from POM scan",
            )

        shaded_classes = project1.codebaseresources.filter(status=flag.SHADED_CLASS)
        self.assertEqual(
            2,
            shaded_classes.count(),
            "Expected exactly 2 .class resources with status shaded-class",
        )

        for resource in shaded_classes:
            extra_data = resource.extra_data
            self.assertIn("shaded_from_package", extra_data)
            self.assertGreaterEqual(extra_data["match_score"], maven.MIN_MATCH_SCORE)

        commons_class = shaded_classes.get(
            path__endswith=("org/apache/htrace/commons/logging/impl/AvalonLogger.class")
        )
        self.assertEqual(
            {
                "shaded_from_package": (
                    "pkg:maven/commons-logging/commons-logging@1.1.1"
                ),
                "original_fqn": "org.apache.commons.logging.impl.AvalonLogger",
                "match_score": 6,
                "match_signals": ["artifact", "artifact_tail", "group"],
            },
            commons_class.extra_data,
        )
        self.assertEqual(
            ["pkg:maven/commons-logging/commons-logging@1.1.1"],
            [
                package.package_url
                for package in commons_class.discovered_packages.all()
            ],
        )
        commons_dep = project1.discovereddependencies.get(
            type="maven", name="commons-logging", version="1.1.1"
        )
        self.assertIsNotNone(commons_dep.resolved_to_package)
        self.assertEqual(
            "pkg:maven/commons-logging/commons-logging@1.1.1",
            commons_dep.resolved_to_package.package_url,
        )

        jackson_class = shaded_classes.get(
            path__endswith=(
                "org/apache/htrace/fasterxml/jackson/annotation/JsonTypeId.class"
            )
        )
        self.assertEqual(
            {
                "shaded_from_package": (
                    "pkg:maven/com.fasterxml.jackson.core/jackson-annotations@2.4.0"
                ),
                "original_fqn": "com.fasterxml.jackson.annotation.JsonTypeId",
                "match_score": 8,
                "match_signals": ["artifact", "artifact_tail", "fuzzy", "group"],
            },
            jackson_class.extra_data,
        )
        self.assertCountEqual(
            ["pkg:maven/com.fasterxml.jackson.core/jackson-annotations@2.4.0"],
            [
                package.package_url
                for package in jackson_class.discovered_packages.all()
            ],
        )
        jackson_dep = project1.discovereddependencies.get(
            type="maven", name="jackson-annotations", version="2.4.0"
        )
        self.assertIsNotNone(jackson_dep.resolved_to_package)
        self.assertEqual(
            "pkg:maven/com.fasterxml.jackson.core/jackson-annotations@2.4.0",
            jackson_dep.resolved_to_package.package_url,
        )

        self.assertFalse(
            shaded_classes.filter(
                extra_data__shaded_from_package__startswith=(
                    "pkg:maven/org.apache.htrace/htrace-core@"
                )
            ).exists(),
            "Shaded classes must not be attributed from the main htrace-core package",
        )

    def test_scanpipe_scan_codebase_pipeline_integration(self):
        pipeline_name = "scan_codebase"
        project1 = make_project()

        filename = "is-npm-1.0.0.tgz"
        input_location = self.data / "scancode" / filename
        project1.copy_input_from(input_location)
        project1.add_input_source("https://download.url", filename)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(6, project1.codebaseresources.count())
        self.assertEqual(1, project1.discoveredpackages.count())
        self.assertEqual(1, project1.discovereddependencies.count())

        result_file = output.to_json(project1)
        expected_file = self.data / "scancode" / "is-npm-1.0.0_scan_codebase.json"
        self.assertPipelineResultEqual(expected_file, result_file)

    def test_scanpipe_scan_codebase_ignored_patterns_package_assembly(self):
        project1 = make_project(settings={"ignored_patterns": ["*/readme.md"]})
        input_location = self.data / "scancode" / "is-npm-1.0.0.tgz"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline("scan_codebase")
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        readme = project1.codebaseresources.get(name="readme.md")
        self.assertEqual(flag.IGNORED_PATTERN, readme.status)
        self.assertEqual([], readme.for_packages)

        package = project1.discoveredpackages.get()
        associated_resources = sorted(
            package.codebase_resources.values_list("path", flat=True)
        )
        expected_resources = [
            "is-npm-1.0.0.tgz-extract/package/index.js",
            "is-npm-1.0.0.tgz-extract/package/package.json",
        ]
        self.assertEqual(expected_resources, associated_resources)

    def test_scanpipe_inspect_packages_ignored_patterns_from_config_wheel(self):
        project1 = make_project()
        input_location = self.data / "scancode" / "daglib-0.6.0-py3-none-any.whl"
        project1.copy_input_from(input_location)

        config_file = project1.input_path / scanpipe_settings.CONFIG_FILE
        config_file.write_text("ignored_patterns:\n  - '*/daglib/task.py'\n")

        run = project1.add_pipeline("inspect_packages", selected_groups=[])
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        ignored_task = project1.codebaseresources.get(name="task.py")
        self.assertEqual(flag.IGNORED_PATTERN, ignored_task.status)
        self.assertEqual([], ignored_task.for_packages)

        dag_resource = project1.codebaseresources.get(name="dag.py")
        self.assertEqual(1, len(dag_resource.for_packages))

    def test_scanpipe_scan_codebase_creates_top_level_paths(self):
        pipeline_name = "scan_codebase"
        project1 = make_project()

        filename = "is-npm-1.0.0.tgz"
        input_location = self.data / "scancode" / filename
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        expected_top_level_paths = ["is-npm-1.0.0.tgz", "is-npm-1.0.0.tgz-extract"]

        top_level_resources = project1.codebaseresources.filter(parent_path="")
        top_level_paths = [resource.path for resource in top_level_resources]

        self.assertListEqual(top_level_paths, expected_top_level_paths)

    def test_scanpipe_scan_codebase_creates_parent_path_field(self):
        pipeline_name = "scan_codebase"
        project1 = make_project()

        filename = "is-npm-1.0.0.tgz"
        input_location = self.data / "scancode" / filename
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        expected_top_level_paths = ["is-npm-1.0.0.tgz", "is-npm-1.0.0.tgz-extract"]
        expected_nested_paths = [
            "is-npm-1.0.0.tgz-extract/package/index.js",
            "is-npm-1.0.0.tgz-extract/package/package.json",
            "is-npm-1.0.0.tgz-extract/package/readme.md",
        ]

        top_level_resources = project1.codebaseresources.filter(parent_path="")
        top_level_paths = [resource.path for resource in top_level_resources]

        self.assertListEqual(top_level_paths, expected_top_level_paths)

        nested_resources = project1.codebaseresources.filter(
            parent_path="is-npm-1.0.0.tgz-extract/package"
        )
        nested_paths = [resource.path for resource in nested_resources]

        self.assertListEqual(nested_paths, expected_nested_paths)

    def test_scanpipe_inspect_packages_creates_packages_npm(self):
        pipeline_name = "inspect_packages"
        project1 = make_project()

        filename = "is-npm-1.0.0.tgz"
        input_location = self.data / "scancode" / filename
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(6, project1.codebaseresources.count())
        self.assertEqual(1, project1.discoveredpackages.count())
        self.assertEqual(1, project1.discovereddependencies.count())

        package = project1.discoveredpackages.get()
        dependency = project1.discovereddependencies.get()

        self.assertEqual(3, package.codebase_resources.count())
        self.assertEqual("pkg:npm/is-npm@1.0.0", dependency.for_package.purl)
        self.assertEqual(package.datasource_ids, [dependency.datasource_id])
        self.assertEqual(
            package.codebase_resources.get(
                path="is-npm-1.0.0.tgz-extract/package/package.json"
            ).path,
            dependency.datafile_resource.path,
        )

    def test_scanpipe_inspect_packages_creates_packages_pypi(self):
        pipeline_name = "inspect_packages"
        project1 = make_project()

        input_location = self.data / "manifests" / "python-inspector-0.10.0.zip"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)
        self.assertEqual(6, project1.codebaseresources.count())
        self.assertEqual(0, project1.discoveredpackages.count())
        self.assertEqual(26, project1.discovereddependencies.count())

    @skipIf(sys.platform == "darwin", "Not supported on macOS")
    def test_scanpipe_inspect_packages_with_resolved_dependencies_npm(self):
        pipeline_name = "inspect_packages"
        project1 = make_project()

        input_location = self.data / "dependencies" / "resolved_dependencies_npm.zip"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(
            pipeline_name=pipeline_name,
            selected_groups=["StaticResolver"],
        )
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)
        self.assertEqual(4, project1.codebaseresources.count())
        self.assertEqual(7, project1.discoveredpackages.count())
        self.assertEqual(6, project1.discovereddependencies.count())

        result_file = output.to_json(project1)
        expected_file = (
            self.data
            / "dependencies"
            / "resolved_dependencies_npm_inspect_packages.json"
        )
        self.assertPipelineResultEqual(expected_file, result_file)

    @skipIf(sys.platform == "darwin", "Not supported on macOS")
    def test_scanpipe_inspect_packages_with_resolved_dependencies_poetry(self):
        pipeline_name = "inspect_packages"
        project1 = make_project()

        input_location = self.data / "dependencies" / "resolved_dependencies_poetry.zip"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(
            pipeline_name=pipeline_name,
            selected_groups=["StaticResolver"],
        )
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)
        self.assertEqual(5, project1.codebaseresources.count())
        self.assertEqual(6, project1.discoveredpackages.count())
        self.assertEqual(10, project1.discovereddependencies.count())

        result_file = output.to_json(project1)
        expected_file = (
            self.data
            / "dependencies"
            / "resolved_dependencies_poetry_inspect_packages.json"
        )
        self.assertPipelineResultEqual(expected_file, result_file)

    @skipIf(sys.platform == "darwin", "Not supported on macOS")
    def test_scanpipe_resolved_dependencies_cocoapods(self):
        pipeline_name = "resolve_dependencies"
        project1 = make_project()

        input_location = (
            self.data / "dependencies" / "resolved_dependencies_cocoapods.zip"
        )
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(
            pipeline_name=pipeline_name,
            selected_groups=["StaticResolver"],
        )
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)
        self.assertEqual(3, project1.codebaseresources.count())
        self.assertEqual(25, project1.discoveredpackages.count())
        self.assertEqual(30, project1.discovereddependencies.count())

        result_file = output.to_json(project1)
        expected_file = (
            self.data / "dependencies" / "resolved_dependencies_cocoapods.json"
        )
        self.assertPipelineResultEqual(
            expected_file, result_file, sort_dependencies=True
        )

    def test_scanpipe_resolved_dependencies_pip_inspect(self):
        pipeline_name = "resolve_dependencies"
        project1 = make_project()

        input_location = self.data / "dependencies" / "resolved_dependencies_pip.zip"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(
            pipeline_name=pipeline_name,
            selected_groups=["StaticResolver"],
        )
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)
        self.assertEqual(3, project1.codebaseresources.count())
        self.assertEqual(4, project1.discoveredpackages.count())
        self.assertEqual(17, project1.discovereddependencies.count())

        result_file = output.to_json(project1)
        expected_file = self.data / "dependencies" / "resolved_dependencies_pip.json"
        self.assertPipelineResultEqual(
            expected_file,
            result_file,
        )

    def test_scanpipe_resolved_dependencies_nuget(self):
        pipeline_name = "resolve_dependencies"
        project1 = make_project()

        input_location = self.data / "dependencies" / "resolved_dependencies_nuget.zip"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(
            pipeline_name=pipeline_name,
            selected_groups=["StaticResolver"],
        )
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)
        self.assertEqual(3, project1.codebaseresources.count())
        self.assertEqual(34, project1.discoveredpackages.count())
        self.assertEqual(108, project1.discovereddependencies.count())

        result_file = output.to_json(project1)
        expected_file = self.data / "dependencies" / "resolved_dependencies_nuget.json"
        self.assertPipelineResultEqual(
            expected_file,
            result_file,
            sort_dependencies=True,
        )

    def test_scanpipe_scan_codebase_can_process_wheel(self):
        pipeline_name = "scan_codebase"
        project1 = make_project()

        filename = "daglib-0.6.0-py3-none-any.whl"
        input_location = self.data / "scancode" / filename
        project1.copy_input_from(input_location)
        project1.add_input_source("https://download.url", filename)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(11, project1.codebaseresources.count())
        self.assertEqual(2, project1.discoveredpackages.count())
        self.assertEqual(8, project1.discovereddependencies.count())

        result_file = output.to_json(project1)
        expected_file = (
            self.data / "scancode" / "daglib-0.6.0-py3-none-any.whl_scan_codebase.json"
        )
        self.assertPipelineResultEqual(expected_file, result_file)

    @skipIf(sys.platform != "linux", "Expected results are inconsistent across OS")
    def test_scanpipe_docker_pipeline_alpine_integration(self):
        pipeline_name = "analyze_docker_image"
        project1 = make_project()

        filename = "alpine_3_15_4.tar.gz"
        input_location = self.data / "docker" / filename
        project1.copy_input_from(input_location)
        project1.add_input_source("https://download.url", filename)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(512, project1.codebaseresources.count())
        self.assertEqual(14, project1.discoveredpackages.count())
        self.assertEqual(0, project1.discovereddependencies.count())

        result_file = output.to_json(project1)
        expected_file = self.data / "docker" / "alpine_3_15_4_scan_codebase.json"
        self.assertPipelineResultEqual(expected_file, result_file)

        run.refresh_from_db()
        self.assertIn("Progress: 100% (510/510)", run.log)
        self.assertIn("Collecting system packages from layer 1/1", run.log)

    def test_scanpipe_docker_pipeline_does_not_report_errors_for_broken_symlinks(self):
        pipeline_name = "analyze_docker_image"
        project1 = make_project()

        filename = "minitag.tar"
        input_location = self.data / "image-with-symlinks" / filename
        project1.copy_input_from(input_location)
        project1.add_input_source("https://download.url", filename)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        with redirect_stderr(io.StringIO()):
            exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        project_messages = project1.projectmessages.all()
        self.assertEqual(1, len(project_messages))
        self.assertEqual("Distro not found.", project_messages[0].description)

        result_file = output.to_json(project1)
        expected_file = (
            self.data / "image-with-symlinks" / (filename + "-expected-scan.json")
        )
        self.assertPipelineResultEqual(expected_file, result_file)

    @skipIf(sys.platform != "linux", "RPM related features only supported on Linux.")
    def test_scanpipe_docker_pipeline_rpm_integration(self):
        pipeline_name = "analyze_docker_image"
        project1 = make_project()

        filename = "centos.tar.gz"
        input_location = self.data / "docker" / filename
        project1.copy_input_from(input_location)
        project1.add_input_source("https://download.url", filename)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(31, project1.codebaseresources.count())
        self.assertEqual(101, project1.discoveredpackages.count())
        self.assertEqual(0, project1.discovereddependencies.count())

        result_file = output.to_json(project1)
        expected_file = self.data / "docker" / "centos_scan_codebase.json"
        self.assertPipelineResultEqual(expected_file, result_file)

    def test_scanpipe_docker_pipeline_debian_integration(self):
        pipeline_name = "analyze_docker_image"
        project1 = make_project()

        filename = "debian.tar.gz"
        input_location = self.data / "docker" / filename
        project1.copy_input_from(input_location)
        project1.add_input_source("https://download.url", filename)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(18, project1.codebaseresources.count())
        self.assertEqual(2, project1.discoveredpackages.count())
        self.assertEqual(0, project1.discovereddependencies.count())

        # Ensure all extracted resources exists as CodebaseResource
        fs_resource_count = sum(1 for _ in project1.codebase_path.rglob("*"))
        self.assertEqual(18, fs_resource_count)

        result_file = output.to_json(project1)
        expected_file = self.data / "docker" / "debian_scan_codebase.json"
        self.assertPipelineResultEqual(expected_file, result_file)

    def test_scanpipe_docker_pipeline_distroless_debian_integration(self):
        pipeline_name = "analyze_docker_image"
        project1 = make_project()

        filename = "gcr_io_distroless_base.tar.gz"
        input_location = self.data / "docker" / filename
        project1.copy_input_from(input_location)
        project1.add_input_source("https://download.url", filename)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(2461, project1.codebaseresources.count())
        self.assertEqual(6, project1.discoveredpackages.count())
        self.assertEqual(0, project1.discovereddependencies.count())

        result_file = output.to_json(project1)
        expected_file = (
            self.data / "docker" / "gcr_io_distroless_base_scan_codebase.json"
        )
        self.assertPipelineResultEqual(expected_file, result_file)

    def test_scanpipe_rootfs_pipeline_integration(self):
        pipeline_name = "analyze_root_filesystem_or_vm_image"
        project1 = make_project()

        input_location = self.data / "rootfs" / "basic-rootfs.tar.gz"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(17, project1.codebaseresources.count())
        self.assertEqual(2, project1.discoveredpackages.count())
        self.assertEqual(0, project1.discovereddependencies.count())

        result_file = output.to_json(project1)
        expected_file = self.data / "rootfs" / "basic-rootfs_root_filesystems.json"
        self.assertPipelineResultEqual(expected_file, result_file)

        run.refresh_from_db()
        self.assertIn("Progress: 94% (16/17)", run.log)

    @mock.patch("scanpipe.pipes.collect_and_create_codebase_resources")
    def test_scanpipe_pipelines_codebase_resources_progress(self, mock_collect):
        for pipeline_name in ["scan_codebase", "map_deploy_to_develop"]:
            project1 = make_project()
            run = project1.add_pipeline(pipeline_name)
            pipeline = run.make_pipeline_instance()
            pipeline.collect_and_create_codebase_resources()
            mock_collect.assert_called_with(project1, progress_logger=pipeline.log)

    @mock.patch("scanpipe.pipes.rootfs.scan_rootfs_for_system_packages")
    def test_scanpipe_rootfs_pipeline_system_packages_progress(self, mock_scan_rootfs):
        project1 = make_project()
        run = project1.add_pipeline("analyze_root_filesystem_or_vm_image")
        pipeline = run.make_pipeline_instance()
        pipeline.root_filesystems = ["rootfs"]

        pipeline.collect_and_create_system_packages()
        mock_scan_rootfs.assert_called_once_with(
            project1, "rootfs", progress_logger=pipeline.log
        )

    def test_scanpipe_load_inventory_pipeline_integration(self):
        pipeline_name = "load_inventory"
        project1 = make_project()

        input_location = self.data / "asgiref" / "asgiref-3.3.0_toolkit_scan.json"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(18, project1.codebaseresources.count())
        self.assertEqual(2, project1.discoveredpackages.count())
        self.assertEqual(4, project1.discovereddependencies.count())

        result_file = output.to_json(project1)
        expected_file = (
            self.data / "asgiref" / "asgiref-3.3.0_load_inventory_expected.json"
        )
        self.assertPipelineResultEqual(expected_file, result_file)

        # Using the ScanCode.io JSON output as the input
        project2 = make_project()

        input_location = self.data / "asgiref" / "asgiref-3.3.0_scanpipe_output.json"
        project2.copy_input_from(input_location)

        run = project2.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(18, project2.codebaseresources.count())
        self.assertEqual(2, project2.discoveredpackages.count())
        self.assertEqual(4, project2.discovereddependencies.count())

        # Use the ScanCode.io JSON output as input with the legacy tool name.
        project3 = make_project()
        input_location = self.data / "asgiref" / "asgiref-3.3.0_scanpipe_output.json"
        project3.copy_input_from(input_location)

        # Edit the input file to use the legacy "scanpipe" tool_name.
        input_file = project3.input_path / "asgiref-3.3.0_scanpipe_output.json"
        scan_data = json.loads(input_file.read_text())
        scan_data["headers"][0]["tool_name"] = "scanpipe"
        input_file.write_text(json.dumps(scan_data))

        run = project3.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()
        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)
        self.assertEqual(18, project3.codebaseresources.count())
        self.assertEqual(2, project3.discoveredpackages.count())
        self.assertEqual(4, project3.discovereddependencies.count())

    @mock.patch("scanpipe.pipes.vulnerablecode.is_available")
    @mock.patch("scanpipe.pipes.vulnerablecode.is_configured")
    @mock.patch("scanpipe.pipes.vulnerablecode.bulk_search_by_purl")
    def test_scanpipe_find_vulnerabilities_pipeline_integration(
        self, mock_bulk_search_by_purl, mock_is_configured, mock_is_available
    ):
        pipeline_name = "find_vulnerabilities"
        project1 = make_project()
        package1 = DiscoveredPackage.create_from_data(project1, package_data1)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()
        mock_is_configured.return_value = False
        mock_is_available.return_value = False
        exitcode, out = pipeline.execute()
        self.assertEqual(1, exitcode, msg=out)
        self.assertIn("VulnerableCode is not configured.", out)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()
        mock_is_configured.return_value = True
        mock_is_available.return_value = True
        vulnerability_data = [
            {
                "purl": "pkg:deb/debian/adduser@3.118?arch=all",
                "affected_by_vulnerabilities": [
                    {
                        "advisory_uid": "ID-1",
                        "summary": "An issue was discovered.",
                    },
                ],
            },
            {
                "purl": "pkg:deb/debian/adduser@3.118?qualifiers=1",
                "affected_by_vulnerabilities": [
                    {
                        "advisory_uid": "ID-2",
                        "summary": "An issue was discovered.",
                    },
                ],
            },
        ]
        mock_bulk_search_by_purl.return_value = vulnerability_data

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        package1.refresh_from_db()
        expected = [
            *vulnerability_data[0]["affected_by_vulnerabilities"],
            *vulnerability_data[1]["affected_by_vulnerabilities"],
        ]
        self.assertEqual(expected, package1.affected_by_vulnerabilities)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()
        mock_bulk_search_by_purl.side_effect = requests.HTTPError("503 Server Error")
        exitcode, out = pipeline.execute()
        self.assertEqual(1, exitcode, msg=out)
        self.assertIn("503 Server Error", out)

    @mock.patch("scorecode.ossf_scorecard.is_available")
    def test_scanpipe_fetch_scores_pipeline_integration(self, mock_is_available):
        pipeline_name = "fetch_scores"
        project1 = make_project()
        package1 = DiscoveredPackage.create_from_data(project1, package_data1)
        package1.vcs_url = "https://github.com/ossf/scorecard"
        package1.save()

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()
        mock_is_available.return_value = False
        exitcode, out = pipeline.execute()
        self.assertEqual(1, exitcode, msg=out)
        self.assertIn("ScoreCode service is not available.", out)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()
        mock_is_available.return_value = True

        package_score_data = {
            "scoring_tool": "ossf-scorecard",
            "scoring_tool_version": "v5.2.1",
            "score": "9.7",
            "scoring_tool_documentation_url": "https://github.com/[trunc...]",
            "score_date": "2025-07-24T18:50:16Z",
        }
        with mock.patch("scorecode.ossf_scorecard.fetch_scorecard_info") as fetch:
            fetch.return_value = PackageScore(**package_score_data)
            exitcode, out = pipeline.execute()

        self.assertEqual(0, exitcode, msg=out)

        package1.refresh_from_db()
        scorecard_entry = package1.scores.filter(scoring_tool="ossf-scorecard").first()
        self.assertIsNotNone(scorecard_entry)
        self.assertEqual("ossf-scorecard", scorecard_entry.scoring_tool)
        self.assertEqual("v5.2.1", scorecard_entry.scoring_tool_version)
        self.assertTrue(scorecard_entry.score)

    @mock.patch("scanpipe.pipes.purldb.is_configured")
    @mock.patch("scanpipe.pipes.scanoss.scan_codebase")
    @mock.patch("scanpipe.pipes.scanoss.get_uvx_location")
    @mock.patch("scanpipe.pipes.scanoss.is_configured")
    @mock.patch("scanpipe.pipes.matchcode.match_codebase")
    @mock.patch("scanpipe.pipes.matchcode.is_configured")
    def test_scanpipe_find_origins_pipeline_integration(
        self,
        mock_matchcode_is_configured,
        mock_match_codebase,
        mock_scanoss_is_configured,
        mock_get_uvx_location,
        mock_scan_codebase,
        mock_purldb_is_configured,
    ):
        pipeline_name = "find_origins"
        project1 = make_project()
        six_path = "exact-copy/myapp/_vendor/six.py"
        make_resource_file(project1, six_path)
        make_resource_file(project1, "modified-copy/src/inih/ini.c")
        find_origins_data = self.data / "find-origins"

        match_results = json.loads(
            (find_origins_data / "matchcode-results.json").read_text()
        )
        match_results["files"] = [
            resource
            for resource in match_results["files"]
            if resource["path"] == six_path
        ]
        mock_matchcode_is_configured.return_value = True
        mock_match_codebase.return_value = match_results

        def write_scanoss_results(codebase_path, output_location):
            scanoss_results = (find_origins_data / "scanoss-results.json").read_text()
            Path(output_location).write_text(scanoss_results)

        mock_scanoss_is_configured.return_value = True
        mock_get_uvx_location.return_value = "/usr/bin/uvx"
        mock_scan_codebase.side_effect = write_scanoss_results
        mock_purldb_is_configured.return_value = False

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()
        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)
        self.assertIn("PurlDB is not configured", run.log)

        origin_matches = project1.originmatchs.order_by("tool", "resource__path")
        expected = [
            (six_path, "pkg:pypi/six@1.17.0", "matchcode"),
            (six_path, "pkg:github/benjaminp/six@1.17.0", "scanoss"),
            (
                "modified-copy/src/inih/ini.c",
                "pkg:github/benhoyt/inih@498f34b",
                "scanoss",
            ),
        ]
        values = origin_matches.values_list("resource__path", "purl", "tool")
        self.assertEqual(expected, list(values))
        self.assertEqual(1, len(list(project1.output_path.glob("matchcode-*.json"))))

        determinations = project1.origindeterminations.order_by("resource__path")
        expected_determinations = [
            (six_path, "pkg:pypi/six@1.17.0", "auto-confirmed"),
            (
                "modified-copy/src/inih/ini.c",
                "pkg:github/benhoyt/inih@498f34b",
                "needs-review",
            ),
        ]
        values = determinations.values_list("resource__path", "purl", "status")
        self.assertEqual(expected_determinations, list(values))

        package = project1.discoveredpackages.get()
        self.assertEqual("pkg:pypi/six@1.17.0", package.purl)
        self.assertEqual(six_path, package.codebase_resources.get().path)

    @mock.patch(
        "scanpipe.pipes.matchcode.send_project_json_to_matchcode",
        side_effect=send_project_json_to_test_matchcode,
    )
    @mock.patch("scanpipe.pipes.matchcode.request_post")
    @mock.patch("scanpipe.pipes.matchcode.is_configured", return_value=True)
    def test_scanpipe_find_origins_pipeline_matchcode_link_outside_of_the_api(
        self, mock_matchcode_is_configured, mock_matchcode_request_post, mock_send
    ):
        project1 = make_project()
        outside_url = "https://matchcode.example/api/../admin/"
        mock_matchcode_request_post.return_value = {
            "url": outside_url,
            "runs": [{"url": "https://matchcode.example/api/runs/1/"}],
        }

        pipeline = project1.add_pipeline("find_origins").make_pipeline_instance()
        pipeline.find_matchcode_origin_matches()

        error = project1.projectmessages.get()
        expected = f"Link outside of the service API: {outside_url}"
        self.assertEqual(expected, error.description)
        self.assertEqual("find_origins", error.model)

    @mock.patch(
        "scanpipe.pipes.purldb.match_resources",
        side_effect=match_resources_in_test_purldb,
    )
    @mock.patch("scanpipe.pipes.purldb.request_post")
    @mock.patch("scanpipe.pipes.purldb.is_configured", return_value=True)
    @mock.patch("scanpipe.pipes.matchcode.match_codebase")
    @mock.patch("scanpipe.pipes.matchcode.is_configured", return_value=True)
    def test_scanpipe_find_origins_pipeline_purldb_link_outside_of_the_api(
        self,
        mock_matchcode_is_configured,
        mock_match_codebase,
        mock_purldb_is_configured,
        mock_purldb_request_post,
        mock_match_resources,
    ):
        project1 = make_project()
        six_path = "exact-copy/myapp/_vendor/six.py"
        make_resource_file(
            project1, six_path, sha1="dc13d8e9efab2d3f3c9a0e6d2c3f8d0bf2d1c4e8"
        )
        find_origins_data = self.data / "find-origins"
        match_results = json.loads(
            (find_origins_data / "matchcode-results.json").read_text()
        )
        match_results["files"] = [
            resource
            for resource in match_results["files"]
            if resource["path"] == six_path
        ]
        mock_match_codebase.return_value = match_results
        outside_url = "https://purldb.example/api/../admin/"
        mock_purldb_request_post.return_value = {
            "count": 2,
            "results": [],
            "next": outside_url,
        }

        pipeline = project1.add_pipeline("find_origins").make_pipeline_instance()
        pipeline.find_matchcode_origin_matches()

        error = project1.projectmessages.get()
        expected = f"Link outside of the service API: {outside_url}"
        self.assertEqual(expected, error.description)
        self.assertEqual("find_origins", error.model)

    @mock.patch("scanpipe.pipes.scanoss.scan_codebase")
    @mock.patch("scanpipe.pipes.scanoss.get_uvx_location")
    @mock.patch("scanpipe.pipes.scanoss.is_configured")
    @mock.patch("scanpipe.pipes.matchcode.match_codebase")
    @mock.patch("scanpipe.pipes.matchcode.is_configured")
    def test_scanpipe_find_origins_pipeline_record_tool_failures(
        self,
        mock_matchcode_is_configured,
        mock_match_codebase,
        mock_scanoss_is_configured,
        mock_get_uvx_location,
        mock_scan_codebase,
    ):
        pipeline_name = "find_origins"
        project1 = make_project()
        mock_matchcode_is_configured.return_value = True
        mock_match_codebase.side_effect = matchcode.MatchCodeIOException(
            "Cannot fetch the match results from MatchCode.io"
        )
        mock_scanoss_is_configured.return_value = True
        mock_get_uvx_location.return_value = "/usr/bin/uvx"
        mock_scan_codebase.side_effect = subprocess.SubprocessError("SCANOSS failed")

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()
        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        error_descriptions = project1.projectmessages.values_list(
            "description", flat=True
        )
        expected = [
            "Cannot fetch the match results from MatchCode.io",
            "SCANOSS failed",
        ]
        self.assertEqual(expected, sorted(error_descriptions))

    @mock.patch("scanpipe.pipes.scanoss.scan_codebase")
    @mock.patch("scanpipe.pipes.scanoss.get_uvx_location")
    @mock.patch("scanpipe.pipes.scanoss.is_configured")
    @mock.patch("scanpipe.pipes.matchcode.is_configured")
    def test_scanpipe_find_origins_pipeline_record_missing_scanoss_results(
        self,
        mock_matchcode_is_configured,
        mock_scanoss_is_configured,
        mock_get_uvx_location,
        mock_scan_codebase,
    ):
        pipeline_name = "find_origins"
        project1 = make_project()
        mock_matchcode_is_configured.return_value = False
        mock_scanoss_is_configured.return_value = True
        mock_get_uvx_location.return_value = "/usr/bin/uvx"
        mock_scan_codebase.return_value = None

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()
        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        message = project1.projectmessages.get()
        self.assertEqual("find_origins", message.model)
        self.assertIn("No such file or directory", message.description)

    @mock.patch("scanpipe.pipes.scanoss.get_uvx_location")
    @mock.patch("scanpipe.pipes.scanoss.is_configured")
    @mock.patch("scanpipe.pipes.matchcode.is_configured")
    def test_scanpipe_find_origins_pipeline_skip_unavailable_tools(
        self,
        mock_matchcode_is_configured,
        mock_scanoss_is_configured,
        mock_get_uvx_location,
    ):
        pipeline_name = "find_origins"
        project1 = make_project()
        mock_matchcode_is_configured.return_value = False
        mock_scanoss_is_configured.return_value = True
        mock_get_uvx_location.return_value = None

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()
        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        run.refresh_from_db()
        self.assertIn("MatchCode.io is not configured, skipping.", run.log)
        uvx_missing_message = (
            "The uvx executable required by SCANOSS is missing, skipping."
        )
        self.assertIn(uvx_missing_message, run.log)
        message = project1.projectmessages.get()
        self.assertEqual(uvx_missing_message, message.description)
        self.assertEqual("find_scanoss_origin_matches", message.model)
        self.assertEqual(0, project1.originmatchs.count())

    def test_scanpipe_resolve_dependencies_pipeline_integration(self):
        pipeline_name = "resolve_dependencies"
        project1 = make_project()
        selected_groups = ["DynamicResolver"]

        run = project1.add_pipeline(
            pipeline_name=pipeline_name, selected_groups=selected_groups
        )
        pipeline = run.make_pipeline_instance()

        project1.move_input_from(tempfile.mkstemp()[1])
        pipeline.execute()
        self.assertEqual(1, project1.projectmessages.count())
        message = project1.projectmessages.get()
        self.assertEqual("get_packages_from_manifest", message.model)
        expected = "No resources containing package data found in codebase."
        self.assertIn(expected, message.description)

    def test_scanpipe_resolve_dependencies_pipeline_integration_empty_manifest(self):
        pipeline_name = "resolve_dependencies"
        project1 = make_project()
        selected_groups = ["DynamicResolver"]

        run = project1.add_pipeline(
            pipeline_name=pipeline_name, selected_groups=selected_groups
        )
        pipeline = run.make_pipeline_instance()

        project1.move_input_from(tempfile.mkstemp(suffix="requirements.txt")[1])
        pipeline.execute()
        self.assertEqual(1, project1.projectmessages.count())
        message = project1.projectmessages.get()
        self.assertEqual("get_packages_from_manifest", message.model)
        expected = "No packages could be resolved"
        self.assertIn(expected, message.description)

    @mock.patch("scanpipe.pipes.resolve.python_inspector.resolve_dependencies")
    def test_scanpipe_resolve_dependencies_pipeline_integration_misc(
        self, mock_resolve_dependencies
    ):
        pipeline_name = "resolve_dependencies"
        project1 = make_project()
        selected_groups = ["DynamicResolver"]

        input_location = self.data / "manifests" / "requirements.txt"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(
            pipeline_name=pipeline_name, selected_groups=selected_groups
        )
        pipeline = run.make_pipeline_instance()

        mock_resolve_dependencies.return_value = mock.Mock(packages=[package_data1])
        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)
        self.assertEqual(1, project1.discoveredpackages.count())

    @mock.patch("scanpipe.pipes.resolve.python_inspector.resolve_dependencies")
    def test_scanpipe_resolve_dependencies_pipeline_pypi_integration(
        self, mock_resolve_dependencies
    ):
        pipeline_name = "resolve_dependencies"
        project1 = make_project()
        selected_groups = ["DynamicResolver"]

        run = project1.add_pipeline(
            pipeline_name=pipeline_name, selected_groups=selected_groups
        )
        pipeline = run.make_pipeline_instance()

        project1.move_input_from(tempfile.mkstemp(suffix="requirements.txt")[1])
        mock_resolve_dependencies.return_value = mock.Mock(packages=[package_data1])
        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(1, project1.discoveredpackages.count())
        discoveredpackage = project1.discoveredpackages.get()
        exclude_fields = ["qualifiers", "release_date", "size"]
        for field_name, value in package_data1.items():
            if value and field_name not in exclude_fields:
                self.assertEqual(value, getattr(discoveredpackage, field_name))

    def test_scanpipe_load_sbom_pipeline_aboutfile_integration(self):
        pipeline_name = "load_sbom"
        project1 = make_project()

        input_location = self.data / "manifests" / "Django-4.0.8-py3-none-any.whl.ABOUT"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(1, project1.discoveredpackages.count())
        discoveredpackage = project1.discoveredpackages.get()
        self.assertEqual("pypi", discoveredpackage.type)
        self.assertEqual("django", discoveredpackage.name)
        self.assertEqual("4.0.8", discoveredpackage.version)
        self.assertEqual("bsd-new", discoveredpackage.declared_license_expression)

    def test_scanpipe_load_sbom_pipeline_spdx_integration(self):
        pipeline_name = "load_sbom"
        project1 = make_project()

        input_location = self.data / "manifests" / "toml.spdx.json"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(1, project1.discoveredpackages.count())
        discoveredpackage = project1.discoveredpackages.get()
        self.assertEqual("pypi", discoveredpackage.type)
        self.assertEqual("toml", discoveredpackage.name)
        self.assertEqual("0.10.2", discoveredpackage.version)
        self.assertEqual("https://github.com/uiri/toml", discoveredpackage.homepage_url)
        self.assertEqual("MIT", discoveredpackage.extracted_license_statement)
        self.assertEqual("mit", discoveredpackage.declared_license_expression)

    def test_scanpipe_load_sbom_pipeline_spdx_tag_value_not_supported(self):
        pipeline_name = "load_sbom"
        project1 = make_project()

        project1.copy_input_from(self.data / "manifests" / "toml.spdx.json")
        project1.copy_input_from(self.data / "spdx" / "tag-value.spdx")

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        # the SPDX JSON document is still loaded
        self.assertEqual(1, project1.discoveredpackages.count())
        self.assertEqual("toml", project1.discoveredpackages.get().name)

        message = project1.projectmessages.get(severity="warning")
        expected_description = (
            "SPDX tag-value documents are not supported, "
            "please provide the SPDX document in JSON or YAML format."
        )
        self.assertEqual(expected_description, message.description)
        self.assertEqual({"resource_path": "tag-value.spdx"}, message.details)

    def test_scanpipe_load_sbom_pipeline_cyclonedx_integration(self):
        pipeline_name = "load_sbom"
        project1 = make_project()

        input_location = self.data / "cyclonedx" / "nested.cdx.json"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(3, project1.discoveredpackages.count())
        packages = project1.discoveredpackages.all()
        expected_data = {
            "pkg:pypi/toml@0.10.2?extension=tar.gz": {
                "type": "pypi",
                "name": "toml",
                "version": "0.10.2",
                "extracted_license_statement": "OFL-1.1\nApache-2.0",
                "declared_license_expression": "ofl-1.1 OR apache-2.0",
                "homepage_url": "https://cyclonedx.org/website",
                "bug_tracking_url": "https://cyclonedx.org/issue-tracker",
                "vcs_url": "https://cyclonedx.org/vcs",
                "filename": "",
            },
            "pkg:pypi/billiard@3.6.3.0": {
                "type": "pypi",
                "name": "billiard",
                "version": "3.6.3.0",
                "extracted_license_statement": "BSD-3-Clause",
                "declared_license_expression": "bsd-new",
                "homepage_url": "",
                "bug_tracking_url": "",
                "vcs_url": "",
                "extra_data": "",
                "filename": "",
            },
            "pkg:pypi/fictional@9.10.2": {
                "type": "pypi",
                "name": "fictional",
                "version": "9.10.2",
                "extracted_license_statement": (
                    "LGPL-3.0-or-later"
                    " AND "
                    "LicenseRef-scancode-openssl-exception-lgpl3.0plus"
                ),
                "declared_license_expression": (
                    "lgpl-3.0-plus AND openssl-exception-lgpl-3.0-plus"
                ),
                "homepage_url": "https://home.page",
                "bug_tracking_url": "",
                "vcs_url": "",
                "extra_data": "",
                "filename": "package.zip",
            },
        }

        for package in packages:
            expected = expected_data.get(str(package))
            self.assertEqual(expected["type"], package.type)
            self.assertEqual(expected["name"], package.name)
            self.assertEqual(expected["version"], package.version)
            self.assertEqual(expected["homepage_url"], package.homepage_url)
            self.assertEqual(
                expected["extracted_license_statement"],
                package.extracted_license_statement,
            )
            self.assertEqual(
                expected["declared_license_expression"],
                package.declared_license_expression,
            )
            self.assertEqual(expected["filename"], package.filename)

    def test_scanpipe_load_sbom_pipeline_cyclonedx_with_dependencies_integration(self):
        pipeline_name = "load_sbom"
        project1 = make_project()

        input_location = self.data / "cyclonedx" / "laravel-7.12.0" / "bom.1.4.json"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(62, project1.discoveredpackages.count())
        self.assertEqual(113, project1.discovereddependencies.count())
        dependency = project1.discovereddependencies.all()[0]
        self.assertEqual("bom.1.4.json", str(dependency.datafile_resource))

        project_dependency = project1.discovereddependencies.get(for_package=None)
        self.assertEqual("bom.1.4.json", str(project_dependency.datafile_resource))
        self.assertEqual(
            "laravel/laravel-7.12.0.0",
            project_dependency.resolved_to_package.package_uid,
        )

    def test_scanpipe_load_sbom_pipeline_cyclonedx_root_dependencies(self):
        pipeline_name = "load_sbom"
        project1 = make_project()

        input_location = self.data / "cyclonedx" / "root-dependencies.cdx.json"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        dependencies = project1.discovereddependencies.values_list(
            "for_package__package_uid", "resolved_to_package__package_uid"
        )
        expected = {
            (None, "pkg:npm/framework@2.0.0"),
            (None, "pkg:npm/utils@3.0.0"),
            ("pkg:npm/framework@2.0.0", "pkg:npm/utils@3.0.0"),
            ("pkg:npm/utils@3.0.0", "pkg:npm/leftpad@1.0.0"),
        }
        self.assertEqual(expected, set(dependencies))
        # The root dependency missing from the components is ignored.
        self.assertEqual(0, project1.projectmessages.count())

    def test_scanpipe_load_sbom_pipeline_cyclonedx_with_vulnerabilities(self):
        pipeline_name = "load_sbom"
        project1 = make_project()

        input_location = (
            self.data / "cyclonedx" / "python-3.13.0-vulnerabilities.cdx.json"
        )
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(1, project1.discoveredpackages.count())
        package = project1.discoveredpackages.get()
        affected_by = package.affected_by_vulnerabilities[0]
        cdx_vulnerability_data = affected_by.pop("cdx_vulnerability_data")
        expected = {
            "advisory_id": "CVE-2005-2541",
            "advisory_uid": "CVE-2005-2541",
            "summary": "Tar 1.15.1 does not properly warn the user when...",
        }
        self.assertEqual(expected, affected_by)
        expected = [
            "advisories",
            "affects",
            "description",
            "id",
            "published",
            "ratings",
            "source",
            "updated",
        ]
        self.assertEqual(expected, sorted(cdx_vulnerability_data.keys()))

    @mock.patch("scanpipe.pipes.purldb.request_post")
    @mock.patch("uuid.uuid4")
    def test_scanpipe_deploy_to_develop_pipeline_integration(
        self, mock_uuid4, mock_request
    ):
        forced_uuid = "b74fe5df-e965-415e-ba65-f38421a0695d"
        mock_uuid4.return_value = forced_uuid
        mock_request.return_value = None
        pipeline_name = "map_deploy_to_develop"
        project1 = make_project(name="Analysis", uuid=forced_uuid)
        # The forced uuid gives a work directory shared with other tests.
        self.addCleanup(shutil.rmtree, project1.work_directory, True)
        selected_groups = ["Java"]

        jar_location = self.data / "d2d" / "jars"
        project1.copy_input_from(jar_location / "from-flume-ng-node-1.9.0.zip")
        project1.copy_input_from(jar_location / "to-flume-ng-node-1.9.0.zip")

        run = project1.add_pipeline(
            pipeline_name=pipeline_name, selected_groups=selected_groups
        )
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(57, project1.codebaseresources.count())
        self.assertEqual(18, project1.codebaserelations.count())
        self.assertEqual(1, project1.discoveredpackages.count())
        self.assertEqual(0, project1.discovereddependencies.count())

        result_file = output.to_json(project1)
        expected_file = self.data / "d2d" / "flume-ng-node-d2d.json"
        self.assertPipelineResultEqual(expected_file, result_file)

    @skipIf(sys.platform == "darwin", "Not supported on macOS")
    def test_scanpipe_deploy_to_develop_pipeline_integration_elfs(self):
        pipeline_name = "map_deploy_to_develop"
        project1 = make_project(name="Analysis")
        selected_groups = ["Elf"]

        elf_location = self.data / "d2d-elfs"
        project1.copy_input_from(elf_location / "from-brotli-d2d.zip")
        project1.copy_input_from(elf_location / "to-brotli-d2d.zip")

        run = project1.add_pipeline(
            pipeline_name=pipeline_name, selected_groups=selected_groups
        )
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(17, project1.codebaseresources.count())
        self.assertEqual(7, project1.codebaserelations.count())

        result_file = output.to_json(project1)
        expected_file = self.data / "d2d-elfs" / "brotli-elf-d2d.json"
        self.assertPipelineResultEqual(expected_file, result_file)

    def test_scanpipe_deploy_to_develop_pipeline_extract_input_files_errors(self):
        project1 = make_project()
        run = project1.add_pipeline("map_deploy_to_develop")
        pipeline_instance = deploy_to_develop.DeployToDevelop(run)

        # Create 2 files in the input/ directory to generate error twice
        project1.move_input_from(tempfile.mkstemp(prefix="from-")[1])
        project1.move_input_from(tempfile.mkstemp(prefix="to-")[1])
        self.assertEqual(2, len(project1.input_files))

        pipeline_instance.get_inputs()
        with mock.patch("scanpipe.pipes.scancode.extract_archive") as extract_archive:
            extract_archive.return_value = {"path/to/resource": ["error1", "error2"]}
            inputs_with_codebase_path_destination = [
                (pipeline_instance.from_files, project1.codebase_path / d2d.FROM),
                (pipeline_instance.to_files, project1.codebase_path / d2d.TO),
            ]

            for input_files, codebase_path in inputs_with_codebase_path_destination:
                for input_file_path in input_files:
                    pipeline_instance.extract_archive(input_file_path, codebase_path)

        projects_errors = project1.projectmessages.all()
        self.assertEqual(2, len(projects_errors))
        project_error = projects_errors[0]
        self.assertEqual("error", project_error.severity)
        self.assertEqual("error1\nerror2", project_error.description)
        self.assertEqual("extract_archive", project_error.model)
        self.assertEqual({"filename": "resource"}, project_error.details)
        self.assertEqual("", project_error.traceback)

    @mock.patch("scanpipe.pipes.purldb.request_post")
    @mock.patch("uuid.uuid4")
    def test_scanpipe_deploy_to_develop_pipeline_with_about_file(
        self, mock_uuid4, mock_request
    ):
        forced_uuid = "90cb6382-431c-4187-be76-d4f1a2199a2f"
        mock_uuid4.return_value = forced_uuid
        mock_request.return_value = None
        pipeline_name = "map_deploy_to_develop"
        project1 = make_project(name="Analysis", uuid=forced_uuid)
        selected_groups = ["Java"]

        data_dir = self.data / "d2d" / "about_files"
        project1.copy_input_from(data_dir / "from-with-about-file.zip")
        project1.copy_input_from(data_dir / "to-with-jar.zip")

        run = project1.add_pipeline(
            pipeline_name=pipeline_name, selected_groups=selected_groups
        )
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(44, project1.codebaseresources.count())
        self.assertEqual(31, project1.codebaserelations.count())
        self.assertEqual(2, project1.discoveredpackages.count())
        self.assertEqual(0, project1.discovereddependencies.count())

        result_file = output.to_json(project1)
        expected_file = data_dir / "expected.json"
        self.assertPipelineResultEqual(expected_file, result_file)

        self.assertEqual(1, project1.projectmessages.count())
        message = project1.projectmessages.get()
        self.assertEqual("map_about_files", message.model)
        expected = (
            "Resource paths listed at about_resource is not found in the to/ codebase"
        )
        self.assertIn(expected, message.description)

    @mock.patch("scanpipe.pipes.purldb.request_post")
    @mock.patch("scanpipe.pipes.purldb.is_available")
    @mock.patch("scanpipe.pipes.purldb.is_configured", return_value=True)
    def test_scanpipe_populate_purldb_pipeline_integration(
        self, mock_is_configured, mock_is_available, mock_request_post
    ):
        pipeline_name1 = "load_inventory"
        pipeline_name2 = "populate_purldb"
        project1 = make_project()

        input_location = self.data / "asgiref" / "asgiref-3.3.0_toolkit_scan.json"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name1)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        def mock_request_post_return(url, data, headers, timeout):
            payload = json.loads(data)
            return {
                "queued_packages_count": len(payload["packages"]),
                "queued_packages": payload["packages"],
                "unqueued_packages_count": 1,
                "unqueued_packages": [],
                "unsupported_packages_count": 1,
                "unsupported_packages": [],
            }

        mock_request_post.side_effect = mock_request_post_return
        mock_is_available.return_value = True

        run = project1.add_pipeline(pipeline_name2)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertIn("Populating PurlDB with 2 PURLs from DiscoveredPackage", run.log)
        self.assertIn("Successfully queued 2 PURLs for indexing in PurlDB", run.log)
        self.assertIn("1 PURLs were already present in PurlDB index queue", run.log)
        self.assertIn("Couldn't index 1 unsupported PURLs", run.log)

    @mock.patch("scanpipe.pipes.purldb.request_post")
    @mock.patch("scanpipe.pipes.purldb.is_available")
    @mock.patch("scanpipe.pipes.purldb.is_configured", return_value=True)
    def test_scanpipe_populate_purldb_pipeline_integration_without_assembly(
        self, mock_is_configured, mock_is_available, mock_request_post
    ):
        pipeline_name = "populate_purldb"
        project1 = make_project()

        def mock_request_post_return(url, data, headers, timeout):
            payload = json.loads(data)
            return {
                "queued_packages_count": len(payload["packages"]),
                "queued_packages": payload["packages"],
                "unqueued_packages_count": 1,
                "unqueued_packages": [],
                "unsupported_packages_count": 1,
                "unsupported_packages": [],
            }

        mock_request_post.side_effect = mock_request_post_return
        mock_is_available.return_value = True

        package_json_location = self.data / "manifests" / "package.json"
        copy_input(package_json_location, project1.codebase_path)
        pipes.collect_and_create_codebase_resources(project1)

        scancode.scan_for_application_packages(project1, assemble=False)
        scancode.process_package_data(project1)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertIn("Populating PurlDB with 1 PURLs from DiscoveredPackage", run.log)
        self.assertIn(
            "Populating PurlDB with 6 unresolved PURLs from DiscoveredDependency",
            run.log,
        )
        self.assertIn("1 PURLs were already present in PurlDB index queue", run.log)
        self.assertIn("Couldn't index 1 unsupported PURLs", run.log)

    @skipIf(sys.platform == "darwin", "Not supported on macOS")
    def test_scanpipe_collect_symbols_ctags_pipeline_integration(self):
        pipeline_name = "collect_symbols_ctags"
        project1 = make_project()

        dir = project1.codebase_path / "codefile"
        dir.mkdir(parents=True)

        file_location = self.data / "d2d-javascript" / "from" / "main.js"
        copy_input(file_location, dir)

        pipes.collect_and_create_codebase_resources(project1)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        main_file = project1.codebaseresources.files()[0]
        result_extra_data_symbols = main_file.extra_data.get("source_symbols")
        expected_extra_data_symbols = ["generatePassword", "passwordLength", "charSet"]
        self.assertCountEqual(expected_extra_data_symbols, result_extra_data_symbols)

    @skipIf(sys.platform != "linux", "Only supported on Linux")
    def test_scanpipe_collect_strings_gettext_pipeline_integration(self):
        pipeline_name = "collect_strings_gettext"
        project1 = make_project()

        dir = project1.codebase_path / "codefile"
        dir.mkdir(parents=True)

        file_location = self.data / "d2d-javascript" / "from" / "main.js"
        copy_input(file_location, dir)

        pipes.collect_and_create_codebase_resources(project1)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        main_file = project1.codebaseresources.files()[0]
        result_extra_data_strings = main_file.extra_data.get("source_strings")
        expected_extra_data_strings = [
            (
                "abcdefghijklmnopqrstuvwxyz"
                "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234567890!@#$%^&*()_-+="
            ),
            "Enter the desired length of your password:",
        ]
        self.assertCountEqual(expected_extra_data_strings, result_extra_data_strings)

    @skipIf(sys.platform == "darwin", "Not supported on macOS")
    def test_scanpipe_collect_symbols_pygments_pipeline_integration(self):
        pipeline_name = "collect_symbols_pygments"
        project1 = make_project()

        dir = project1.codebase_path / "codefile"
        dir.mkdir(parents=True)

        file_location = self.data / "source-inspector" / "test3.cpp"
        copy_input(file_location, dir)

        pipes.collect_and_create_codebase_resources(project1)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        main_file = project1.codebaseresources.files()[0]
        result_extra_data = main_file.extra_data

        expected_extra_data = (
            self.data / "source-inspector" / "test3.cpp-pygments-expected.json"
        )

        with open(expected_extra_data) as f:
            expected_extra_data = json.load(f)

        self.assertDictEqual(expected_extra_data, result_extra_data)

    @skipIf(sys.platform == "darwin", "Not supported on macOS")
    def test_scanpipe_collect_symbols_tree_sitter_pipeline_integration(self):
        pipeline_name = "collect_symbols_tree_sitter"
        project1 = make_project()

        dir = project1.codebase_path / "codefile"
        dir.mkdir(parents=True)

        file_location = self.data / "source-inspector" / "test3.cpp"
        copy_input(file_location, dir)

        pipes.collect_and_create_codebase_resources(project1)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        main_file = project1.codebaseresources.files()[0]
        result_extra_data = main_file.extra_data

        expected_extra_data = (
            self.data / "source-inspector" / "test3.cpp-tree-sitter-expected.json"
        )

        with open(expected_extra_data) as f:
            expected_extra_data = json.load(f)

        self.assertDictEqual(expected_extra_data, result_extra_data)

    @mock.patch("scanpipe.pipes.purldb.is_available")
    @mock.patch("scanpipe.pipes.purldb.is_configured")
    @mock.patch("scanpipe.pipes.purldb.collect_data_for_purl")
    def test_scanpipe_enrich_with_purldb_pipeline_integration(
        self, mock_collect_data, mock_is_configured, mock_is_available
    ):
        pipeline_name = "enrich_with_purldb"
        project1 = make_project()
        package1 = make_package(project1, package_url="pkg:npm/csvtojson@2.0.10")

        mock_is_configured.return_value = True
        mock_is_available.return_value = True

        purldb_entry_file = self.data / "purldb" / "csvtojson-2.0.10.json"
        purldb_entry = json.loads(purldb_entry_file.read_text())
        mock_collect_data.return_value = [purldb_entry]

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()

        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        package1.refresh_from_db()
        self.assertTrue(package1.extra_data.get("enrich_with_purldb"))

        run.refresh_from_db()
        self.assertIn("pkg:npm/csvtojson@2.0.10 ['release_date'", run.log)
        self.assertIn("1 discovered package enriched with the PurlDB.", run.log)

    def test_scanpipe_benchmark_purls_pipeline_integration(self):
        project1 = make_project(name="Analysis")

        file_location = self.data / "benchmark" / "scancodeio_alpine_3.22.1.cdx.json"
        project1.copy_input_from(file_location)
        file_location = self.data / "benchmark" / "alpine-3.22.1-expected-purls.txt"
        project1.copy_input_from(file_location)

        run = project1.add_pipeline(pipeline_name="load_sbom")
        pipeline = run.make_pipeline_instance()
        pipeline.execute()
        self.assertEqual(2, project1.codebaseresources.count())
        self.assertEqual(16, project1.discoveredpackages.count())

        run = project1.add_pipeline(pipeline_name="benchmark_purls")
        pipeline = run.make_pipeline_instance()
        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        result_file = project1.get_latest_output(
            filename="benchmark_purls", extension="txt"
        )
        expected_file = self.data / "benchmark" / "alpine-3.22.1-expected-benchmark.txt"
        self.assertEqual(expected_file.read_text(), result_file.read_text())

    def run_scan_nix_package_pipeline(self, fetch_source_effect):
        """
        Run the ``scan_nix_package`` pipeline on the hello test data, with the Nix
        commands mocked, and return the pipeline run.
        """
        nix_data = self.data / "nix"
        metadata = {
            "version": "2.12.3",
            "description": "Program that produces a familiar, friendly greeting",
            "homepage": "https://www.gnu.org/software/hello/manual/",
            "licenses": ["GPL-3.0-or-later"],
            "source_urls": ["https://ftpmirror.gnu.org/hello/hello-2.12.3.tar.gz"],
            "git_repository": "",
            "git_revision": "",
            "recipe_position": "pkgs/by-name/he/hello/package.nix:58",
            "source_provenance": [],
            "outputs": {
                "out": "/nix/store/5z2yp3ysx8476c8g5w25b0smlgkjvaq3-hello-2.12.3",
                "man": "/nix/store/00000000000000000000000000000000-hello-man",
                "debug": "/nix/store/11111111111111111111111111111111-hello-debug",
            },
        }

        def fetch_binary(store_path, destination, download_directory):
            if store_path.endswith("-debug"):
                return False
            shutil.copytree(nix_data / "binary", destination)
            return True

        project1 = make_project()
        project1.add_input_source(
            download_url="pkg:nix/nixpkgs/hello@2.12.3?system=x86_64-linux"
        )
        run = project1.add_pipeline("scan_nix_package")
        pipeline = run.make_pipeline_instance()

        with (
            mock.patch(
                "scanpipe.pipes.nix.get_nixpkgs_commit",
                return_value="55ba7f49ef2962b42cbd126522b7df5f95037679",
            ),
            mock.patch(
                "scanpipe.pipes.nix.get_package_metadata", return_value=metadata
            ) as mock_get_metadata,
            mock.patch(
                "scanpipe.pipes.nix.fetch_source", side_effect=fetch_source_effect
            ),
            mock.patch(
                "scanpipe.pipes.nix.fetch_binary", side_effect=fetch_binary
            ) as mock_fetch_binary,
            mock.patch("scanpipe.pipes.nix.collect_garbage") as mock_collect_garbage,
        ):
            exitcode, out = pipeline.execute()

        self.assertEqual(0, exitcode, msg=out)
        self.assertEqual("x86_64-linux", mock_get_metadata.call_args.kwargs["system"])
        mock_collect_garbage.assert_called_once()

        fetched_outputs = [
            call.kwargs["destination"].name for call in mock_fetch_binary.call_args_list
        ]
        self.assertEqual(["out", "debug"], fetched_outputs)

        return run

    @skipIf(sys.platform == "darwin", "Not supported on macOS")
    def test_scanpipe_scan_nix_package_pipeline_integration(self):
        nix_data = self.data / "nix"

        def fetch_source(attribute_path, commit, destination, cache_directory):
            shutil.copytree(nix_data / "source", destination)
            return "patch failed"

        run = self.run_scan_nix_package_pipeline(fetch_source)
        project1 = run.project
        self.assertIn("Step [map_elf] completed", run.log)

        relation = project1.codebaserelations.get()
        self.assertEqual("sha1", relation.map_type)
        self.assertEqual("from/src/hello.c", relation.from_resource.path)
        self.assertEqual("to/out/doc/hello.c", relation.to_resource.path)

        helper = project1.codebaseresources.get(path="from/src/helper.c")
        self.assertEqual(flag.NOT_DEPLOYED, helper.status)
        self.assertEqual("mit", helper.detected_license_expression)

        package = project1.discoveredpackages.get()
        self.assertEqual("pkg:nix/nixpkgs/hello@2.12.3", package.purl)
        self.assertEqual("gpl-3.0-plus", package.declared_license_expression)
        self.assertEqual(
            "https://ftpmirror.gnu.org/hello/hello-2.12.3.tar.gz", package.download_url
        )
        expected_extra_data = {
            "nixpkgs_commit": "55ba7f49ef2962b42cbd126522b7df5f95037679",
            "nixpkgs_recipe_url": (
                "https://github.com/NixOS/nixpkgs/blob/"
                "55ba7f49ef2962b42cbd126522b7df5f95037679/"
                "pkgs/by-name/he/hello/package.nix#L58"
            ),
            "system": "x86_64-linux",
            "uncovered_licenses": ["mit"],
        }
        self.assertEqual(expected_extra_data, package.extra_data)
        self.assertEqual(
            project1.codebaseresources.files().count(),
            package.codebase_resources.count(),
        )

        warnings = sorted(
            project1.projectmessages.values_list("description", flat=True)
        )
        self.assertEqual(
            [
                "Outputs not available in the Nix binary cache: debug",
                "The source with the nixpkgs patches cannot be built, the upstream "
                "source is used instead.",
            ],
            warnings,
        )
        patch_warning = project1.projectmessages.get(details__has_key="error")
        self.assertEqual({"error": "patch failed"}, patch_warning.details)

    @skipIf(sys.platform == "darwin", "Not supported on macOS")
    def test_scanpipe_scan_nix_package_pipeline_integration_without_source(self):
        source_error = nix.NixCommandError("attribute 'src' missing")
        project1 = self.run_scan_nix_package_pipeline(source_error).project

        self.assertEqual(0, project1.codebaseresources.from_codebase().count())
        self.assertEqual(0, project1.codebaserelations.count())
        binary = project1.codebaseresources.get(path="to/out/hello")
        self.assertEqual(flag.REQUIRES_REVIEW, binary.status)

        package = project1.discoveredpackages.get()
        self.assertNotIn("uncovered_licenses", package.extra_data)
        self.assertEqual(
            project1.codebaseresources.files().count(),
            package.codebase_resources.count(),
        )

        warnings = sorted(
            project1.projectmessages.values_list("description", flat=True)
        )
        self.assertEqual(
            [
                "Outputs not available in the Nix binary cache: debug",
                "The source cannot be fetched, the binary is analyzed alone and the "
                "license check is skipped.",
            ],
            warnings,
        )

    @skipIf(not yara.is_available(), "yara-x is required to run YARA tests.")
    def test_scanpipe_scan_and_match_with_yara_pipeline_integration(self):
        project1 = make_project()

        input_file = project1.input_path / "jq_main.c"
        input_file.write_text('#define JQ_VERSION "1.7.1"\n')

        scan_run = project1.add_pipeline(pipeline_name="scan_codebase")
        exitcode, out = scan_run.make_pipeline_instance().execute()
        self.assertEqual(0, exitcode, msg=out)

        resource = project1.codebaseresources.files().get()
        self.assertEqual(flag.SCANNED, resource.status)
        self.assertEqual(0, project1.discoveredpackages.count())

        yara_run = project1.add_pipeline(pipeline_name="scan_and_match_with_yara")
        exitcode, out = yara_run.make_pipeline_instance().execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(1, project1.discoveredpackages.count())
        package = project1.discoveredpackages.first()
        self.assertEqual("pkg:generic/jq@1.7.1", package.package_url)
        self.assertEqual("1.7.1", package.version)
        resource.refresh_from_db()
        self.assertEqual(flag.MATCHED_BY_YARA_RULE, resource.status)
        self.assertEqual(["jq_detection"], resource.extra_data["yara_rules"])
        self.assertIn(resource, package.codebase_resources.all())
