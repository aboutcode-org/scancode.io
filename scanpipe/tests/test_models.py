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

import importlib
import io
import json
import shutil
import socket
import sys
import tempfile
import uuid
from contextlib import redirect_stdout
from datetime import datetime
from datetime import timezone as tz
from pathlib import Path
from unittest import mock
from unittest import skipIf
from unittest.mock import patch

from django.apps import apps
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.db import DataError
from django.db import IntegrityError
from django.db import connection
from django.test import TestCase
from django.test import TransactionTestCase
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.urls import reverse
from django.utils import timezone

import saneyaml
from packagedcode.models import PackageData
from packageurl import PackageURL
from requests.exceptions import RequestException
from rq.job import JobStatus
from scorecode.models import PackageScore

from scancodeio import __version__ as scancodeio_version
from scanpipe.models import WEBHOOK_RESPONSE_TEXT_MAX_LENGTH
from scanpipe.models import CodebaseRelation
from scanpipe.models import CodebaseResource
from scanpipe.models import DiscoveredDependency
from scanpipe.models import DiscoveredPackage
from scanpipe.models import DiscoveredPackageScore
from scanpipe.models import OriginDetermination
from scanpipe.models import OriginMatch
from scanpipe.models import Project
from scanpipe.models import ProjectMessage
from scanpipe.models import Run
from scanpipe.models import RunInProgressError
from scanpipe.models import RunNotAllowedToStart
from scanpipe.models import RunNotStoppable
from scanpipe.models import ScorecardCheck
from scanpipe.models import WebhookDelivery
from scanpipe.models import WebhookSubscription
from scanpipe.models import convert_glob_to_django_regex
from scanpipe.models import get_project_work_directory
from scanpipe.models import normalize_package_url_data
from scanpipe.pipes.fetch import Download
from scanpipe.pipes.fetch import NoCredentialsAuth
from scanpipe.pipes.input import copy_input
from scanpipe.settings import scanpipe_settings
from scanpipe.tests import dependency_data1
from scanpipe.tests import dependency_data2
from scanpipe.tests import global_policies
from scanpipe.tests import license_policies_index
from scanpipe.tests import make_dependency
from scanpipe.tests import make_message
from scanpipe.tests import make_mock_response
from scanpipe.tests import make_package
from scanpipe.tests import make_project
from scanpipe.tests import make_resource_directory
from scanpipe.tests import make_resource_file
from scanpipe.tests import mocked_now
from scanpipe.tests import package_data1
from scanpipe.tests import package_data2
from scanpipe.tests import parties_data1
from scanpipe.tests.pipelines.do_nothing import DoNothing

scanpipe_app = apps.get_app_config("scanpipe")
User = get_user_model()


class ScanPipeModelsTest(TestCase):
    data = Path(__file__).parent / "data"
    fixtures = [data / "asgiref" / "asgiref-3.3.0_fixtures.json"]

    def setUp(self):
        self.project1 = make_project("Analysis")
        self.project_asgiref = Project.objects.get(name="asgiref")

    def create_run(self, pipeline="pipeline", **kwargs):
        return Run.objects.create(
            project=self.project1,
            pipeline_name=pipeline,
            **kwargs,
        )

    def test_scanpipe_project_model_extra_data(self):
        self.assertEqual({}, self.project1.extra_data)
        project1_from_db = Project.objects.get(name=self.project1.name)
        self.assertEqual({}, project1_from_db.extra_data)

    def test_scanpipe_project_model_work_directories(self):
        expected_work_directory = f"projects/analysis-{self.project1.short_uuid}"
        self.assertTrue(self.project1.work_directory.endswith(expected_work_directory))
        self.assertTrue(self.project1.work_path.exists())
        self.assertTrue(self.project1.input_path.exists())
        self.assertTrue(self.project1.output_path.exists())
        self.assertTrue(self.project1.codebase_path.exists())
        self.assertTrue(self.project1.tmp_path.exists())

    def test_scanpipe_get_project_work_directory(self):
        project = make_project("Name with spaces and @£$éæ")
        expected = f"/projects/name-with-spaces-and-e-{project.short_uuid}"
        self.assertTrue(get_project_work_directory(project).endswith(expected))
        self.assertTrue(project.work_directory.endswith(expected))

    def test_scanpipe_project_model_clear_tmp_directory(self):
        new_file_path = self.project1.tmp_path / "file.ext"
        new_file_path.touch()
        self.assertEqual([new_file_path], list(self.project1.tmp_path.glob("*")))

        self.project1.clear_tmp_directory()
        self.assertTrue(self.project1.tmp_path.exists())
        self.assertEqual([], list(self.project1.tmp_path.glob("*")))

        self.assertTrue(self.project1.tmp_path.exists())
        shutil.rmtree(self.project1.work_path, ignore_errors=True)
        self.assertFalse(self.project1.tmp_path.exists())
        self.project1.clear_tmp_directory()
        self.assertTrue(self.project1.tmp_path.exists())

    def test_scanpipe_project_model_archive(self):
        (self.project1.input_path / "input_file").touch()
        (self.project1.codebase_path / "codebase_file").touch()
        (self.project1.output_path / "output_file").touch()
        self.assertEqual(1, len(Project.get_root_content(self.project1.input_path)))
        self.assertEqual(1, len(Project.get_root_content(self.project1.codebase_path)))
        self.assertEqual(1, len(Project.get_root_content(self.project1.output_path)))

        self.project1.archive()
        self.project1.refresh_from_db()
        self.assertTrue(self.project1.is_archived)
        self.assertEqual(1, len(Project.get_root_content(self.project1.input_path)))
        self.assertEqual(1, len(Project.get_root_content(self.project1.codebase_path)))
        self.assertEqual(1, len(Project.get_root_content(self.project1.output_path)))

        self.project1.archive(remove_input=True, remove_codebase=True)
        self.assertEqual(0, len(Project.get_root_content(self.project1.input_path)))
        self.assertEqual(0, len(Project.get_root_content(self.project1.codebase_path)))
        self.assertEqual(1, len(Project.get_root_content(self.project1.output_path)))

    def test_scanpipe_project_model_delete_related_objects(self):
        work_path = self.project1.work_path
        self.assertTrue(work_path.exists())

        self.project1.add_pipeline("analyze_docker_image")
        self.project1.labels = ["label1", "label2"]
        self.project1.save()
        resource = CodebaseResource.objects.create(project=self.project1, path="path")
        package = DiscoveredPackage.objects.create(project=self.project1)
        resource.discovered_packages.add(package)
        OriginMatch.objects.create(
            project=self.project1,
            resource=resource,
            purl="pkg:pypi/six@1.17.0",
            match_type=OriginMatch.MatchType.FILE,
            tool="matchcode",
        )
        OriginDetermination.objects.create(
            project=self.project1,
            resource=resource,
            purl="pkg:pypi/six@1.17.0",
            status=OriginDetermination.Status.NEEDS_REVIEW,
            rule="single-tool",
        )

        delete_log = self.project1.delete_related_objects()
        expected = {
            "scanpipe.CodebaseRelation": 0,
            "scanpipe.CodebaseResource": 1,
            "scanpipe.DiscoveredDependency": 0,
            "scanpipe.DiscoveredLicense": 0,
            "scanpipe.DiscoveredPackage": 1,
            "scanpipe.DiscoveredPackage_codebase_resources": 1,
            "scanpipe.InputSource": 0,
            "scanpipe.OriginDetermination": 1,
            "scanpipe.OriginMatch": 1,
            "scanpipe.ProjectMessage": 0,
            "scanpipe.Run": 1,
            "scanpipe.WebhookDelivery": 0,
            "scanpipe.WebhookSubscription": 0,
        }
        self.assertEqual(expected, delete_log)

        # The labels are a plain field on the project itself, unaffected by the
        # deletion of the other related objects.
        self.project1.refresh_from_db()
        self.assertEqual(["label1", "label2"], self.project1.labels)

    def test_scanpipe_project_model_delete(self):
        work_path = self.project1.work_path
        self.assertTrue(work_path.exists())

        uploaded_file = SimpleUploadedFile("file.ext", content=b"content")
        self.project1.add_upload(uploaded_file=uploaded_file, tag="tag1")
        self.project1.add_pipeline("analyze_docker_image")
        resource = CodebaseResource.objects.create(project=self.project1, path="path")
        package = DiscoveredPackage.objects.create(project=self.project1)
        resource.discovered_packages.add(package)

        delete_log = self.project1.delete()
        expected = {"scanpipe.Project": 1}
        self.assertEqual(expected, delete_log[1])

        self.assertFalse(Project.objects.filter(name=self.project1.name).exists())
        self.assertFalse(work_path.exists())

    def test_scanpipe_project_model_reset(self):
        work_path = self.project1.work_path
        self.assertTrue(work_path.exists())

        uploaded_file = SimpleUploadedFile("file.ext", content=b"content")
        self.project1.add_upload(uploaded_file=uploaded_file, tag="tag1")
        self.project1.add_pipeline("analyze_docker_image")
        resource = CodebaseResource.objects.create(project=self.project1, path="path")
        package = DiscoveredPackage.objects.create(project=self.project1)
        resource.discovered_packages.add(package)
        make_message(self.project1, description="Error")
        self.project1.add_webhook_subscription(target_url="https://localhost")

        self.assertEqual(1, self.project1.projectmessages.count())
        self.assertEqual(1, self.project1.runs.count())
        self.assertEqual(1, self.project1.discoveredpackages.count())
        self.assertEqual(1, self.project1.codebaseresources.count())
        self.assertEqual(1, self.project1.inputsources.count())
        self.assertEqual(1, self.project1.webhooksubscriptions.count())

        self.project1.update_counts()
        self.project1.refresh_from_db()
        self.assertEqual(1, self.project1.resource_count)
        self.assertEqual(1, self.project1.package_count)
        self.assertEqual(1, self.project1.message_count)

        self.project1.reset(restore_pipelines=True, execute_now=False)
        self.assertEqual(0, self.project1.projectmessages.count())
        self.assertEqual(1, self.project1.runs.count())
        self.assertEqual(0, self.project1.discoveredpackages.count())
        self.assertEqual(0, self.project1.codebaseresources.count())
        self.assertEqual(1, self.project1.webhooksubscriptions.count())
        self.assertEqual(0, self.project1.resource_count)
        self.assertEqual(0, self.project1.package_count)
        self.assertEqual(0, self.project1.message_count)

        self.project1.reset(keep_webhook=False)
        self.assertTrue(Project.objects.filter(name=self.project1.name).exists())
        self.assertEqual(0, self.project1.projectmessages.count())
        self.assertEqual(0, self.project1.runs.count())
        self.assertEqual(0, self.project1.discoveredpackages.count())
        self.assertEqual(0, self.project1.codebaseresources.count())
        self.assertEqual(0, self.project1.webhooksubscriptions.count())

        # The InputSource objects are kept
        self.assertEqual(1, self.project1.inputsources.count())
        self.assertTrue(work_path.exists())
        self.assertTrue(self.project1.input_path.exists())
        self.assertEqual(["file.ext"], self.project1.input_root)
        self.assertTrue(self.project1.output_path.exists())
        self.assertTrue(self.project1.codebase_path.exists())
        self.assertTrue(self.project1.tmp_path.exists())

    def test_scanpipe_project_model_clone(self):
        self.project1.add_input_source(filename="file1", is_uploaded=True)
        self.project1.add_input_source(
            filename="file2", download_url="https://download.url"
        )
        self.project1.update(settings={"product_name": "My Product"})
        self.project1.labels = ["label1", "label2"]
        self.project1.save()
        new_file_path1 = self.project1.input_path / "file.zip"
        new_file_path1.touch()
        run1 = self.project1.add_pipeline("analyze_docker_image", selected_groups=["g"])
        run2 = self.project1.add_pipeline("find_vulnerabilities")
        subscription1 = self.project1.add_webhook_subscription(
            target_url="http://domain.url"
        )

        cloned_project = self.project1.clone("cloned project")
        self.assertIsInstance(cloned_project, Project)
        self.assertNotEqual(self.project1.pk, cloned_project.pk)
        self.assertNotEqual(self.project1.slug, cloned_project.slug)
        self.assertNotEqual(self.project1.work_directory, cloned_project.work_directory)

        self.assertEqual("cloned project", cloned_project.name)
        self.assertEqual({}, cloned_project.settings)
        self.assertEqual(["label1", "label2"], cloned_project.labels)
        self.assertEqual([], cloned_project.input_sources)
        self.assertEqual([], list(cloned_project.inputs()))
        self.assertEqual([], list(cloned_project.runs.all()))
        self.assertEqual([], list(cloned_project.webhooksubscriptions.all()))

        cloned_project2 = self.project1.clone(
            "cloned project full",
            copy_inputs=True,
            copy_pipelines=True,
            copy_settings=True,
            copy_subscriptions=True,
            execute_now=False,
        )
        self.assertEqual(self.project1.settings, cloned_project2.settings)
        self.assertEqual(
            len(self.project1.input_sources), len(cloned_project2.input_sources)
        )
        self.assertEqual(1, len(list(cloned_project2.inputs())))
        runs = cloned_project2.runs.all()
        self.assertEqual(
            ["analyze_docker_image", "find_vulnerabilities"],
            [run.pipeline_name for run in runs],
        )
        self.assertNotEqual(run1.pk, runs[0].pk)
        self.assertEqual(run1.selected_groups, runs[0].selected_groups)
        self.assertNotEqual(run2.pk, runs[1].pk)
        self.assertEqual(1, len(cloned_project2.webhooksubscriptions.all()))
        cloned_subscription = cloned_project2.webhooksubscriptions.get()
        self.assertNotEqual(subscription1.uuid, cloned_subscription.uuid)

    def test_scanpipe_project_model_clone_copy_inputs_from_repository(self):
        outside_dir = Path(tempfile.mkdtemp())
        (outside_dir / "secret.txt").write_text("secret")

        repository = self.project1.input_path / "repository.git"
        (repository / "docs").mkdir(parents=True)
        (repository / "file_link").symlink_to(outside_dir / "secret.txt")
        (repository / "dir_link").symlink_to(outside_dir)
        config_file = repository / "docs" / scanpipe_settings.CONFIG_FILE
        config_file.write_text("product_name: From repository")

        cloned_project = self.project1.clone("cloned project", copy_inputs=True)
        self.assertEqual(["repository.git"], cloned_project.input_root)
        self.assertEqual({}, cloned_project.get_env())
        cloned_repository = cloned_project.input_path / "repository.git"
        self.assertTrue((cloned_repository / "file_link").is_symlink())
        self.assertTrue((cloned_repository / "dir_link").is_symlink())
        cloned_config_file = cloned_repository / "docs" / scanpipe_settings.CONFIG_FILE
        self.assertEqual(config_file.read_text(), cloned_config_file.read_text())

    def test_scanpipe_project_model_inputs_symlinks(self):
        outside_file = Path(tempfile.mkdtemp()) / "scan.json"
        outside_file.touch()
        input_link = self.project1.input_path / "input_link.json"
        input_link.symlink_to(outside_file)
        repository = self.project1.input_path / "repository.git"
        repository.mkdir()
        (repository / "file.json").touch()
        (repository / "file_link.json").symlink_to(outside_file)

        expected = [input_link, repository, repository / "file.json"]
        self.assertEqual(expected, sorted(self.project1.inputs()))
        expected = [input_link, repository / "file.json"]
        self.assertEqual(expected, sorted(self.project1.inputs(extensions=[".json"])))

    def test_scanpipe_project_model_inputs_and_input_files_and_input_root(self):
        self.assertEqual([], list(self.project1.inputs()))
        self.assertEqual([], self.project1.input_files)
        self.assertEqual([], self.project1.input_root)

        new_file_path1 = self.project1.input_path / "file.zip"
        new_file_path1.touch()

        new_dir1 = self.project1.input_path / "dir1"
        new_dir1.mkdir(parents=True, exist_ok=True)
        new_file_path2 = new_dir1 / "file2.tar"
        new_file_path2.touch()

        inputs = list(self.project1.inputs())
        expected = [new_dir1, new_file_path1, new_file_path2]
        self.assertEqual(sorted(expected), sorted(inputs))

        with self.assertRaises(TypeError) as error:
            self.project1.inputs(extensions="str")
        self.assertEqual("extensions should be a list or tuple", str(error.exception))

        inputs = list(self.project1.inputs(extensions=["zip"]))
        self.assertEqual([new_file_path1], inputs)

        inputs = list(self.project1.inputs(extensions=[".tar"]))
        self.assertEqual([new_file_path2], inputs)

        inputs = list(self.project1.inputs(extensions=[".zip", "tar"]))
        self.assertEqual(sorted([new_file_path1, new_file_path2]), sorted(inputs))

        expected = ["file.zip", "dir1/file2.tar"]
        self.assertEqual(sorted(expected), sorted(self.project1.input_files))

        expected = ["dir1", "file.zip"]
        self.assertEqual(sorted(expected), sorted(self.project1.input_root))

    @mock.patch("scanpipe.pipes.datetime", mocked_now)
    def test_scanpipe_project_model_get_output_file_path(self):
        filename = self.project1.get_output_file_path("file", "ext")
        self.assertTrue(str(filename).endswith("/output/file-2010-10-10-10-10-10.ext"))

        # get_output_file_path always ensure the work_directory is setup
        shutil.rmtree(self.project1.work_directory)
        self.assertFalse(self.project1.work_path.exists())
        self.project1.get_output_file_path("file", "ext")
        self.assertTrue(self.project1.work_path.exists())

    def test_scanpipe_project_model_get_latest_output(self):
        scan1 = self.project1.get_output_file_path("scancode", "json")
        scan1.write_text("")
        scan2 = self.project1.get_output_file_path("scancode", "json")
        scan2.write_text("")
        summary1 = self.project1.get_output_file_path("summary", "json")
        summary1.write_text("")
        scan3 = self.project1.get_output_file_path("scancode", "json")
        scan3.write_text("")
        summary2 = self.project1.get_output_file_path("summary", "json")
        summary2.write_text("")

        self.assertIsNone(self.project1.get_latest_output("none"))
        self.assertEqual(scan3, self.project1.get_latest_output("scancode"))
        self.assertEqual(summary2, self.project1.get_latest_output("summary"))

    @mock.patch("scanpipe.pipes.datetime", mocked_now)
    def test_scanpipe_project_model_get_output_files_info(self):
        self.assertEqual([], self.project1.get_output_files_info())
        self.project1.get_output_file_path("file", "ext").write_text("Some content")
        expected = [{"name": "file-2010-10-10-10-10-10.ext", "size": 12}]
        self.assertEqual(expected, self.project1.get_output_files_info())

    def test_scanpipe_project_model_write_input_file(self):
        self.assertEqual([], self.project1.input_files)

        uploaded_file = SimpleUploadedFile("file.ext", content=b"content")
        self.project1.write_input_file(uploaded_file)

        self.assertEqual(["file.ext"], self.project1.input_files)

    def test_scanpipe_project_model_copy_input_from(self):
        self.assertEqual([], self.project1.input_files)

        _, input_location = tempfile.mkstemp()
        input_filename = Path(input_location).name

        self.project1.copy_input_from(input_location)
        self.assertEqual([input_filename], self.project1.input_files)
        self.assertTrue(Path(input_location).exists())

    def test_scanpipe_project_model_move_input_from(self):
        self.assertEqual([], self.project1.input_files)

        _, input_location = tempfile.mkstemp()
        input_filename = Path(input_location).name

        self.project1.move_input_from(input_location)
        self.assertEqual([input_filename], self.project1.input_files)
        self.assertFalse(Path(input_location).exists())

    def test_scanpipe_project_model_get_inputs_with_source(self):
        self.assertEqual([], self.project1.get_inputs_with_source())

        uploaded_file = SimpleUploadedFile("file.ext", content=b"content")
        self.project1.add_upload(uploaded_file)
        self.project1.copy_input_from(self.data / "aboutcode" / "notice.NOTICE")
        self.project1.add_input_source(filename="missing.zip", is_uploaded=True)

        uuid1, uuid2 = (
            str(input_source.uuid) for input_source in self.project1.inputsources.all()
        )

        expected = [
            {
                "uuid": uuid1,
                "filename": "file.ext",
                "download_url": "",
                "is_uploaded": True,
                "tag": "",
                "size": 7,
                "is_file": True,
                "exists": True,
            },
            {
                "uuid": uuid2,
                "filename": "missing.zip",
                "download_url": "",
                "is_uploaded": True,
                "tag": "",
                "size": None,
                "is_file": True,
                "exists": False,
            },
            {
                "filename": "notice.NOTICE",
                "is_uploaded": False,
                "is_file": True,
                "size": 1196,
                "exists": True,
            },
        ]

        self.assertEqual(expected, self.project1.get_inputs_with_source())
        self.assertEqual(expected, self.project1.input_sources)

    def test_scanpipe_project_model_can_start_pipelines(self):
        self.assertFalse(self.project1.can_start_pipelines)

        # Not started
        run = self.project1.add_pipeline("analyze_docker_image")
        self.project1 = Project.objects.get(uuid=self.project1.uuid)
        self.assertTrue(self.project1.can_start_pipelines)

        # Queued
        run.task_start_date = timezone.now()
        run.save()
        self.project1 = Project.objects.get(uuid=self.project1.uuid)
        self.assertFalse(self.project1.can_start_pipelines)

        # Success
        run.task_end_date = timezone.now()
        run.task_exitcode = 0
        run.save()
        self.project1 = Project.objects.get(uuid=self.project1.uuid)
        self.assertFalse(self.project1.can_start_pipelines)

        # Another "Not started"
        self.project1.add_pipeline("analyze_docker_image")
        self.project1 = Project.objects.get(uuid=self.project1.uuid)
        self.assertTrue(self.project1.can_start_pipelines)

    def test_scanpipe_project_model_can_change_inputs(self):
        self.assertTrue(self.project1.can_change_inputs)

        run = self.project1.add_pipeline("analyze_docker_image")
        self.project1 = Project.objects.get(uuid=self.project1.uuid)
        self.assertTrue(self.project1.can_change_inputs)

        run.task_start_date = timezone.now()
        run.save()
        self.project1 = Project.objects.get(uuid=self.project1.uuid)
        self.assertFalse(self.project1.can_change_inputs)

    def test_scanpipe_project_model_add_input_source(self):
        self.assertEqual(0, self.project1.inputsources.count())

        with self.assertRaises(Exception) as cm:
            self.project1.add_input_source()
        expected = "Provide at least a value for download_url or filename."
        self.assertEqual(expected, str(cm.exception))

        source = self.project1.add_input_source(
            download_url="https://download.url", tag="tag"
        )
        self.assertFalse(source.is_uploaded)
        self.assertEqual("", source.filename)
        self.assertEqual("tag", source.tag)

        source = self.project1.add_input_source(filename="file.tar", is_uploaded=True)
        self.assertTrue(source.is_uploaded)
        self.assertEqual("", source.download_url)
        self.assertEqual("", source.tag)

        input_sources = self.project1.inputsources.all()
        self.assertEqual(2, len(input_sources))

        url_with_fragment = "https://download.url#tag_value"
        input_source = self.project1.add_input_source(download_url=url_with_fragment)
        self.assertEqual("tag_value", input_source.tag)

    def test_scanpipe_project_model_add_input_source_tag_from_fragment(self):
        download_url = (
            "https://download.url/amqp-2.6.1-py2.py3-none-any.whl"
            "#sha256=aa7f313fb887c91f15474c1229907a04dac0b8135822d6603437803424c0aa59"
        )
        source = self.project1.add_input_source(download_url=download_url)
        self.assertEqual(
            "sha256=aa7f313fb887c91f15474c1229907a04dac0b813582", source.tag
        )

    def test_scanpipe_project_model_add_downloads(self):
        file_location = self.data / "aboutcode" / "notice.NOTICE"
        copy_input(file_location, self.project1.tmp_path)

        download = Download(
            uri="https://example.com/filename.zip",
            directory="",
            filename="notice.NOTICE",
            path=self.project1.tmp_path / "notice.NOTICE",
            size="",
            sha1="",
            md5="",
        )

        self.project1.add_downloads([download])

        inputs_with_source = self.project1.get_inputs_with_source()
        expected = [
            {
                "uuid": str(self.project1.inputsources.get().uuid),
                "filename": "notice.NOTICE",
                "download_url": "https://example.com/filename.zip",
                "is_uploaded": False,
                "tag": "",
                "size": 1196,
                "is_file": True,
                "exists": True,
            }
        ]
        self.assertEqual(expected, inputs_with_source)

    def test_scanpipe_project_model_add_uploads(self):
        uploaded_file = SimpleUploadedFile("file.ext", content=b"content")
        self.project1.add_uploads([uploaded_file])

        inputs_with_source = self.project1.get_inputs_with_source()
        expected = [
            {
                "uuid": str(self.project1.inputsources.get().uuid),
                "filename": "file.ext",
                "download_url": "",
                "is_uploaded": True,
                "tag": "",
                "size": 7,
                "is_file": True,
                "exists": True,
            }
        ]
        self.assertEqual(expected, inputs_with_source)

    def test_scanpipe_project_model_add_webhook_subscription(self):
        self.assertEqual(0, self.project1.webhooksubscriptions.count())
        self.project1.add_webhook_subscription(target_url="https://localhost")
        self.assertEqual(1, self.project1.webhooksubscriptions.count())

    def test_scanpipe_project_model_get_next_run(self):
        self.assertEqual(None, self.project1.get_next_run())

        run1 = self.create_run()
        run2 = self.create_run()
        self.assertEqual(run1, self.project1.get_next_run())

        run1.task_start_date = timezone.now()
        run1.save()
        self.assertEqual(run2, self.project1.get_next_run())

        run2.task_start_date = timezone.now()
        run2.save()
        self.assertEqual(None, self.project1.get_next_run())

    def test_scanpipe_project_model_raise_if_run_in_progress(self):
        run1 = self.create_run()
        self.assertIsNone(self.project1._raise_if_run_in_progress())

        run1.set_task_started(task_id=1)
        with self.assertRaises(RunInProgressError):
            self.project1._raise_if_run_in_progress()

        with self.assertRaises(RunInProgressError):
            self.project1.archive()

        with self.assertRaises(RunInProgressError):
            self.project1.delete()

        with self.assertRaises(RunInProgressError):
            self.project1.reset()

    def test_scanpipe_project_update_counts(self):
        self.project_asgiref.add_error("error 1", "model")
        self.project_asgiref.add_error("error 2", "model")

        self.project_asgiref.update_counts()
        self.project_asgiref.refresh_from_db()

        self.assertEqual(18, self.project_asgiref.resource_count)
        self.assertEqual(18, self.project_asgiref.codebaseresources.count())
        self.assertEqual(2, self.project_asgiref.package_count)
        self.assertEqual(2, self.project_asgiref.discoveredpackages.count())
        self.assertEqual(2, self.project_asgiref.message_count)
        self.assertEqual(2, self.project_asgiref.projectmessages.count())

    def test_scanpipe_project_related_queryset_get_or_none(self):
        self.assertIsNone(CodebaseResource.objects.get_or_none(path="path/"))
        self.assertIsNone(DiscoveredPackage.objects.get_or_none(name="name"))

    def test_scanpipe_project_related_model_clone(self):
        subscription1 = self.project1.add_webhook_subscription(
            target_url="http://domain.url"
        )

        new_project = make_project("New Project")
        subscription1.clone(to_project=new_project)

        cloned_subscription = new_project.webhooksubscriptions.get()
        subscription1 = self.project1.webhooksubscriptions.get()
        self.assertEqual(new_project, cloned_subscription.project)
        self.assertNotEqual(cloned_subscription.pk, subscription1.pk)

    def test_scanpipe_project_vulnerability_properties(self):
        v1 = {"advisory_uid": "ID-1"}
        v2 = {"advisory_uid": "ID-2"}
        v3 = {"advisory_uid": "ID-3"}
        project = make_project()
        make_package(project, "pkg:type/0")
        p1 = make_package(project, "pkg:type/a", affected_by_vulnerabilities=[v1, v2])
        p2 = make_package(project, "pkg:type/b", affected_by_vulnerabilities=[v3])
        make_dependency(project)
        d1 = make_dependency(project, affected_by_vulnerabilities=[v1])
        d2 = make_dependency(project, affected_by_vulnerabilities=[v3])

        self.assertQuerySetEqual(project.vulnerable_packages.order_by("id"), [p1, p2])
        self.assertQuerySetEqual(
            project.vulnerable_dependencies.order_by("id"), [d1, d2]
        )
        self.assertEqual([v1, v2, v3], project.package_vulnerabilities)
        self.assertEqual([v1, v3], project.dependency_vulnerabilities)

        expected = {
            "ID-1": {"advisory_uid": "ID-1", "affects": [p1, d1]},
            "ID-2": {"advisory_uid": "ID-2", "affects": [p1]},
            "ID-3": {"advisory_uid": "ID-3", "affects": [p2, d2]},
        }
        self.assertEqual(expected, project.vulnerabilities)
        self.assertEqual(4, project.vulnerability_count)

    @override_settings(SCANPIPE={"TRUST_CODEBASE_CONFIG": True})
    def test_scanpipe_project_get_codebase_config_directory(self):
        self.assertIsNone(self.project1.get_codebase_config_directory())
        (self.project1.codebase_path / scanpipe_settings.CONFIG_DIR).mkdir()
        config_directory = str(self.project1.get_codebase_config_directory())
        self.assertTrue(config_directory.endswith("codebase/.scancode"))

    def test_scanpipe_project_codebase_config_not_trusted_by_default(self):
        (self.project1.codebase_path / scanpipe_settings.CONFIG_DIR).mkdir()
        dir1_path = self.project1.codebase_path / "dir1"
        dir1_path.mkdir()
        (dir1_path / scanpipe_settings.CONFIG_FILE).write_text(
            "ignored_vulnerabilities:\n  - VCID-1\n"
        )
        (dir1_path / "policies.yml").touch()

        self.assertIsNone(self.project1.get_codebase_config_directory())
        self.assertIsNone(self.project1.get_input_config_file())
        self.assertIsNone(self.project1.get_input_policies_file())
        self.assertEqual({}, self.project1.get_env())
        # The lookups have no side effects.
        self.assertEqual(0, self.project1.projectmessages.count())

        with override_settings(SCANPIPE={"TRUST_CODEBASE_CONFIG": True}):
            expected = {"ignored_vulnerabilities": ["VCID-1"]}
            self.assertEqual(expected, self.project1.get_env())

        config_file = self.project1.input_path / scanpipe_settings.CONFIG_FILE
        config_file.write_text("product_name: from-input\n")
        self.assertEqual({"product_name": "from-input"}, self.project1.get_env())

    def test_scanpipe_project_add_ignored_codebase_config_warning(self):
        self.project1.add_ignored_codebase_config_warning()
        self.assertEqual(0, self.project1.projectmessages.count())

        (self.project1.codebase_path / scanpipe_settings.CONFIG_DIR).mkdir()
        dir1_path = self.project1.codebase_path / "dir1"
        dir1_path.mkdir()
        (dir1_path / scanpipe_settings.CONFIG_FILE).touch()
        (dir1_path / "policies.yml").touch()

        with override_settings(SCANPIPE={"TRUST_CODEBASE_CONFIG": True}):
            self.project1.add_ignored_codebase_config_warning()
        self.assertEqual(0, self.project1.projectmessages.count())

        self.project1.add_ignored_codebase_config_warning()
        warning = self.project1.projectmessages.get()
        self.assertEqual("warning", warning.severity)
        self.assertIn("SCANCODEIO_TRUST_CODEBASE_CONFIG", warning.description)
        expected_resources = [
            "codebase/dir1/scancode-config.yml",
            "codebase/dir1/policies.yml",
            "codebase/.scancode",
        ]
        self.assertEqual(expected_resources, warning.details["resources"])

        self.project1.add_ignored_codebase_config_warning()
        self.assertEqual(1, self.project1.projectmessages.count())

    @override_settings(SCANPIPE={"TRUST_CODEBASE_CONFIG": True})
    def test_scanpipe_project_get_input_config_file(self):
        self.assertIsNone(self.project1.get_input_config_file())

        config_file = self.project1.input_path / scanpipe_settings.CONFIG_FILE
        config_file.touch()
        config_file_location = str(self.project1.get_input_config_file())
        self.assertTrue(config_file_location.endswith("input/scancode-config.yml"))

        dir1_path = self.project1.codebase_path / "dir1"
        dir1_path.mkdir(parents=True, exist_ok=True)
        dir1_config_file = dir1_path / scanpipe_settings.CONFIG_FILE
        dir1_config_file.touch()
        # If a config file exists directly in the input directory, return it.
        config_file_location = str(self.project1.get_input_config_file())
        self.assertTrue(config_file_location.endswith("input/scancode-config.yml"))

        config_file.unlink()
        config_file_location = str(self.project1.get_input_config_file())
        self.assertTrue(
            config_file_location.endswith("codebase/dir1/scancode-config.yml")
        )

        dir2_path = self.project1.codebase_path / "dir2"
        dir2_path.mkdir(parents=True, exist_ok=True)
        dir2_config_file = dir2_path / scanpipe_settings.CONFIG_FILE
        dir2_config_file.touch()
        # If multiple config files are found, report an error.
        self.assertIsNone(self.project1.get_input_config_file())
        error = self.project1.projectmessages.get()
        self.assertIn("More than one scancode-config.yml found", error.description)

        dir1_config_file.unlink()
        dir2_config_file.unlink()
        sub_dir1_path = self.project1.codebase_path / "dir1" / "subdir1"
        sub_dir1_path.mkdir(parents=True, exist_ok=True)
        sub_dir1_config_file = sub_dir1_path / scanpipe_settings.CONFIG_FILE
        sub_dir1_config_file.touch()
        # Search for config files *ONLY* in immediate codebase/ subdirectories.
        self.assertIsNone(self.project1.get_input_config_file())

    def test_scanpipe_project_is_in_codebase(self):
        codebase_path = self.project1.codebase_path
        (codebase_path / "file.txt").write_text("content")
        (codebase_path / "outside_link").symlink_to(Path(__file__))

        self.assertTrue(self.project1.is_in_codebase(codebase_path / "file.txt"))
        self.assertTrue(self.project1.is_in_codebase(codebase_path / "missing.txt"))
        self.assertFalse(self.project1.is_in_codebase(codebase_path / "outside_link"))
        self.assertFalse(self.project1.is_in_codebase(codebase_path / ".." / "input"))

    @override_settings(SCANPIPE={"TRUST_CODEBASE_CONFIG": True})
    def test_scanpipe_project_get_input_config_file_outside_symlink(self):
        outside_dir = Path(tempfile.mkdtemp())
        (outside_dir / scanpipe_settings.CONFIG_FILE).touch()
        (self.project1.codebase_path / "dir_link").symlink_to(outside_dir)
        file_link_dir = self.project1.codebase_path / "dir1"
        file_link_dir.mkdir()
        file_link = file_link_dir / scanpipe_settings.CONFIG_FILE
        file_link.symlink_to(outside_dir / scanpipe_settings.CONFIG_FILE)

        self.assertIsNone(self.project1.get_input_config_file())
        self.assertEqual(0, self.project1.projectmessages.count())

    def test_scanpipe_project_get_input_policies_file(self):
        self.assertIsNone(self.project1.get_input_policies_file())

        policies_file = self.project1.input_path / "policies.yml"
        policies_file.touch()
        policies_file_location = str(self.project1.get_input_policies_file())
        self.assertTrue(policies_file_location.endswith("input/policies.yml"))

    @patch.object(scanpipe_app, "policies", new=global_policies)
    def test_scanpipe_project_model_get_policies_dict(self):
        self.assertEqual(scanpipe_app.policies, self.project1.get_policies_dict())

        policies_from_input_dir = {"license_policies": [{"license_key": "input_dir"}]}
        policies_file = self.project1.input_path / "policies.yml"
        policies_file.touch()
        policies_as_yaml = saneyaml.dump(policies_from_input_dir)
        policies_file.write_text(policies_as_yaml)
        self.assertEqual(policies_from_input_dir, self.project1.get_policies_dict())
        # Refresh the instance to bypass the cached_property cache.
        self.project1 = Project.objects.get(uuid=self.project1.uuid)
        self.assertTrue(self.project1.license_policies_enabled)

        policies_from_project_env = {
            "license_policies": [{"license_key": "project_env"}]
        }
        config = {"policies": policies_from_project_env}
        self.project1.settings = config
        self.project1.save()
        self.assertEqual(policies_from_project_env, self.project1.get_policies_dict())

    @patch.object(scanpipe_app, "policies", new=global_policies)
    def test_scanpipe_project_model_get_license_policy_index(self):
        self.assertEqual(
            license_policies_index, self.project1.get_license_policy_index()
        )

        policies_from_input_dir = {"license_policies": [{"license_key": "input_dir"}]}
        policies_file = self.project1.input_path / "policies.yml"
        policies_file.touch()
        policies_as_yaml = saneyaml.dump(policies_from_input_dir)
        policies_file.write_text(policies_as_yaml)
        expected_index_from_input = {"input_dir": {"license_key": "input_dir"}}
        self.assertEqual(
            expected_index_from_input, self.project1.get_license_policy_index()
        )
        # Refresh the instance to bypass the cached_property cache.
        self.project1 = Project.objects.get(uuid=self.project1.uuid)
        self.assertTrue(self.project1.license_policies_enabled)

        policies_from_project_env = {
            "license_policies": [{"license_key": "project_env"}]
        }
        config = {"policies": policies_from_project_env}
        self.project1.settings = config
        self.project1.save()
        expected_index_from_env = {"project_env": {"license_key": "project_env"}}
        self.assertEqual(
            expected_index_from_env, self.project1.get_license_policy_index()
        )

    def test_scanpipe_models_license_policies_enabled_invalid_policies(self):
        policies_file = self.project1.input_path / "policies.yml"
        policies_file.write_text(
            "license_policies:\n- license_key: gpl-3.0\n  compliance_alert: Error\n"
        )

        # The scan results are saved, without a compliance alert.
        resource = make_resource_file(self.project1, path="file")
        resource.set_scan_results({"detected_license_expression": "gpl-3.0 AND mit"})
        resource.refresh_from_db()
        self.assertEqual("gpl-3.0 AND mit", resource.detected_license_expression)
        self.assertEqual("", resource.compliance_alert)

        # The error is reported once, also for another instance of the project.
        project = Project.objects.get(uuid=self.project1.uuid)
        self.assertFalse(project.license_policies_enabled)
        message = project.projectmessages.get()
        self.assertEqual("error", message.severity)
        self.assertIn("Invalid compliance_alert", message.description)

    def test_scanpipe_models_license_policies_enabled(self):
        resource1 = make_resource_file(self.project1, path="example")
        package1 = make_package(self.project1, "pkg:type/a")

        self.assertFalse(self.project1.license_policies_enabled)
        self.assertFalse(resource1.license_policies_enabled)
        self.assertFalse(package1.license_policies_enabled)

        with patch.object(scanpipe_app, "policies", new=global_policies):
            # Refresh the instance to bypass the cached_property cache.
            self.project1 = Project.objects.get(uuid=self.project1.uuid)
            resource1 = self.project1.codebaseresources.get()
            package1 = self.project1.discoveredpackages.get()
            self.assertTrue(self.project1.license_policies_enabled)
            self.assertTrue(resource1.license_policies_enabled)
            self.assertTrue(package1.license_policies_enabled)

    def test_scanpipe_project_get_settings_as_yml(self):
        self.assertEqual("{}\n", self.project1.get_settings_as_yml())

        test_config_file = self.data / "settings" / "scancode-config.yml"
        config_file = copy_input(test_config_file, self.project1.input_path)
        env_from_test_config = self.project1.get_env().copy()
        self.project1.settings = env_from_test_config
        self.project1.save()

        config_file.write_text(self.project1.get_settings_as_yml())
        self.assertEqual(env_from_test_config, self.project1.get_env())

    def test_get_enabled_settings(self):
        self.assertEqual({}, self.project1.settings)
        self.assertEqual({}, self.project1.get_enabled_settings())

        self.project1.update(
            settings={"ignored_patterns": None, "attribution_template": ""}
        )
        self.assertEqual({}, self.project1.get_enabled_settings())

        self.project1.update(
            settings={"ignored_patterns": "ignore_me", "attribution_template": ""}
        )
        self.assertEqual(
            {"ignored_patterns": "ignore_me"}, self.project1.get_enabled_settings()
        )

    def test_scanpipe_project_get_env(self):
        self.assertEqual({}, self.project1.get_env())

        test_config_file = self.data / "settings" / "scancode-config.yml"
        copy_input(test_config_file, self.project1.input_path)

        expected = {
            "product_name": "My Product Name",
            "product_version": "1.0",
            "ignored_patterns": ["*.tmp", "tests/*"],
            "ignored_dependency_scopes": [
                {"package_type": "npm", "scope": "devDependencies"},
                {"package_type": "pypi", "scope": "tests"},
            ],
            "ignored_vulnerabilities": [
                "ID-q4q6-yfng-aaag",
                "CVE-2024-27351",
                "GHSA-vm8q-m57g-pff3",
            ],
        }
        with self.assertNoLogs("scanpipe.models", level="INFO"):
            self.assertEqual(expected, self.project1.get_env())

        config = {"ignored_patterns": None}
        self.project1.settings = config
        self.project1.save()
        self.assertEqual(expected, self.project1.get_env())

        config = {"ignored_patterns": ["*.txt"], "product_name": "Product1"}
        self.project1.settings = config
        self.project1.save()
        expected["product_name"] = "Product1"
        expected["ignored_patterns"] = ["*.txt"]
        self.assertEqual(expected, self.project1.get_env())

    def test_scanpipe_project_get_env_invalid_yml_content(self):
        config_file = self.project1.input_path / scanpipe_settings.CONFIG_FILE
        config_file.write_text("{*this is not valid yml*}")

        config_file_location = str(self.project1.get_input_config_file())
        self.assertTrue(config_file_location.endswith("input/scancode-config.yml"))
        self.assertEqual({}, self.project1.get_env())

        error = self.project1.projectmessages.get()
        self.assertIn("Failed to load configuration from", error.description)
        self.assertIn("The file format is invalid.", error.description)

    def test_scanpipe_project_get_ignored_dependency_scopes_index(self):
        self.project1.settings = {
            "ignored_dependency_scopes": [{"package_type": "pypi", "scope": "tests"}]
        }
        expected = {"pypi": ["tests"]}
        self.assertEqual(expected, self.project1.ignored_dependency_scopes_index)
        self.assertEqual(expected, self.project1.get_ignored_dependency_scopes_index())

        self.project1.settings = {
            "ignored_dependency_scopes": [
                {"package_type": "pypi", "scope": "tests"},
                {"package_type": "pypi", "scope": "build"},
                {"package_type": "npm", "scope": "devDependencies"},
            ]
        }
        # Since this is a cache property, it still returns the previous value
        self.assertEqual(expected, self.project1.ignored_dependency_scopes_index)
        # The following function call always build and return the index
        expected = {"npm": ["devDependencies"], "pypi": ["tests", "build"]}
        self.assertEqual(expected, self.project1.get_ignored_dependency_scopes_index())

    def test_scanpipe_normalize_package_url_data(self):
        purl = PackageURL.from_string("pkg:npm/athena-express@6.0.4")
        purl_data = normalize_package_url_data(purl_mapping=purl.to_dict())
        self.assertEqual(purl_data.get("namespace"), "")

        purl_data = normalize_package_url_data(
            purl_mapping=purl.to_dict(),
            ignore_nulls=True,
        )
        self.assertEqual(purl_data.get("namespace"), None)

    def test_scanpipe_project_get_ignored_vulnerabilities_set(self):
        self.project1.settings = {
            "ignored_vulnerabilities": [
                "ID-q4q6-yfng-aaag",
                "CVE-2024-27351",
                "GHSA-vm8q-m57g-pff3",
            ],
        }
        expected = {"ID-q4q6-yfng-aaag", "CVE-2024-27351", "GHSA-vm8q-m57g-pff3"}
        self.assertEqual(expected, self.project1.ignored_vulnerabilities_set)
        self.assertEqual(expected, self.project1.get_ignored_vulnerabilities_set())

    def test_scanpipe_project_model_labels(self):
        self.assertEqual([], self.project1.labels)

        self.project1.labels = ["label2", "label1"]
        self.project1.save()
        self.project1.refresh_from_db()
        self.assertEqual(["label1", "label2"], self.project1.labels)

        self.project1.labels.remove("label1")
        self.project1.save()
        self.project1.refresh_from_db()
        self.assertEqual(["label2"], self.project1.labels)

        self.project1.labels = []
        self.project1.save()
        self.project1.refresh_from_db()
        self.assertEqual([], self.project1.labels)

    def test_scanpipe_project_model_labels_normalized_on_save(self):
        self.project1.labels = ["label2", " label1 ", "label1", "", "   "]
        self.project1.save()
        self.project1.refresh_from_db()
        self.assertEqual(["label1", "label2"], self.project1.labels)

    def test_scanpipe_project_queryset_for_labels(self):
        project2 = make_project("project2", labels=["label1"])
        project3 = make_project("project3", labels=["label1", "label2"])
        project4 = make_project("project4", labels=["label3"])

        qs = Project.objects.for_labels(["label1"])
        self.assertEqual({project2, project3}, set(qs))

        qs = Project.objects.for_labels(["label2"])
        self.assertEqual({project3}, set(qs))

        qs = Project.objects.for_labels(["label1", "label3"])
        self.assertEqual({project2, project3, project4}, set(qs))

        qs = Project.objects.for_labels(["unknown"])
        self.assertEqual(set(), set(qs))

    @patch.object(Project, "setup_global_webhook")
    def test_scanpipe_project_model_call_setup_global_webhook(self, mock_setup_webhook):
        webhook_data = {
            "target_url": "https://webhook.url",
            "trigger_on_each_run": "False",
            "include_summary": "True",
            "include_results": "False",
        }

        with override_settings(SCANPIPE={"GLOBAL_WEBHOOK": webhook_data}):
            # Case 1: New project, not a clone (Webhook should be called)
            project = Project(name="Test Project")
            project.save()
            mock_setup_webhook.assert_called_once()
            mock_setup_webhook.reset_mock()

            # Case 2: Project is a clone (Webhook should NOT be called)
            project = Project(name="Cloned Project")
            project.save(is_clone=True)
            mock_setup_webhook.assert_not_called()

            # Case 3: Skip global webhook (Webhook should NOT be called)
            project = Project(name="Project with skip")
            project.save(skip_global_webhook=True)
            mock_setup_webhook.assert_not_called()

        # Case 4: Global webhook is disabled (Webhook should NOT be called)
        with override_settings(SCANPIPE={"GLOBAL_WEBHOOK": None}):
            project = Project(name="No Webhook Project")
            project.save()
            mock_setup_webhook.assert_not_called()

    def test_scanpipe_project_model_setup_global_webhook(self):
        self.project1.setup_global_webhook()
        self.assertEqual(0, self.project1.webhooksubscriptions.count())

        webhook_data = {"target_url": ""}
        with override_settings(SCANPIPE={"GLOBAL_WEBHOOK": webhook_data}):
            self.project1.setup_global_webhook()
        self.assertEqual(0, self.project1.webhooksubscriptions.count())

        webhook_data = {
            "target_url": "https://webhook.url",
            "trigger_on_each_run": "False",
            "include_summary": "True",
            "include_results": "False",
        }
        with override_settings(SCANPIPE={"GLOBAL_WEBHOOK": webhook_data}):
            self.project1.setup_global_webhook()
        self.assertEqual(1, self.project1.webhooksubscriptions.count())
        webhook = self.project1.webhooksubscriptions.get()
        self.assertEqual("https://webhook.url", webhook.target_url)
        self.assertTrue(webhook.is_active)
        self.assertFalse(webhook.trigger_on_each_run)
        self.assertTrue(webhook.include_summary)
        self.assertFalse(webhook.include_results)

    def test_scanpipe_model_update_mixin(self):
        resource = CodebaseResource.objects.create(project=self.project1, path="file")
        self.assertEqual("", resource.status)

        with CaptureQueriesContext(connection) as queries_context:
            resource.update(status="updated")
        self.assertEqual(1, len(queries_context.captured_queries))
        sql = queries_context.captured_queries[0]["sql"]
        expected = """UPDATE "scanpipe_codebaseresource" SET "status" = 'updated'"""
        self.assertTrue(sql.startswith(expected))

        resource.refresh_from_db()
        self.assertEqual("updated", resource.status)

        package = DiscoveredPackage.objects.create(project=self.project1)
        purl_data = DiscoveredPackage.extract_purl_data(package_data1)

        with CaptureQueriesContext(connection) as queries_context:
            package.update(**purl_data)
        self.assertEqual(1, len(queries_context.captured_queries))
        sql = queries_context.captured_queries[0]["sql"]
        expected = (
            'UPDATE "scanpipe_discoveredpackage" SET "type" = "deb", '
            '"namespace" = "debian", "name" = "adduser", "version" = "3.118", '
            '"qualifiers" = "arch=all", "subpath" = ""'
        )
        self.assertTrue(sql.replace("'", '"').startswith(expected))

        package.refresh_from_db()
        self.assertEqual("pkg:deb/debian/adduser@3.118?arch=all", package.package_url)

    def test_scanpipe_model_convert_glob_to_django_regex(self):
        test_data = [
            ("", r"^$"),
            # Single segment
            ("example", r"^example$"),
            # Single segment with dot
            ("example.xml", r"^example\.xml$"),
            # Single segment with prefix dot
            (".example", r"^\.example$"),
            # Single segment wildcard with dot
            ("*.xml", r"^.*\.xml$"),
            ("*_map.xml", r"^.*_map\.xml$"),
            # Single segment wildcard with slash
            ("*/.example", r"^.*/\.example$"),
            ("*/readme.html", r"^.*/readme\.html$"),
            # Single segment with wildcards
            ("*README*", r"^.*README.*$"),
            # Multi segments
            ("path/to/file", r"^path/to/file$"),
            # Multi segments with wildcards
            ("path/*/file", r"^path/.*/file$"),
            ("*path/to/*", r"^.*path/to/.*$"),
            # Multiple segments and wildcards
            ("path/*/to/*/file.*", r"^path/.*/to/.*/file\..*$"),
            # Escaped character
            (r"path\*\.txt", r"^path\\.*\\\.txt$"),
            (r"path/*/foo$.class", r"^path/.*/foo\$\.class$"),
            # Question mark
            ("path/file?", r"^path/file.$"),
        ]

        for pattern, expected in test_data:
            self.assertEqual(expected, convert_glob_to_django_regex(pattern))

    def test_scanpipe_run_model_set_scancodeio_version(self):
        run1 = Run.objects.create(project=self.project1)
        self.assertEqual("", run1.scancodeio_version)

        run1.set_scancodeio_version()
        run1 = Run.objects.get(pk=run1.pk)
        self.assertEqual(scancodeio_version, run1.scancodeio_version)

        with self.assertRaises(ValueError) as cm:
            run1.set_scancodeio_version()
        self.assertIn("Field scancodeio_version already set to", str(cm.exception))

    def test_scanpipe_run_model_get_diff_url(self):
        run1 = Run.objects.create(project=self.project1)
        self.assertEqual("", run1.scancodeio_version)
        self.assertIsNone(run1.get_diff_url())

        with mock.patch("scancodeio.__version__", "v32.3.0-28-g0000000"):
            run1.set_scancodeio_version()
        self.assertEqual("v32.3.0-28-g0000000", run1.scancodeio_version)

        expected = (
            "https://github.com/aboutcode-org/scancode.io/compare/0000000..ffffffff"
        )
        with mock.patch("scancodeio.__version__", "v31.0.0-1-gffffffff"):
            self.assertEqual(expected, run1.get_diff_url())

    def test_scanpipe_run_model_set_current_step(self):
        run1 = Run.objects.create(project=self.project1)
        self.assertEqual("", run1.current_step)

        run1.set_current_step("a" * 300)
        run1 = Run.objects.get(pk=run1.pk)
        self.assertEqual(256, len(run1.current_step))

        run1.set_current_step("")
        run1 = Run.objects.get(pk=run1.pk)
        self.assertEqual("", run1.current_step)

    def test_scanpipe_run_model_selected_groups(self):
        run1 = Run.objects.create(project=self.project1)
        self.assertEqual(None, run1.selected_groups)

        # Empty list has not the same behavior as None
        run1.update(selected_groups=[])
        self.assertEqual([], run1.selected_groups)

        run1.update(selected_groups=["foo"])
        self.assertEqual(["foo"], run1.selected_groups)

        run1.update(selected_groups=["foo", "bar"])
        self.assertEqual(["foo", "bar"], run1.selected_groups)

    def test_scanpipe_run_model_pipeline_class_property(self):
        run1 = Run.objects.create(project=self.project1, pipeline_name="do_nothing")
        self.assertEqual(DoNothing, run1.pipeline_class)

    def test_scanpipe_run_model_make_pipeline_instance(self):
        run1 = Run.objects.create(project=self.project1, pipeline_name="do_nothing")
        pipeline_instance = run1.make_pipeline_instance()
        self.assertTrue(isinstance(pipeline_instance, DoNothing))

    def test_scanpipe_run_model_task_execution_time_property(self):
        run1 = self.create_run()

        self.assertIsNone(run1.execution_time)

        run1.task_start_date = datetime(1984, 10, 10, 10, 10, 10, tzinfo=tz.utc)
        run1.save()
        self.assertIsNone(run1.execution_time)

        run1.task_end_date = datetime(1984, 10, 10, 10, 10, 35, tzinfo=tz.utc)
        run1.save()
        self.assertEqual(25.0, run1.execution_time)

        run1.set_task_staled()
        run1.refresh_from_db()
        self.assertIsNone(run1.execution_time)

    def test_scanpipe_run_model_execution_time_for_display_property(self):
        run1 = self.create_run()

        self.assertIsNone(run1.execution_time_for_display)

        run1.task_start_date = datetime(1984, 10, 10, 10, 10, 10, tzinfo=tz.utc)
        run1.save()
        self.assertIsNone(run1.execution_time_for_display)

        run1.task_end_date = datetime(1984, 10, 10, 10, 10, 35, tzinfo=tz.utc)
        run1.save()
        self.assertEqual("25 seconds", run1.execution_time_for_display)

        run1.task_end_date = datetime(1984, 10, 10, 10, 12, 35, tzinfo=tz.utc)
        run1.save()
        self.assertEqual("145 seconds (2.4 minutes)", run1.execution_time_for_display)

        run1.task_end_date = datetime(1984, 10, 10, 11, 12, 35, tzinfo=tz.utc)
        run1.save()
        self.assertEqual("3745 seconds (1.0 hours)", run1.execution_time_for_display)

        run1.task_end_date = datetime(1984, 10, 11, 22, 10, 10, tzinfo=tz.utc)
        run1.save()
        self.assertEqual("129600 seconds (1.5 days)", run1.execution_time_for_display)

    def test_scanpipe_run_model_reset_task_values_method(self):
        run1 = self.create_run(
            task_id=uuid.uuid4(),
            task_start_date=timezone.now(),
            task_end_date=timezone.now(),
            task_exitcode=0,
            task_output="Output",
        )

        run1.reset_task_values()
        self.assertIsNone(run1.task_id)
        self.assertIsNone(run1.task_start_date)
        self.assertIsNone(run1.task_end_date)
        self.assertIsNone(run1.task_exitcode)
        self.assertEqual("", run1.task_output)

    def test_scanpipe_run_model_set_task_started_method(self):
        run1 = self.create_run()

        task_id = uuid.uuid4()
        run1.set_task_started(task_id)

        run1 = Run.objects.get(pk=run1.pk)
        self.assertEqual(task_id, run1.task_id)
        self.assertTrue(run1.task_start_date)
        self.assertFalse(run1.task_end_date)

    def test_scanpipe_run_model_set_task_ended_method(self):
        run1 = self.create_run()

        # Set a value for `log` on the DB record without impacting the `run1` instance.
        Run.objects.get(pk=run1.pk).append_to_log("entry in log")
        self.assertEqual("", run1.log)

        with CaptureQueriesContext(connection) as queries_context:
            run1.set_task_ended(exitcode=0, output="output")

        # Ensure that the SQL UPDATE was limited to `update_fields`
        self.assertEqual(1, len(queries_context.captured_queries))
        sql = queries_context.captured_queries[0]["sql"]
        self.assertTrue(sql.startswith('UPDATE "scanpipe_run" SET "task_end_date"'))
        self.assertIn("task_exitcode", sql)
        self.assertIn("task_output", sql)
        self.assertNotIn("log", sql)

        run1 = Run.objects.get(pk=run1.pk)
        self.assertEqual(0, run1.task_exitcode)
        self.assertEqual("output", run1.task_output)
        self.assertTrue(run1.task_end_date)
        # Ensure the initial value for `log` was not overridden during the
        # `set_task_ended.save()`
        self.assertIn("entry in log", run1.log)

    def test_scanpipe_run_model_set_task_methods(self):
        run1 = self.create_run()
        self.assertIsNone(run1.task_id)
        self.assertEqual(Run.Status.NOT_STARTED, run1.status)

        run1.set_task_queued()
        run1.refresh_from_db()
        self.assertEqual(run1.pk, run1.task_id)
        self.assertEqual(Run.Status.QUEUED, run1.status)

        run1.set_task_started(run1.pk)
        self.assertTrue(run1.task_start_date)
        self.assertEqual(Run.Status.RUNNING, run1.status)

        run1.set_task_ended(exitcode=0)
        self.assertTrue(run1.task_end_date)
        self.assertEqual(Run.Status.SUCCESS, run1.status)
        self.assertTrue(run1.task_succeeded)

        run1.set_task_ended(exitcode=1)
        self.assertEqual(Run.Status.FAILURE, run1.status)
        self.assertTrue(run1.task_failed)

        run1.set_task_staled()
        self.assertEqual(Run.Status.STALE, run1.status)
        self.assertTrue(run1.task_staled)

        run1.set_task_stopped()
        self.assertEqual(Run.Status.STOPPED, run1.status)
        self.assertTrue(run1.task_stopped)

    def test_scanpipe_run_model_can_stop_property(self):
        run1 = self.create_run()
        with override_settings(SCANPIPE={"ASYNC": True}):
            self.assertFalse(run1.can_stop)
            run1.set_task_started(run1.pk)
            self.assertTrue(run1.can_stop)
        with override_settings(SCANPIPE={"ASYNC": False}):
            self.assertFalse(run1.can_stop)

    @override_settings(SCANPIPE={"ASYNC": False})
    def test_scanpipe_run_model_stop_task_method(self):
        run1 = self.create_run(task_start_date=timezone.now())
        expected = "A pipeline cannot be stopped when SCANCODEIO_ASYNC is disabled."
        with self.assertRaisesMessage(RunNotStoppable, expected):
            run1.stop_task()
        run1.refresh_from_db()
        self.assertEqual(Run.Status.RUNNING, run1.status)
        self.assertEqual("", run1.log)

    @override_settings(SCANPIPE={"ASYNC": False})
    def test_scanpipe_run_model_delete_running_synchronous_run(self):
        run1 = self.create_run(task_start_date=timezone.now())
        expected = "A pipeline cannot be stopped when SCANCODEIO_ASYNC is disabled."
        with self.assertRaisesMessage(RunNotStoppable, expected):
            run1.delete()
        self.assertTrue(Run.objects.filter(pk=run1.pk).exists())

    @override_settings(SCANPIPE={"ASYNC": True})
    @mock.patch("scanpipe.models.send_stop_job_command")
    @mock.patch("scanpipe.models.Run.job_status", new_callable=mock.PropertyMock)
    def test_scanpipe_run_model_stop_task_method_async(
        self, mock_job_status, mock_send_stop_job_command
    ):
        run1 = self.create_run(task_start_date=timezone.now())
        mock_job_status.return_value = JobStatus.STARTED
        run1.stop_task()
        mock_send_stop_job_command.assert_called_once()
        self.assertEqual(Run.Status.STOPPED, run1.status)
        self.assertIn("Stop task requested", run1.log)

    @override_settings(SCANPIPE={"ASYNC": False})
    def test_scanpipe_run_model_delete_task_method(self):
        run1 = self.create_run()
        run1.delete_task()
        self.assertFalse(Run.objects.filter(pk=run1.pk).exists())
        self.assertFalse(self.project1.runs.exists())

    def test_scanpipe_run_model_queryset_methods(self):
        now = timezone.now()

        running = self.create_run(
            pipeline="running", task_start_date=now, task_id=uuid.uuid4()
        )
        not_started = self.create_run(pipeline="not_started")
        queued = self.create_run(pipeline="queued", task_id=uuid.uuid4())
        executed = self.create_run(
            pipeline="executed", task_start_date=now, task_end_date=now
        )
        succeed = self.create_run(
            pipeline="succeed", task_start_date=now, task_end_date=now, task_exitcode=0
        )
        failed = self.create_run(
            pipeline="failed", task_start_date=now, task_end_date=now, task_exitcode=1
        )

        qs = self.project1.runs.has_start_date()
        self.assertQuerySetEqual(qs, [running, executed, succeed, failed])

        qs = self.project1.runs.not_started()
        self.assertQuerySetEqual(qs, [not_started])

        qs = self.project1.runs.queued()
        self.assertQuerySetEqual(qs, [queued])

        qs = self.project1.runs.running()
        self.assertQuerySetEqual(qs, [running])

        qs = self.project1.runs.executed()
        self.assertQuerySetEqual(qs, [executed, succeed, failed])

        qs = self.project1.runs.not_executed()
        self.assertQuerySetEqual(qs, [running, not_started, queued])

        qs = self.project1.runs.succeed()
        self.assertQuerySetEqual(qs, [succeed])

        qs = self.project1.runs.failed()
        self.assertQuerySetEqual(qs, [failed])

        queued_or_running_qs = self.project1.runs.queued_or_running()
        self.assertQuerySetEqual(queued_or_running_qs, [running, queued])

    def test_scanpipe_run_model_status_property(self):
        now = timezone.now()

        running = self.create_run(task_start_date=now)
        not_started = self.create_run()
        queued = self.create_run(task_id=uuid.uuid4())
        succeed = self.create_run(
            task_start_date=now, task_end_date=now, task_exitcode=0
        )
        failed = self.create_run(
            task_start_date=now, task_end_date=now, task_exitcode=1
        )

        self.assertEqual(Run.Status.RUNNING, running.status)
        self.assertEqual(Run.Status.NOT_STARTED, not_started.status)
        self.assertEqual(Run.Status.QUEUED, queued.status)
        self.assertEqual(Run.Status.SUCCESS, succeed.status)
        self.assertEqual(Run.Status.FAILURE, failed.status)

    def test_scanpipe_run_model_get_previous_runs(self):
        run1 = self.create_run()
        run2 = self.create_run()
        run3 = self.create_run()
        self.assertQuerySetEqual([], run1.get_previous_runs())
        self.assertQuerySetEqual([run1], run2.get_previous_runs())
        self.assertQuerySetEqual([run1, run2], run3.get_previous_runs())

    def test_scanpipe_run_model_can_start(self):
        run1 = self.create_run()
        run2 = self.create_run()
        run3 = self.create_run()

        self.assertTrue(run1.can_start)
        self.assertFalse(run2.can_start)
        self.assertFalse(run3.can_start)

        run1.set_task_started(run1.pk)
        self.assertFalse(run1.can_start)
        self.assertFalse(run2.can_start)
        self.assertFalse(run3.can_start)

        run1.set_task_ended(exitcode=0)
        self.assertFalse(run1.can_start)
        self.assertTrue(run2.can_start)
        self.assertFalse(run3.can_start)

        run2.set_task_stopped()
        self.assertFalse(run1.can_start)
        self.assertFalse(run2.can_start)
        self.assertTrue(run3.can_start)

        run1.reset_task_values()
        run1.set_task_started(run1.pk)
        self.assertFalse(run1.can_start)
        self.assertFalse(run2.can_start)
        self.assertFalse(run3.can_start)

    @override_settings(SCANPIPE={"ASYNC": True})
    @mock.patch("scanpipe.models.Run.execute_task_async")
    @mock.patch("scanpipe.models.Run.job_status", new_callable=mock.PropertyMock)
    def test_scanpipe_run_model_sync_with_job_async_mode(
        self, mock_job_status, mock_execute_task
    ):
        queued = self.create_run(task_id=uuid.uuid4())
        self.assertEqual(Run.Status.QUEUED, queued.status)
        mock_job_status.return_value = None
        queued.sync_with_job()
        mock_execute_task.assert_called_once()

        running = self.create_run(task_id=uuid.uuid4(), task_start_date=timezone.now())
        self.assertEqual(Run.Status.RUNNING, running.status)
        mock_job_status.return_value = None
        running.sync_with_job()
        running.refresh_from_db()
        self.assertTrue(running.task_staled)

        running = self.create_run(task_id=uuid.uuid4(), task_start_date=timezone.now())
        mock_job_status.return_value = JobStatus.STOPPED
        running.sync_with_job()
        running.refresh_from_db()
        self.assertTrue(running.task_stopped)

        running = self.create_run(task_id=uuid.uuid4(), task_start_date=timezone.now())
        mock_job_status.return_value = JobStatus.FAILED
        running.sync_with_job()
        running.refresh_from_db()
        self.assertTrue(running.task_failed)
        expected = "Job was moved to the FailedJobRegistry during cleanup"
        self.assertEqual(expected, running.task_output)

        running = self.create_run(task_id=uuid.uuid4(), task_start_date=timezone.now())
        mock_job_status.return_value = "Something else"
        running.sync_with_job()
        running.refresh_from_db()
        self.assertTrue(running.task_staled)

    @override_settings(SCANPIPE={"ASYNC": False})
    @mock.patch("scanpipe.models.Run.execute_task_async")
    def test_scanpipe_run_model_sync_with_job_sync_mode(self, mock_execute_task):
        queued = self.create_run(task_id=uuid.uuid4())
        self.assertEqual(Run.Status.QUEUED, queued.status)
        queued.sync_with_job()
        mock_execute_task.assert_called_once()

        running = self.create_run(task_id=uuid.uuid4(), task_start_date=timezone.now())
        self.assertEqual(Run.Status.RUNNING, running.status)
        running.sync_with_job()
        running.refresh_from_db()
        self.assertTrue(running.task_staled)

    def test_scanpipe_run_model_append_to_log(self):
        run1 = self.create_run()

        with self.assertRaises(ValueError):
            run1.append_to_log("multiline\nmessage")

        run1.append_to_log("line1")
        run1.append_to_log("line2")

        run1.refresh_from_db()
        self.assertEqual("line1\nline2\n", run1.log)

    @mock.patch("scanpipe.models.WebhookSubscription.deliver")
    def test_scanpipe_run_model_deliver_project_subscriptions(self, mock_deliver):
        self.project1.add_webhook_subscription(target_url="https://localhost")
        run1 = self.create_run()

        run1.deliver_project_subscriptions(has_next_run=True)
        mock_deliver.assert_not_called()

        run1.deliver_project_subscriptions()
        mock_deliver.assert_called_once_with(pipeline_run=run1)

    def test_scanpipe_run_model_results_url(self):
        run1 = self.create_run(pipeline="scan_codebase")
        self.assertEqual("", run1.pipeline_class.results_url)
        self.assertIsNone(run1.results_url)

        run2 = self.create_run(pipeline="find_vulnerabilities")
        self.assertEqual(
            "/project/{slug}/packages/?is_vulnerable=yes",
            run2.pipeline_class.results_url,
        )
        packages_url = reverse("project_packages", args=[self.project1.slug])
        self.assertEqual(f"{packages_url}?is_vulnerable=yes", run2.results_url)

    def test_scanpipe_run_model_profile_method(self):
        run1 = self.create_run()
        self.assertIsNone(run1.profile())

        run1.log = (
            "2021-02-05 12:46:47.63 Pipeline [ScanCodebase] starting\n"
            "2021-02-05 12:46:47.63 Step [copy_inputs_to_codebase_directory] starting\n"
            "2021-02-05 12:46:47.63 Step [copy_inputs_to_codebase_directory]"
            " completed in 0.00 seconds\n"
            "2021-02-05 12:46:47.63 Step [extract_archives] starting\n"
            "2021-02-05 12:46:48.13 Step [extract_archives] completed in 0.50 seconds\n"
            "2021-02-05 12:46:48.14 Step [run_scancode] starting\n"
            "2021-02-05 12:46:52.59 Step [run_scancode] completed in 4.45 seconds\n"
            "2021-02-05 12:46:52.59 Step [build_inventory_from_scan] starting\n"
            "2021-02-05 12:46:52.75 Step [build_inventory_from_scan]"
            " completed in 0.16 seconds\n"
            "2021-02-05 12:46:52.75 Step [csv_output] starting\n"
            "2021-02-05 12:46:52.82 Step [csv_output] completed in 0.06 seconds\n"
            "2021-02-05 12:46:52.82 Pipeline completed\n"
        )
        run1.save()
        self.assertIsNone(run1.profile())

        run1.task_exitcode = 0
        run1.save()

        expected = {
            "build_inventory_from_scan": 0.16,
            "copy_inputs_to_codebase_directory": 0.0,
            "csv_output": 0.06,
            "extract_archives": 0.5,
            "run_scancode": 4.45,
        }
        self.assertEqual(expected, run1.profile())

        output = io.StringIO()
        with redirect_stdout(output):
            self.assertIsNone(run1.profile(print_results=True))

        expected = (
            "copy_inputs_to_codebase_directory  0.0 seconds 0.0%\n"
            "extract_archives                   0.5 seconds 9.7%\n"
            "\x1b[41;37mrun_scancode                       4.45 seconds 86.1%\x1b[m\n"
            "build_inventory_from_scan          0.16 seconds 3.1%\n"
            "csv_output                         0.06 seconds 1.2%\n"
        )
        self.assertEqual(expected, output.getvalue())

    def test_scanpipe_input_source_model_str(self):
        file_location = self.data / "aboutcode" / "notice.NOTICE"
        input_source = self.project1.add_input_source(
            filename=file_location.name, is_uploaded=True
        )
        self.assertEqual("filename=notice.NOTICE [uploaded]", str(input_source))

    def test_scanpipe_input_source_model_path(self):
        file_location = self.data / "aboutcode" / "notice.NOTICE"
        input_source = self.project1.add_input_source(
            filename=file_location.name, is_uploaded=True
        )
        self.assertTrue(str(input_source.path).endswith("input/notice.NOTICE"))

    def test_scanpipe_input_source_model_exists(self):
        file_location = self.data / "aboutcode" / "notice.NOTICE"
        input_source = self.project1.add_input_source(
            filename=file_location.name, is_uploaded=True
        )
        self.assertFalse(input_source.exists())

        copy_input(file_location, self.project1.input_path)
        self.assertTrue(input_source.exists())

    def test_scanpipe_input_source_model_delete_input(self):
        self.assertEqual([], self.project1.input_sources)
        self.assertEqual([], list(self.project1.inputs()))

        file_location = self.data / "aboutcode" / "notice.NOTICE"
        copy_input(file_location, self.project1.input_path)
        input_source = self.project1.add_input_source(
            filename=file_location.name, is_uploaded=True
        )
        self.assertEqual(1, self.project1.inputsources.count())
        self.assertEqual(
            [file_location.name], [path.name for path in self.project1.inputs()]
        )

        deleted = input_source.delete()
        self.assertTrue(deleted)
        self.assertEqual([], self.project1.input_sources)
        self.assertEqual([], list(self.project1.inputs()))

    def test_scanpipe_input_source_model_delete_file(self):
        file_location = self.data / "aboutcode" / "notice.NOTICE"
        input_source = self.project1.add_input_source(
            filename=file_location.name, is_uploaded=True
        )
        copy_input(file_location, self.project1.input_path)
        self.assertTrue(input_source.exists())
        input_source.delete_file()
        self.assertFalse(input_source.exists())

    @mock.patch("scanpipe.pipes.fetch.is_safe_url", return_value=True)
    @mock.patch("scanpipe.pipes.fetch.check_url")
    @mock.patch("requests.sessions.Session.get")
    def test_scanpipe_input_source_model_fetch(
        self, mock_get, mock_check_url, mock_is_safe_url
    ):
        download_url = "https://download.url/file.zip"
        mock_get.return_value = make_mock_response(url=download_url)
        mock_check_url.return_value = True

        input_source = self.project1.add_input_source(download_url=download_url)
        destination = input_source.fetch()
        self.assertTrue(str(destination).endswith("input/file.zip"))

        self.assertEqual("file.zip", input_source.filename)
        self.assertFalse(input_source.is_uploaded)
        self.assertTrue(input_source.exists())
        mock_get.assert_called_once()

        self.assertIsNone(input_source.fetch())
        mock_get.assert_called_once()

    @mock.patch("scanpipe.pipes.fetch.check_url")
    @mock.patch("scanpipe.models.Project.move_input_from")
    @mock.patch("scanpipe.pipes.fetch.fetch_url")
    def test_scanpipe_input_source_model_fetch_git_submodules_setting(
        self, mock_fetch_url, mock_move_input_from, mock_check_url
    ):
        download_url = "https://github.com/aboutcode-org/scancode.io.git"
        mock_move_input_from.return_value = Path("scancode.io")

        input_source = self.project1.add_input_source(download_url=download_url)
        input_source.fetch()
        # The setting is not defined: the default, no submodules fetching.
        mock_fetch_url.assert_called_once_with(url=download_url, fetch_submodules=False)

        self.project1.update(settings={"fetch_git_submodules": True})
        input_source2 = self.project1.add_input_source(download_url=download_url)
        input_source2.fetch()
        mock_fetch_url.assert_called_with(url=download_url, fetch_submodules=True)

    @mock.patch("scanpipe.pipes.fetch.is_safe_url", return_value=True)
    @mock.patch("scanpipe.pipes.fetch.check_url")
    @mock.patch("requests.sessions.Session.get")
    def test_scanpipe_input_source_model_fetch_filename_collision(
        self, mock_get, mock_check_url, mock_is_safe_url
    ):
        mock_check_url.return_value = True
        download_url1 = "https://download.url/commit-1/LICENSE"
        download_url2 = "https://download.url/commit-2/LICENSE"

        mock_get.return_value = make_mock_response(url=download_url1, content=b"one")
        input_source1 = self.project1.add_input_source(download_url=download_url1)
        destination1 = input_source1.fetch()

        mock_get.return_value = make_mock_response(url=download_url2, content=b"two")
        input_source2 = self.project1.add_input_source(download_url=download_url2)
        destination2 = input_source2.fetch()

        self.assertEqual("LICENSE", input_source1.filename)
        self.assertEqual("LICENSE_1", input_source2.filename)
        self.assertNotEqual(destination1, destination2)
        self.assertTrue(input_source1.exists())
        self.assertTrue(input_source2.exists())
        self.assertEqual(2, len(list(self.project1.inputs())))

    def test_scanpipe_codebase_resource_model_methods(self):
        resource = CodebaseResource.objects.create(
            project=self.project1, path="filename.ext"
        )

        self.assertEqual(
            self.project1.codebase_path / resource.path, resource.location_path
        )
        self.assertEqual(
            f"{self.project1.codebase_path}/{resource.path}", resource.location
        )

        with open(resource.location, "w") as f:
            f.write("content")
        self.assertEqual("content\n", resource.file_content)

        package = DiscoveredPackage.objects.create(project=self.project1)
        resource.discovered_packages.add(package)
        self.assertEqual([str(package.uuid)], resource.for_packages)

    def test_scanpipe_codebase_resource_model_file_content(self):
        resource = self.project1.codebaseresources.create(path="filename.ext")

        with open(resource.location, "w") as f:
            f.write("content")
        self.assertEqual("content\n", resource.file_content)

        file_with_long_lines = self.data / "misc" / "decompose_l_u_8hpp_source.html"
        copy_input(file_with_long_lines, self.project1.codebase_path)

        resource.update(path="decompose_l_u_8hpp_source.html")
        line_count = len(resource.file_content.split("\n"))
        self.assertEqual(101, line_count)

    def test_scanpipe_codebase_resource_model_long_file_type(self):
        file_type = "ELF 64-bit LSB shared object, " * 50
        resource = self.project1.codebaseresources.create(
            path="lib.so", file_type=file_type
        )
        resource.refresh_from_db()
        self.assertEqual(file_type, resource.file_type)

    def test_scanpipe_codebase_resource_model_has_parent_segment(self):
        self.assertFalse(CodebaseResource.has_parent_segment("dir/file..txt"))
        self.assertFalse(CodebaseResource.has_parent_segment("..dir/file"))
        self.assertTrue(CodebaseResource.has_parent_segment(".."))
        self.assertTrue(CodebaseResource.has_parent_segment("dir/../../etc/passwd"))

    def test_scanpipe_codebase_resource_model_create_from_data_path_traversal(self):
        resource_data = {"path": "dir/../../etc/passwd", "type": "file"}
        resource = CodebaseResource.create_from_data(self.project1, resource_data)
        self.assertIsNone(resource)
        self.assertEqual(0, self.project1.codebaseresources.count())

        error = self.project1.projectmessages.get()
        self.assertEqual("error", error.severity)
        expected = 'Resource path "dir/../../etc/passwd" contains "..": not imported.'
        self.assertEqual(expected, error.description)
        self.assertEqual({"path": "dir/../../etc/passwd"}, error.details)

    def test_scanpipe_codebase_resource_model_is_in_codebase(self):
        codebase_path = self.project1.codebase_path
        (codebase_path / "file.txt").write_text("content")
        (codebase_path / "inside_link").symlink_to(codebase_path / "file.txt")
        (codebase_path / "outside_link").symlink_to(Path(__file__))
        (codebase_path / "outside_dir_link").symlink_to(Path(__file__).parent)

        file_resource = make_resource_file(self.project1, path="file.txt")
        inside_link = self.project1.codebaseresources.create(
            path="inside_link", type=CodebaseResource.Type.SYMLINK
        )
        outside_link = self.project1.codebaseresources.create(
            path="outside_link", type=CodebaseResource.Type.SYMLINK
        )
        file_in_outside_dir_link = make_resource_file(
            self.project1, path=f"outside_dir_link/{Path(__file__).name}"
        )

        self.assertTrue(file_resource.is_in_codebase)
        self.assertTrue(inside_link.is_in_codebase)
        self.assertFalse(outside_link.is_in_codebase)
        self.assertFalse(file_in_outside_dir_link.is_in_codebase)
        self.assertEqual("content\n", file_resource.file_content)
        self.assertRaises(OSError, getattr, file_in_outside_dir_link, "file_content")

    def test_scanpipe_codebase_resource_model_file_content_for_map(self):
        map_file_path = self.data / "d2d-javascript/to/main.js.map"
        copy_input(map_file_path, self.project1.codebase_path)
        resource = self.project1.codebaseresources.create(path="main.js.map")

        with open(map_file_path) as file:
            expected = json.load(file)

        result = json.loads(resource.file_content)

        self.assertEqual(expected, result)

    def test_scanpipe_codebase_resource_model_commoncode_methods_extracted_to_from(
        self,
    ):
        archive_resource = CodebaseResource.objects.create(
            project=self.project1, path="sample-archive.jar"
        )
        extracted_dir_resource = CodebaseResource.objects.create(
            project=self.project1, path="sample-archive.jar-extract"
        )

        self.assertEqual(extracted_dir_resource, archive_resource.extracted_to())
        self.assertEqual(archive_resource, extracted_dir_resource.extracted_from())

    @patch.object(scanpipe_app, "policies", new=global_policies)
    def test_scanpipe_codebase_resource_model_compliance_alert(self):
        project_license_policies_index = self.project1.license_policy_index
        self.assertEqual(license_policies_index, project_license_policies_index)

        resource = CodebaseResource.objects.create(project=self.project1, path="file")
        self.assertEqual("", resource.compliance_alert)

        license_expression = "bsd-new"
        self.assertNotIn(license_expression, project_license_policies_index)
        resource.update(detected_license_expression=license_expression)
        self.assertEqual("missing", resource.compliance_alert)

        license_expression = "apache-2.0"
        self.assertIn(license_expression, project_license_policies_index)
        resource.update(detected_license_expression=license_expression)
        self.assertEqual("ok", resource.compliance_alert)

        license_expression = "mpl-2.0"
        self.assertIn(license_expression, project_license_policies_index)
        resource.update(detected_license_expression=license_expression)
        self.assertEqual("warning", resource.compliance_alert)

        license_expression = "gpl-3.0"
        self.assertIn(license_expression, project_license_policies_index)
        resource.update(detected_license_expression=license_expression)
        self.assertEqual("error", resource.compliance_alert)

        license_expression = "apache-2.0 AND mpl-2.0 OR gpl-3.0"
        resource.update(detected_license_expression=license_expression)
        self.assertEqual("error", resource.compliance_alert)

        license_expression = "LicenseRef-scancode-unknown-license-reference"
        resource.update(detected_license_expression=license_expression)
        self.assertEqual("error", resource.compliance_alert)

        license_expression = "OFL-1.1 AND apache-2.0"
        resource.update(detected_license_expression=license_expression)
        self.assertEqual("warning", resource.compliance_alert)

    @patch.object(scanpipe_app, "policies", new=global_policies)
    def test_scanpipe_codebase_resource_model_compliance_alert_update_fields(self):
        resource = CodebaseResource.objects.create(project=self.project1, path="file")
        self.assertEqual("", resource.compliance_alert)

        # Ensure the "compliance_alert" field is appended to `update_fields`
        resource.detected_license_expression = "apache-2.0"
        resource.save(update_fields=["detected_license_expression"])
        resource.refresh_from_db()
        self.assertEqual("ok", resource.compliance_alert)

    def test_scanpipe_codebase_resource_model_parent_path_set_during_save(self):
        resource = self.project1.codebaseresources.create(path="")
        self.assertEqual("", resource.parent_path)

        resource = self.project1.codebaseresources.create(path=".")
        self.assertEqual("", resource.parent_path)

        resource = self.project1.codebaseresources.create(path="file")
        self.assertEqual("", resource.parent_path)

        resource = self.project1.codebaseresources.create(path="dir/")
        self.assertEqual("", resource.parent_path)

        resource = self.project1.codebaseresources.create(path="dir1/dir2/")
        self.assertEqual("dir1", resource.parent_path)

        resource = self.project1.codebaseresources.create(path="dir1/dir2/file")
        self.assertEqual("dir1/dir2", resource.parent_path)

    @patch.object(scanpipe_app, "policies", new=global_policies)
    def test_scanpipe_can_compute_compliance_alert_for_license_exceptions(self):
        scanpipe_app.license_policies_index = license_policies_index
        resource = CodebaseResource.objects.create(project=self.project1, path="file")
        license_expression = "gpl-2.0-plus WITH font-exception-gpl"
        resource.update(detected_license_expression=license_expression)
        self.assertEqual("warning", resource.compute_compliance_alert())

    def test_scanpipe_scan_fields_model_mixin_methods(self):
        expected = [
            "detected_license_expression",
            "detected_license_expression_spdx",
            "license_detections",
            "license_clues",
            "percentage_of_license_text",
            "copyrights",
            "holders",
            "authors",
            "emails",
            "urls",
        ]
        self.assertEqual(expected, CodebaseResource.scan_fields())

        resource = CodebaseResource.objects.create(
            project=self.project1, path="filename.ext"
        )

        scan_results = {
            "detected_license_expression": "mit",
            "name": "name",
            "non_resource_field": "value",
        }
        resource.set_scan_results(scan_results, status="scanned")
        resource.refresh_from_db()
        self.assertEqual("", resource.name)
        self.assertEqual("mit", resource.detected_license_expression)
        self.assertEqual("scanned", resource.status)

        resource2 = CodebaseResource.objects.create(project=self.project1, path="file2")
        resource2.copy_scan_results(from_instance=resource)
        resource.refresh_from_db()
        self.assertEqual("mit", resource2.detected_license_expression)

    def test_scanpipe_codebase_resource_queryset_methods(self):
        CodebaseResource.objects.all().delete()

        file = CodebaseResource.objects.create(
            project=self.project1, type=CodebaseResource.Type.FILE, path="file"
        )
        directory = CodebaseResource.objects.create(
            project=self.project1,
            type=CodebaseResource.Type.DIRECTORY,
            path="directory",
        )
        symlink = CodebaseResource.objects.create(
            project=self.project1, type=CodebaseResource.Type.SYMLINK, path="symlink"
        )

        self.assertTrue(file.is_file)
        self.assertFalse(file.is_dir)
        self.assertFalse(file.is_symlink)

        self.assertFalse(directory.is_file)
        self.assertTrue(directory.is_dir)
        self.assertFalse(directory.is_symlink)

        self.assertFalse(symlink.is_file)
        self.assertFalse(symlink.is_dir)
        self.assertTrue(symlink.is_symlink)

        qs = CodebaseResource.objects.files()
        self.assertEqual(1, len(qs))
        self.assertIn(file, qs)

        qs = CodebaseResource.objects.empty()
        self.assertEqual(3, len(qs))
        qs = CodebaseResource.objects.not_empty()
        self.assertEqual(0, len(qs))
        file.update(size=1)
        qs = CodebaseResource.objects.empty()
        self.assertEqual(2, len(qs))
        self.assertNotIn(file, qs)
        qs = CodebaseResource.objects.not_empty()
        self.assertEqual(1, len(qs))
        file.update(size=0)
        qs = CodebaseResource.objects.empty()
        self.assertEqual(3, len(qs))

        qs = CodebaseResource.objects.directories()
        self.assertEqual(1, len(qs))
        self.assertIn(directory, qs)

        qs = CodebaseResource.objects.symlinks()
        self.assertEqual(1, len(qs))
        self.assertIn(symlink, qs)

        qs = CodebaseResource.objects.without_symlinks()
        self.assertEqual(2, len(qs))
        self.assertIn(file, qs)
        self.assertIn(directory, qs)
        self.assertNotIn(symlink, qs)

        file.update(license_detections=[{"license_expression": "bsd-new"}])
        qs = CodebaseResource.objects.has_license_detections()
        self.assertEqual(1, len(qs))
        self.assertIn(file, qs)
        self.assertNotIn(directory, qs)
        self.assertNotIn(symlink, qs)

        qs = CodebaseResource.objects.has_no_license_detections()
        self.assertEqual(2, len(qs))
        self.assertNotIn(file, qs)
        self.assertIn(directory, qs)
        self.assertIn(symlink, qs)

        qs = CodebaseResource.objects.unknown_license()
        self.assertEqual(0, len(qs))
        qs = CodebaseResource.objects.has_license_expression()
        self.assertEqual(0, len(qs))

        file.update(detected_license_expression="gpl-3.0 AND unknown")
        qs = CodebaseResource.objects.unknown_license()
        self.assertEqual(1, len(qs))
        self.assertIn(file, qs)
        qs = CodebaseResource.objects.has_license_expression()
        self.assertEqual(1, len(qs))
        self.assertIn(file, qs)

        qs = CodebaseResource.objects.has_value("mime_type")
        self.assertEqual(0, qs.count())
        qs = CodebaseResource.objects.has_value("type")
        self.assertEqual(3, qs.count())
        qs = CodebaseResource.objects.has_value("detected_license_expression")
        self.assertEqual(1, qs.count())
        qs = CodebaseResource.objects.has_value("copyrights")
        self.assertEqual(0, qs.count())

        self.assertEqual(0, CodebaseResource.objects.in_package().count())
        self.assertEqual(3, CodebaseResource.objects.not_in_package().count())

        file.create_and_add_package(package_data1)
        file.create_and_add_package(package_data2)
        self.assertEqual(1, CodebaseResource.objects.in_package().count())
        self.assertEqual(2, CodebaseResource.objects.not_in_package().count())

        self.assertEqual(0, CodebaseResource.objects.has_relation().count())
        self.assertEqual(3, CodebaseResource.objects.has_no_relation().count())
        self.assertEqual(0, CodebaseResource.objects.has_many_relation().count())
        CodebaseRelation.objects.create(
            project=self.project1,
            from_resource=file,
            to_resource=directory,
        )
        self.assertEqual(2, CodebaseResource.objects.has_relation().count())
        self.assertEqual(1, CodebaseResource.objects.has_no_relation().count())
        self.assertEqual(0, CodebaseResource.objects.has_many_relation().count())

        CodebaseRelation.objects.create(
            project=self.project1,
            from_resource=file,
            to_resource=symlink,
        )
        self.assertEqual(1, CodebaseResource.objects.has_many_relation().count())

        self.assertEqual(0, CodebaseResource.objects.from_codebase().count())
        self.assertEqual(0, CodebaseResource.objects.to_codebase().count())
        file.update(tag="to")
        symlink.update(tag="to")
        directory.update(tag="from")
        self.assertEqual(1, CodebaseResource.objects.from_codebase().count())
        self.assertEqual(2, CodebaseResource.objects.to_codebase().count())

    def _create_resources_for_queryset_methods(self):
        resource1 = CodebaseResource.objects.create(project=self.project1, path="1")
        resource1.holders = [
            {"holder": "H1", "end_line": 51, "start_line": 50},
            {"holder": "H2", "end_line": 61, "start_line": 60},
        ]
        resource1.mime_type = "application/zip"
        resource1.save()

        resource2 = CodebaseResource.objects.create(project=self.project1, path="2")
        resource2.holders = [{"holder": "H3", "end_line": 558, "start_line": 556}]
        resource2.mime_type = "application/zip"
        resource2.save()

        resource3 = CodebaseResource.objects.create(project=self.project1, path="3")
        resource3.mime_type = "text/plain"
        resource3.save()

        return resource1, resource2, resource3

    def test_scanpipe_codebase_resource_queryset_json_field_contains(self):
        resource1, resource2, resource3 = self._create_resources_for_queryset_methods()

        qs = CodebaseResource.objects
        self.assertQuerySetEqual([resource2], qs.json_field_contains("holders", "H3"))
        self.assertQuerySetEqual([resource1], qs.json_field_contains("holders", "H1"))
        expected = [resource1, resource2]
        self.assertQuerySetEqual(expected, qs.json_field_contains("holders", "H"))

    def test_scanpipe_codebase_resource_queryset_json_list_contains(self):
        resource1, resource2, resource3 = self._create_resources_for_queryset_methods()
        qs = CodebaseResource.objects

        results = qs.json_list_contains("holders", "holder", ["H3"])
        self.assertQuerySetEqual([resource2], results)

        results = qs.json_list_contains("holders", "holder", ["H1"])
        self.assertQuerySetEqual([resource1], results)
        results = qs.json_list_contains("holders", "holder", ["H2"])
        self.assertQuerySetEqual([resource1], results)
        results = qs.json_list_contains("holders", "holder", ["H1", "H2"])
        self.assertQuerySetEqual([resource1], results)

        results = qs.json_list_contains("holders", "holder", ["H1", "H2", "H3"])
        self.assertQuerySetEqual([resource1, resource2], results)

        results = qs.json_list_contains("holders", "holder", ["H"])
        self.assertQuerySetEqual([], results)

    def test_scanpipe_codebase_resource_queryset_values_from_json_field(self):
        CodebaseResource.objects.all().delete()
        self._create_resources_for_queryset_methods()
        qs = CodebaseResource.objects

        results = qs.values_from_json_field("holders", "nothing")
        self.assertEqual(["", "", "", ""], results)

        results = qs.values_from_json_field("holders", "holder")
        self.assertEqual(["H1", "H2", "H3", ""], results)

    def test_scanpipe_codebase_resource_queryset_group_by(self):
        CodebaseResource.objects.all().delete()
        self._create_resources_for_queryset_methods()
        expected = [
            {"mime_type": "application/zip", "count": 2},
            {"mime_type": "text/plain", "count": 1},
        ]
        self.assertEqual(expected, list(CodebaseResource.objects.group_by("mime_type")))

    def test_scanpipe_codebase_resource_queryset_most_common_values(self):
        CodebaseResource.objects.all().delete()
        self._create_resources_for_queryset_methods()
        results = CodebaseResource.objects.most_common_values("mime_type", limit=1)
        self.assertQuerySetEqual(["application/zip"], results)

    def test_scanpipe_codebase_resource_queryset_less_common_values(self):
        CodebaseResource.objects.all().delete()
        self._create_resources_for_queryset_methods()
        CodebaseResource.objects.create(
            project=self.project1, path="4", mime_type="text/x-script.python"
        )

        results = CodebaseResource.objects.less_common_values("mime_type", limit=1)
        expected = ["text/plain", "text/x-script.python"]
        self.assertQuerySetEqual(expected, results, ordered=False)

    def test_scanpipe_codebase_resource_queryset_less_common(self):
        CodebaseResource.objects.all().delete()
        resource1, resource2, resource3 = self._create_resources_for_queryset_methods()
        resource4 = CodebaseResource.objects.create(
            project=self.project1, path="4", mime_type="text/x-script.python"
        )
        resource4.holders = [
            {"holder": "H1", "end_line": 51, "start_line": 50},
            {"holder": "H1", "end_line": 51, "start_line": 50},
            {"holder": "H2", "end_line": 51, "start_line": 50},
            {"holder": "H2", "end_line": 51, "start_line": 50},
        ]
        resource4.save()

        qs = CodebaseResource.objects
        results = qs.less_common("mime_type", limit=1)
        self.assertQuerySetEqual([resource3, resource4], results)

        results = qs.less_common("holders", limit=2)
        self.assertQuerySetEqual([resource2], results)

    def test_scanpipe_codebase_resource_queryset_path_pattern(self):
        make_resource_file(self.project1, path="example")
        make_resource_file(self.project1, path="example.xml")
        make_resource_file(self.project1, path=".example")
        make_resource_file(self.project1, path="example_map.js")
        make_resource_file(self.project1, path="dir/.example")
        make_resource_file(self.project1, path="dir/subdir/readme.html")
        make_resource_file(self.project1, path="foo$.class")
        make_resource_file(self.project1, path="example-1.0.jar")

        patterns = [
            "example",
            "example.xml",
            ".example",
            "*.xml",
            "*_map.js",
            "*/.example",
            "*/readme.html",
            "*readme*",
            "dir/subdir/readme.html",
            "dir/*/readme.html",
            "*dir/subdir/*",
            "dir/*/readme.*",
            r"*$.class",
            "*readme.htm?",
            "example-*.jar",
        ]

        for pattern in patterns:
            qs = CodebaseResource.objects.path_pattern(pattern)
            self.assertEqual(1, qs.count(), pattern)

    def test_scanpipe_codebase_resource_descendants(self):
        path = "asgiref-3.3.0-py3-none-any.whl-extract/asgiref"
        resource = self.project_asgiref.codebaseresources.get(path=path)
        descendants = list(resource.descendants())
        self.assertEqual(9, len(descendants))
        self.assertNotIn(resource.path, descendants)
        expected = [
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/__init__.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/compatibility.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/current_thread_executor.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/local.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/server.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/sync.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/testing.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/timeout.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/wsgi.py",
        ]
        self.assertEqual(expected, sorted([resource.path for resource in descendants]))

    def test_scanpipe_codebase_resource_children(self):
        path = "asgiref-3.3.0-py3-none-any.whl-extract"
        resource = self.project_asgiref.codebaseresources.get(path=path)
        children = list(resource.children())
        self.assertEqual(2, len(children))
        self.assertNotIn(resource.path, children)
        expected = [
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref-3.3.0.dist-info",
        ]
        self.assertEqual(expected, [resource.path for resource in children])

    def test_scanpipe_codebase_resource_children_of_file(self):
        file = make_resource_file(self.project1, path="file.txt")
        symlink = make_resource_file(self.project1, path="link")
        symlink.update(type=CodebaseResource.Type.SYMLINK)

        with self.assertNumQueries(0):
            self.assertEqual([], list(file.children()))
            self.assertEqual([], list(file.walk()))
            self.assertEqual([], list(symlink.children()))

    def test_scanpipe_codebase_resource_add_package(self):
        resource = CodebaseResource.objects.create(project=self.project1, path="file")
        package = DiscoveredPackage.create_from_data(self.project1, package_data1)
        resource.add_package(package)
        self.assertEqual(1, resource.discovered_packages.count())
        self.assertEqual(package, resource.discovered_packages.get())

    def test_scanpipe_codebase_resource_create_and_add_package(self):
        resource = CodebaseResource.objects.create(project=self.project1, path="file")
        package = resource.create_and_add_package(package_data1)
        self.assertEqual(self.project1, package.project)
        self.assertEqual("pkg:deb/debian/adduser@3.118?arch=all", str(package))
        self.assertEqual(1, resource.discovered_packages.count())
        self.assertEqual(package, resource.discovered_packages.get())

    def test_scanpipe_codebase_resource_get_path_segments_with_subpath(self):
        resource = make_resource_file(self.project1, path="")
        self.assertEqual([], resource.get_path_segments_with_subpath())

        path = "root/subpath/archive.zip-extract/file.txt"
        resource = make_resource_file(self.project1, path=path)
        expected = [
            ("root", "root", False),
            ("subpath", "root/subpath", False),
            ("archive.zip", "root/subpath/archive.zip", True),
            ("file.txt", "root/subpath/archive.zip-extract/file.txt", False),
        ]
        self.assertEqual(expected, resource.get_path_segments_with_subpath())

    def test_scanpipe_discovered_package_queryset_for_package_url(self):
        DiscoveredPackage.create_from_data(self.project1, package_data1)
        inputs = [
            ("pkg:deb/debian/adduser@3.118?arch=all", 1),
            ("pkg:deb/debian/adduser@3.118", 1),
            ("pkg:deb/debian/adduser", 1),
            ("pkg:deb/debian", 0),
            ("pkg:deb/debian/adduser@4", 0),
        ]

        for purl, expected_count in inputs:
            qs = DiscoveredPackage.objects.for_package_url(purl)
            self.assertEqual(expected_count, qs.count(), msg=purl)
            qs2 = DiscoveredPackage.objects.filter(package_url=purl)
            self.assertEqual(expected_count, qs2.count(), msg=purl)

    def test_scanpipe_discovered_package_queryset_vulnerable(self):
        p1 = DiscoveredPackage.create_from_data(self.project1, package_data1)
        p2 = DiscoveredPackage.create_from_data(self.project1, package_data2)
        p2.update(affected_by_vulnerabilities=[{"advisory_uid": "ID-1"}])

        package_qs = self.project1.discoveredpackages
        self.assertNotIn(p1, DiscoveredPackage.objects.vulnerable())
        self.assertIn(p2, DiscoveredPackage.objects.vulnerable())
        self.assertEqual([p2], list(package_qs.vulnerable_ordered()))

        p1.update(
            affected_by_vulnerabilities=[
                {"advisory_uid": "ID-1"},
                {"advisory_uid": "ID-2"},
            ]
        )
        expected = [{"advisory_uid": "ID-1"}, {"advisory_uid": "ID-2"}]
        with self.assertNumQueries(1):
            self.assertEqual(expected, package_qs.get_vulnerabilities_list())

        expected = {
            "ID-1": {
                "advisory_uid": "ID-1",
                "affects": [p1, p2],
            },
            "ID-2": {
                "advisory_uid": "ID-2",
                "affects": [p1],
            },
        }
        with self.assertNumQueries(1):
            vulnerabilities_dict = package_qs.get_vulnerabilities_dict()
            self.assertEqual(expected, vulnerabilities_dict)

    def test_scanpipe_discovered_package_queryset_dependency_methods(self):
        project = make_project("project")
        a = make_package(project, "pkg:type/a")
        b = make_package(project, "pkg:type/b")
        c = make_package(project, "pkg:type/c")
        z = make_package(project, "pkg:type/z")
        # Project -> A -> B -> C
        # Project -> Z
        a_to_b = make_dependency(
            project, for_package=a, resolved_to_package=b, dependency_uid="a_to_b"
        )
        b_to_c = make_dependency(
            project, for_package=b, resolved_to_package=c, dependency_uid="b_to_c"
        )
        unresolved_dependency = make_dependency(project, dependency_uid="unresolved")

        self.assertFalse(a_to_b.is_project_dependency)
        self.assertTrue(a_to_b.is_package_dependency)
        self.assertTrue(a_to_b.is_resolved_to_package)
        self.assertTrue(unresolved_dependency.is_project_dependency)
        self.assertFalse(unresolved_dependency.is_package_dependency)
        self.assertFalse(unresolved_dependency.is_resolved_to_package)

        project_packages_qs = project.discoveredpackages.order_by("name")
        root_packages = project_packages_qs.root_packages()
        self.assertEqual([a, z], list(root_packages))
        non_root_packages = project_packages_qs.non_root_packages()
        self.assertEqual([b, c], list(non_root_packages))

        dependency_qs = project.discovereddependencies
        self.assertEqual(
            [unresolved_dependency], list(dependency_qs.project_dependencies())
        )
        self.assertEqual([a_to_b, b_to_c], list(dependency_qs.package_dependencies()))
        self.assertEqual([a_to_b, b_to_c], list(dependency_qs.resolved()))
        self.assertEqual([unresolved_dependency], list(dependency_qs.unresolved()))

        # Project -> C, a project dependency also reached through B
        make_dependency(project, resolved_to_package=c, dependency_uid="project_to_c")
        make_dependency(project, resolved_to_package=c, dependency_uid="project_to_c2")
        direct_packages = project_packages_qs.direct_packages()
        self.assertEqual([a, c, z], list(direct_packages))

    def test_scanpipe_discovered_package_queryset_root_packages_cycles(self):
        project = make_project("project")
        a, b, c, d, e, f, g, h, z = (
            make_package(project, f"pkg:type/{name}") for name in "abcdefghz"
        )
        dependencies = [
            # B <-> C -> A, A does not lead to the cycle
            (b, c),
            (c, b),
            (c, a),
            # D -> D
            (d, d),
            # Project -> F <-> E, reached from the Project
            (None, f),
            (f, e),
            (e, f),
            # Z -> G <-> H, reached from a root package
            (z, g),
            (g, h),
            (h, g),
        ]
        for parent, child in dependencies:
            make_dependency(project, for_package=parent, resolved_to_package=child)

        packages_qs = project.discoveredpackages.order_by("name")
        self.assertEqual([b, d, z], list(packages_qs.root_packages()))
        self.assertEqual([b, d, f, z], list(packages_qs.direct_packages()))

        # A -> B, A is now part of the cycle
        make_dependency(project, for_package=a, resolved_to_package=b)
        self.assertEqual([a, d, z], list(packages_qs.root_packages()))

    @skipIf(sys.platform != "linux", "Ordering differs on macOS.")
    def test_scanpipe_codebase_resource_model_walk_method(self):
        fixtures = self.data / "asgiref" / "asgiref-3.3.0_walk_test_fixtures.json"
        call_command("loaddata", fixtures, **{"verbosity": 0})
        asgiref_root = self.project_asgiref.codebaseresources.get(
            path="asgiref-3.3.0-py3-none-any.whl-extract"
        )

        topdown_paths = list(r.path for r in asgiref_root.walk(topdown=True))
        expected_topdown_paths = [
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/compatibility.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/current_thread_executor.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/__init__.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/local.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/server.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/sync.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/testing.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/timeout.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/wsgi.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref-3.3.0.dist-info",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref-3.3.0.dist-info/LICENSE",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref-3.3.0.dist-info/METADATA",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref-3.3.0.dist-info/RECORD",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref-3.3.0.dist-info/top_level.txt",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref-3.3.0.dist-info/WHEEL",
        ]
        self.assertEqual(expected_topdown_paths, topdown_paths)

        bottom_up_paths = list(r.path for r in asgiref_root.walk(topdown=False))
        expected_bottom_up_paths = [
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/compatibility.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/current_thread_executor.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/__init__.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/local.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/server.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/sync.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/testing.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/timeout.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/wsgi.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref-3.3.0.dist-info/LICENSE",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref-3.3.0.dist-info/METADATA",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref-3.3.0.dist-info/RECORD",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref-3.3.0.dist-info/top_level.txt",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref-3.3.0.dist-info/WHEEL",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref-3.3.0.dist-info",
        ]
        self.assertEqual(expected_bottom_up_paths, bottom_up_paths)

        # Test parent-related methods
        asgiref_resource = self.project_asgiref.codebaseresources.get(
            path="asgiref-3.3.0-py3-none-any.whl-extract/asgiref/compatibility.py"
        )
        expected_parent_path = "asgiref-3.3.0-py3-none-any.whl-extract/asgiref"
        self.assertEqual(
            expected_parent_path, asgiref_resource.compute_parent_directory()
        )
        self.assertTrue(asgiref_resource.has_parent())
        expected_parent = self.project_asgiref.codebaseresources.get(
            path="asgiref-3.3.0-py3-none-any.whl-extract/asgiref"
        )
        self.assertEqual(expected_parent, asgiref_resource.parent())

        # Test sibling-related methods
        expected_siblings = [
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/__init__.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/compatibility.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/current_thread_executor.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/local.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/server.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/sync.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/testing.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/timeout.py",
            "asgiref-3.3.0-py3-none-any.whl-extract/asgiref/wsgi.py",
        ]
        asgiref_resource_siblings = [r.path for r in asgiref_resource.siblings()]
        self.assertEqual(sorted(expected_siblings), sorted(asgiref_resource_siblings))

    def test_scanpipe_codebase_resource_model_walk_method_problematic_filenames(self):
        project = make_project("walk_test_problematic_filenames")
        resource1 = CodebaseResource.objects.create(
            project=project, path="qt-everywhere-opensource-src-5.3.2/gnuwin32/bin"
        )
        CodebaseResource.objects.create(
            project=project,
            path="qt-everywhere-opensource-src-5.3.2/gnuwin32/bin/flex++.exe",
        )
        expected_paths = [
            "qt-everywhere-opensource-src-5.3.2/gnuwin32/bin/flex++.exe",
        ]
        result = [r.path for r in resource1.walk()]
        self.assertEqual(expected_paths, result)

    def test_scanpipe_webhook_subscription_model_create(self):
        webhook = WebhookSubscription.objects.create(
            project=self.project1,
            target_url="https://url",
        )
        self.assertEqual("https://url", webhook.target_url)
        self.assertFalse(webhook.trigger_on_each_run)
        self.assertFalse(webhook.include_summary)
        self.assertFalse(webhook.include_results)
        self.assertTrue(webhook.is_active)

    @staticmethod
    def make_addrinfo(ip_address):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip_address, 0))]

    @mock.patch("socket.getaddrinfo")
    @mock.patch("requests.sessions.Session.request")
    def test_scanpipe_webhook_subscription_model_deliver_method(
        self, mock_post, mock_getaddrinfo
    ):
        mock_getaddrinfo.return_value = self.make_addrinfo("93.184.216.34")
        webhook = self.project1.add_webhook_subscription(target_url="https://url")
        run1 = self.create_run()

        mock_post.side_effect = RequestException("Error from exception")
        webhook_delivery = webhook.deliver(pipeline_run=run1)
        self.assertEqual(run1, webhook_delivery.run)
        self.assertEqual("", webhook_delivery.response_text)
        self.assertIsNone(webhook_delivery.response_status_code)
        expected = "Delivery to https://url failed: RequestException"
        self.assertEqual(expected, webhook_delivery.delivery_error)
        self.assertFalse(webhook_delivery.delivered)
        self.assertFalse(webhook_delivery.success)

        mock_post.side_effect = None
        mock_post.return_value = mock.Mock(status_code=404, text="text")
        webhook_delivery = webhook.deliver(pipeline_run=run1)
        self.assertEqual(run1, webhook_delivery.run)
        self.assertEqual("text", webhook_delivery.response_text)
        self.assertEqual(404, webhook_delivery.response_status_code)
        self.assertEqual("", webhook_delivery.delivery_error)
        self.assertTrue(webhook_delivery.delivered)
        self.assertFalse(webhook_delivery.success)

        mock_post.return_value = mock.Mock(status_code=200, text="text")
        webhook_delivery = webhook.deliver(pipeline_run=run1)
        self.assertEqual(run1, webhook_delivery.run)
        self.assertEqual("text", webhook_delivery.response_text)
        self.assertEqual(200, webhook_delivery.response_status_code)
        self.assertEqual("", webhook_delivery.delivery_error)
        self.assertTrue(webhook_delivery.delivered)
        self.assertTrue(webhook_delivery.success)

        self.assertEqual(3, webhook.deliveries.count())
        self.assertFalse(mock_post.call_args.kwargs["allow_redirects"])

    @mock.patch("socket.getaddrinfo")
    @mock.patch("requests.sessions.Session.request")
    def test_scanpipe_webhook_subscription_model_deliver_rejects_private_target(
        self, mock_request, mock_getaddrinfo
    ):
        mock_getaddrinfo.return_value = self.make_addrinfo("169.254.169.254")
        target_url = "http://169.254.169.254/latest/meta-data/"
        webhook = self.project1.add_webhook_subscription(target_url=target_url)
        run1 = self.create_run()

        webhook_delivery = webhook.deliver(pipeline_run=run1)
        expected = "Delivery to http://169.254.169.254 failed: RequestException"
        self.assertEqual(expected, webhook_delivery.delivery_error)
        self.assertFalse(webhook_delivery.delivered)
        mock_request.assert_not_called()

    @mock.patch("urllib3.util.connection.create_connection")
    @mock.patch("socket.getaddrinfo")
    def test_scanpipe_webhook_subscription_model_deliver_rejects_changed_dns_answer(
        self, mock_getaddrinfo, mock_create_connection
    ):
        # A public address when the URL is checked, then a private one when the
        # connection resolves the host again.
        mock_getaddrinfo.side_effect = [
            self.make_addrinfo("93.184.216.34"),
            self.make_addrinfo("127.0.0.1"),
        ]
        mock_create_connection.side_effect = OSError("blocked in tests")
        target_url = "http://rebinding.example/hook"
        webhook = self.project1.add_webhook_subscription(target_url=target_url)
        run1 = self.create_run()

        webhook_delivery = webhook.deliver(pipeline_run=run1)
        expected = "Delivery to http://rebinding.example failed: ConnectionError"
        self.assertEqual(expected, webhook_delivery.delivery_error)
        self.assertFalse(webhook_delivery.delivered)
        mock_create_connection.assert_not_called()

    @mock.patch("urllib3.util.connection.create_connection")
    @mock.patch("socket.getaddrinfo")
    def test_scanpipe_webhook_subscription_model_deliver_redacts_secret_url(
        self, mock_getaddrinfo, mock_create_connection
    ):
        target_url = (
            "https://user:PASSWORD@hooks.slack.com/services/T0/B0/PATHSECRET"
            "?token=QUERYSECRET"
        )
        webhook = self.project1.add_webhook_subscription(target_url=target_url)
        run1 = self.create_run()
        secrets = ["PASSWORD", "PATHSECRET", "QUERYSECRET"]

        # A DNS failure makes the URL unsafe, and the connection error message
        # includes the request path and query.
        mock_getaddrinfo.side_effect = [
            socket.gaierror("Temporary failure in name resolution"),
            self.make_addrinfo("93.184.216.34"),
            self.make_addrinfo("93.184.216.34"),
        ]
        mock_create_connection.side_effect = ConnectionRefusedError("refused")
        expected_errors = [
            "Delivery to https://hooks.slack.com failed: RequestException",
            "Delivery to https://hooks.slack.com failed: ConnectionError",
        ]
        for expected_error in expected_errors:
            with self.assertLogs("scanpipe.models", level="ERROR") as logs:
                webhook_delivery = webhook.deliver(pipeline_run=run1)

            self.assertEqual(expected_error, webhook_delivery.delivery_error)
            expected_log = f"ERROR:scanpipe.models:Webhook {webhook.uuid}: "
            self.assertEqual([expected_log + expected_error], logs.output)
            for secret in secrets:
                self.assertNotIn(secret, webhook_delivery.delivery_error)
                self.assertNotIn(secret, logs.output[0])

        mock_create_connection.assert_called_once()

    def test_scanpipe_webhook_delivery_redact_delivery_errors_migration(self):
        migration = importlib.import_module(
            "scanpipe.migrations.0089_redact_webhook_delivery_errors"
        )
        target_url = "https://hooks.slack.com/services/T0/B0/PATHSECRET"
        failed_delivery = WebhookDelivery.objects.create(
            project=self.project1,
            target_url=target_url,
            delivery_error="Max retries exceeded with url: /services/T0/B0/PATHSECRET",
        )
        delivered = WebhookDelivery.objects.create(
            project=self.project1,
            target_url=target_url,
            response_status_code=200,
        )

        migration.redact_delivery_errors(apps, schema_editor=None)
        failed_delivery.refresh_from_db()
        delivered.refresh_from_db()
        expected = "Delivery failed: the error details were removed."
        self.assertEqual(expected, failed_delivery.delivery_error)
        self.assertEqual("", delivered.delivery_error)

    @mock.patch("socket.getaddrinfo")
    @mock.patch("requests.sessions.Session.request")
    def test_scanpipe_webhook_subscription_model_deliver_bounds_response_text(
        self, mock_request, mock_getaddrinfo
    ):
        mock_getaddrinfo.return_value = self.make_addrinfo("93.184.216.34")
        mock_request.return_value = mock.Mock(status_code=200, text="a" * 2000)
        webhook = self.project1.add_webhook_subscription(target_url="https://url")
        run1 = self.create_run()

        webhook_delivery = webhook.deliver(pipeline_run=run1)
        expected = "a" * WEBHOOK_RESPONSE_TEXT_MAX_LENGTH
        self.assertEqual(expected, webhook_delivery.response_text)

    @mock.patch("socket.getaddrinfo")
    @mock.patch("requests.sessions.Session.request", autospec=True)
    def test_scanpipe_webhook_subscription_model_deliver_allowed_private_host(
        self, mock_request, mock_getaddrinfo
    ):
        mock_getaddrinfo.return_value = self.make_addrinfo("10.0.0.5")
        mock_request.return_value = mock.Mock(status_code=200, text="Ok")
        target_url = "http://dejacode.internal:8000/hook"
        webhook = self.project1.add_webhook_subscription(target_url=target_url)
        run1 = self.create_run()

        scanpipe_settings_override = {
            "ALLOWED_PRIVATE_HOSTS": ["dejacode.internal:8000"],
            "FETCH_BASIC_AUTH": {"dejacode.internal:8000": ("user", "password")},
        }
        with override_settings(SCANPIPE=scanpipe_settings_override):
            webhook_delivery = webhook.deliver(pipeline_run=run1)

        self.assertTrue(webhook_delivery.success)
        # The fetch credentials are not sent to the webhooks.
        request_session = mock_request.call_args.args[0]
        self.assertIsInstance(request_session.auth, NoCredentialsAuth)

    def test_scanpipe_webhook_subscription_model_get_payload(self):
        webhook = self.project1.add_webhook_subscription(target_url="https://localhost")
        run1 = self.create_run()
        payload = webhook.get_payload(run1)

        expected = {
            "project": {
                "name": "Analysis",
                "uuid": str(self.project1.uuid),
                "purl": "",
                "is_archived": False,
                "notes": "",
                "labels": [],
                "settings": {},
                "input_sources": [],
                "input_root": [],
                "output_root": [],
                "next_run": "pipeline",
                "extra_data": {},
                "message_count": 0,
                "resource_count": 0,
                "package_count": 0,
                "dependency_count": 0,
                "relation_count": 0,
                "codebase_resources_summary": {},
                "discovered_packages_summary": {
                    "total": 0,
                    "with_missing_resources": 0,
                    "with_modified_resources": 0,
                },
                "discovered_dependencies_summary": {
                    "total": 0,
                    "is_runtime": 0,
                    "is_optional": 0,
                    "is_pinned": 0,
                },
                "codebase_relations_summary": {},
                "results_url": f"/api/projects/{self.project1.uuid}/results/",
                "summary_url": f"/api/projects/{self.project1.uuid}/summary/",
            },
            "run": {
                "pipeline_name": "pipeline",
                "status": run1.status,
                "description": "",
                "selected_groups": None,
                "selected_steps": None,
                "uuid": str(run1.uuid),
                "scancodeio_version": "",
                "task_id": None,
                "task_start_date": None,
                "task_end_date": None,
                "task_exitcode": None,
                "task_output": "",
                "log": "",
                "execution_time": None,
            },
        }

        del payload["project"]["created_date"]
        del payload["run"]["created_date"]
        self.assertDictEqual(expected, payload)

        webhook.include_summary = True
        webhook.include_results = True
        webhook.save()
        payload = webhook.get_payload(run1)
        self.assertIn("summary", payload)
        self.assertIn("results", payload)

    @override_settings(SCANPIPE={"SITE_URL": "https://example.com"})
    def test_scanpipe_webhook_subscription_model_get_slack_payload(self):
        project = self.project1
        run1 = self.create_run()
        run1.set_task_ended(exitcode=0)
        self.assertEqual(Run.Status.SUCCESS, run1.status)

        expected_color = "#48c78e"
        project_url = scanpipe_app.site_url + project.get_absolute_url()
        project_display = f"<{project_url}|{project.name}>"

        expected_payload = {
            "username": "ScanCode.io",
            "text": f"Project *{project_display}* update:",
            "attachments": [
                {
                    "color": expected_color,
                    "blocks": [
                        {
                            "type": "section",
                            "text": {
                                "type": "mrkdwn",
                                "text": (
                                    f"Pipeline `{run1.pipeline_name}` completed "
                                    f"with {run1.status}."
                                ),
                            },
                        }
                    ],
                }
            ],
        }

        payload = WebhookSubscription.get_slack_payload(run1)
        self.assertDictEqual(expected_payload, payload)

        run1.set_task_ended(exitcode=1, output="Exception")
        self.assertEqual(Run.Status.FAILURE, run1.status)
        payload = WebhookSubscription.get_slack_payload(run1)
        payload_blocks = payload["attachments"][0]["blocks"]
        self.assertEqual(2, len(payload_blocks))
        expected_task_output_block = {
            "text": {"text": "```Exception```", "type": "mrkdwn"},
            "type": "section",
        }
        self.assertEqual(expected_task_output_block, payload_blocks[1])

    def test_scanpipe_discovered_package_model_extract_purl_data(self):
        package_data = {}
        expected = {
            "type": "",
            "namespace": "",
            "name": "",
            "version": "",
            "qualifiers": "",
            "subpath": "",
        }
        purl_data = DiscoveredPackage.extract_purl_data(package_data)
        self.assertEqual(expected, purl_data)

        expected = {
            "name": "adduser",
            "namespace": "debian",
            "qualifiers": "arch=all",
            "subpath": "",
            "type": "deb",
            "version": "3.118",
        }
        purl_data = DiscoveredPackage.extract_purl_data(package_data1)
        self.assertEqual(expected, purl_data)

    def test_scanpipe_discovered_package_model_update_from_data(self):
        package = DiscoveredPackage.create_from_data(self.project1, package_data1)
        new_data = {
            "name": "new name",
            "notice_text": "NOTICE",
            "description": "new description",
            "unknown_field": "value",
            "sha1": "sha1",
        }
        updated_fields = package.update_from_data(new_data)
        self.assertEqual(["sha1"], updated_fields)

        package.refresh_from_db()
        # PURL field, not updated
        self.assertEqual(package_data1["name"], package.name)
        # Empty field, updated
        self.assertEqual(new_data["sha1"], package.sha1)
        # Already a value, not updated
        self.assertEqual(package_data1["description"], package.description)

        updated_fields = package.update_from_data(new_data, override=True)
        self.assertEqual(["notice_text", "description"], updated_fields)
        self.assertEqual(new_data["description"], package.description)

    def test_scanpipe_discovered_package_get_declared_license_expression_spdx(self):
        package = DiscoveredPackage.create_from_data(self.project1, package_data1)
        expression = "gpl-2.0 AND gpl-2.0-plus"
        spdx = "GPL-2.0-only AND GPL-2.0-or-later"

        self.assertEqual(expression, package.declared_license_expression)
        self.assertEqual(spdx, package.declared_license_expression_spdx)
        self.assertEqual(spdx, package.get_declared_license_expression_spdx())

        package.update(declared_license_expression_spdx="")
        self.assertEqual(expression, package.declared_license_expression)
        self.assertEqual("", package.declared_license_expression_spdx)
        self.assertEqual(spdx, package.get_declared_license_expression_spdx())

        package.update(declared_license_expression="")
        self.assertEqual("", package.declared_license_expression)
        self.assertEqual("", package.declared_license_expression_spdx)
        self.assertEqual("", package.get_declared_license_expression_spdx())

    def test_scanpipe_discovered_package_get_declared_license_expression(self):
        package = DiscoveredPackage.create_from_data(self.project1, package_data1)
        expression = "gpl-2.0 AND gpl-2.0-plus"
        spdx = "GPL-2.0-only AND GPL-2.0-or-later"

        self.assertEqual(expression, package.declared_license_expression)
        self.assertEqual(spdx, package.declared_license_expression_spdx)
        self.assertEqual(expression, package.get_declared_license_expression())

        package.update(declared_license_expression="")
        self.assertEqual("", package.declared_license_expression)
        self.assertEqual(spdx, package.declared_license_expression_spdx)
        self.assertEqual(expression, package.get_declared_license_expression())

        package.update(declared_license_expression_spdx="")
        self.assertEqual("", package.declared_license_expression)
        self.assertEqual("", package.declared_license_expression_spdx)
        self.assertEqual("", package.get_declared_license_expression_spdx())

    def test_scanpipe_discovered_package_model_add_resources(self):
        package = DiscoveredPackage.create_from_data(self.project1, package_data1)
        resource1 = CodebaseResource.objects.create(project=self.project1, path="file1")
        resource2 = CodebaseResource.objects.create(project=self.project1, path="file2")

        package.add_resources([resource1])
        self.assertEqual(1, package.codebase_resources.count())
        self.assertIn(resource1, package.codebase_resources.all())
        package.add_resources([resource2])
        self.assertEqual(2, package.codebase_resources.count())
        self.assertIn(resource2, package.codebase_resources.all())

        package.codebase_resources.remove(resource1)
        package.codebase_resources.remove(resource2)
        self.assertEqual(0, package.codebase_resources.count())
        package.add_resources([resource1, resource2])
        self.assertEqual(2, package.codebase_resources.count())
        self.assertIn(resource1, package.codebase_resources.all())
        self.assertIn(resource2, package.codebase_resources.all())

    def test_scanpipe_discovered_package_model_as_cyclonedx(self):
        package = DiscoveredPackage.create_from_data(self.project1, package_data1)
        cyclonedx_component = package.as_cyclonedx()

        self.assertEqual("library", cyclonedx_component.type)
        self.assertEqual(package_data1["name"], cyclonedx_component.name)
        self.assertEqual(package_data1["version"], cyclonedx_component.version)
        bom_ref = package.package_uid
        self.assertEqual(bom_ref, str(cyclonedx_component.bom_ref))
        self.assertEqual(package.package_url, str(cyclonedx_component.purl))
        self.assertEqual(1, len(cyclonedx_component.licenses))
        self.assertEqual(
            package_data1["declared_license_expression_spdx"],
            cyclonedx_component.licenses[0].value,
        )
        self.assertEqual(
            package_data1["other_license_expression_spdx"],
            cyclonedx_component.evidence.licenses[0].value,
        )
        self.assertEqual(package_data1["copyright"], cyclonedx_component.copyright)
        self.assertEqual(package_data1["description"], cyclonedx_component.description)
        self.assertEqual(1, len(cyclonedx_component.hashes))
        self.assertEqual(package_data1["md5"], cyclonedx_component.hashes[0].content)

        properties = {prop.name: prop.value for prop in cyclonedx_component.properties}
        expected_properties = {
            "aboutcode:download_url": "https://download.url/package.zip",
            "aboutcode:filename": "package.zip",
            "aboutcode:homepage_url": "https://packages.debian.org",
            "aboutcode:primary_language": "bash",
            "aboutcode:notice_text": "Notice\nText",
            "aboutcode:package_uid": package_data1["package_uid"],
        }
        self.assertEqual(expected_properties, properties)

        external_references = cyclonedx_component.external_references
        self.assertEqual(1, len(external_references))
        self.assertEqual(
            "<ExternalReference SCM, https://packages.vcs.url>",
            str(external_references[0]),
        )
        self.assertEqual("vcs", external_references[0].type)
        self.assertEqual("https://packages.vcs.url", external_references[0].url)

        # LicenseRef are not supported by the license_factory.make_with_expression
        license_ref_expression = "LicenseRef-scancode-bash-exception-gpl-2.0"
        package.declared_license_expression_spdx = license_ref_expression
        package.other_license_expression_spdx = license_ref_expression
        package.save()
        cyclonedx_component = package.as_cyclonedx()
        self.assertEqual(license_ref_expression, cyclonedx_component.licenses[0].value)
        self.assertEqual(
            license_ref_expression,
            cyclonedx_component.evidence.licenses[0].value,
        )

    @patch.object(scanpipe_app, "policies", new=global_policies)
    def test_scanpipe_discovered_package_model_compliance_alert(self):
        package_data = package_data1.copy()
        package_data["declared_license_expression"] = ""
        package = DiscoveredPackage.create_from_data(self.project1, package_data)
        self.assertEqual("", package.compliance_alert)

        license_expression = "bsd-new"
        self.assertNotIn(license_expression, self.project1.license_policy_index)
        package.update(declared_license_expression=license_expression)
        self.assertEqual("missing", package.compliance_alert)

        license_expression = "apache-2.0"
        self.assertIn(license_expression, self.project1.license_policy_index)
        package.update(declared_license_expression=license_expression)
        self.assertEqual("ok", package.compliance_alert)

        license_expression = "apache-2.0 AND mpl-2.0 OR gpl-3.0"
        package.update(declared_license_expression=license_expression)
        self.assertEqual("error", package.compliance_alert)

    def test_scanpipe_discovered_package_model_spdx_id(self):
        package1 = make_package(self.project1, "pkg:type/a")
        expected = f"SPDXRef-scancodeio-discoveredpackage-{package1.uuid}"
        self.assertEqual(expected, package1.spdx_id)

    def test_scanpipe_discovered_package_model_extract_from_parties(self):
        package1 = make_package(self.project1, "pkg:type/a", parties=parties_data1)

        expected = [
            {
                "name": "Debian X Strike Force",
                "role": "maintainer",
                "email": "debian-x@lists.debian.org",
            }
        ]
        self.assertEqual(expected, package1.extract_from_parties(roles=["maintainer"]))

        expected = [
            {
                "name": "AboutCode and others",
                "role": "author",
                "type": "person",
                "email": "info@aboutcode.org",
                "url": None,
            }
        ]
        self.assertEqual(expected, package1.extract_from_parties(roles=["author"]))

    def test_scanpipe_discovered_package_model_get_author_names(self):
        package1 = make_package(self.project1, "pkg:type/a", parties=parties_data1)

        expected = ["AboutCode and others", "Debian X Strike Force"]
        self.assertEqual(expected, package1.get_author_names())

        roles = ["maintainer"]
        expected = ["Debian X Strike Force"]
        self.assertEqual(expected, package1.get_author_names(roles))

        roles = ["author"]
        expected = ["AboutCode and others"]
        self.assertEqual(expected, package1.get_author_names(roles))

        roles = ["maintainer", "developer"]
        expected = ["Debian X Strike Force", "JBoss.org Community"]
        self.assertEqual(expected, package1.get_author_names(roles))

    def test_scanpipe_discovered_dependency_model_update_from_data(self):
        DiscoveredPackage.create_from_data(self.project1, package_data1)
        CodebaseResource.objects.create(
            project=self.project1, path="data.tar.gz-extract/Gemfile.lock"
        )
        dependency = DiscoveredDependency.create_from_data(
            self.project1, dependency_data2
        )

        new_data = {
            "name": "new name",
            "extracted_requirement": "new requirement",
            "scope": "new scope",
            "unknown_field": "value",
        }
        updated_fields = dependency.update_from_data(new_data)
        self.assertEqual(["extracted_requirement"], updated_fields)

        dependency.refresh_from_db()
        # PURL field, not updated
        self.assertEqual("appraisal", dependency.name)
        # Empty field, updated
        self.assertEqual(
            new_data["extracted_requirement"], dependency.extracted_requirement
        )
        # Already a value, not updated
        self.assertEqual(dependency_data2["scope"], dependency.scope)

        updated_fields = dependency.update_from_data(new_data, override=True)
        self.assertEqual(["scope"], updated_fields)
        self.assertEqual(new_data["scope"], dependency.scope)

    def test_scanpipe_discovered_dependency_model_many_to_many(self):
        project = make_project("project")

        a = make_package(project, "pkg:type/a")
        b = make_package(project, "pkg:type/b")
        c = make_package(project, "pkg:type/c")
        # A -> B -> C
        a_b = make_dependency(project, for_package=a, resolved_to_package=b)
        b_c = make_dependency(project, for_package=b, resolved_to_package=c)

        # *_packages fields return DiscoveredPackage QuerySet
        self.assertEqual([b], list(a.children_packages.all()))
        self.assertEqual([], list(a.parent_packages.all()))
        self.assertEqual([c], list(b.children_packages.all()))
        self.assertEqual([a], list(b.parent_packages.all()))
        self.assertEqual([], list(c.children_packages.all()))
        self.assertEqual([b], list(c.parent_packages.all()))

        # *_dependencies fields return DiscoveredDependency QuerySet
        self.assertEqual([a_b], list(a.declared_dependencies.all()))
        self.assertEqual([], list(a.resolved_from_dependencies.all()))
        self.assertEqual([b_c], list(b.declared_dependencies.all()))
        self.assertEqual([a_b], list(b.resolved_from_dependencies.all()))
        self.assertEqual([], list(c.declared_dependencies.all()))
        self.assertEqual([b_c], list(c.resolved_from_dependencies.all()))

    def test_scanpipe_discovered_package_model_is_vulnerable_property(self):
        package = DiscoveredPackage.create_from_data(self.project1, package_data1)
        self.assertFalse(package.is_vulnerable)
        package.update(
            affected_by_vulnerabilities=[{"advisory_uid": "ID-cah8-awtr-aaad"}]
        )
        self.assertTrue(package.is_vulnerable)

    def test_scanpipe_discovered_dependency_model_spdx_id(self):
        dependency1 = make_dependency(self.project1)
        expected = f"SPDXRef-scancodeio-discovereddependency-{dependency1.uuid}"
        self.assertEqual(expected, dependency1.spdx_id)

    def test_scanpipe_package_model_integrity_with_toolkit_package_model(self):
        scanpipe_only_fields = [
            "id",
            "uuid",
            "project",
            "missing_resources",
            "modified_resources",
            "codebase_resources",
            "package_uid",
            "datasource_ids",
            "datafile_paths",
            "filename",
            "affected_by_vulnerabilities",
            "compliance_alert",
            "tag",
            "declared_dependencies",
            "resolved_from_dependencies",
            "parent_packages",
            "children_packages",
            "discovered_packages_score",
            "notes",
            "scores",
        ]

        package_data_only_field = ["datasource_id", "dependencies"]

        discovered_package_fields = [
            field.name
            for field in DiscoveredPackage._meta.get_fields()
            if field.name not in scanpipe_only_fields
        ]
        toolkit_package_fields = [
            field.name
            for field in PackageData.__attrs_attrs__
            if field.name not in package_data_only_field
        ]

        for toolkit_field in toolkit_package_fields:
            self.assertIn(toolkit_field, discovered_package_fields)

        for scanpipe_field in discovered_package_fields:
            self.assertIn(scanpipe_field, toolkit_package_fields)

    def test_scanpipe_codebase_resource_queryset_has_directory_content_fingerprint(
        self,
    ):
        # This should be returned
        directory1 = make_resource_directory(self.project1, path="directory1")
        directory1.extra_data = {
            "directory_content": "00000003238f6ed2c218090d4da80b3b42160e69"
        }
        directory1.save()

        # This should not be returned because the fingerprint should be ignored
        directory2 = make_resource_directory(self.project1, path="directory2")
        directory2.extra_data = {
            "directory_content": "0000000000000000000000000000000000000000"
        }
        directory2.save()

        # This should not be returned because it does not contain a directory
        # fingerprint
        make_resource_directory(self.project1, path="directory3")

        # This should not be returned because its directory fingerprint is empty
        make_resource_directory(
            self.project1, path="directory4", extra_data={"directory_content": ""}
        )

        self.assertEqual(4, self.project1.codebaseresources.count())
        expected = self.project1.codebaseresources.filter(path="directory1")
        results = self.project1.codebaseresources.has_directory_content_fingerprint()
        self.assertQuerySetEqual(expected, results, ordered=False)

    def test_scanpipe_codebase_resource_queryset_without_file_fingerprints(self):
        make_resource_file(
            self.project1, path="fingerprinted.js", extra_data={"halo1": "0"}
        )
        new_file = make_resource_file(self.project1, path="new.js")

        results = self.project1.codebaseresources.without_file_fingerprints()
        self.assertQuerySetEqual(results, [new_file])

    def test_scanpipe_codebase_resource_queryset_elfs(self):
        project = make_project("Test")
        resource_starting_with_elf_and_executable_in_file_type = CodebaseResource(
            file_type="""ELF 32-bit LSB executable, ARM, version 1 (ARM), statically
             linked, with debug_info, not stripped""",
            project=project,
            path="a",
            type=CodebaseResource.Type.FILE,
        )
        resource_starting_with_elf_and_executable_in_file_type.save()
        resource_with_executable_in_file_type = CodebaseResource(
            file_type="""32-bit LSB executable, ARM, version 1 (ARM), statically
              linked, with debug_info, not stripped""",
            project=project,
            path="b",
            type=CodebaseResource.Type.FILE,
        )
        resource_with_executable_in_file_type.save()
        resource_starting_with_elf_in_file_type = CodebaseResource(
            file_type="""ELF 32-bit LSB resourcable, ARM, version 1 (ARM), statically
             linked, with debug_info, not stripped""",
            project=project,
            path="c",
            type=CodebaseResource.Type.FILE,
        )
        resource_starting_with_elf_in_file_type.save()
        resource = CodebaseResource(
            file_type="""32-bit LSB relocatable, ARM, version 1 (ARM), statically
              linked, with debug_info, not stripped""",
            project=project,
            path="d",
            type=CodebaseResource.Type.FILE,
        )
        resource.save()
        resource_starting_with_elf_and_relocatable_in_file_type = CodebaseResource(
            file_type="""ELF 32-bit LSB relocatable, ARM, version 1 (ARM), statically
              linked, with debug_info, not stripped""",
            project=project,
            path="e",
            type=CodebaseResource.Type.FILE,
        )
        resource_starting_with_elf_and_relocatable_in_file_type.save()
        paths = [str(resource.path) for resource in project.codebaseresources.elfs()]
        self.assertTrue("e" in paths)
        self.assertTrue("a" in paths)

    def test_scanpipe_codebase_resource_queryset_executable_binaries(self):
        project = make_project("Test")
        make_resource_directory(project, "to")
        make_resource_file(project, "to/a.txt", file_type="ASCII text")
        make_resource_file(project, "to/elf", file_type="ELF 64-bit LSB executable")
        make_resource_file(project, "to/a.exe", file_type="PE32+ executable")
        make_resource_file(project, "to/macho", file_type="Mach-O 64-bit executable")
        make_resource_file(project, "from/elf", file_type="ELF 64-bit LSB executable")

        to_binaries = project.codebaseresources.filter(
            path__startswith="to/"
        ).executable_binaries()

        self.assertEqual(
            ["to/a.exe", "to/elf", "to/macho"],
            sorted(to_binaries.values_list("path", flat=True)),
        )

    def test_scanpipe_scorecard_models(self):
        with open(self.data / "scorecode/scorecard_response.json") as file:
            scorecard_data = json.load(file)

        package = DiscoveredPackage.create_from_data(self.project1, package_data1)
        scorecard_obj = PackageScore.from_data(scorecard_data)
        package_score = DiscoveredPackageScore.create_from_package_and_scorecard(
            package=package, scorecard_data=scorecard_obj
        )

        self.assertEqual("4.2", package_score.score)
        self.assertEqual(
            package_score.scoring_tool, DiscoveredPackageScore.ScoringTool.OSSF
        )
        self.assertGreaterEqual(float(package_score.score), -1)

        checks = package_score.checks.all()
        self.assertGreaterEqual(checks.count(), 1)

        for check in checks:
            self.assertIsInstance(check.check_name, str)

            score = check.check_score
            # Check if score is "-1" or a numeric string within range 0-10
            self.assertTrue(
                (score == "-1") or (score.isdigit() and 0 <= int(score) <= 10),
                "Score must be '-1' or a number between 0 and 10",
            )

    def test_scanpipe_create_from_scorecard_data(self):
        """Test that create_from_scorecard_data successfully creates a package score."""
        with open(self.data / "scorecode/scorecard_response.json") as file:
            scorecard_data = json.load(file)

        package = DiscoveredPackage.create_from_data(self.project1, package_data1)

        scorecard_obj = PackageScore.from_data(scorecard_data)
        package_score = DiscoveredPackageScore.create_from_scorecard_data(
            discovered_package=package,
            scorecard_data=scorecard_obj,
            scoring_tool="ossf-scorecard",
        )

        self.assertEqual("4.2", package_score.score)
        self.assertEqual(package_score.discovered_package, package)
        self.assertEqual(package_score.score, scorecard_obj.score)
        self.assertEqual(
            package_score.scoring_tool_version, scorecard_obj.scoring_tool_version
        )
        self.assertIsNotNone(package_score.score_date)

        actual_checks = package_score.checks.all()
        expected_checks = {check["name"]: check for check in scorecard_data["checks"]}

        self.assertEqual(
            set(check.check_name for check in actual_checks),
            set(expected_checks.keys()),
        )

        for check in actual_checks:
            expected = expected_checks[check.check_name]
            self.assertEqual(check.check_score, str(expected["score"]))
            self.assertEqual(check.reason, expected["reason"])
            self.assertEqual(check.details, expected["details"] or [])

    @override_settings(TIME_ZONE="UTC")
    def test_scanpipe_parse_score_date(self):
        """Test parse_score_date with valid, invalid, and custom date formats."""
        # Valid date formats
        valid_dates = {
            "2024-02-22T12:34:56Z": timezone.datetime(
                2024, 2, 22, 12, 34, 56, tzinfo=tz.utc
            ),
            "2024-02-22": timezone.datetime(
                2024, 2, 22, tzinfo=timezone.get_current_timezone()
            ),
        }
        for date_str, expected in valid_dates.items():
            with self.subTest(date_str=date_str):
                parsed_date = DiscoveredPackageScore.parse_score_date(date_str)
                self.assertIsNotNone(parsed_date)
                self.assertEqual(parsed_date, expected)

        # Invalid date formats
        invalid_dates = [
            "2024/02/22",
            "Feb 22, 2024",
            "22-02-2024",
            "not-a-date",
            None,
            "",
        ]
        for date_str in invalid_dates:
            with self.subTest(date_str=date_str):
                self.assertIsNone(DiscoveredPackageScore.parse_score_date(date_str))

        # Custom date format
        custom_date_str = "22-02-2024 14:30"
        custom_format = ["%d-%m-%Y %H:%M"]
        parsed_custom = DiscoveredPackageScore.parse_score_date(
            custom_date_str, custom_format
        )

        self.assertIsNotNone(parsed_custom)
        self.assertEqual(parsed_custom.date(), timezone.datetime(2024, 2, 22).date())

    def test_scanpipe_create_scorecard_check_from_data(self):
        """Test create_from_data successfully creates a ScorecardCheck instance."""
        with open(self.data / "scorecode/scorecard_response.json") as file:
            scorecard_data = json.load(file)

        package = DiscoveredPackage.create_from_data(self.project1, package_data1)
        scorecard_obj = PackageScore.from_data(scorecard_data)
        package_score = DiscoveredPackageScore.create_from_package_and_scorecard(
            package=package, scorecard_data=scorecard_obj
        )

        # Step 1: Retrieve the first check that was automatically created
        check_data = scorecard_data["checks"][0]  # Extract first check
        scorecard_check = ScorecardCheck.objects.get(
            package_score=package_score, check_name=check_data["name"]
        )

        # Step 2: Assertions to validate correct object creation
        self.assertIsNotNone(scorecard_check)
        self.assertEqual(scorecard_check.package_score, package_score)
        self.assertEqual(scorecard_check.check_name, check_data["name"])
        self.assertEqual(scorecard_check.check_score, str(check_data["score"]))
        self.assertEqual(scorecard_check.reason, check_data["reason"])
        self.assertEqual(scorecard_check.details, check_data["details"] or [])

        # Step 3: Ensure the number of checks matches the scorecard data
        self.assertEqual(
            package_score.checks.count(),
            len(scorecard_data["checks"]),
        )

    def test_scanpipe_model_codebase_resource_compliance_alert_queryset_mixin(self):
        severities = CodebaseResource.Compliance
        make_resource_file(self.project1)
        make_resource_file(self.project1, path="ok", compliance_alert=severities.OK)
        warning = make_resource_file(
            self.project1, path="warning", compliance_alert=severities.WARNING
        )
        error = make_resource_file(
            self.project1, path="error", compliance_alert=severities.ERROR
        )
        missing = make_resource_file(
            self.project1, path="missing", compliance_alert=severities.MISSING
        )

        qs = self.project1.codebaseresources.order_by("path")
        self.assertQuerySetEqual(qs.compliance_issues(severities.ERROR), [error])
        self.assertQuerySetEqual(
            qs.compliance_issues(severities.WARNING), [error, warning]
        )
        self.assertQuerySetEqual(
            qs.compliance_issues(severities.MISSING), [error, missing, warning]
        )

    def test_scanpipe_model_codebase_resource_has_compliance_issue(self):
        severities = CodebaseResource.Compliance
        none = make_resource_file(self.project1)
        self.assertFalse(none.has_compliance_issue)

        ok = make_resource_file(self.project1, compliance_alert=severities.OK)
        self.assertFalse(ok.has_compliance_issue)

        warning = make_resource_file(self.project1, compliance_alert=severities.WARNING)
        self.assertTrue(warning.has_compliance_issue)

        error = make_resource_file(self.project1, compliance_alert=severities.ERROR)
        self.assertTrue(error.has_compliance_issue)

        missing = make_resource_file(self.project1, compliance_alert=severities.MISSING)
        self.assertTrue(missing.has_compliance_issue)

    def test_scanpipe_origin_match_queryset_methods(self):
        resource = make_resource_file(self.project1, path="six.py")
        directory = make_resource_directory(self.project1, path="vendor")
        exact_match = OriginMatch.objects.create(
            project=self.project1,
            resource=resource,
            purl="pkg:pypi/six@1.17.0",
            match_type=OriginMatch.MatchType.FILE,
            tool="matchcode",
            similarity=100,
        )
        snippet_match = OriginMatch.objects.create(
            project=self.project1,
            resource=resource,
            purl="pkg:pypi/six@1.16.0",
            match_type=OriginMatch.MatchType.SNIPPET,
            tool="scanoss",
            similarity=100,
        )
        directory_match = OriginMatch.objects.create(
            project=self.project1,
            resource=directory,
            purl="pkg:npm/ms@2.1.3",
            match_type=OriginMatch.MatchType.DIRECTORY,
            tool="matchcode",
        )

        origin_matches = self.project1.originmatchs.order_by("purl")
        self.assertQuerySetEqual(origin_matches.exact_matches(), [exact_match])
        self.assertQuerySetEqual(
            origin_matches.partial_matches(), [directory_match, snippet_match]
        )

    def test_scanpipe_origin_determination_queryset_methods(self):
        six_resource = make_resource_file(self.project1, path="six.py")
        ini_resource = make_resource_file(self.project1, path="ini.c")
        urllib3_resource = make_resource_file(self.project1, path="urllib3.py")
        six_determination = OriginDetermination.objects.create(
            project=self.project1,
            resource=six_resource,
            purl="pkg:pypi/six@1.17.0",
            status=OriginDetermination.Status.AUTO_CONFIRMED,
            rule="confirmed-by-two-tools",
        )
        ini_determination = OriginDetermination.objects.create(
            project=self.project1,
            resource=ini_resource,
            purl="pkg:github/benhoyt/inih@r62",
            status=OriginDetermination.Status.CONFIRMED,
        )
        urllib3_determination = OriginDetermination.objects.create(
            project=self.project1,
            resource=urllib3_resource,
            status=OriginDetermination.Status.NEEDS_REVIEW,
            rule="conflicting-candidates",
        )

        determinations = self.project1.origindeterminations.order_by("resource__path")
        self.assertQuerySetEqual(
            determinations.automatic(), [six_determination, urllib3_determination]
        )
        self.assertQuerySetEqual(
            determinations.confirmed(), [ini_determination, six_determination]
        )

    def test_scanpipe_origin_determination_model_str(self):
        resource = make_resource_file(self.project1, path="six.py")
        determination = OriginDetermination(
            project=self.project1,
            resource=resource,
            purl="pkg:pypi/six@1.17.0",
            status=OriginDetermination.Status.CONFIRMED,
        )
        self.assertEqual("pkg:pypi/six@1.17.0 (confirmed)", str(determination))

        determination.purl = ""
        determination.status = OriginDetermination.Status.NO_ORIGIN
        self.assertEqual("no-origin", str(determination))


class ScanPipeModelsTransactionTest(TransactionTestCase):
    """
    Since we are testing some Database errors, we need to use a
    TransactionTestCase to avoid any TransactionManagementError while running
    the tests.
    """

    @mock.patch("scanpipe.models.Run.execute_task_async")
    def test_scanpipe_project_model_add_pipeline(self, mock_execute_task):
        project1 = make_project("Analysis")

        self.assertEqual(0, project1.runs.count())

        pipeline_name = "not_available"
        with self.assertRaises(ValueError) as error:
            project1.add_pipeline(pipeline_name)
        self.assertEqual("Unknown pipeline: not_available", str(error.exception))

        pipeline_name = "inspect_packages"
        project1.add_pipeline(pipeline_name)
        pipeline_class = scanpipe_app.pipelines.get(pipeline_name)

        self.assertEqual(1, project1.runs.count())
        run = project1.runs.get()
        self.assertEqual(pipeline_name, run.pipeline_name)
        self.assertEqual(pipeline_class.get_summary(), run.description)
        mock_execute_task.assert_not_called()

        project2 = make_project("Analysis 2")
        project2.add_pipeline(pipeline_name, execute_now=True)
        mock_execute_task.assert_called_once()

    @mock.patch("scanpipe.models.Run.execute_task_async")
    def test_scanpipe_project_model_add_pipeline_run_can_start(self, mock_execute_task):
        project1 = make_project("Analysis")
        pipeline_name = "inspect_packages"
        run1 = project1.add_pipeline(pipeline_name, execute_now=False)
        run2 = project1.add_pipeline(pipeline_name, execute_now=True)
        self.assertEqual(Run.Status.NOT_STARTED, run1.status)
        self.assertTrue(run1.can_start)
        self.assertEqual(Run.Status.NOT_STARTED, run1.status)
        self.assertFalse(run2.can_start)
        mock_execute_task.assert_not_called()

    @mock.patch("scanpipe.models.Run.execute_task_async")
    def test_scanpipe_project_model_add_pipeline_start_method(self, mock_execute_task):
        project1 = make_project("Analysis")
        pipeline_name = "inspect_packages"
        run1 = project1.add_pipeline(pipeline_name, execute_now=False)
        run2 = project1.add_pipeline(pipeline_name, execute_now=False)
        self.assertEqual(Run.Status.NOT_STARTED, run1.status)
        self.assertEqual(Run.Status.NOT_STARTED, run1.status)

        self.assertFalse(run2.can_start)
        with self.assertRaises(RunNotAllowedToStart):
            run2.start()
        mock_execute_task.assert_not_called()

        self.assertTrue(run1.can_start)
        run1.start()
        mock_execute_task.assert_called_once()

    def test_scanpipe_project_model_add_pipeline_selected_groups(self):
        project1 = make_project("Analysis")
        pipeline_name = "scan_codebase"

        run1 = project1.add_pipeline(pipeline_name, selected_groups=[])
        self.assertEqual([], run1.selected_groups)

        run2 = project1.add_pipeline(pipeline_name, selected_groups=["foo"])
        self.assertEqual(["foo"], run2.selected_groups)

        run3 = project1.add_pipeline(pipeline_name, selected_groups=["foo", "bar"])
        self.assertEqual(["foo", "bar"], run3.selected_groups)

        with self.assertRaises(ValidationError):
            project1.add_pipeline(pipeline_name, selected_groups={})

    def test_scanpipe_project_model_add_info(self):
        project1 = make_project("Analysis")
        message = project1.add_info(description="This is an info")
        self.assertEqual(message, ProjectMessage.objects.get())
        self.assertEqual("", message.model)
        self.assertEqual(ProjectMessage.Severity.INFO, message.severity)
        self.assertEqual({}, message.details)
        self.assertEqual("This is an info", message.description)
        self.assertEqual("", message.traceback)

    def test_scanpipe_project_model_add_warning(self):
        project1 = make_project("Analysis")
        message = project1.add_warning(description="This is a warning")
        self.assertEqual(message, ProjectMessage.objects.get())
        self.assertEqual("", message.model)
        self.assertEqual(ProjectMessage.Severity.WARNING, message.severity)
        self.assertEqual({}, message.details)
        self.assertEqual("This is a warning", message.description)
        self.assertEqual("", message.traceback)

    def test_scanpipe_project_model_add_error(self):
        project1 = make_project("Analysis")
        details = {
            "name": "value",
            "release_date": datetime.fromisoformat("2008-02-01"),
        }
        message = project1.add_error(
            model="Package",
            details=details,
            exception=Exception("Error message"),
        )
        self.assertEqual(message, ProjectMessage.objects.get())
        self.assertEqual("Package", message.model)
        self.assertEqual(ProjectMessage.Severity.ERROR, message.severity)
        self.assertEqual(details, message.details)
        self.assertEqual("Error message", message.description)
        self.assertEqual("", message.traceback)

    def test_scanpipe_project_model_update_extra_data(self):
        project1 = make_project("Analysis")
        self.assertEqual({}, project1.extra_data)

        with self.assertRaises(ValueError):
            project1.update_extra_data("not_a_dict")

        data = {"key": "value"}
        with CaptureQueriesContext(connection) as queries_context:
            project1.update_extra_data(data)

        self.assertEqual(1, len(queries_context.captured_queries))
        sql = queries_context.captured_queries[0]["sql"]
        expected = (
            'UPDATE "scanpipe_project" SET "extra_data" = \'{"key": "value"}\'::jsonb'
        )
        self.assertTrue(sql.startswith(expected))

        self.assertEqual(data, project1.extra_data)
        project1.refresh_from_db()
        self.assertEqual(data, project1.extra_data)

        more_data = {"more": "data"}
        project1.update_extra_data(more_data)
        expected = {"key": "value", "more": "data"}
        self.assertEqual(expected, project1.extra_data)
        project1.refresh_from_db()
        self.assertEqual(expected, project1.extra_data)

    def test_scanpipe_codebase_resource_model_add_error(self):
        project1 = make_project("Analysis")
        codebase_resource = CodebaseResource.objects.create(project=project1, path="a")
        error = codebase_resource.add_error(Exception("Error message"))

        self.assertEqual(error, ProjectMessage.objects.get())
        self.assertEqual("CodebaseResource", error.model)
        self.assertTrue(error.details)
        self.assertEqual("Error message", error.description)
        self.assertEqual("", error.traceback)
        self.assertEqual(codebase_resource.path, error.details["resource_path"])

    def test_scanpipe_codebase_resource_model_add_errors(self):
        project1 = make_project("Analysis")
        codebase_resource = CodebaseResource.objects.create(project=project1)
        codebase_resource.add_error(Exception("Error1"))
        codebase_resource.add_error(Exception("Error2"))
        self.assertEqual(2, ProjectMessage.objects.count())

    @skipIf(connection.vendor == "sqlite", "No max_length constraints on SQLite.")
    def test_scanpipe_project_error_model_save_non_valid_related_object(self):
        project1 = make_project("Analysis")
        long_value = "value" * 1000

        package = DiscoveredPackage.objects.create(
            project=project1, filename=long_value
        )
        # The DiscoveredPackage was not created
        self.assertIsNone(package.id)
        self.assertEqual(0, DiscoveredPackage.objects.count())
        # A ProjectMessage was saved instead
        self.assertEqual(1, project1.projectmessages.count())

        error = project1.projectmessages.get()
        self.assertEqual("DiscoveredPackage", error.model)
        self.assertEqual(long_value, error.details["filename"])
        self.assertEqual(
            "value too long for type character varying(255)", error.description
        )

        codebase_resource = CodebaseResource.objects.create(
            project=project1, type=long_value
        )
        self.assertIsNone(codebase_resource.id)
        self.assertEqual(0, CodebaseResource.objects.count())
        self.assertEqual(2, project1.projectmessages.count())

    @skipIf(connection.vendor == "sqlite", "No max_length constraints on SQLite.")
    def test_scanpipe_discovered_package_model_create_from_data(self):
        project1 = make_project("Analysis")

        package = DiscoveredPackage.create_from_data(project1, package_data1)
        self.assertEqual(project1, package.project)
        self.assertEqual("pkg:deb/debian/adduser@3.118?arch=all", str(package))
        self.assertEqual("deb", package.type)
        self.assertEqual("debian", package.namespace)
        self.assertEqual("adduser", package.name)
        self.assertEqual("3.118", package.version)
        self.assertEqual("arch=all", package.qualifiers)
        self.assertEqual("add and remove users and groups", package.description)
        self.assertEqual("849", package.size)
        expected = "gpl-2.0 AND gpl-2.0-plus"
        self.assertEqual(expected, package.declared_license_expression)

        package_count = DiscoveredPackage.objects.count()
        incomplete_data = dict(package_data1)
        incomplete_data["name"] = ""
        self.assertIsNone(DiscoveredPackage.create_from_data(project1, incomplete_data))
        self.assertEqual(package_count, DiscoveredPackage.objects.count())
        error = project1.projectmessages.latest("created_date")
        self.assertEqual("DiscoveredPackage", error.model)
        expected_message = 'No values provided for the required "name" field.'
        self.assertEqual(expected_message, error.description)
        self.assertEqual(package_data1["purl"], error.details["purl"])
        self.assertEqual("", error.details["name"])
        self.assertEqual("", error.traceback)

        package_count = DiscoveredPackage.objects.count()
        project_message_count = ProjectMessage.objects.count()
        bad_data = dict(package_data1)
        bad_data["version"] = "a" * 200
        # The exception are not capture at the DiscoveredPackage.create_from_data but
        # rather in the CodebaseResource.create_and_add_package method so resource data
        # can be injected in the ProjectMessage record.
        with self.assertRaises(DataError):
            DiscoveredPackage.create_from_data(project1, bad_data)

        self.assertEqual(package_count, DiscoveredPackage.objects.count())
        self.assertEqual(project_message_count, ProjectMessage.objects.count())

    def test_scanpipe_discovered_package_model_create_from_data_missing_type(self):
        project1 = make_project("Analysis")

        incomplete_data = dict(package_data1)
        incomplete_data["type"] = ""

        package = DiscoveredPackage.create_from_data(project1, incomplete_data)
        self.assertEqual(project1, package.project)
        self.assertEqual("pkg:unknown/debian/adduser@3.118?arch=all", str(package))
        self.assertEqual("unknown", package.type)

    @skipIf(connection.vendor == "sqlite", "No max_length constraints on SQLite.")
    def test_scanpipe_discovered_dependency_model_create_from_data(self):
        project1 = make_project("Analysis")

        package1 = DiscoveredPackage.create_from_data(project1, package_data1)
        CodebaseResource.objects.create(
            project=project1, path="daglib-0.3.2.tar.gz-extract/daglib-0.3.2/PKG-INFO"
        )
        # Unresolved dependency
        dependency = DiscoveredDependency.create_from_data(
            project1, dependency_data1, strip_datafile_path_root=False
        )
        self.assertEqual(project1, dependency.project)
        self.assertEqual("pkg:pypi/dask", dependency.purl)
        self.assertEqual("dask<2023.0.0,>=2022.6.0", dependency.extracted_requirement)
        self.assertEqual("install", dependency.scope)
        self.assertTrue(dependency.is_runtime)
        self.assertFalse(dependency.is_optional)
        self.assertFalse(dependency.is_pinned)
        self.assertEqual(
            "pkg:pypi/dask?uuid=e656b571-7d3f-46d1-b95b-8f037aef9692",
            dependency.dependency_uid,
        )
        self.assertEqual(
            "pkg:deb/debian/adduser@3.118?uuid=610bed29-ce39-40e7-92d6-fd8b",
            dependency.for_package_uid,
        )
        self.assertEqual(
            "daglib-0.3.2.tar.gz-extract/daglib-0.3.2/PKG-INFO",
            dependency.datafile_path,
        )
        self.assertEqual("pypi_sdist_pkginfo", dependency.datasource_id)
        self.assertFalse(dependency.is_project_dependency)
        self.assertTrue(dependency.is_package_dependency)
        self.assertFalse(dependency.is_resolved_to_package)

        # Resolved project dependency, resolved_to_package provided as arg
        dependency2 = DiscoveredDependency.create_from_data(
            project1, dependency_data={}, resolved_to_package=package1
        )
        self.assertTrue(dependency2.is_project_dependency)
        self.assertFalse(dependency2.is_package_dependency)
        self.assertTrue(dependency2.is_resolved_to_package)

    def test_scanpipe_discovered_dependency_model_create_from_data_qualifiers(self):
        project1 = make_project("Analysis")
        purl = "pkg:pypi/zipp@4.1.2?file_name=zipp-4.1.2.tar.gz"

        dependency = DiscoveredDependency.create_from_data(
            project1, dependency_data={"purl": purl}
        )
        dependency.refresh_from_db()
        self.assertEqual("file_name=zipp-4.1.2.tar.gz", dependency.qualifiers)
        self.assertEqual(purl, dependency.purl)

    def test_scanpipe_discovered_package_model_unique_package_uid_in_project(self):
        project1 = make_project("Analysis")

        self.assertTrue(package_data1["package_uid"])
        package = DiscoveredPackage.create_from_data(project1, package_data1)
        self.assertTrue(package.package_uid)

        with self.assertRaises(IntegrityError):
            DiscoveredPackage.create_from_data(project1, package_data1)

        package_data_no_uid = package_data1.copy()
        package_data_no_uid.pop("package_uid")
        package2 = DiscoveredPackage.create_from_data(project1, package_data_no_uid)
        self.assertTrue(package2.package_uid)
        self.assertNotEqual(package.package_uid, package2.package_uid)
        package3 = DiscoveredPackage.create_from_data(project1, package_data_no_uid)
        self.assertTrue(package3.package_uid)
        self.assertNotEqual(package.package_uid, package3.package_uid)

    def test_scanpipe_codebase_resource_queryset_with_has_children(self):
        project1 = make_project("Analysis")

        make_resource_directory(project1, "parent")
        make_resource_file(project1, "parent/child.txt")
        make_resource_directory(project1, "empty")

        qs = CodebaseResource.objects.filter(project=project1).with_has_children()

        resource1 = qs.get(path="parent")
        self.assertTrue(resource1.has_children)

        resource2 = qs.get(path="parent/child.txt")
        self.assertFalse(resource2.has_children)

        resource3 = qs.get(path="empty")
        self.assertFalse(resource3.has_children)

    @skipIf(connection.vendor == "sqlite", "No max_length constraints on SQLite.")
    def test_scanpipe_codebase_resource_create_and_add_package_warnings(self):
        project1 = make_project("Analysis")
        resource = CodebaseResource.objects.create(project=project1, path="p")

        package_count = DiscoveredPackage.objects.count()
        bad_data = dict(package_data1)
        bad_data["version"] = "a" * 200

        package = resource.create_and_add_package(bad_data)
        self.assertIsNone(package)
        self.assertEqual(package_count, DiscoveredPackage.objects.count())
        message = project1.projectmessages.latest("created_date")
        self.assertEqual("DiscoveredPackage", message.model)
        self.assertEqual(ProjectMessage.Severity.WARNING, message.severity)
        expected_message = "value too long for type character varying(100)"
        self.assertEqual(expected_message, message.description)
        self.assertEqual(bad_data["version"], message.details["version"])
        self.assertEqual(resource.path, message.details["resource_path"])
        self.assertIn("in save", message.traceback)

    def test_scanpipe_origin_match_model_unique_origin_match(self):
        project1 = make_project("Analysis")
        resource = make_resource_file(project1, path="six.py")
        origin_match_data = {
            "project": project1,
            "resource": resource,
            "purl": "pkg:pypi/six@1.17.0",
            "match_type": OriginMatch.MatchType.FILE,
            "tool": "matchcode",
            "origin_path": "six-1.17.0/six.py",
        }
        OriginMatch.objects.create(**origin_match_data)

        with self.assertRaises(IntegrityError):
            OriginMatch.objects.create(**origin_match_data)

        other_tool_data = {**origin_match_data, "tool": "scanoss"}
        OriginMatch.objects.create(**other_tool_data)
        self.assertEqual(2, resource.origin_matches.count())

    def test_scanpipe_origin_match_model_similarity_max_100(self):
        project1 = make_project("Analysis")
        resource = make_resource_file(project1, path="six.py")

        with self.assertRaises(IntegrityError):
            OriginMatch.objects.create(
                project=project1,
                resource=resource,
                purl="pkg:pypi/six@1.17.0",
                match_type=OriginMatch.MatchType.SNIPPET,
                tool="scanoss",
                similarity=101,
            )

    def test_scanpipe_origin_determination_model_purl_consistent_with_status(self):
        project1 = make_project("Analysis")
        resource = make_resource_file(project1, path="six.py")
        determination_data = {"project": project1, "resource": resource}

        with self.assertRaises(IntegrityError):
            OriginDetermination.objects.create(
                **determination_data, status=OriginDetermination.Status.CONFIRMED
            )

        with self.assertRaises(IntegrityError):
            OriginDetermination.objects.create(
                **determination_data,
                purl="pkg:pypi/six@1.17.0",
                status=OriginDetermination.Status.NO_ORIGIN,
            )

        OriginDetermination.objects.create(
            **determination_data, status=OriginDetermination.Status.NEEDS_REVIEW
        )
        self.assertEqual("needs-review", resource.origin_determination.status)
