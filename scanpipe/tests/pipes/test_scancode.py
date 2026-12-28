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
import multiprocessing
import os
import sys
import tempfile
from concurrent import futures
from pathlib import Path
from unittest import expectedFailure
from unittest import mock
from unittest import skipIf

from django.apps import apps
from django.test import TestCase
from django.test import override_settings

from commoncode.archive import extract_tar
from scancode.interrupt import TimeoutError as InterruptTimeoutError

from scanpipe.models import CodebaseResource
from scanpipe.models import DiscoveredDependency
from scanpipe.models import DiscoveredPackage
from scanpipe.models import Project
from scanpipe.pipes import collect_and_create_codebase_resources
from scanpipe.pipes import flag
from scanpipe.pipes import input
from scanpipe.pipes import scancode
from scanpipe.pipes.input import copy_input
from scanpipe.tests import FIXTURES_REGEN
from scanpipe.tests import make_package
from scanpipe.tests import make_project
from scanpipe.tests import make_resource_file

scanpipe_app = apps.get_app_config("scanpipe")
from_docker_image = os.environ.get("FROM_DOCKER_IMAGE")
multiprocessing_disabled = multiprocessing.get_all_start_methods()[0] == "spawn"


def scan_process_id(location, with_threading=True, **kwargs):
    """Return the ID of the process scanning the `location`."""
    return {"process_id": os.getpid()}, []


class ScanPipeScancodePipesTest(TestCase):
    data = Path(__file__).parent.parent / "data"

    def test_scanpipe_pipes_scancode_extract_archive(self):
        target = tempfile.mkdtemp()
        input_location = str(self.data / "scancode" / "archive.zip")

        errors = scancode.extract_archive(input_location, target)
        self.assertEqual({}, errors)

        results = [path.name for path in list(Path(target).glob("**/*"))]
        expected = [
            "a",
            "c",
            "b",
            "a.txt",
        ]
        self.assertEqual(7, len(results))
        for path in expected:
            self.assertIn(path, results)

    def test_scanpipe_pipes_scancode_extract_archive_errors(self):
        target = tempfile.mkdtemp()
        input_location = str(self.data / "scancode" / "corrupted.tar.gz")
        errors = scancode.extract_archive(input_location, target)

        error_message = "gzip decompression failed"
        self.assertIn(error_message, errors[str(input_location)][0])

    def test_scanpipe_pipes_scancode_extract_archives(self):
        tempdir = Path(tempfile.mkdtemp())
        input_location = str(self.data / "scancode" / "archive.zip")
        copy_input(input_location, tempdir)

        errors = scancode.extract_archives(tempdir)
        self.assertEqual({}, errors)

        results = [path.name for path in list(tempdir.glob("**/*"))]
        self.assertEqual(9, len(results))
        expected = [
            "archive.zip-extract",
            "archive.zip",
            "a",
            "b",
            "c",
            "a.txt",
        ]
        for path in expected:
            self.assertIn(path, results)

    def test_scanpipe_pipes_scancode_extract_archives_errors(self):
        tempdir = Path(tempfile.mkdtemp())
        input_location = str(self.data / "scancode" / "corrupted.tar.gz")
        target = copy_input(input_location, tempdir)
        errors = scancode.extract_archives(tempdir)

        error_message = "gzip decompression failed"
        self.assertIn(error_message, errors[str(target)][0])

    @skipIf(sys.platform != "linux", "QCOW2 extraction is not available on macOS.")
    def test_scanpipe_pipes_scancode_extract_archive_vmimage_qcow2(self):
        target = tempfile.mkdtemp()
        compressed_input_location = str(self.data / "scancode" / "foobar.qcow2.tar.gz")
        extract_tar(compressed_input_location, target_dir=target)
        input_location = Path(target) / "foobar.qcow2"

        errors = scancode.extract_archive(input_location, target)

        # The VM image extraction features are available in the Docker image context.
        if from_docker_image:
            self.assertEqual({}, errors)
            results = [path.name for path in list(Path(target).glob("**/*"))]
            if results == ["foobar.qcow2"]:
                self.skipTest(
                    "QCOW2 extraction produced no output. "
                    "Likely missing /dev/fuse or SYS_ADMIN capability."
                )
            expected = [
                "bin",
                "busybox",
                "dot",
                "foobar.qcow2",
                "log",
                "lost+found",
                "tmp",
            ]
            self.assertEqual(sorted(expected), sorted(results))

        else:
            expected = "libguestfs requires the kernel executable to be readable"
            self.assertIn(expected, errors[str(input_location)][0])

    def test_scanpipe_pipes_scancode_get_resource_info(self):
        input_location = str(self.data / "aboutcode" / "notice.NOTICE")
        sha256 = "bbb1d76c18601f8186a858443041e69a23537207ce7902cf119755b12feec2fa"
        expected = {
            "type": CodebaseResource.Type.FILE,
            "name": "notice.NOTICE",
            "extension": ".NOTICE",
            "is_text": True,
            "size": 1196,
            "sha1": "7ffbed4ff93b4da01f2ba5c271c851d419aa25b8",
            "md5": "decf1795c66a0570d5a96716212b5dd0",
            "sha256": sha256,
            "sha1_git": "a571757138f61def063b34ac321c128acd91634e",
            "mime_type": "text/plain",
            "file_type": "ASCII text",
        }
        resource_info = scancode.get_resource_info(input_location)
        self.assertEqual(expected, resource_info)

    def test_scanpipe_pipes_scancode_scan_file(self):
        input_location = str(self.data / "aboutcode" / "notice.NOTICE")
        scan_results, scan_errors = scancode.scan_file(input_location)
        expected = [
            "authors",
            "copyrights",
            "detected_license_expression",
            "detected_license_expression_spdx",
            "emails",
            "holders",
            "license_clues",
            "license_detections",
            "percentage_of_license_text",
            "urls",
        ]
        self.assertEqual(sorted(expected), sorted(scan_results.keys()))
        self.assertEqual([], scan_errors)

    def test_scanpipe_pipes_scancode_scan_file_timeout(self):
        input_location = str(self.data / "aboutcode" / "notice.NOTICE")

        with mock.patch("scancode.api.get_copyrights") as get_copyrights:
            get_copyrights.side_effect = InterruptTimeoutError
            scan_results, scan_errors = scancode.scan_file(input_location)

        expected_errors = [
            "ERROR: for scanner: copyrights:\n"
            "ERROR: Processing interrupted: timeout after 120 seconds."
        ]
        self.assertEqual(expected_errors, scan_errors)

        expected = [
            "detected_license_expression",
            "detected_license_expression_spdx",
            "emails",
            "license_clues",
            "license_detections",
            "percentage_of_license_text",
            "urls",
        ]
        self.assertEqual(sorted(expected), sorted(scan_results.keys()))

    def test_scanpipe_pipes_scancode_scan_file_min_license_score(self):
        input_location = str(self.data / "aboutcode" / "notice.NOTICE")

        scan_results, _ = scancode.scan_file(input_location)
        license_detections = scan_results.get("license_detections")
        self.assertEqual(1, len(license_detections))
        self.assertEqual(3, len(license_detections[0].get("matches")))

        scan_results, _ = scancode.scan_file(input_location, min_license_score=99)
        license_detections = scan_results.get("license_detections")
        self.assertEqual(1, len(license_detections))
        self.assertEqual(1, len(license_detections[0].get("matches")))

    def test_scanpipe_pipes_scancode_scan_file_and_save_results(self):
        project1 = Project.objects.create(name="Analysis")
        codebase_resource1 = CodebaseResource.objects.create(
            project=project1, path="not available"
        )

        self.assertEqual(0, project1.projectmessages.count())
        scan_results, scan_errors = scancode.scan_file(codebase_resource1.location)
        scancode.save_scan_file_results(codebase_resource1, scan_results, scan_errors)

        codebase_resource1.refresh_from_db()
        self.assertEqual("scanned-with-error", codebase_resource1.status)
        self.assertEqual(4, project1.projectmessages.count())

        copy_input(self.data / "aboutcode" / "notice.NOTICE", project1.codebase_path)
        codebase_resource2 = CodebaseResource.objects.create(
            project=project1, path="notice.NOTICE"
        )
        scan_results, scan_errors = scancode.scan_file(codebase_resource2.location)
        scancode.save_scan_file_results(codebase_resource2, scan_results, scan_errors)
        codebase_resource2.refresh_from_db()
        self.assertEqual("scanned", codebase_resource2.status)
        expected = (
            "apache-2.0 AND (apache-2.0 AND scancode-acknowledgment)"
            " AND warranty-disclaimer"
        )
        self.assertEqual(expected, codebase_resource2.detected_license_expression)

        scancode.save_scan_file_results(
            codebase_resource2,
            scan_results,
            scan_errors,
            scan_status=flag.REQUIRES_REVIEW,
        )
        codebase_resource2.refresh_from_db()
        self.assertEqual("requires-review", codebase_resource2.status)

    def test_scanpipe_pipes_scancode_scan_file_and_save_results_timeout_error(self):
        project1 = Project.objects.create(name="Analysis")
        copy_input(self.data / "aboutcode" / "notice.NOTICE", project1.codebase_path)
        codebase_resource = CodebaseResource.objects.create(
            project=project1, path="notice.NOTICE"
        )

        with mock.patch("scancode.api.get_copyrights") as get_copyrights:
            get_copyrights.side_effect = InterruptTimeoutError
            results, errors = scancode.scan_file(codebase_resource.location)
            scancode.save_scan_file_results(codebase_resource, results, errors)

        codebase_resource.refresh_from_db()
        self.assertEqual("scanned-with-error", codebase_resource.status)
        self.assertEqual(1, project1.projectmessages.count())
        message = project1.projectmessages.latest("created_date")
        self.assertEqual("CodebaseResource", message.model)
        self.assertEqual("", message.traceback)
        expected_description = (
            "ERROR: for scanner: copyrights:\n"
            "ERROR: Processing interrupted: timeout after 120 seconds."
        )
        self.assertEqual(expected_description, message.description)

    @mock.patch("scanpipe.pipes.scancode._scan_resource")
    def test_scanpipe_pipes_scancode_scan_for_files_outside_codebase(
        self, mock_scan_resource
    ):
        mock_scan_resource.return_value = {}, []
        project1 = Project.objects.create(name="Analysis")
        (project1.codebase_path / "outside_dir_link").symlink_to(Path(__file__).parent)
        outside_resources = [
            CodebaseResource.objects.create(project=project1, path=path)
            for path in ["../../etc/passwd", f"outside_dir_link/{Path(__file__).name}"]
        ]

        with override_settings(SCANPIPE={"PROCESSES": 0}):
            scancode.scan_for_files(project1)

        mock_scan_resource.assert_not_called()
        for resource in outside_resources:
            resource.refresh_from_db()
            self.assertEqual("ignored-outside-codebase", resource.status)

    def test_scanpipe_pipes_scancode_get_resources_in_codebase(self):
        project1 = Project.objects.create(name="Analysis")
        (project1.codebase_path / "file.txt").write_text("content")
        inside_resource = make_resource_file(project1, path="file.txt")
        outside_resource = make_resource_file(project1, path="../../etc/passwd")

        resources = [inside_resource, outside_resource]
        self.assertEqual(
            [inside_resource], list(scancode.get_resources_in_codebase(resources))
        )
        outside_resource.refresh_from_db()
        self.assertEqual("ignored-outside-codebase", outside_resource.status)

    @mock.patch("scanpipe.pipes.scancode._scan_resource")
    def test_scanpipe_pipes_scancode_scan_for_files(self, mock_scan_resource):
        scan_results = {"detected_license_expression": "mit"}
        scan_errors = []
        mock_scan_resource.return_value = scan_results, scan_errors

        project1 = Project.objects.create(name="Analysis")
        sha1 = "51d28a27d919ce8690a40f4f335b9d591ceb16e9"
        resource1 = CodebaseResource.objects.create(
            project=project1,
            path="dir1/file.ext",
            sha1=sha1,
        )
        resource2 = CodebaseResource.objects.create(
            project=project1,
            path="dir2/file.ext",
            sha1=sha1,
        )

        scancode.scan_for_files(project1)

        resource1.refresh_from_db()
        self.assertEqual("scanned", resource1.status)
        self.assertEqual("mit", resource1.detected_license_expression)
        resource2.refresh_from_db()
        self.assertEqual("scanned", resource2.status)
        self.assertEqual("mit", resource2.detected_license_expression)

        resource3 = CodebaseResource.objects.create(
            project=project1,
            path="dir3/file.ext",
            sha1=sha1,
        )
        scan_results = {"copyrights": ["copy"]}
        scan_errors = ["ERROR"]
        mock_scan_resource.return_value = scan_results, scan_errors
        scancode.scan_for_files(project1)
        resource3.refresh_from_db()
        self.assertEqual("scanned-with-error", resource3.status)
        self.assertEqual("", resource3.detected_license_expression)
        self.assertEqual(["copy"], resource3.copyrights)

        resource4 = CodebaseResource.objects.create(
            project=project1,
            path="dir4/file.ext",
            sha1=sha1,
        )
        scan_results = {"copyrights": ["copy"]}
        scan_errors = []
        mock_scan_resource.return_value = scan_results, scan_errors
        scancode.scan_for_files(project1, scan_status=flag.REQUIRES_REVIEW)
        resource4.refresh_from_db()
        self.assertEqual("requires-review", resource4.status)
        self.assertEqual("", resource4.detected_license_expression)
        self.assertEqual(["copy"], resource4.copyrights)

    def test_scanpipe_pipes_scancode_scan_for_package_data_timeout(self):
        input_location = str(self.data / "aboutcode" / "notice.NOTICE")

        with mock.patch("scancode.api.get_package_data") as get_package_data:
            get_package_data.side_effect = InterruptTimeoutError
            scan_results, scan_errors = scancode.scan_for_package_data(input_location)

        expected_errors = [
            "ERROR: for scanner: package_data:\n"
            "ERROR: Processing interrupted: timeout after 120 seconds."
        ]
        self.assertEqual(expected_errors, scan_errors)

    def test_scanpipe_pipes_scancode_scan_package_and_save_results_timeout_error(self):
        project1 = Project.objects.create(name="Analysis")
        copy_input(self.data / "aboutcode" / "notice.NOTICE", project1.codebase_path)
        codebase_resource = CodebaseResource.objects.create(
            project=project1, path="notice.NOTICE"
        )

        with mock.patch("scancode.api.get_package_data") as get_package_data:
            get_package_data.side_effect = InterruptTimeoutError
            results, errors = scancode.scan_for_package_data(codebase_resource.location)
            scancode.save_scan_package_results(codebase_resource, results, errors)

        codebase_resource.refresh_from_db()
        self.assertEqual("scanned-with-error", codebase_resource.status)
        self.assertEqual(1, project1.projectmessages.count())
        message = project1.projectmessages.latest("created_date")
        self.assertEqual("CodebaseResource", message.model)
        self.assertEqual("", message.traceback)
        expected_description = (
            "ERROR: for scanner: package_data:\n"
            "ERROR: Processing interrupted: timeout after 120 seconds."
        )
        self.assertEqual(expected_description, message.description)

    def test_scanpipe_pipes_scancode_scan_resources_multiprocessing_threading(self):
        def noop(*args, **kwargs):
            pass

        project1 = Project.objects.create(name="Analysis")
        CodebaseResource.objects.create(project=project1, path="notice.NOTICE")
        resource_qs = project1.codebaseresources.all()

        scan_func = mock.Mock(return_value=(None, None))
        scan_func.__name__ = ""

        with override_settings(SCANPIPE={"PROCESSES": -1}):
            scancode.scan_resources(resource_qs, scan_func, noop)
        with_threading = scan_func.call_args[0][-1]
        self.assertFalse(with_threading)

        with override_settings(SCANPIPE={"PROCESSES": 0}):
            scancode.scan_resources(resource_qs, scan_func, noop)
        with_threading = scan_func.call_args[0][-1]
        self.assertTrue(with_threading)

    @skipIf(multiprocessing_disabled, "Multiprocessing disabled with spawn")
    def test_scanpipe_pipes_scancode_scan_resources_multiprocessing(self):
        project1 = make_project()
        for path in ["file1.txt", "file2.txt", "file3.txt"]:
            make_resource_file(project1, path=path)
        scan_process_ids = []

        def save_process_id(resource, scan_results, scan_errors):
            scan_process_ids.append(scan_results["process_id"])

        resource_qs = project1.codebaseresources.all()
        with override_settings(SCANPIPE={"PROCESSES": 2}):
            scancode.scan_resources(resource_qs, scan_process_id, save_process_id)

        self.assertEqual(3, len(scan_process_ids))
        self.assertNotIn(os.getpid(), scan_process_ids)

    @skipIf(multiprocessing_disabled, "Multiprocessing disabled with spawn")
    @mock.patch("scanpipe.pipes.scancode._scan_resource")
    @mock.patch("scanpipe.pipes.scancode.populate_cache")
    def test_scanpipe_pipes_scancode_scan_resources_license_index_preload(
        self, mock_populate_cache, mock_scan_resource
    ):
        def noop(*args, **kwargs):
            pass

        mock_scan_resource.return_value = {}, []
        empty_project = make_project()
        empty_resource_qs = empty_project.codebaseresources.all()
        project1 = make_project()
        make_resource_file(project1, path="file.txt")
        resource_qs = project1.codebaseresources.all()

        with override_settings(SCANPIPE={"PROCESSES": 2}):
            scancode.scan_resources(resource_qs, scan_process_id, noop)
            mock_populate_cache.assert_not_called()

            scancode.scan_resources(empty_resource_qs, scancode.scan_file, noop)
            mock_populate_cache.assert_not_called()

            for scan_func in [scancode.scan_file, scancode.scan_for_package_data]:
                mock_populate_cache.reset_mock()
                scancode.scan_resources(resource_qs, scan_func, noop)
                mock_populate_cache.assert_called_once_with()

            mock_populate_cache.reset_mock()
            scancode.scan_resources(
                resource_qs,
                scancode.scan_for_package_data,
                noop,
                scan_func_kwargs={"package_only": True},
            )
            mock_populate_cache.assert_not_called()

        mock_populate_cache.reset_mock()
        with override_settings(SCANPIPE={"PROCESSES": 0}):
            scancode.scan_resources(resource_qs, scancode.scan_file, noop)
        mock_populate_cache.assert_not_called()

    def test_scanpipe_pipes_scancode_get_parent_segment_path(self):
        project = Project.objects.create(name="Analysis")
        input_location = self.data / "asgiref" / "asgiref-3.3.0_toolkit_scan.json"
        virtual_codebase = scancode.get_virtual_codebase(project, input_location)
        self.assertEqual("", scancode.get_parent_segment_path(virtual_codebase))

        input_location = self.data / "scancode" / "path_traversal_toolkit_scan.json"
        virtual_codebase = scancode.get_virtual_codebase(project, input_location)
        expected = "../../etc/passwd"
        self.assertEqual(expected, scancode.get_parent_segment_path(virtual_codebase))

    @expectedFailure
    def test_scanpipe_pipes_scancode_virtual_codebase(self):
        project = Project.objects.create(name="asgiref")
        input_location = self.data / "asgiref" / "asgiref-3.3.0_scanpipe_output.json"
        virtual_codebase = scancode.get_virtual_codebase(project, input_location)
        self.assertEqual(19, len(virtual_codebase.resources.keys()))

        scancode.create_discovered_packages(project, virtual_codebase)
        scancode.create_codebase_resources(project, virtual_codebase)
        scancode.create_discovered_dependencies(project, virtual_codebase)

        self.assertEqual(18, CodebaseResource.objects.count())
        self.assertEqual(1, DiscoveredPackage.objects.count())
        self.assertEqual(1, DiscoveredDependency.objects.count())
        # Make sure the root is not created as a CodebaseResource, walk(skip_root=True)
        self.assertFalse(CodebaseResource.objects.filter(path="codebase").exists())

        # Make sure the root is properly stripped, see `.get_path(strip_root=True)`
        self.assertFalse(
            CodebaseResource.objects.filter(path__startswith="codebase").exists()
        )

        # Make sure the detected package is properly assigned to its codebase resource
        package = DiscoveredPackage.objects.get()
        expected = "asgiref-3.3.0-py3-none-any.whl"
        self.assertEqual(expected, package.codebase_resources.get().path)

        # The functions can be called again and existing objects are skipped
        scancode.create_discovered_packages(project, virtual_codebase)
        scancode.create_codebase_resources(project, virtual_codebase)
        scancode.create_discovered_dependencies(project, virtual_codebase)
        self.assertEqual(18, CodebaseResource.objects.count())
        self.assertEqual(1, DiscoveredPackage.objects.count())
        self.assertEqual(1, DiscoveredDependency.objects.count())

    def test_scanpipe_pipes_scancode_set_codebase_resource_for_package(self):
        project = Project.objects.create(name="Analysis")
        package = make_package(project, package_url="pkg:maven/org.example/foo@1.0")
        new_resource = make_resource_file(project, "to/org/example/Foo.class")
        mapped_resource = make_resource_file(
            project, "to/org/example/Bar.class", status=flag.REQUIRES_REVIEW
        )
        ignored_resource = make_resource_file(
            project, "to/org/example/Ignored.class", status=flag.IGNORED_PATTERN
        )

        scancode.set_codebase_resource_for_package(new_resource, package)
        scancode.set_codebase_resource_for_package(mapped_resource, package)
        scancode.set_codebase_resource_for_package(ignored_resource, package)

        new_resource.refresh_from_db()
        self.assertEqual(flag.APPLICATION_PACKAGE, new_resource.status)
        self.assertEqual([package], list(new_resource.discovered_packages.all()))

        mapped_resource.refresh_from_db()
        self.assertEqual(flag.REQUIRES_REVIEW, mapped_resource.status)
        self.assertEqual([package], list(mapped_resource.discovered_packages.all()))

        ignored_resource.refresh_from_db()
        self.assertEqual(flag.IGNORED_PATTERN, ignored_resource.status)
        self.assertEqual([], list(ignored_resource.discovered_packages.all()))

    def test_scanpipe_pipes_scancode_get_packages_with_purl_from_resources(self):
        project = Project.objects.create(name="Analysis")
        filename = "package_assembly_codebase.json"
        project_scan_location = self.data / "scancode" / filename
        input.load_inventory_from_toolkit_scan(project, project_scan_location)

        project.discoveredpackages.all().delete()
        self.assertEqual(0, project.discoveredpackages.count())

        packages = list(scancode.get_packages_with_purl_from_resources(project))

        package_purl_exists = [True for package in packages if package.purl]
        package_purls = [package.purl for package in packages]
        self.assertTrue(package_purl_exists)
        self.assertEqual(len(package_purl_exists), 1)
        self.assertTrue("pkg:npm/test@0.1.0" in package_purls)

    def test_scanpipe_pipes_scancode_run_scan(self):
        project = Project.objects.create(name="name with space")
        scanning_errors = scancode.run_scan(
            location=str(project.codebase_path),
            output_file=str(project.get_output_file_path("scancode", "json")),
            run_scan_args={"info": True},
        )
        self.assertEqual({}, scanning_errors)

    @mock.patch("scanpipe.pipes.scancode.scancode_run_scan")
    def test_scanpipe_pipes_scancode_run_scan_args(self, mock_run_scan):
        mock_run_scan.return_value = True, {}
        output_file = tempfile.mkstemp()[1]

        with override_settings(SCANPIPE={"SCAN_FILE_TIMEOUT": 10}):
            scancode.run_scan(location=None, output_file=output_file, run_scan_args={})
            run_scan_kwargs = mock_run_scan.call_args.kwargs
            self.assertEqual(10, run_scan_kwargs.get("timeout"))

        expected_processes = -1 if multiprocessing.get_start_method() != "fork" else 2
        with override_settings(SCANPIPE={"PROCESSES": 2}):
            scancode.run_scan(location=None, output_file=output_file, run_scan_args={})
            run_scan_kwargs = mock_run_scan.call_args.kwargs
            self.assertEqual(expected_processes, run_scan_kwargs.get("processes"))

    def test_scanpipe_max_file_size_works(self):
        with override_settings(SCANPIPE={"SCAN_MAX_FILE_SIZE": 10000}):
            project1 = Project.objects.create(name="Analysis")
            input_location = self.data / "d2d-rust" / "to-trustier-binary-linux.tar.gz"
            project1.copy_input_from(input_location)

            run = project1.add_pipeline("scan_codebase")
            pipeline = run.make_pipeline_instance()

            exitcode, out = pipeline.execute()
            self.assertEqual(0, exitcode, msg=out)
            resource1 = project1.codebaseresources.get(
                path="to-trustier-binary-linux.tar.gz-extract/trustier"
            )
            self.assertEqual(resource1.status, flag.IGNORED_BY_MAX_FILE_SIZE)

    def test_scanpipe_pipes_scancode_make_results_summary(self, regen=FIXTURES_REGEN):
        # Ensure the policies are empty to avoid any side effect on results
        scanpipe_app.policies = None
        # Run the scan_single_package pipeline to have a proper DB and local files setup
        pipeline_name = "scan_single_package"
        project1 = Project.objects.create(name="Analysis")

        input_location = self.data / "scancode" / "is-npm-1.0.0.tgz"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(pipeline_name)
        pipeline = run.make_pipeline_instance()
        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        # Forcing package_uid for proper assertion with expected results
        package = project1.discoveredpackages.get()
        uuid = "ba110d49-b6f2-4c86-8d89-a6fd34838ca8"
        package.update(package_uid=f"pkg:npm/is-npm@1.0.0?uuid={uuid}")

        # Patching the ``file_type`` and ``mime_type`` values as those are OS dependent.
        # Note that we cannot use proper ``mock`` as the ``scan_package`` pipeline
        # uses a subprocess call to run the ``scancode`` command.
        project1.codebaseresources.all().update(file_type="", mime_type="text/plain")

        scan_output_location = self.data / "scancode" / "is-npm-1.0.0_scan_package.json"
        summary = scancode.make_results_summary(project1, scan_output_location)
        expected_location = self.data / "scancode" / "is-npm-1.0.0_summary.json"
        if regen:
            expected_location.write_text(json.dumps(summary, indent=2))

        self.assertJSONEqual(expected_location.read_text(), summary)

    def test_scanpipe_pipes_scancode_make_results_summary_unreadable_key_file(self):
        project1 = Project.objects.create(name="Analysis")
        (project1.codebase_path / "outside_dir_link").symlink_to(Path(__file__).parent)
        make_resource_file(
            project1,
            f"outside_dir_link/{Path(__file__).name}",
            is_key_file=True,
        )
        notice_file = make_resource_file(project1, "NOTICE", is_key_file=True)
        notice_file.location_path.write_text("Notice text\n")

        scan_output_location = self.data / "scancode" / "is-npm-1.0.0_scan_package.json"
        summary = scancode.make_results_summary(project1, scan_output_location)

        key_files = [
            (key_file["path"], key_file["content"]) for key_file in summary["key_files"]
        ]
        self.assertEqual([("NOTICE", "Notice text\n")], key_files)

    @mock.patch("scanpipe.pipes.scancode.get_max_workers")
    def test_scanpipe_pipes_scancode_get_resources_info(self, mock_get_max_workers):
        locations = [
            str(self.data / "aboutcode" / "notice.NOTICE"),
            str(self.data / "aboutcode"),
        ]
        expected = [scancode.get_resource_info(location) for location in locations]
        self.assertEqual(
            "7ffbed4ff93b4da01f2ba5c271c851d419aa25b8", expected[0]["sha1"]
        )
        self.assertEqual("directory", expected[1]["type"])

        mock_get_max_workers.return_value = 0
        self.assertEqual(expected, list(scancode.get_resources_info(locations)))

        mock_get_max_workers.return_value = 2
        # The start method of the platform may not support the project functions.
        with mock.patch(
            "scanpipe.pipes.scancode.futures.ProcessPoolExecutor",
            futures.ThreadPoolExecutor,
        ):
            self.assertEqual(expected, list(scancode.get_resources_info(locations)))

    @mock.patch("scanpipe.pipes.scancode.get_resource_info")
    def test_scanpipe_pipes_scancode_get_resources_info_in_batches(self, mock_get_info):
        mock_get_info.return_value = {"type": "file"}
        locations = iter(["file.txt"] * 25)

        with (
            mock.patch("scanpipe.pipes.scancode.get_max_workers", return_value=2),
            mock.patch(
                "scanpipe.pipes.scancode.futures.ProcessPoolExecutor",
                futures.ThreadPoolExecutor,
            ),
        ):
            resources_info = scancode.get_resources_info(locations, batch_size=10)
            self.assertEqual({"type": "file"}, next(resources_info))
            resources_info.close()

        # Only the first batch was consumed.
        self.assertEqual(15, len(list(locations)))

    @mock.patch("scanpipe.pipes.scancode.get_resource_info")
    def test_scanpipe_pipes_scancode_get_resource_info_or_empty(self, mock_get_info):
        mock_get_info.side_effect = PermissionError("Permission denied")
        self.assertEqual({}, scancode.get_resource_info_or_empty("file.txt"))

        mock_get_info.side_effect = None
        mock_get_info.return_value = {"type": "file"}
        self.assertEqual({"type": "file"}, scancode.get_resource_info_or_empty("file"))

    def test_scanpipe_pipes_scancode_assemble_package_function(self):
        project = Project.objects.create(name="Analysis")
        filename = "package_assembly_codebase.json"
        project_scan_location = self.data / "scancode" / filename
        input.load_inventory_from_toolkit_scan(project, project_scan_location)
        project.discoveredpackages.all().delete()

        processed_paths = set()
        resource = project.codebaseresources.get(name="package.json")

        # This assembly should not trigger that many queries.
        with self.assertNumQueries(12):
            scancode.assemble_package(resource, project, processed_paths)

        self.assertEqual(1, project.discoveredpackages.count())
        package = project.discoveredpackages.get()
        self.assertEqual("pkg:npm/test@0.1.0", package.package_url)
        associated_resources = [r.path for r in package.codebase_resources.all()]
        expected_resources = [
            "test/get_package_resources/package.json",
            "test/get_package_resources/this-should-be-returned",
        ]
        self.assertEqual(sorted(expected_resources), sorted(associated_resources))

    def test_scanpipe_pipes_scancode_assemble_packages(self):
        project = Project.objects.create(name="Analysis")
        filename = "package_assembly_codebase.json"
        project_scan_location = self.data / "scancode" / filename
        input.load_inventory_from_toolkit_scan(project, project_scan_location)

        project.discoveredpackages.all().delete()
        self.assertEqual(0, project.discoveredpackages.count())

        scancode.assemble_packages(project, progress_logger=lambda: None)
        self.assertEqual(1, project.discoveredpackages.count())

        package = project.discoveredpackages.get()
        self.assertEqual("pkg:npm/test@0.1.0", package.package_url)

        associated_resources = [r.path for r in package.codebase_resources.all()]
        expected_resources = [
            "test/get_package_resources/package.json",
            "test/get_package_resources/this-should-be-returned",
        ]
        self.assertEqual(sorted(expected_resources), sorted(associated_resources))

    def test_scanpipe_pipes_scancode_assemble_packages_logging(self):
        project = make_project(name="Analysis")
        filename = "package_assembly_codebase.json"
        project_scan_location = self.data / "scancode" / filename
        input.load_inventory_from_toolkit_scan(project, project_scan_location)

        with self.assertNoLogs("scanpipe.pipes", level="INFO"):
            scancode.assemble_packages(project, progress_logger=None)

        with self.assertLogs("scanpipe.pipes", level="DEBUG") as logs:
            scancode.assemble_packages(project, progress_logger=None)
        expected = "DEBUG:scanpipe.pipes:  Package data: pkg:npm/test@0.1.0"
        self.assertIn(expected, logs.output)

    @mock.patch("scanpipe.pipes.update_or_create_license_detection")
    def test_scanpipe_pipes_scancode_collect_license_detections_logging(
        self, mock_update_or_create
    ):
        project = make_project(name="Analysis")
        license_detections = [{"identifier": "mit-1"}]
        make_resource_file(project, "file.txt", license_detections=license_detections)

        with self.assertNoLogs("scanpipe.pipes", level="INFO"):
            scancode.collect_and_create_license_detections(project)

        mock_update_or_create.assert_called_once()

    def test_scanpipe_pipes_scancode_assemble_packages_excludes_ignored_resources(
        self,
    ):
        project = Project.objects.create(name="Analysis")
        filename = "package_assembly_codebase.json"
        project_scan_location = self.data / "scancode" / filename
        input.load_inventory_from_toolkit_scan(project, project_scan_location)
        project.discoveredpackages.all().delete()

        updated = flag.flag_ignored_patterns(
            project.codebaseresources.all(), ["*this-should-be-returned"]
        )
        self.assertEqual(1, updated)
        scancode.assemble_packages(project, progress_logger=lambda: None)

        self.assertEqual(1, project.discoveredpackages.count())
        package = project.discoveredpackages.get()
        associated_resources = [r.path for r in package.codebase_resources.all()]
        self.assertEqual(
            ["test/get_package_resources/package.json"], associated_resources
        )

    def test_scanpipe_pipes_scancode_get_detection_data(self):
        detection_entry = {
            "matches": [
                {
                    "score": 99.0,
                    "matcher": "2-aho",
                    "end_line": 76,
                    "start_line": 76,
                    "matched_text": "licensed under CC-BY-NC,",
                    "match_coverage": 100.0,
                    "matched_length": 5,
                    "rule_relevance": 99,
                    "rule_identifier": "cc-by-nc-4.0_16.RULE",
                    "license_expression": "cc-by-nc-4.0",
                },
                {
                    "score": 99.0,
                    "matcher": "2-aho",
                    "end_line": 76,
                    "start_line": 76,
                    "matched_text": "licensed under CC-BY-",
                    "match_coverage": 100.0,
                    "matched_length": 4,
                    "rule_relevance": 99,
                    "rule_identifier": "cc-by-4.0_84.RULE",
                    "license_expression": "cc-by-4.0",
                },
            ],
            "identifier": "cc_by_nc_4_0_and_cc_by_4_0-3e419bd6-97a4-a144-35ab",
            "license_expression": "cc-by-nc-4.0 AND cc-by-4.0",
        }

        expected = {
            "license_expression": "cc-by-nc-4.0 AND cc-by-4.0",
            "identifier": "cc_by_nc_4_0_and_cc_by_4_0-3e419bd6-97a4-a144-35ab",
            "matches": [
                {
                    "license_expression": "cc-by-nc-4.0",
                    "matched_text": "licensed under CC-BY-NC,",
                },
                {
                    "license_expression": "cc-by-4.0",
                    "matched_text": "licensed under CC-BY-",
                },
            ],
        }

        results = scancode.get_detection_data(detection_entry)
        self.assertEqual(expected, results)

    def test_scanpipe_scancode_process_package_data(self):
        project1 = Project.objects.create(name="Utility: PurlDB")
        package_json_location = self.data / "manifests" / "package.json"
        copy_input(package_json_location, project1.codebase_path)
        collect_and_create_codebase_resources(project1)
        scancode.scan_for_application_packages(project1, assemble=False)
        with self.assertNoLogs("scanpipe.pipes", level="INFO"):
            scancode.process_package_data(project1)

        self.assertEqual(1, project1.discoveredpackages.count())
        self.assertEqual(6, project1.discovereddependencies.count())

    def test_scanpipe_scancode_create_packages_and_dependencies_from_mapping(self):
        pipeline_name = "inspect_packages"
        project1 = Project.objects.create(name="Analysis")

        input_location = self.data / "dependencies" / "resolved_dependencies_npm.zip"
        project1.copy_input_from(input_location)

        run = project1.add_pipeline(
            pipeline_name=pipeline_name,
            selected_groups=[],
        )
        pipeline = run.make_pipeline_instance()
        exitcode, out = pipeline.execute()
        self.assertEqual(0, exitcode, msg=out)

        self.assertEqual(1, project1.discoveredpackages.count())
        self.assertEqual(7, project1.discovereddependencies.count())

        yarn_resource = project1.codebaseresources.get(
            path="resolved_dependencies_npm.zip-extract/yarn.lock"
        )
        lockfile_package_data = yarn_resource.package_data[0]
        scancode.create_packages_and_dependencies_from_mapping(
            project=project1,
            resource=yarn_resource,
            package_mapping=lockfile_package_data,
            find_package=False,
            process_resolved=True,
        )

        self.assertEqual(7, project1.discoveredpackages.count())
        self.assertEqual(12, project1.discovereddependencies.count())

    def test_scanpipe_scancode_resolve_dependencies(self):
        project1 = Project.objects.create(name="Analysis")
        pkg_1 = DiscoveredPackage.objects.create(
            project=project1,
            type="npm",
            name="bluebird",
            version="3.7.2",
        )
        DiscoveredDependency.objects.create(
            project=project1,
            type="npm",
            name="bluebird",
            extracted_requirement="^3.5.1",
            is_direct=False,
            resolved_to_package=pkg_1,
        )
        dep_2 = DiscoveredDependency.objects.create(
            project=project1,
            type="npm",
            name="bluebird",
            extracted_requirement="^3.5.1",
            is_direct=True,
        )
        scancode.match_and_resolve_dependencies(project1)

        self.assertEqual(1, project1.discoveredpackages.count())
        self.assertEqual(1, project1.discovereddependencies.count())
        resolved_dep = project1.discovereddependencies.get(name="bluebird")
        self.assertEqual(resolved_dep, dep_2)
        self.assertEqual(resolved_dep.resolved_to_package, pkg_1)

    def test_scanpipe_scancode_resolve_dependencies_without_purl(self):
        # https://github.com/aboutcode-org/scancode.io/issues/2422
        project1 = make_project()
        package_data = {
            "type": "pypi",
            "primary_language": "Python",
            "datasource_id": "pip_requirements",
            "dependencies": [
                {
                    "purl": "pkg:pypi/a",
                    "extracted_requirement": "novcs+http://example.com#egg=a",
                    "scope": "install",
                },
                {
                    "purl": None,
                    "extracted_requirement": "svn+http://example.com#egg",
                    "scope": "install",
                },
            ],
        }
        make_resource_file(
            project1, path="requirements.txt", package_data=[package_data]
        )
        scancode.resolve_dependencies(project1)

        dependency = project1.discovereddependencies.get()
        self.assertEqual("pkg:pypi/a", dependency.purl)

    def test_scanpipe_scancode_resolve_dependencies_complex_requirements(self):
        project1 = Project.objects.create(name="Analysis")
        pkg_1 = DiscoveredPackage.objects.create(
            project=project1,
            type="npm",
            name="bluebird",
            version="3.7.2",
        )
        DiscoveredDependency.objects.create(
            project=project1,
            type="npm",
            name="bluebird",
            extracted_requirement="^3.5.1",
            is_direct=False,
            resolved_to_package=pkg_1,
        )
        dep_2 = DiscoveredDependency.objects.create(
            project=project1,
            type="npm",
            name="bluebird",
            extracted_requirement="^3.5.1 || ^3.5.0",
            is_direct=True,
        )
        scancode.match_and_resolve_dependencies(project1)

        self.assertEqual(1, project1.discoveredpackages.count())
        self.assertEqual(1, project1.discovereddependencies.count())
        resolved_dep = project1.discovereddependencies.get(name="bluebird")
        self.assertEqual(resolved_dep, dep_2)
        self.assertEqual(resolved_dep.resolved_to_package, pkg_1)

    def test_scanpipe_scancode_resolve_dependencies_no_requirements(self):
        project1 = Project.objects.create(name="Analysis")
        pkg_1 = DiscoveredPackage.objects.create(
            project=project1,
            type="npm",
            name="bluebird",
            version="3.7.2",
        )
        DiscoveredDependency.objects.create(
            project=project1,
            type="npm",
            name="bluebird",
            extracted_requirement="^3.5.1",
            is_direct=False,
            resolved_to_package=pkg_1,
        )
        dep_2 = DiscoveredDependency.objects.create(
            project=project1,
            type="npm",
            name="bluebird",
            extracted_requirement="",
            is_direct=True,
        )
        scancode.match_and_resolve_dependencies(project1)

        self.assertEqual(1, project1.discoveredpackages.count())
        self.assertEqual(1, project1.discovereddependencies.count())
        resolved_dep = project1.discovereddependencies.get(name="bluebird")
        self.assertEqual(resolved_dep, dep_2)
        self.assertEqual(resolved_dep.resolved_to_package, pkg_1)

    def test_scanpipe_scancode_resolve_dependencies_purl_qualifiers(self):
        project1 = Project.objects.create(name="Analysis")
        pkg_1 = DiscoveredPackage.objects.create(
            project=project1,
            type="pypi",
            name="zipp",
            version="4.1.2",
        )
        # Lockfile dependencies, such as from uv.lock, carry PURL qualifiers.
        purl = "pkg:pypi/zipp@4.1.2?file_name=zipp-4.1.2.tar.gz"
        DiscoveredDependency.create_from_data(
            project1,
            dependency_data={"purl": purl, "is_direct": False},
            resolved_to_package=pkg_1,
        )
        dep_2 = DiscoveredDependency.create_from_data(
            project1,
            dependency_data={"purl": purl, "is_direct": True},
        )
        scancode.match_and_resolve_dependencies(project1)

        self.assertEqual(1, project1.discovereddependencies.count())
        resolved_dep = project1.discovereddependencies.get(name="zipp")
        self.assertEqual(resolved_dep, dep_2)
        self.assertEqual(resolved_dep.resolved_to_package, pkg_1)

    def test_scanpipe_pipes_scancode_scan_single_package_correct_parent_path(self):
        project1 = Project.objects.create(name="Analysis")
        input_location = self.data / "scancode" / "is-npm-1.0.0.tgz"
        project1.copy_input_from(input_location)
        run = project1.add_pipeline("scan_single_package")
        pipeline = run.make_pipeline_instance()
        exitcode, out = pipeline.execute()

        self.assertEqual(0, exitcode, msg=out)
        self.assertEqual(4, project1.codebaseresources.count())

        root = project1.codebaseresources.get(path="package")
        self.assertEqual("", root.parent_path)
        self.assertNotEqual("codebase", root.parent_path)

        file1 = project1.codebaseresources.get(path="package/index.js")
        self.assertEqual("package", file1.parent_path)
