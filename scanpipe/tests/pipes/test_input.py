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
import tempfile
import types
from datetime import datetime
from pathlib import Path

from django.core.management import call_command
from django.test import TestCase

import openpyxl
import xlsxwriter

from scanpipe.models import CodebaseResource
from scanpipe.models import DiscoveredDependency
from scanpipe.models import DiscoveredPackage
from scanpipe.models import Project
from scanpipe.pipes import input
from scanpipe.pipes import output
from scanpipe.tests import make_dependency
from scanpipe.tests import make_package
from scanpipe.tests import make_project
from scanpipe.tests import make_resource_file


class ScanPipeInputPipesTest(TestCase):
    data = Path(__file__).parent.parent / "data"

    def test_scanpipe_pipes_input_get_tool_name_from_scan_headers(self):
        tool_name = input.get_tool_name_from_scan_headers(scan_data={})
        self.assertIsNone(tool_name)

        tool_name = input.get_tool_name_from_scan_headers(scan_data={"headers": []})
        self.assertIsNone(tool_name)

        input_location = self.data / "asgiref" / "asgiref-3.3.0_scanpipe_output.json"
        tool_name = input.get_tool_name_from_scan_headers(
            scan_data=json.loads(input_location.read_text())
        )
        self.assertEqual("ScanCode.io", tool_name)

        input_location = self.data / "asgiref" / "asgiref-3.3.0_toolkit_scan.json"
        tool_name = input.get_tool_name_from_scan_headers(
            scan_data=json.loads(input_location.read_text())
        )
        self.assertEqual("scancode-toolkit", tool_name)

    def test_scanpipe_pipes_input_is_archive(self):
        input_location = self.data / "aboutcode" / "notice.NOTICE"
        self.assertFalse(input.is_archive(input_location))

    def test_scanpipe_pipes_input_get_unique_filename(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            dest_path = Path(tmp_dir)
            self.assertEqual("LICENSE", input.get_unique_filename("LICENSE", dest_path))

            (dest_path / "LICENSE").touch()
            self.assertEqual(
                "LICENSE_1", input.get_unique_filename("LICENSE", dest_path)
            )

            (dest_path / "LICENSE_1").touch()
            self.assertEqual(
                "LICENSE_2", input.get_unique_filename("LICENSE", dest_path)
            )

            (dest_path / "broken").symlink_to(dest_path / "missing")
            self.assertEqual("broken_1", input.get_unique_filename("broken", dest_path))

    def test_scanpipe_pipes_input_copy_input_directory_keeps_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            source_dir = Path(tmp_dir) / "repository"
            source_dir.mkdir()
            (source_dir / "outside_link").symlink_to(Path(__file__))

            destination = input.copy_input(source_dir, Path(tmp_dir) / "codebase")

            copied_link = destination / "outside_link"
            self.assertTrue(copied_link.is_symlink())
            self.assertEqual(Path(__file__), copied_link.readlink())

    def test_scanpipe_pipes_input_copy_input_filename_collision(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            dest_path = Path(tmp_dir)

            with tempfile.TemporaryDirectory() as source_dir_1:
                source_file_1 = Path(source_dir_1) / "LICENSE"
                source_file_1.write_text("license 1")
                destination_1 = input.copy_input(source_file_1, dest_path)

            with tempfile.TemporaryDirectory() as source_dir_2:
                source_file_2 = Path(source_dir_2) / "LICENSE"
                source_file_2.write_text("license 2")
                destination_2 = input.copy_input(source_file_2, dest_path)

            self.assertNotEqual(destination_1, destination_2)
            self.assertEqual("LICENSE", destination_1.name)
            self.assertEqual("LICENSE_1", destination_2.name)
            self.assertEqual("license 1", destination_1.read_text())
            self.assertEqual("license 2", destination_2.read_text())

    def test_scanpipe_pipes_input_move_input_filename_collision(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            dest_path = Path(tmp_dir)

            with tempfile.TemporaryDirectory() as source_dir_1:
                source_file_1 = Path(source_dir_1) / "LICENSE"
                source_file_1.write_text("license 1")
                destination_1 = input.move_input(source_file_1, dest_path)

            with tempfile.TemporaryDirectory() as source_dir_2:
                source_file_2 = Path(source_dir_2) / "LICENSE"
                source_file_2.write_text("license 2")
                destination_2 = input.move_input(source_file_2, dest_path)

            self.assertNotEqual(destination_1, destination_2)
            self.assertEqual("LICENSE", destination_1.name)
            self.assertEqual("LICENSE_1", destination_2.name)
            self.assertEqual("license 1", destination_1.read_text())
            self.assertEqual("license 2", destination_2.read_text())

        input_location = self.data / "scancode" / "archive.zip"
        self.assertTrue(input.is_archive(input_location))

    def test_scanpipe_pipes_scancode_load_inventory_from_toolkit_scan(self):
        project = Project.objects.create(name="Analysis")
        input_location = self.data / "asgiref" / "asgiref-3.3.0_toolkit_scan.json"
        input.load_inventory_from_toolkit_scan(project, input_location)
        self.assertEqual(18, project.codebaseresources.count())
        self.assertEqual(2, project.discoveredpackages.count())
        self.assertEqual(4, project.discovereddependencies.count())

    def test_scanpipe_pipes_scancode_load_inventory_from_toolkit_scan_path_traversal(
        self,
    ):
        project = Project.objects.create(name="Analysis")
        input_location = self.data / "scancode" / "path_traversal_toolkit_scan.json"
        input.load_inventory_from_toolkit_scan(project, input_location)

        self.assertEqual(0, project.codebaseresources.count())
        error = project.projectmessages.get()
        expected = (
            'Resource path "../../etc/passwd" contains "..": '
            "path_traversal_toolkit_scan.json not imported."
        )
        self.assertEqual(expected, error.description)
        self.assertEqual("load_inventory_from_toolkit_scan", error.model)

    def test_scanpipe_pipes_scancode_load_inventory_from_scanpipe_path_traversal(self):
        project = Project.objects.create(name="Analysis")
        scan_data = {
            "files": [
                {"path": "file.txt", "type": "file"},
                {"path": "../../etc/passwd", "type": "file"},
            ]
        }
        input.load_inventory_from_scanpipe(project, scan_data)

        resource_paths = project.codebaseresources.values_list("path", flat=True)
        self.assertEqual(["file.txt"], list(resource_paths))
        error = project.projectmessages.get()
        self.assertEqual({"path": "../../etc/passwd"}, error.details)

    def test_scanpipe_pipes_scancode_load_inventory_from_scanpipe(self):
        project = Project.objects.create(name="1")
        input_location = self.data / "asgiref" / "asgiref-3.3.0_scanpipe_output.json"
        scan_data = json.loads(input_location.read_text())
        input.load_inventory_from_scanpipe(project, scan_data)
        self.assertEqual(18, project.codebaseresources.count())
        self.assertEqual(2, project.discoveredpackages.count())
        self.assertEqual(4, project.discovereddependencies.count())

        # Load again to ensure there is no duplication
        input.load_inventory_from_scanpipe(project, scan_data)
        self.assertEqual(18, project.codebaseresources.count())
        self.assertEqual(2, project.discoveredpackages.count())
        self.assertEqual(4, project.discovereddependencies.count())

        # Using the JSON output of project1 to load into project2
        project2 = Project.objects.create(name="2")
        output_file = output.to_json(project=project)
        scan_data = json.loads(output_file.read_text())
        input.load_inventory_from_scanpipe(project2, scan_data)
        self.assertEqual(18, project2.codebaseresources.count())
        self.assertEqual(2, project2.discoveredpackages.count())
        self.assertEqual(4, project2.discovereddependencies.count())

    def test_scanpipe_pipes_scancode_load_inventory_from_scanpipe_with_relations(self):
        project = Project.objects.create(name="1")
        input_location = self.data / "d2d" / "flume-ng-node-d2d-input.json"
        scan_data = json.loads(input_location.read_text())
        input.load_inventory_from_scanpipe(project, scan_data)
        self.assertEqual(57, project.codebaseresources.count())
        self.assertEqual(1, project.discoveredpackages.count())
        self.assertEqual(0, project.discovereddependencies.count())
        self.assertEqual(18, project.codebaserelations.count())

        # Load again to ensure there is no duplication
        input.load_inventory_from_scanpipe(project, scan_data)
        self.assertEqual(57, project.codebaseresources.count())
        self.assertEqual(18, project.codebaserelations.count())

    def test_scanpipe_pipes_scancode_load_inventory_extra_data(self):
        project = Project.objects.create(name="1")
        input_location = self.data / "asgiref" / "asgiref-3.3.0_scanpipe_output.json"
        scan_data = json.loads(input_location.read_text())
        extra_data = {"key": "value"}
        scan_data["headers"][0]["extra_data"] = extra_data

        input.load_inventory_from_scanpipe(project, scan_data)
        project.refresh_from_db()
        self.assertEqual(extra_data, project.extra_data)

        project.extra_data = {}
        project.save()
        input.load_inventory_from_scanpipe(
            project, scan_data, extra_data_prefix="file.ext"
        )
        project.refresh_from_db()
        self.assertEqual({"file.ext": extra_data}, project.extra_data)

    def test_scanpipe_pipes_input_load_inventory_from_xlsx(self):
        project1 = Project.objects.create(name="Analysis")
        input_location = self.data / "outputs" / "asgiref-3.6.0-output.xlsx"
        input.load_inventory_from_xlsx(project1, input_location)
        self.assertEqual(20, project1.codebaseresources.count())
        self.assertEqual(2, project1.discoveredpackages.count())
        self.assertEqual(8, project1.discovereddependencies.count())
        self.assertEqual(0, project1.codebaserelations.count())

    def test_scanpipe_pipes_input_get_worksheet_data_sparse_rows(self):
        input_location = self.data / "outputs" / "sparse_rows_inventory.xlsx"
        workbook = openpyxl.load_workbook(
            input_location, read_only=True, data_only=True
        )
        worksheet_data = input.get_worksheet_data(worksheet=workbook["RESOURCES"])

        self.assertIsInstance(worksheet_data, types.GeneratorType)
        # The rows after the XLSX maximum, and the values outside of the header
        # columns are ignored. The short rows are padded with None.
        expected = [
            {"path": "sparse/file.txt", "type": "file", "name": "file.txt"},
            {"path": "sparse/short.txt", "type": None, "name": None},
        ]
        self.assertEqual(expected, list(worksheet_data))

    def test_scanpipe_pipes_input_load_inventory_from_xlsx_sparse_rows(self):
        project1 = Project.objects.create(name="Analysis")
        input_location = self.data / "outputs" / "sparse_rows_inventory.xlsx"
        input.load_inventory_from_xlsx(project1, input_location)
        resource_paths = list(project1.codebaseresources.values_list("path", flat=True))
        self.assertEqual(["sparse/file.txt", "sparse/short.txt"], resource_paths)

    def test_scanpipe_pipes_input_load_inventory_from_xlsx_layers_sheet(self):
        project1 = Project.objects.create(name="Analysis")
        input_location = self.data / "outputs" / "docker_ghcr.io_kyverno_sbom.xlsx"
        input.load_inventory_from_xlsx(project1, input_location)
        project1.refresh_from_db()
        expected_location = (
            self.data / "outputs" / "docker_ghcr.io_kyverno_sbom_expected.json"
        )
        expected = json.loads(expected_location.read_text())
        self.assertEqual(expected, project1.extra_data)

        project1.extra_data = {}
        project1.save()
        input.load_inventory_from_xlsx(
            project1, input_location, extra_data_prefix="file.ext"
        )
        project1.refresh_from_db()
        self.assertEqual({"file.ext": expected}, project1.extra_data)

    def test_scanpipe_pipes_input_load_inventory_from_project_xlsx_output(self):
        fixtures = self.data / "asgiref" / "asgiref-3.3.0_fixtures.json"
        call_command("loaddata", fixtures, **{"verbosity": 0})
        project1 = Project.objects.get(name="asgiref")
        xlsx_output = output.to_xlsx(project1)
        self.assertEqual(18, project1.codebaseresources.count())
        self.assertEqual(2, project1.discoveredpackages.count())
        self.assertEqual(4, project1.discovereddependencies.count())
        self.assertEqual(0, project1.codebaserelations.count())

        project2 = Project.objects.create(name="project2")
        input.load_inventory_from_xlsx(project2, xlsx_output)
        self.assertEqual(18, project2.codebaseresources.count())
        self.assertEqual(2, project2.discoveredpackages.count())
        self.assertEqual(4, project2.discovereddependencies.count())
        self.assertEqual(0, project2.codebaserelations.count())

    def test_scanpipe_pipes_input_load_inventory_from_project_xlsx_output_zero(self):
        project1 = make_project()
        make_resource_file(project1, "empty.txt", size=0)
        make_resource_file(project1, "unknown.txt", size=None)

        project2 = make_project()
        input.load_inventory_from_xlsx(project2, output.to_xlsx(project1))
        self.assertEqual(0, project2.codebaseresources.get(path="empty.txt").size)
        self.assertIsNone(project2.codebaseresources.get(path="unknown.txt").size)

    def test_scanpipe_pipes_input_clean_xlsx_data_to_model_data_zero(self):
        xlsx_data = {"path": "empty.txt", "size": 0, "tag": None}
        results = input.clean_xlsx_data_to_model_data(CodebaseResource, xlsx_data)
        self.assertEqual({"path": "empty.txt", "size": 0}, results)

    def test_scanpipe_pipes_input_load_inventory_from_xlsx_ignored_sheet(self):
        input_location = Path(tempfile.mkdtemp()) / "license_detections.xlsx"
        with xlsxwriter.Workbook(input_location) as workbook:
            detections = workbook.add_worksheet("LICENSE_DETECTIONS")
            detections.write_row(0, 0, ["identifier", "license_expression"])
            detections.write_row(1, 0, ["mit-1", "mit"])
            resources = workbook.add_worksheet("RESOURCES")
            resources.write_row(0, 0, ["path"])
            resources.write_row(1, 0, ["setup.py"])

        project = make_project()
        input.load_inventory_from_xlsx(project, input_location)
        self.assertEqual("setup.py", project.codebaseresources.get().path)
        self.assertEqual(0, project.discoveredlicenses.count())

    def test_scanpipe_pipes_input_load_inventory_from_project_xlsx_output_parties(self):
        project1 = make_project()
        parties = [{"type": "person", "role": "author", "name": "Jane"}]
        file_references = [{"path": "setup.py"}]
        make_package(
            project1,
            "pkg:pypi/foo@1.0",
            parties=parties,
            file_references=file_references,
        )

        project2 = make_project()
        input.load_inventory_from_xlsx(project2, output.to_xlsx(project1))
        package = project2.discoveredpackages.get()
        self.assertEqual([], package.parties)
        self.assertEqual([], package.file_references)
        self.assertEqual([], package.get_author_names())

    def test_scanpipe_pipes_input_load_inventory_resolved_to_package(self):
        project1 = make_project()
        package_uid = "pkg:pypi/foo@1.0?uuid=57a6f83a-1763"
        package = make_package(project1, "pkg:pypi/foo@1.0", package_uid=package_uid)
        make_dependency(
            project1,
            type="pypi",
            name="foo",
            dependency_uid="pkg:pypi/foo?uuid=0aa676d0-240c",
            resolved_to_package=package,
        )

        project2 = make_project()
        input.load_inventory_from_xlsx(project2, output.to_xlsx(project1))
        dependency = project2.discovereddependencies.get()
        self.assertEqual(package_uid, dependency.resolved_to_package_uid)

        project3 = make_project()
        scan_data = json.loads(output.to_json(project1).read_text())
        input.load_inventory_from_scanpipe(project3, scan_data)
        dependency = project3.discovereddependencies.get()
        self.assertEqual(package_uid, dependency.resolved_to_package_uid)

    def test_scanpipe_pipes_input_load_inventory_from_xlsx_numeric_cells(self):
        input_location = Path(tempfile.mkdtemp()) / "numeric_cells.xlsx"
        with xlsxwriter.Workbook(input_location) as workbook:
            packages = workbook.add_worksheet("PACKAGES")
            header = ["type", "name", "version", "keywords", "size", "package_uid"]
            packages.write_row(0, 0, header)
            packages.write_row(1, 0, ["npm", 7, 1.5, 2024, 12, 1])
            resources = workbook.add_worksheet("RESOURCES")
            resources.write_row(0, 0, ["path", "copyrights", "for_packages"])
            resources.write_row(1, 0, [404, 2024, 1])

        project = make_project()
        input.load_inventory_from_xlsx(project, input_location)

        package = project.discoveredpackages.get()
        self.assertEqual("pkg:npm/7@1.5", package.package_url)
        self.assertEqual(["2024"], package.keywords)
        self.assertEqual(12, package.size)
        resource = project.codebaseresources.get()
        self.assertEqual("404", resource.path)
        self.assertEqual([{"copyright": "2024"}], resource.copyrights)
        self.assertEqual(["1"], resource.for_packages)

    def test_scanpipe_pipes_input_clean_xlsx_data_to_model_data_date(self):
        xlsx_data = {"name": 7, "version": datetime(2026, 2, 1)}
        results = input.clean_xlsx_data_to_model_data(DiscoveredPackage, xlsx_data)
        self.assertEqual({"name": "7", "version": datetime(2026, 2, 1)}, results)

    def test_scanpipe_pipes_input_clean_xlsx_data_to_model_data_resource(self):
        xlsx_data = {"field_does_not_exist": "value", "path": None}
        results = input.clean_xlsx_data_to_model_data(CodebaseResource, xlsx_data)
        self.assertEqual({}, results)

        xlsx_data = {
            "path": "asgiref-3.6.0.dist-info/LICENSE",
            "name": "LICENSE",
            "tag": None,
            "size": "1552",
            "md5": "f09eb47206614a4954c51db8a94840fa",
            "copyrights": "Copyright 1\nCopyright 2",
            "holders": "Django Software Foundation",
            "for_packages": "pkg:pypi/package@1.0\npkg:pypi/package@2.0",
        }

        results = input.clean_xlsx_data_to_model_data(CodebaseResource, xlsx_data)
        expected = {
            "path": "asgiref-3.6.0.dist-info/LICENSE",
            "name": "LICENSE",
            "size": "1552",
            "md5": "f09eb47206614a4954c51db8a94840fa",
            "copyrights": [{"copyright": "Copyright 1"}, {"copyright": "Copyright 2"}],
            "holders": [{"holder": "Django Software Foundation"}],
            "for_packages": ["pkg:pypi/package@1.0", "pkg:pypi/package@2.0"],
        }
        self.assertEqual(expected, results)

    def test_scanpipe_pipes_input_clean_xlsx_data_to_model_data_dependency(self):
        xlsx_data = {"field_does_not_exist": "value", "path": None}
        results = input.clean_xlsx_data_to_model_data(DiscoveredDependency, xlsx_data)
        self.assertEqual({}, results)

        xlsx_data = {
            "purl": "pkg:pypi/typing-extensions",
            "extracted_requirement": 'typing-extensions; python_version < "3.8"',
            "scope": "install",
            "is_runtime": "True",
            "is_optional": None,
            "is_pinned": None,
            "dependency_uid": "pkg:pypi/typing-extensions?uuid=57a6f83a-1763",
            "for_package_uid": "pkg:pypi/asgiref@3.6.0?uuid=0aa676d0-240c-4838",
            "datafile_path": "asgiref-3.6.0.dist-info/METADATA",
            "datasource_id": "pypi_wheel_metadata",
            "package_type": "pypi",
            "xlsx_errors": None,
        }

        results = input.clean_xlsx_data_to_model_data(DiscoveredDependency, xlsx_data)
        expected = {
            "purl": "pkg:pypi/typing-extensions",
            "extracted_requirement": 'typing-extensions; python_version < "3.8"',
            "scope": "install",
            "is_runtime": "True",
            "dependency_uid": "pkg:pypi/typing-extensions?uuid=57a6f83a-1763",
            "for_package_uid": "pkg:pypi/asgiref@3.6.0?uuid=0aa676d0-240c-4838",
            "datafile_path": "asgiref-3.6.0.dist-info/METADATA",
            "datasource_id": "pypi_wheel_metadata",
        }
        self.assertEqual(expected, results)
