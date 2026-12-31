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
import os
import tempfile
from pathlib import Path
from unittest import mock

from django.test import TestCase

from scanpipe import pipes
from scanpipe.models import Project
from scanpipe.pipes import resolve
from scanpipe.pipes import spdx
from scanpipe.pipes.input import copy_inputs
from scanpipe.pipes.scancode import extract_archives
from scanpipe.tests import make_package
from scanpipe.tests import make_project
from scanpipe.tests import package_data1


class ScanPipeResolvePipesTest(TestCase):
    data = Path(__file__).parent.parent / "data"
    manifest_location = data / "manifests"

    def test_scanpipe_pipes_resolve_get_default_package_type(self):
        self.assertIsNone(resolve.get_default_package_type(input_location=""))

        input_location = self.manifest_location / "Django-4.0.8-py3-none-any.whl.ABOUT"
        self.assertEqual("about", resolve.get_default_package_type(input_location))

        input_location = self.manifest_location / "toml.spdx.json"
        self.assertEqual("spdx", resolve.get_default_package_type(input_location))

        input_location = self.manifest_location / "curl-7.70.0-v2.2.spdx.yml"
        self.assertEqual("spdx", resolve.get_default_package_type(input_location))

        input_location = self.manifest_location / "toml.json"
        self.assertEqual("spdx", resolve.get_default_package_type(input_location))

        input_location = self.manifest_location / "curl-7.70.0.yaml"
        self.assertEqual("spdx", resolve.get_default_package_type(input_location))

        # ".spdx" is the extension of the SPDX tag-value format, which is not supported
        input_location = self.data / "spdx" / "tag-value.spdx"
        self.assertIsNone(resolve.get_default_package_type(input_location))

        # an SPDX JSON document stored with the ".spdx" extension is supported
        with tempfile.TemporaryDirectory() as tmp_dir:
            input_location = Path(tmp_dir) / "toml.spdx"
            spdx_json = self.manifest_location / "toml.spdx.json"
            input_location.write_text(spdx_json.read_text())
            self.assertEqual("spdx", resolve.get_default_package_type(input_location))

        input_location = self.data / "cyclonedx" / "nested.cdx.json"
        self.assertEqual("cyclonedx", resolve.get_default_package_type(input_location))

        input_location = self.data / "cyclonedx" / "asgiref-3.3.0.json"
        self.assertEqual("cyclonedx", resolve.get_default_package_type(input_location))

        input_location = self.data / "cyclonedx" / "missing_schema.json"
        self.assertEqual("cyclonedx", resolve.get_default_package_type(input_location))

        input_location = self.data / "cyclonedx" / "laravel-7.12.0" / "bom.1.4.xml"
        self.assertEqual("cyclonedx", resolve.get_default_package_type(input_location))

        input_location = self.data / "cyclonedx" / "laravel-7.12.0" / "bom.1.7.json"
        self.assertEqual("cyclonedx", resolve.get_default_package_type(input_location))

        with tempfile.TemporaryDirectory() as tmp_dir:
            upper_json = Path(tmp_dir) / "spdx_doc.JSON"
            upper_json.write_text('{"SPDXID": "SPDXRef-DOCUMENT"}')
            self.assertEqual("spdx", resolve.get_default_package_type(upper_json))

            upper_yml = Path(tmp_dir) / "spdx_doc.YML"
            upper_yml.write_text("SPDXID: SPDXRef-DOCUMENT\n")
            self.assertEqual("spdx", resolve.get_default_package_type(upper_yml))

    def test_scanpipe_pipes_resolve_get_default_package_type_sbom_json(self):
        spdx_json = self.manifest_location / "toml.spdx.json"
        cyclonedx_json = self.data / "cyclonedx" / "nested.cdx.json"

        with tempfile.TemporaryDirectory() as tmp_dir:
            input_location = Path(tmp_dir) / "sbom.json"
            input_location.write_text(spdx_json.read_text())
            self.assertEqual("spdx", resolve.get_default_package_type(input_location))

            input_location.write_text(cyclonedx_json.read_text())
            package_type = resolve.get_default_package_type(input_location)
            self.assertEqual("cyclonedx", package_type)

            # The CycloneDX resolver reports the error of an unreadable "bom.json"
            input_location.write_text("{")
            package_type = resolve.get_default_package_type(input_location)
            self.assertEqual("cyclonedx", package_type)

    def test_scanpipe_pipes_resolve_sbom_with_byte_order_mark(self):
        sbom_files = [
            self.manifest_location / "toml.spdx.json",
            self.manifest_location / "curl-7.70.0-v2.2.spdx.yml",
            self.data / "cyclonedx" / "nested.cdx.json",
            self.data / "cyclonedx" / "metadata_component_children.cdx.xml",
        ]
        header_fields = ["spdxVersion", "specVersion"]

        for sbom_file in sbom_files:
            package_type = resolve.get_default_package_type(sbom_file)
            packages = resolve.get_packages_from_manifest(
                sbom_file, resolve.sbom_registry
            )
            headers = resolve.extract_headers(sbom_file, header_fields)
            sbom_text = sbom_file.read_text()

            # The XML declaration still says "UTF-8" in UTF-16, as PowerShell writes it
            for encoding in ["utf-8-sig", "utf-16"]:
                with self.subTest(sbom_file=sbom_file.name, encoding=encoding):
                    with tempfile.TemporaryDirectory() as tmp_dir:
                        input_location = Path(tmp_dir) / f"input{sbom_file.suffix}"
                        input_location.write_text(sbom_text, encoding=encoding)

                        self.assertEqual(
                            package_type,
                            resolve.get_default_package_type(input_location),
                        )
                        self.assertEqual(
                            packages,
                            resolve.get_packages_from_manifest(
                                input_location, resolve.sbom_registry
                            ),
                        )
                        self.assertEqual(
                            headers,
                            resolve.extract_headers(input_location, header_fields),
                        )

    def test_scanpipe_pipes_resolve_set_license_expression(self):
        extracted_license_statement = {"license": "MIT"}
        data = resolve.set_license_expression(
            {"extracted_license_statement": extracted_license_statement}
        )
        self.assertEqual("mit", data.get("declared_license_expression"))

        extracted_license_statement = {
            "classifiers": [
                "License :: OSI Approved :: Python Software Foundation License"
            ]
        }
        data = resolve.set_license_expression(
            {"extracted_license_statement": extracted_license_statement}
        )
        self.assertEqual("python", data.get("declared_license_expression"))

        extracted_license_statement = "GPL 2.0"
        data = resolve.set_license_expression(
            {"extracted_license_statement": extracted_license_statement}
        )
        self.assertEqual("gpl-2.0", data.get("declared_license_expression"))

    def test_scanpipe_pipes_resolve_convert_spdx_expression(self):
        spdx = "MIT OR GPL-2.0-only WITH LicenseRef-scancode-generic-exception"
        scancode_expression = "mit OR gpl-2.0 WITH generic-exception"
        self.assertEqual(scancode_expression, resolve.convert_spdx_expression(spdx))

    def test_scanpipe_pipes_resolve_get_packages_from_manifest(self):
        # ScanCode.io resolvers
        input_location = self.manifest_location / "Django-4.0.8-py3-none-any.whl.ABOUT"
        with self.assertNoLogs("scanpipe.pipes", level="INFO"):
            packages = resolve.get_packages_from_manifest(
                input_location=str(input_location),
                package_registry=resolve.sbom_registry,
            )
        expected = {
            "filename": "Django-4.0.8-py3-none-any.whl",
            "download_url": "https://python.org/Django-4.0.8-py3-none-any.whl",
            "declared_license_expression": "bsd-new",
            "extra_data": {"license_file": "bsd-new.LICENSE"},
            "extracted_license_statement": None,
            "md5": "386349753c386e574dceca5067e2788a",
            "name": "django",
            "sha1": "4cc6f7abda928a0b12cd1f1cd8ad3677519ca04e",
            "type": "pypi",
            "version": "4.0.8",
        }
        self.assertEqual([expected], packages)

    @mock.patch("scanpipe.pipes.resolve.python_inspector.resolve_dependencies")
    def test_scanpipe_pipes_resolve_resolve_pypi_packages(self, mock_resolve):
        # Generated with:
        # $ python-inspector --python-version 3.12 --operating-system linux \
        #     --specifier pip==25.0.1 --json -
        inspector_output_location = (
            self.data / "resolve" / "python_inspector_resolve_dependencies.json"
        )
        with open(inspector_output_location) as f:
            inspector_output = json.loads(f.read())

        mock_resolve.return_value = mock.Mock(packages=inspector_output["packages"])

        packages = resolve.resolve_pypi_packages("")
        printer = mock_resolve.call_args.kwargs["printer"]
        with self.assertNoLogs("scanpipe.pipes", level="INFO"):
            printer("Resolving pip")
        self.assertEqual(2, len(packages))
        package_data = packages[0]
        self.assertEqual("pip", package_data["name"])
        self.assertEqual("25.0.1", package_data["version"])
        self.assertEqual("Python", package_data["primary_language"])
        self.assertIsNone(package_data["license_expression"])
        expected_license = {
            "license": "MIT",
            "classifiers": ["License :: OSI Approved :: MIT License"],
        }
        self.assertEqual(expected_license, package_data["extracted_license_statement"])

        project = make_project()
        resolve.create_packages_and_dependencies(
            project=project,
            packages=packages,
            resolved=True,
        )

        self.assertEqual(2, project.discoveredpackages.count())

        package = project.discoveredpackages.all()[0]
        self.assertEqual(str(expected_license), package.extracted_license_statement)

    def test_scanpipe_pipes_resolve_resolve_about_packages(self):
        input_location = self.manifest_location / "Django-4.0.8-py3-none-any.whl.ABOUT"
        package = resolve.resolve_about_packages(str(input_location))
        expected = {
            "filename": "Django-4.0.8-py3-none-any.whl",
            "download_url": "https://python.org/Django-4.0.8-py3-none-any.whl",
            "declared_license_expression": "bsd-new",
            "extra_data": {"license_file": "bsd-new.LICENSE"},
            "extracted_license_statement": None,
            "md5": "386349753c386e574dceca5067e2788a",
            "name": "django",
            "sha1": "4cc6f7abda928a0b12cd1f1cd8ad3677519ca04e",
            "type": "pypi",
            "version": "4.0.8",
        }
        self.assertEqual([expected], package)

        input_location = self.manifest_location / "poor_values.ABOUT"
        package = resolve.resolve_about_packages(str(input_location))
        expected = {"extra_data": {}, "name": "project"}
        self.assertEqual([expected], package)

    def test_scanpipe_pipes_resolve_resolve_about_package_file_references(self):
        work_path = Path(tempfile.mkdtemp())
        (work_path / "secret.txt").write_text("server secret")
        codebase_path = work_path / "codebase"
        about_directory = codebase_path / "package"
        about_directory.mkdir(parents=True)
        (codebase_path / "NOTICE").write_text("project notice")
        about_location = about_directory / "package.ABOUT"

        unsafe_references = [
            "notice_file: ../../secret.txt",
            "Notice_File: ../../secret.txt",
            "notice_file: ..\\..\\secret.txt",
            "licenses:\n  - key: mit\n    file: ../../secret.txt",
            "notice_file: ../NOTICE",
        ]
        for unsafe_reference in unsafe_references:
            about_location.write_text(
                f"about_resource: .\nname: package\n{unsafe_reference}\n"
            )
            package_data = resolve.resolve_about_package(str(about_location))
            self.assertEqual({}, package_data, msg=unsafe_reference)

        package_data = resolve.resolve_about_package(
            str(about_location), allowed_root=codebase_path
        )
        self.assertEqual("project notice", package_data["notice_text"])

    def test_scanpipe_pipes_resolve_resolve_about_package_special_file(self):
        about_directory = Path(tempfile.mkdtemp())
        os.mkfifo(about_directory / "NOTICE")
        about_location = about_directory / "package.ABOUT"
        about_location.write_text(
            "about_resource: .\nname: package\nnotice_file: NOTICE\n"
        )

        self.assertEqual({}, resolve.resolve_about_package(str(about_location)))

    def test_scanpipe_pipes_resolve_resolve_about_package_invalid_yaml(self):
        about_location = Path(tempfile.mkdtemp()) / "package.ABOUT"
        invalid_contents = ["name: !foo bar\n", "? [a]\n: b\n"]
        for invalid_content in invalid_contents:
            about_location.write_text(invalid_content)
            package_data = resolve.resolve_about_package(str(about_location))
            self.assertEqual({"extra_data": {}}, package_data, msg=invalid_content)

    def test_scanpipe_pipes_resolve_get_about_file_locations(self):
        about_directory = Path(tempfile.mkdtemp())
        (about_directory / "NOTICE").write_text("notice")
        (about_directory / "mit.LICENSE").write_text("license")
        about_location = about_directory / "package.ABOUT"
        about_location.write_text(
            "about_resource: .\n"
            "name: package\n"
            "Notice_File: NOTICE\n"
            "changelog_file: MISSING\n"
            "licenses:\n"
            "  - key: mit\n"
            "    file: mit.LICENSE\n"
        )

        locations = resolve.get_about_file_locations(str(about_location))
        expected = [
            str(about_directory / "mit.LICENSE"),
            str(about_directory / "NOTICE"),
        ]
        self.assertEqual(sorted(expected), sorted(locations))

        about_location.write_text(
            "about_resource:\n  - a: b\nname: package\nnotice_file: NOTICE\n"
        )
        self.assertEqual([], resolve.get_about_file_locations(str(about_location)))

    def test_scanpipe_pipes_resolve_is_safe_about_location(self):
        allowed_root = Path(tempfile.mkdtemp()).resolve()
        (allowed_root / "NOTICE").write_text("notice")
        (allowed_root / "outside_link").symlink_to(Path(__file__))
        os.mkfifo(allowed_root / "FIFO")

        self.assertTrue(
            resolve.is_safe_about_location(allowed_root / "NOTICE", allowed_root)
        )
        unsafe_locations = [
            allowed_root / "outside_link",
            allowed_root / "FIFO",
            Path(__file__),
            "/dev/zero",
        ]
        for location in unsafe_locations:
            self.assertFalse(resolve.is_safe_about_location(location, allowed_root))

    def test_scanpipe_pipes_resolve_get_spdx_document_from_file(self):
        input_location = self.data / "spdx" / "SPDXJSONExample-v2.3.spdx.json"
        spdx_document = resolve.get_spdx_document_from_file(input_location)
        self.assertIsInstance(spdx_document, dict)
        self.assertEqual("SPDXRef-DOCUMENT", spdx_document["SPDXID"])
        self.assertEqual("SPDX-2.3", spdx_document["spdxVersion"])

        input_location = self.data / "manifests" / "curl-7.70.0-v2.2.spdx.yml"
        spdx_document = resolve.get_spdx_document_from_file(input_location)
        self.assertIsInstance(spdx_document, dict)
        self.assertEqual("SPDXRef-DOCUMENT", spdx_document["SPDXID"])
        self.assertEqual("SPDX-2.2", spdx_document["spdxVersion"])

        with tempfile.TemporaryDirectory() as tmp_dir:
            upper_yml = Path(tmp_dir) / "test.YML"
            upper_yml.write_text(input_location.read_text())
            spdx_document = resolve.get_spdx_document_from_file(upper_yml)
            self.assertIsInstance(spdx_document, dict)
            self.assertEqual("SPDXRef-DOCUMENT", spdx_document["SPDXID"])
            self.assertEqual("SPDX-2.2", spdx_document["spdxVersion"])

    def test_scanpipe_pipes_resolve_get_spdx_document_from_file_invalid_json(self):
        with tempfile.TemporaryDirectory() as tmp_dir:
            input_location = Path(tmp_dir) / "invalid.spdx.json"
            input_location.write_text("not json")
            with self.assertRaisesMessage(Exception, "is not valid"):
                resolve.get_spdx_document_from_file(input_location)

    def test_scanpipe_pipes_resolve_warn_spdx_tag_value_documents(self):
        project = make_project()
        project.copy_input_from(self.data / "spdx" / "tag-value.spdx")
        project.copy_input_from(self.manifest_location / "toml.spdx.json")
        copy_inputs(project.inputs(), project.codebase_path)
        pipes.collect_and_create_codebase_resources(project)

        resolve.warn_spdx_tag_value_documents(project)

        message = project.projectmessages.get()
        self.assertEqual("warning", message.severity)
        self.assertEqual("warn_spdx_tag_value_documents", message.model)
        self.assertEqual({"resource_path": "tag-value.spdx"}, message.details)
        self.assertIn("SPDX tag-value documents are not supported", message.description)

    def test_scanpipe_pipes_resolve_spdx_package_to_package_data(self):
        p1 = Project.objects.create(name="Analysis")
        package = pipes.update_or_create_package(p1, package_data1)
        package_spdx = package.as_spdx()
        package_data = resolve.spdx_package_to_package_data(package_spdx)
        expected = {
            "package_uid": package.spdx_id,
            "name": "adduser",
            "download_url": "https://download.url/package.zip",
            "declared_license_expression": "gpl-2.0 AND gpl-2.0-plus",
            "declared_license_expression_spdx": "GPL-2.0-only AND GPL-2.0-or-later",
            "extracted_license_statement": "GPL-2.0-only AND GPL-2.0-or-later",
            "copyright": (
                "Copyright (c) 2000 Roland Bauerschmidt <rb@debian.org>\n"
                "Copyright (c) 1997, 1998, 1999 Guy Maor <maor@debian.org>\n"
                "Copyright (c) 1995 Ted Hajek <tedhajek@boombox.micro.umn.edu>\n"
                "portions Copyright (c) 1994 Debian Association, Inc."
            ),
            "version": "3.118",
            "homepage_url": "https://packages.debian.org",
            "filename": "package.zip",
            "description": "add and remove users and groups",
            "release_date": "1999-10-10",
            "type": "deb",
            "namespace": "debian",
            "qualifiers": "arch=all",
            "md5": "76cf50f29e47676962645632737365a7",
        }
        self.assertEqual(expected, package_data)

    def test_scanpipe_pipes_resolve_spdx_package_to_package_data_without_purl(self):
        package_spdx = spdx.Package(
            spdx_id="SPDXRef-expat", name="expat", version="2.7.3"
        )
        package_data = resolve.spdx_package_to_package_data(package_spdx)
        expected = {
            "package_uid": "SPDXRef-expat",
            "name": "expat",
            "declared_license_expression": "unknown",
            "version": "2.7.3",
            "type": "generic",
        }
        self.assertEqual(expected, package_data)
        p1 = Project.objects.create(name="Analysis")
        package = pipes.update_or_create_package(p1, package_data)
        self.assertEqual("pkg:generic/expat@2.7.3", package.purl)

        package_spdx = spdx.Package(spdx_id="SPDXRef-libb2", name="libb2")
        package_data = resolve.spdx_package_to_package_data(package_spdx)
        expected = {
            "package_uid": "SPDXRef-libb2",
            "name": "libb2",
            "declared_license_expression": "unknown",
            "type": "generic",
        }
        self.assertEqual(expected, package_data)

    def test_scanpipe_pipes_spdx_relationship_to_dependency_data(self):
        spdx_relationship_data = {
            "spdxElementId": "SPDXRef-package1",
            "relatedSpdxElement": "SPDXRef-package2",
            "relationshipType": "CONTAINS",
        }
        spdx_relationship = spdx.Relationship.from_data(spdx_relationship_data)
        dependency_data = resolve.spdx_relationship_to_dependency_data(
            spdx_relationship
        )
        expected = {
            "for_package_uid": "SPDXRef-package1",
            "resolved_to_package_uid": "SPDXRef-package2",
            "is_runtime": True,
            "is_optional": False,
            "is_resolved": True,
            "is_direct": True,
        }
        self.assertEqual(expected, dependency_data)

    def test_scanpipe_pipes_spdx_relationship_to_dependency_data_scope(self):
        spdx_relationship = spdx.Relationship(
            spdx_id="SPDXRef-package1",
            related_spdx_id="SPDXRef-package2",
            relationship="TEST_DEPENDENCY_OF",
        )
        dependency_data = resolve.spdx_relationship_to_dependency_data(
            spdx_relationship
        )
        self.assertFalse(dependency_data["is_runtime"])
        self.assertFalse(dependency_data["is_optional"])

        spdx_relationship.relationship = "OPTIONAL_DEPENDENCY_OF"
        dependency_data = resolve.spdx_relationship_to_dependency_data(
            spdx_relationship
        )
        self.assertTrue(dependency_data["is_runtime"])
        self.assertTrue(dependency_data["is_optional"])

    def test_scanpipe_pipes_resolve_spdx_packages(self):
        input_location = self.data / "spdx" / "SPDXJSONExample-v2.3.spdx.json"
        packages_data = resolve.resolve_spdx_packages(input_location)
        self.assertEqual(4, len(packages_data))

    def test_scanpipe_pipes_resolve_spdx_packages_license_fields(self):
        input_location = self.data / "spdx" / "license-fields.spdx.json"
        packages_data = resolve.resolve_spdx_packages(input_location)
        expected = [
            {
                "package_uid": "SPDXRef-Package-abc",
                "name": "abc",
                "declared_license_expression": "gpl-2.0 AND lgpl-2.1",
                "declared_license_expression_spdx": "(GPL-2.0-only AND LGPL-2.1-only)",
                "extracted_license_statement": "(GPL-2.0-only AND LGPL-2.1-only)",
                "version": "1.0",
                "type": "generic",
            }
        ]
        self.assertEqual(expected, packages_data)

    def test_scanpipe_pipes_resolve_spdx_dependencies(self):
        input_location = self.data / "spdx" / "SPDXJSONExample-v2.3.spdx.json"
        dependencies_data = resolve.resolve_spdx_dependencies(input_location)
        dependency_flags = {
            "is_runtime": True,
            "is_optional": False,
            "is_resolved": True,
            "is_direct": True,
        }
        # COPY_OF, SPECIFICATION_FOR, and GENERATED_FROM are not dependencies.
        expected = [
            {
                "for_package_uid": "SPDXRef-DOCUMENT",
                "resolved_to_package_uid": "SPDXRef-Package",
                **dependency_flags,
            },
            {
                "for_package_uid": "SPDXRef-Package",
                "resolved_to_package_uid": "SPDXRef-Saxon",
                **dependency_flags,
            },
            {
                "for_package_uid": "SPDXRef-JenaLib",
                "resolved_to_package_uid": "SPDXRef-Package",
                **dependency_flags,
            },
        ]
        self.assertEqual(expected, dependencies_data)

    def test_scanpipe_pipes_resolve_spdx_dependencies_noassertion(self):
        input_location = self.data / "spdx" / "noassertion.spdx.json"
        dependencies_data = resolve.resolve_spdx_dependencies(input_location)
        package_prefix = "SPDXRef-scancodeio-discoveredpackage"
        package_a = f"{package_prefix}-a83a60de-81bc-4bf4-b48c-dc78e0e658a9"
        package_b = f"{package_prefix}-81147701-285f-485c-ba36-9cd3742790b1"
        expected = [
            {
                "for_package_uid": package_a,
                "resolved_to_package_uid": package_b,
                "is_runtime": True,
                "is_optional": False,
                "is_resolved": True,
                "is_direct": True,
            }
        ]
        self.assertEqual(expected, dependencies_data)

    def test_scanpipe_resolve_get_manifest_resources(self):
        project1 = Project.objects.create(name="Analysis")
        input_location = self.data / "manifests" / "python-inspector-0.10.0.zip"
        project1.copy_input_from(input_location)
        copy_inputs(project1.inputs(), project1.codebase_path)

        extract_archives(project1.codebase_path, recurse=True)
        pipes.collect_and_create_codebase_resources(project1)

        resources = resolve.get_manifest_resources(project1)
        self.assertTrue(resources.exists())
        requirements_resource = project1.codebaseresources.get(
            path=(
                "python-inspector-0.10.0.zip-extract/"
                "python-inspector-0.10.0/requirements.txt"
            )
        )
        self.assertIn(requirements_resource, resources)

    def test_scanpipe_resolve_get_packages_from_sbom(self):
        project1 = Project.objects.create(name="Analysis")
        input_location = self.data / "manifests" / "toml.spdx.json"

        project1.copy_input_from(input_location)
        copy_inputs(project1.inputs(), project1.codebase_path)
        pipes.collect_and_create_codebase_resources(project1)
        resources = resolve.get_manifest_resources(project1)

        packages, _ = resolve.get_data_from_manifests(
            project1,
            resolve.sbom_registry,
            resources,
        )
        self.assertEqual(1, len(packages))
        package = packages[0]
        self.assertEqual("toml", package["name"])
        resource1 = project1.codebaseresources.get(name="toml.spdx.json")
        self.assertEqual([resource1], package.get("codebase_resources"))

        self.assertEqual(["sboms_headers"], list(project1.extra_data.keys()))
        sboms_headers = project1.extra_data["sboms_headers"]
        self.assertEqual(["toml.spdx.json"], list(sboms_headers.keys()))
        expected = [
            "spdxVersion",
            "dataLicense",
            "SPDXID",
            "name",
            "documentNamespace",
            "creationInfo",
            "comment",
        ]
        self.assertEqual(expected, list(sboms_headers["toml.spdx.json"].keys()))

    def test_scanpipe_resolve_create_packages_and_dependencies(self):
        project1 = Project.objects.create(name="Analysis")
        input_location = self.data / "manifests" / "toml.spdx.json"

        project1.copy_input_from(input_location)
        copy_inputs(project1.inputs(), project1.codebase_path)
        pipes.collect_and_create_codebase_resources(project1)
        resources = resolve.get_manifest_resources(project1)
        packages, _ = resolve.get_data_from_manifests(
            project1,
            resolve.sbom_registry,
            resources,
        )
        resolve.create_packages_and_dependencies(project1, packages)
        self.assertEqual(1, project1.discoveredpackages.count())
        self.assertEqual(0, project1.discovereddependencies.count())

        resource1 = project1.codebaseresources.get(name="toml.spdx.json")
        package = project1.discoveredpackages.get()
        self.assertEqual(resource1, package.codebase_resources.get())

    def test_scanpipe_resolve_create_dependencies_from_packages_extra_data(self):
        p1 = Project.objects.create(name="Analysis")

        parent = make_package(
            p1, "pkg:type/parent", extra_data={"depends_on": ["child"]}
        )
        child_purl = "pkg:maven/org.example/child@1.2.3?classifier=sources#src/main"
        child = make_package(p1, child_purl, package_uid="child")

        created_count = resolve.create_dependencies_from_packages_extra_data(p1)
        self.assertEqual(1, created_count)
        dependency = p1.discovereddependencies.get()
        self.assertEqual(parent, dependency.for_package)
        self.assertEqual(child, dependency.resolved_to_package)
        self.assertEqual(child_purl, dependency.package_url)
        self.assertTrue(dependency.is_runtime)
        self.assertTrue(dependency.is_pinned)
        self.assertTrue(dependency.is_direct)
        self.assertFalse(dependency.is_optional)

        parent.update_extra_data({"depends_on": ["unknown"]})
        created_count = resolve.create_dependencies_from_packages_extra_data(p1)
        self.assertEqual(0, created_count)
        message = p1.projectmessages.get()
        self.assertEqual("error", message.severity)
        self.assertEqual(
            "Could not find resolved_to package entry: unknown.", message.description
        )
        self.assertEqual("create_dependencies", message.model)

    def test_scanpipe_resolve_create_dependencies_from_packages_extra_data_project(
        self,
    ):
        p1 = Project.objects.create(name="Analysis")
        package = make_package(
            p1, "pkg:type/direct", extra_data={"is_project_dependency": True}
        )
        make_package(p1, "pkg:type/other")

        created_count = resolve.create_dependencies_from_packages_extra_data(p1)
        self.assertEqual(1, created_count)
        dependency = p1.discovereddependencies.get()
        self.assertIsNone(dependency.for_package)
        self.assertEqual(package, dependency.resolved_to_package)
        self.assertEqual("pkg:type/direct", dependency.package_url)
        self.assertTrue(dependency.is_direct)

    def test_scanpipe_resolve_get_manifest_headers(self):
        input_location = self.data / "manifests" / "toml.spdx.json"
        resource = mock.Mock(location=input_location)
        expected = [
            "spdxVersion",
            "dataLicense",
            "SPDXID",
            "name",
            "documentNamespace",
            "creationInfo",
            "comment",
        ]
        headers = resolve.get_manifest_headers(resource)
        self.assertEqual(expected, list(headers.keys()))

    def test_scanpipe_resolve_get_manifest_headers_spdx_yaml(self):
        input_location = self.data / "manifests" / "curl-7.70.0-v2.2.spdx.yml"
        resource = mock.Mock(location=input_location)
        expected = [
            "SPDXID",
            "spdxVersion",
            "creationInfo",
            "name",
            "dataLicense",
            "documentNamespace",
        ]
        headers = resolve.get_manifest_headers(resource)
        self.assertEqual(expected, list(headers.keys()))
        self.assertEqual("SPDX-2.2", headers["spdxVersion"])
        self.assertEqual("3.9", headers["creationInfo"]["licenseListVersion"])

    def test_get_data_from_manifests_returns_tuple_when_no_resources(self):
        project1 = Project.objects.create(name="TestEmptyManifest")
        empty_resources = project1.codebaseresources.none()
        result = resolve.get_data_from_manifests(
            project=project1,
            package_registry=resolve.sbom_registry,
            manifest_resources=empty_resources,
            model="test",
        )
        packages, dependencies = result
        self.assertEqual(packages, [])
        self.assertEqual(dependencies, [])
        self.assertEqual(1, project1.projectmessages.count())
