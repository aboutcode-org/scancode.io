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

import codecs
import json
from pathlib import Path

from django.test import TestCase

from cyclonedx.model import Property
from cyclonedx.model import license as cdx_license_model
from cyclonedx.model.bom import Bom
from cyclonedx.model.component import Component
from cyclonedx.validation import ValidationError
from packageurl import PackageURL

from scanpipe.pipes import cyclonedx


class ScanPipeCycloneDXPipesTest(TestCase):
    data = Path(__file__).parent.parent / "data" / "cyclonedx"
    bom_file = data / "nested.cdx.json"

    def setUp(self):
        self.bom_json = self.bom_file.read_text()
        self.bom_parsed = json.loads(self.bom_json)
        self.bom = Bom.from_json(data=self.bom_parsed)
        self.component1 = self.bom.components[0]
        self.component2 = self.component1.components[0]
        self.component3 = self.component2.components[0]

    def test_scanpipe_cyclonedx_is_cyclonedx_bom(self):
        # JSON
        self.assertTrue(cyclonedx.is_cyclonedx_bom(self.bom_file))
        input_location = self.data / "missing_schema.json"
        self.assertTrue(cyclonedx.is_cyclonedx_bom(input_location))
        input_location = self.data / "missing_bom_format.json"
        self.assertFalse(cyclonedx.is_cyclonedx_bom(input_location))

        # XML
        input_location = self.data / "laravel-7.12.0" / "bom.1.4.xml"
        self.assertTrue(cyclonedx.is_cyclonedx_bom(input_location))
        input_location = self.data / "not_valid.xml"
        self.assertFalse(cyclonedx.is_cyclonedx_bom(input_location))

    def test_scanpipe_cyclonedx_decode_xml_document(self):
        xml_text = '<?xml version="1.0" encoding="UTF-8"?><bom/>'

        encoded_documents = [
            xml_text.encode("utf-8"),
            codecs.BOM_UTF8 + xml_text.encode("utf-8"),
            codecs.BOM_UTF16_LE + xml_text.encode("utf-16-le"),
            codecs.BOM_UTF16_BE + xml_text.encode("utf-16-be"),
        ]
        for document_data in encoded_documents:
            with self.subTest(document_data=document_data[:4]):
                decoded_text = cyclonedx.decode_xml_document(document_data)
                self.assertEqual(xml_text, decoded_text)

    def test_scanpipe_cyclonedx_get_components(self):
        empty_bom = Bom()
        self.assertEqual([], list(cyclonedx.get_components(empty_bom)))

        components = list(cyclonedx.get_components(self.bom))
        self.assertEqual(3, len(components))

        purls = [component.bom_ref.value for component in components]
        expected = [
            "pkg:pypi/toml@0.10.2?extension=tar.gz",
            "pkg:pypi/fictional@9.10.2",
            "pkg:pypi/billiard@3.6.3.0",
        ]
        self.assertEqual(sorted(expected), (sorted(purls)))

    def test_scanpipe_cyclonedx_get_components_metadata_component_children(self):
        grandchild = Component(name="grandchild", bom_ref="grandchild")
        child = Component(name="child", bom_ref="child", components=[grandchild])
        application = Component(name="application", components=[child])
        top = Component(name="top", bom_ref="top")
        bom = Bom(components=[top])
        bom.metadata.component = application

        component_names = [
            component.name for component in cyclonedx.get_components(bom)
        ]
        self.assertEqual(["child", "grandchild", "top"], sorted(component_names))

    def test_scanpipe_cyclonedx_resolve_license(self):
        license = cdx_license_model.LicenseExpression("OFL-1.1 AND Apache-2.0")
        result = cyclonedx.resolve_license(license)
        expected = "OFL-1.1 AND Apache-2.0"
        self.assertEqual(result, expected)

        license = cdx_license_model.DisjunctiveLicense(id="OFL-1.1")
        result = cyclonedx.resolve_license(license)
        expected = "OFL-1.1"
        self.assertEqual(result, expected)

        license = cdx_license_model.DisjunctiveLicense(name="Apache-2.0")
        result = cyclonedx.resolve_license(license)
        expected = "Apache-2.0"
        self.assertEqual(result, expected)

    def test_scanpipe_cyclonedx_get_declared_licenses(self):
        # This component is using license id and name
        result = cyclonedx.get_declared_licenses(self.component1.licenses)
        expected = "OFL-1.1\nApache-2.0"
        self.assertEqual(result, expected)

        # This component is using license_expression
        result = cyclonedx.get_declared_licenses(self.component2.licenses)
        expected = "BSD-3-Clause"
        self.assertEqual(result, expected)

    def test_scanpipe_cyclonedx_get_checksums(self):
        result = cyclonedx.get_checksums(self.component1)
        expected = {
            "sha256": "806143ae5bfb6a3c6e736a764057db0e6a0e05e338b5630894a5f779cabb4f9b"
        }

        self.assertEqual(result, expected)

    def test_scanpipe_cyclonedx_get_external_references(self):
        result = cyclonedx.get_external_references(self.component1)
        expected = {
            "vcs": ["https://cyclonedx.org/vcs"],
            "issue-tracker": ["https://cyclonedx.org/issue-tracker"],
            "website": ["https://cyclonedx.org/website"],
            "advisories": ["https://cyclonedx.org/advisories"],
            "bom": ["https://cyclonedx.org/bom"],
            "mailing-list": ["https://cyclonedx.org/mailing-list"],
        }

        self.assertEqual(result, expected)

    def test_scanpipe_cyclonedx_get_properties_data(self):
        properties_data = cyclonedx.get_properties_data(self.component3)
        expected = {
            "download_url": "https://download.url/package.zip",
            "filename": "package.zip",
            "homepage_url": "https://home.page",
            "primary_language": "Python",
        }
        self.assertEqual(expected, properties_data)

        resolved_url_property = Property(
            name="ResolvedUrl", value="https://download.url/resolved.tar.gz"
        )
        self.component3.properties.add(resolved_url_property)
        properties_data = cyclonedx.get_properties_data(self.component3)
        # Same result as the "aboutcode:download_url" takes precedence.
        self.assertEqual(expected, properties_data)

        self.component3.properties = {resolved_url_property}
        properties_data = cyclonedx.get_properties_data(self.component3)
        expected = {
            "download_url": "https://download.url/resolved.tar.gz",
        }
        self.assertEqual(expected, properties_data)

    def test_scanpipe_cyclonedx_validate_document(self):
        error = cyclonedx.validate_document(document="{}")
        self.assertIsInstance(error, ValidationError)
        self.assertEqual("'specVersion' is a required property", str(error))

        error = cyclonedx.validate_document(document='{"specVersion": "1.5"}')
        self.assertIsInstance(error, ValidationError)
        self.assertIn("'bomFormat' is a required property", str(error)[:50])

        error = cyclonedx.validate_document(self.bom_json)
        self.assertIsNone(error)

    def test_scanpipe_cyclonedx_component_to_package_data(self):
        expected = {
            "package_uid": "pkg:pypi/toml@0.10.2?extension=tar.gz",
            "name": "toml",
            "extracted_license_statement": "OFL-1.1\nApache-2.0",
            "version": "0.10.2",
            "extra_data": {
                "externalReferences": {
                    "advisories": ["https://cyclonedx.org/advisories"],
                    "bom": ["https://cyclonedx.org/bom"],
                    "issue-tracker": ["https://cyclonedx.org/issue-tracker"],
                    "mailing-list": ["https://cyclonedx.org/mailing-list"],
                    "vcs": ["https://cyclonedx.org/vcs"],
                    "website": ["https://cyclonedx.org/website"],
                },
                "nestedComponents": [
                    "pkg:pypi/billiard@3.6.3.0",
                    "pkg:pypi/fictional@9.10.2",
                ],
            },
            "type": "pypi",
            "qualifiers": "extension=tar.gz",
            "sha256": (
                "806143ae5bfb6a3c6e736a764057db0e6a0e05e338b5630894a5f779cabb4f9b"
            ),
            "homepage_url": "https://cyclonedx.org/website",
        }
        package_data = cyclonedx.cyclonedx_component_to_package_data(self.component1)
        self.assertEqual(expected, package_data)

    def test_scanpipe_cyclonedx_component_to_package_data_encoded_purl_name(self):
        # The purl contains encoded special chars
        purl = PackageURL.from_string("pkg:type/a%3A%2Fb%3Aname@1.0")
        component = Component(name="name", purl=purl)
        package_data = cyclonedx.cyclonedx_component_to_package_data(component)
        expected = {"name": "a:/b:name", "version": "1.0", "type": "type"}
        self.assertEqual(expected, package_data)

    def test_scanpipe_cyclonedx_get_bom_instance_from_file(self):
        input_location = self.data / "laravel-7.12.0" / "bom.1.4.json"
        bom = cyclonedx.get_bom_instance_from_file(input_location)
        self.assertIsInstance(bom, Bom)
        self.assertEqual(62, len(bom.components))
        self.assertEqual(63, len(bom.dependencies))
        root_bom_ref = "cyclonedx/cyclonedx-php-composer-demo-dev-master"
        self.assertEqual(root_bom_ref, str(bom.metadata.component.bom_ref))

    def test_scanpipe_cyclonedx_resolve_cyclonedx_packages(self):
        packages = cyclonedx.resolve_cyclonedx_packages(self.bom_file)
        self.assertEqual(3, len(packages))

        laravel_data_location = self.data / "laravel-7.12.0"
        sboms = {
            # JSON
            "bom.1.2.json": 62,
            "bom.1.3.json": 62,
            "bom.1.4.json": 62,
            "bom.1.5.json": 62,
            "bom.1.6.json": 62,
            "bom.1.7.json": 62,
            # XML
            "bom.1.4.xml": 62,
            "bom.1.5.xml": 62,
            "bom.1.6.xml": 62,
            "bom.1.7.xml": 62,
        }

        for sbom_filename, expected_package_count in sboms.items():
            input_location = laravel_data_location / sbom_filename
            packages = cyclonedx.resolve_cyclonedx_packages(input_location)
            self.assertEqual(expected_package_count, len(packages), msg=input_location)

    def test_scanpipe_cyclonedx_resolve_cyclonedx_packages_dependencies(self):
        input_location = self.data / "laravel-7.12.0" / "bom.1.4.json"
        packages = cyclonedx.resolve_cyclonedx_packages(input_location)
        self.assertEqual(62, len(packages))

        self.assertEqual("asm89/stack-cors-1.3.0.0", packages[0]["package_uid"])
        extra_data = packages[0]["extra_data"]
        expected_depends_on = [
            "symfony/http-foundation-5.4.16.0",
            "symfony/http-kernel-5.4.16.0",
        ]
        self.assertEqual(expected_depends_on, extra_data["depends_on"])

    def test_scanpipe_cyclonedx_resolve_cyclonedx_packages_project_dependencies(self):
        input_location = self.data / "root-dependencies.cdx.json"
        packages = cyclonedx.resolve_cyclonedx_packages(input_location)
        expected = {
            "pkg:npm/framework@2.0.0": {
                "depends_on": ["pkg:npm/utils@3.0.0"],
                "is_project_dependency": True,
            },
            "pkg:npm/utils@3.0.0": {
                "depends_on": ["pkg:npm/leftpad@1.0.0"],
                "is_project_dependency": True,
            },
            "pkg:npm/leftpad@1.0.0": {},
        }
        self.assertEqual(
            expected,
            {
                package["package_uid"]: package.get("extra_data", {})
                for package in packages
            },
        )

        for sbom_filename in ["bom.1.4.json", "bom.1.4.xml"]:
            input_location = self.data / "laravel-7.12.0" / sbom_filename
            packages = cyclonedx.resolve_cyclonedx_packages(input_location)
            project_dependencies = [
                package["package_uid"]
                for package in packages
                if package.get("extra_data", {}).get("is_project_dependency")
            ]
            self.assertEqual(["laravel/laravel-7.12.0.0"], project_dependencies)

        packages = cyclonedx.resolve_cyclonedx_packages(self.bom_file)
        self.assertFalse(
            any(
                "is_project_dependency" in package.get("extra_data", {})
                for package in packages
            )
        )

    def test_scanpipe_cyclonedx_resolve_cyclonedx_packages_repeated_root(self):
        input_location = self.data / "repeated-root-dependencies.cdx.json"
        packages = cyclonedx.resolve_cyclonedx_packages(input_location)
        expected = {
            "pkg:npm/demo@1.0.0": {
                "depends_on": ["pkg:npm/framework@2.0.0"],
                "is_project_dependency": True,
            },
            "pkg:npm/framework@2.0.0": {"depends_on": ["pkg:npm/utils@3.0.0"]},
            "pkg:npm/utils@3.0.0": {},
        }
        self.assertEqual(
            expected,
            {
                package["package_uid"]: package.get("extra_data", {})
                for package in packages
            },
        )

    def test_scanpipe_cyclonedx_resolve_cyclonedx_packages_flat_root(self):
        # A ScanCode.io export: the root lists every component on top of the package
        # dependencies.
        input_location = self.data / "flat-root-dependencies.cdx.json"
        packages = cyclonedx.resolve_cyclonedx_packages(input_location)
        expected = {
            "pkg:npm/framework@2.0.0": {"depends_on": ["pkg:npm/utils@3.0.0"]},
            "pkg:npm/utils@3.0.0": {},
        }
        self.assertEqual(
            expected,
            {
                package["package_uid"]: package.get("extra_data", {})
                for package in packages
            },
        )

        # The same graph from another tool is kept.
        input_location = self.data / "flat-root-dependencies-third-party.cdx.json"
        packages = cyclonedx.resolve_cyclonedx_packages(input_location)
        self.assertEqual(2, len(packages))
        self.assertTrue(
            all(package["extra_data"]["is_project_dependency"] for package in packages)
        )

        # Without package dependencies, the root listing every component is kept.
        input_location = self.data / "asgiref-3.3.0.cdx.json"
        packages = cyclonedx.resolve_cyclonedx_packages(input_location)
        self.assertEqual(2, len(packages))
        self.assertTrue(
            all(package["extra_data"]["is_project_dependency"] for package in packages)
        )

    def test_scanpipe_cyclonedx_resolve_cyclonedx_packages_vulnerabilities(self):
        input_location = self.data / "python-3.13.0-vulnerabilities.cdx.json"
        packages = cyclonedx.resolve_cyclonedx_packages(input_location)
        self.assertEqual(1, len(packages))

        affected_by = packages[0]["affected_by_vulnerabilities"]
        self.assertEqual("CVE-2005-2541", affected_by[0]["advisory_uid"])
        self.assertEqual(
            "Tar 1.15.1 does not properly warn the user when...",
            affected_by[0]["summary"],
        )
        self.assertIn("cdx_vulnerability_data", affected_by[0])
        cdx_vulnerability_data = affected_by[0]["cdx_vulnerability_data"]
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

    def test_scanpipe_cyclonedx_resolve_cyclonedx_packages_legacy_vulnerability_ref(
        self,
    ):
        input_location = self.data / "legacy-urn-cdx-vulnerability.cdx.json"
        packages = cyclonedx.resolve_cyclonedx_packages(input_location)
        self.assertEqual(1, len(packages))

        affected_by = packages[0]["affected_by_vulnerabilities"]
        advisory_uids = [vulnerability["advisory_uid"] for vulnerability in affected_by]
        self.assertEqual(["PYSEC-2023-61"], advisory_uids)

    def test_scanpipe_cyclonedx_resolve_cyclonedx_packages_metadata_children(self):
        for extension in ["json", "xml"]:
            input_location = self.data / f"metadata_component_children.cdx.{extension}"
            packages = cyclonedx.resolve_cyclonedx_packages(input_location)

            self.assertEqual(3, len(packages), msg=extension)
            packages_by_uid = {package["package_uid"]: package for package in packages}
            expected = [
                "pkg:pypi/child@1.0",
                "pkg:pypi/grandchild@2.0",
                "pkg:pypi/top@3.0",
            ]
            self.assertEqual(expected, sorted(packages_by_uid), msg=extension)

            child_package = packages_by_uid["pkg:pypi/child@1.0"]
            affected_by = child_package["affected_by_vulnerabilities"]
            advisory_uids = [
                vulnerability["advisory_uid"] for vulnerability in affected_by
            ]
            self.assertEqual(["CVE-2024-0001"], advisory_uids, msg=extension)

    def test_scanpipe_cyclonedx_resolve_cyclonedx_packages_pre_validation(self):
        # This SBOM includes multiple deserialization issues that are "fixed"
        # by the pre-validation cleanup.
        input_location = self.data / "broken_sbom.json"
        package_data = cyclonedx.resolve_cyclonedx_packages(input_location)
        expected = [{"name": "asgiref", "package_uid": "pkg:pypi/asgiref@3.3.0"}]
        self.assertEqual(expected, package_data)

    def test_scanpipe_cyclonedx_resolve_cyclonedx_packages_missing_components(self):
        input_location = self.data / "missing_components.json"
        package_data = cyclonedx.resolve_cyclonedx_packages(input_location)
        self.assertEqual([], package_data)

    def test_scanpipe_cyclonedx_cleanup_components_properties(self):
        cyclonedx_document_json = {
            "components": [
                {
                    "bom-ref": "pkg:type/name",
                    # Problematic entries for validation
                    "supplier": {"name": ""},
                    "licenses": [{}],
                }
            ]
        }
        results = cyclonedx.cleanup_components_properties(cyclonedx_document_json)
        expected = {"components": [{"bom-ref": "pkg:type/name"}]}
        self.assertEqual(expected, results)

    def test_scanpipe_cyclonedx_delete_ignored_root_properties(self):
        cyclonedx_document_json = {
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": "urn:uuid:b74fe5df-e965-415e-ba65-f38421a0695d",
            "version": 1,
            "metadata": {
                "component": {
                    "bom-ref": "8d3058f3-ec1f-487d-8c5f-b2d3b26cda3e",
                },
            },
            "components": [{"bom-ref": "pkg:type/name"}],
        }
        results = cyclonedx.delete_ignored_root_properties(cyclonedx_document_json)
        self.assertIn("components", results)
        self.assertNotIn("metadata", results)

    def test_scanpipe_cyclonedx_get_minimal_metadata(self):
        self.assertEqual({}, cyclonedx.get_minimal_metadata({}))
        metadata = {"component": {"name": "demo"}}
        self.assertEqual({}, cyclonedx.get_minimal_metadata({"metadata": metadata}))

        metadata = {
            "timestamp": "2024-01-01T00:00:00Z",
            "component": {
                "type": "library",
                "name": "demo",
                "bom-ref": "pkg:npm/demo@1.0.0",
                "licenses": [{}],
            },
        }
        expected = {
            "component": {
                "type": "application",
                "name": "demo",
                "bom-ref": "pkg:npm/demo@1.0.0",
            }
        }
        self.assertEqual(
            expected, cyclonedx.get_minimal_metadata({"metadata": metadata})
        )

        metadata = {"tools": [{"vendor": "nexB", "name": "DejaCode"}, {"version": "1"}]}
        expected = {
            "tools": {"components": [{"type": "application", "name": "DejaCode"}]}
        }
        self.assertEqual(
            expected, cyclonedx.get_minimal_metadata({"metadata": metadata})
        )

        metadata = {
            "tools": {
                "components": [{"type": "application", "name": "cdxgen"}],
                "services": [{"name": "service"}],
            }
        }
        expected = {
            "tools": {
                "components": [
                    {"type": "application", "name": "cdxgen"},
                    {"type": "application", "name": "service"},
                ]
            }
        }
        self.assertEqual(
            expected, cyclonedx.get_minimal_metadata({"metadata": metadata})
        )

        for tools in [{"components": None}, {"components": 1, "services": "x"}, True]:
            metadata = {"tools": tools}
            self.assertEqual({}, cyclonedx.get_minimal_metadata({"metadata": metadata}))

    def test_scanpipe_cyclonedx_add_metadata_component_children(self):
        child = {"bom-ref": "pkg:type/child", "components": [{"bom-ref": "grandchild"}]}
        cyclonedx_document_json = {
            "metadata": {"component": {"bom-ref": "subject", "components": [child]}},
            "components": [{"bom-ref": "pkg:type/top"}],
        }
        results = cyclonedx.add_metadata_component_children(cyclonedx_document_json)
        expected = [{"bom-ref": "pkg:type/top"}, child]
        self.assertEqual(expected, results["components"])
        self.assertEqual(cyclonedx_document_json["metadata"], results["metadata"])

        cyclonedx_document_json = {"metadata": {"component": {"components": [child]}}}
        results = cyclonedx.add_metadata_component_children(cyclonedx_document_json)
        self.assertEqual([child], results["components"])

        cyclonedx_document_json = {"metadata": {"component": {"bom-ref": "subject"}}}
        results = cyclonedx.add_metadata_component_children(cyclonedx_document_json)
        self.assertEqual(cyclonedx_document_json, results)

        results = cyclonedx.add_metadata_component_children({"metadata": None})
        self.assertEqual({"metadata": None}, results)
