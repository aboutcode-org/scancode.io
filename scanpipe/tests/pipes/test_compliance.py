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

from django.test import TestCase

from scanpipe.models import CodebaseResource
from scanpipe.pipes.compliance import check_project_vulnerabilities
from scanpipe.pipes.compliance import flag_compliance_files
from scanpipe.pipes.compliance import get_project_compliance_alerts
from scanpipe.pipes.compliance import get_ssvc_decision
from scanpipe.pipes.compliance import is_failing_vulnerability
from scanpipe.tests import make_dependency
from scanpipe.tests import make_package
from scanpipe.tests import make_project
from scanpipe.tests import make_resource_directory
from scanpipe.tests import make_resource_file


class ScanPipeCompliancePipesTest(TestCase):
    def test_scanpipe_compliance_flag_compliance_files(self):
        project = make_project()
        licenses_dir = make_resource_directory(
            project, "licenses", rootfs_path="/licenses"
        )
        license_file = make_resource_file(
            project, "licenses/mit.txt", rootfs_path="/licenses/mit.txt"
        )
        source_file = make_resource_file(
            project, "sourcemirror/a.tar", rootfs_path="/sourcemirror/a.tar"
        )
        sibling_file = make_resource_file(
            project, "licenses-tool/main.py", rootfs_path="/licenses-tool/main.py"
        )

        flag_compliance_files(project)
        licenses_dir.refresh_from_db()
        license_file.refresh_from_db()
        source_file.refresh_from_db()
        sibling_file.refresh_from_db()
        self.assertEqual("compliance-licenses", licenses_dir.status)
        self.assertEqual("compliance-licenses", license_file.status)
        self.assertEqual("compliance-sourcemirror", source_file.status)
        self.assertEqual("", sibling_file.status)

    def test_scanpipe_compliance_get_project_compliance_alerts(self):
        project = make_project()
        make_resource_file(
            project,
            path="path/",
            compliance_alert=CodebaseResource.Compliance.WARNING,
        )
        make_package(
            project,
            package_url="pkg:generic/name@1.0",
            compliance_alert=CodebaseResource.Compliance.ERROR,
        )

        compliance_alerts = get_project_compliance_alerts(project)
        expected = {"packages": {"error": ["pkg:generic/name@1.0"]}}
        self.assertEqual(expected, compliance_alerts)

        compliance_alerts = get_project_compliance_alerts(project, fail_level="warning")
        expected = {
            "packages": {"error": ["pkg:generic/name@1.0"]},
            "resources": {"warning": ["path/"]},
        }
        self.assertEqual(expected, compliance_alerts)

        # Testing the compliance alert ordering by severity
        make_resource_file(
            project,
            path="path2/",
            compliance_alert=CodebaseResource.Compliance.ERROR,
        )
        make_package(
            project,
            package_url="pkg:generic/name@2.0",
            compliance_alert=CodebaseResource.Compliance.ERROR,
        )
        make_package(
            project,
            package_url="pkg:generic/name@3.0",
            compliance_alert=CodebaseResource.Compliance.MISSING,
        )
        compliance_alerts = get_project_compliance_alerts(project, fail_level="missing")
        expected = {
            "packages": {
                "error": ["pkg:generic/name@1.0", "pkg:generic/name@2.0"],
                "missing": ["pkg:generic/name@3.0"],
            },
            "resources": {"error": ["path2/"], "warning": ["path/"]},
        }
        self.assertEqual(expected, compliance_alerts)

    def test_scanpipe_compliance_get_ssvc_decision(self):
        self.assertEqual("", get_ssvc_decision({}))
        self.assertEqual("", get_ssvc_decision({"ssvc_trees": None}))
        self.assertEqual("", get_ssvc_decision({"ssvc_trees": [{"decision": "Other"}]}))

        ssvc_trees = [{"decision": "Attend"}, {"decision": "Track"}]
        self.assertEqual("Attend", get_ssvc_decision({"ssvc_trees": ssvc_trees}))

    def test_scanpipe_compliance_is_failing_vulnerability_min_scores(self):
        vulnerability = {
            "risk_score": 3.9,
            "exploitability": 0.5,
            "weighted_severity": 7.8,
        }
        self.assertTrue(is_failing_vulnerability(vulnerability))

        min_scores = {"risk_score": 3.9}
        self.assertTrue(is_failing_vulnerability(vulnerability, min_scores))
        min_scores = {"risk_score": 4.0}
        self.assertFalse(is_failing_vulnerability(vulnerability, min_scores))

        # All the criteria need to match
        min_scores = {"weighted_severity": 7.0, "exploitability": 0.5}
        self.assertTrue(is_failing_vulnerability(vulnerability, min_scores))
        min_scores = {"weighted_severity": 7.0, "exploitability": 1.0}
        self.assertFalse(is_failing_vulnerability(vulnerability, min_scores))

    def test_scanpipe_compliance_is_failing_vulnerability_min_ssvc_decision(self):
        vulnerability = {"ssvc_trees": [{"decision": "Track*"}]}

        for decision in ["Track", "Track*"]:
            self.assertTrue(
                is_failing_vulnerability(vulnerability, min_ssvc_decision=decision)
            )

        for decision in ["Attend", "Act"]:
            self.assertFalse(
                is_failing_vulnerability(vulnerability, min_ssvc_decision=decision)
            )

    def test_scanpipe_compliance_is_failing_vulnerability_unscored(self):
        # Values provided by VulnerableCode for the Debian advisories
        vulnerability = {
            "risk_score": None,
            "exploitability": 0.5,
            "weighted_severity": 0.0,
            "ssvc_trees": [],
        }

        unscored_criteria = [
            {"min_scores": {"risk_score": 7.0}},
            {"min_scores": {"weighted_severity": 7.0}},
            {"min_ssvc_decision": "Act"},
        ]
        for criteria in unscored_criteria:
            self.assertTrue(is_failing_vulnerability(vulnerability, **criteria))
            self.assertFalse(
                is_failing_vulnerability(
                    vulnerability, ignore_unscored=True, **criteria
                )
            )

        min_scores = {"exploitability": 0.5}
        self.assertTrue(
            is_failing_vulnerability(vulnerability, min_scores, ignore_unscored=True)
        )

    def test_scanpipe_compliance_is_failing_vulnerability_paginated_data(self):
        # Shape of the advisories fetched from the affected_by_vulnerabilities_url
        vulnerability = {
            "risk_score": "3.9",
            "exploitability": "0.5",
            "weighted_severity": "0.0",
            "fixed_by_packages": ["pkg:deb/debian/linux@6.12.122-1?distro=trixie"],
            "related_ssvc_trees": [{"decision": "Act"}],
        }

        min_scores = {"risk_score": 3.9}
        self.assertTrue(is_failing_vulnerability(vulnerability, min_scores))
        min_scores = {"risk_score": 4.0}
        self.assertFalse(is_failing_vulnerability(vulnerability, min_scores))

        min_scores = {"weighted_severity": 7.0}
        self.assertTrue(is_failing_vulnerability(vulnerability, min_scores))
        self.assertFalse(
            is_failing_vulnerability(vulnerability, min_scores, ignore_unscored=True)
        )

        self.assertTrue(
            is_failing_vulnerability(
                vulnerability, min_ssvc_decision="Act", ignore_unscored=True
            )
        )

    def test_scanpipe_compliance_is_failing_vulnerability_unreachable(self):
        for is_reachable in ["yes", "unknown"]:
            vulnerability = {"is_reachable": is_reachable}
            self.assertTrue(
                is_failing_vulnerability(vulnerability, exclude_unreachable=True)
            )

        self.assertTrue(is_failing_vulnerability({}, exclude_unreachable=True))
        vulnerability = {"is_reachable": "no"}
        self.assertTrue(is_failing_vulnerability(vulnerability))
        self.assertFalse(
            is_failing_vulnerability(vulnerability, exclude_unreachable=True)
        )

    def test_scanpipe_compliance_is_failing_vulnerability_only_fixed(self):
        vulnerability = {"fixed_by_packages": ["pkg:pypi/django@5.0.7"]}
        self.assertTrue(is_failing_vulnerability(vulnerability, only_fixed=True))

        vulnerability = {"fixed_by_packages": []}
        self.assertFalse(is_failing_vulnerability(vulnerability, only_fixed=True))
        self.assertTrue(is_failing_vulnerability(vulnerability))

        # The fixes are unknown, for example when loaded from an SBOM
        self.assertTrue(is_failing_vulnerability({}, only_fixed=True))

    def test_scanpipe_compliance_check_project_vulnerabilities(self):
        project = make_project()
        self.assertEqual({}, check_project_vulnerabilities(project))

        curl_vulnerability = {"advisory_uid": "debian/curl/1", "risk_score": 9.0}
        curl = make_package(
            project,
            package_url="pkg:deb/debian/curl@8.14.1",
            affected_by_vulnerabilities=[curl_vulnerability],
        )
        django_vulnerability = {"advisory_uid": "pypa/django/1", "risk_score": 3.9}
        django = make_dependency(
            project,
            type="pypi",
            name="django",
            version="5.0",
            dependency_uid="dependency1",
            affected_by_vulnerabilities=[django_vulnerability],
        )

        expected = {
            "debian/curl/1": [(curl, curl_vulnerability, True)],
            "pypa/django/1": [(django, django_vulnerability, True)],
        }
        self.assertEqual(expected, check_project_vulnerabilities(project))

        expected = {
            "debian/curl/1": [(curl, curl_vulnerability, True)],
            "pypa/django/1": [(django, django_vulnerability, False)],
        }
        entries = check_project_vulnerabilities(project, min_scores={"risk_score": 5.0})
        self.assertEqual(expected, entries)
        entries = check_project_vulnerabilities(project, package_types=["deb"])
        self.assertEqual(expected, entries)
        entries = check_project_vulnerabilities(
            project, excluded_package_types=["pypi"]
        )
        self.assertEqual(expected, entries)

    def test_scanpipe_compliance_check_project_vulnerabilities_by_package(self):
        project = make_project()
        not_fixed = {"advisory_uid": "ID-1", "fixed_by_packages": []}
        package_a = make_package(
            project,
            package_url="pkg:maven/org/a@1.0",
            affected_by_vulnerabilities=[not_fixed],
        )
        fixed = {"advisory_uid": "ID-1", "fixed_by_packages": ["pkg:maven/org/b@1.1"]}
        package_b = make_package(
            project,
            package_url="pkg:maven/org/b@1.0",
            affected_by_vulnerabilities=[fixed],
        )

        entries = check_project_vulnerabilities(project, only_fixed=True)
        expected = {"ID-1": [(package_a, not_fixed, False), (package_b, fixed, True)]}
        self.assertEqual(expected, entries)

    def test_scanpipe_compliance_check_project_vulnerabilities_no_advisory_uid(self):
        project = make_project()
        legacy = {"vulnerability_id": "VCID-1"}
        no_identifier = {"summary": "No identifier"}
        package = make_package(
            project,
            package_url="pkg:pypi/django@5.0",
            affected_by_vulnerabilities=[legacy, no_identifier],
        )

        expected = {
            "VCID-1": [(package, legacy, True)],
            "unknown": [(package, no_identifier, True)],
        }
        self.assertEqual(expected, check_project_vulnerabilities(project))
