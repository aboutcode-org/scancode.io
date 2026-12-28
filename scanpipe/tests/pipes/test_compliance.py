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
from scanpipe.pipes.compliance import group_advisories
from scanpipe.pipes.compliance import is_failing_vulnerability
from scanpipe.pipes.compliance import merge_advisories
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
        make_package(
            project,
            package_url="pkg:deb/debian/curl@8.14.1?arch=amd64",
            affected_by_vulnerabilities=[curl_vulnerability],
            datafile_paths=["var/lib/dpkg/status", "var/lib/dpkg/info/curl.list"],
        )
        django_vulnerability = {"advisory_uid": "pypa/django/1", "risk_score": 3.9}
        make_dependency(
            project,
            type="pypi",
            name="django",
            version="5.0",
            dependency_uid="dependency1",
            datafile_resource=make_resource_file(project, "requirements.txt"),
            affected_by_vulnerabilities=[django_vulnerability],
        )
        make_dependency(
            project,
            dependency_uid="dependency2",
            affected_by_vulnerabilities=[django_vulnerability],
        )

        def get_failing_labels(**criteria):
            checked_packages = check_project_vulnerabilities(project, **criteria)
            return [
                label
                for label, checked_package in checked_packages.items()
                if checked_package["vulnerabilities"][0]["is_failing"]
            ]

        with self.assertNumQueries(2):
            checked_packages = check_project_vulnerabilities(project)
        locations = {
            label: checked_package["locations"]
            for label, checked_package in checked_packages.items()
        }
        curl, django = "pkg:deb/debian/curl@8.14.1", "pkg:pypi/django@5.0"
        expected = {
            curl: ["var/lib/dpkg/status"],
            "dependency2": [],
            django: ["requirements.txt"],
        }
        self.assertEqual(expected, locations)
        self.assertEqual(
            [{**merge_advisories([curl_vulnerability]), "is_failing": True}],
            checked_packages[curl]["vulnerabilities"],
        )

        self.assertEqual([curl, "dependency2", django], get_failing_labels())
        failing_labels = get_failing_labels(min_scores={"risk_score": 5.0})
        self.assertEqual([curl], failing_labels)
        self.assertEqual([curl], get_failing_labels(package_types=["deb"]))
        failing_labels = get_failing_labels(excluded_package_types=["pypi"])
        self.assertEqual([curl, "dependency2"], failing_labels)

    def test_scanpipe_compliance_check_project_vulnerabilities_same_package(self):
        project = make_project()
        fixed = {"advisory_uid": "ID-1", "fixed_by_packages": ["pkg:pypi/a@1.1"]}
        not_fixed = {"advisory_uid": "ID-1", "fixed_by_packages": []}
        make_package(
            project,
            package_url="pkg:pypi/a@1.0",
            package_uid="1",
            affected_by_vulnerabilities=[not_fixed],
            datafile_paths=["a.ABOUT"],
        )
        make_package(
            project,
            package_url="pkg:pypi/a@1.0?file_name=a.whl",
            package_uid="2",
            affected_by_vulnerabilities=[fixed],
            datafile_paths=["b.ABOUT"],
        )

        checked_packages = check_project_vulnerabilities(project, only_fixed=True)
        self.assertEqual(["pkg:pypi/a@1.0"], list(checked_packages))
        checked_package = checked_packages["pkg:pypi/a@1.0"]
        self.assertCountEqual(["a.ABOUT", "b.ABOUT"], checked_package["locations"])
        self.assertEqual(1, len(checked_package["vulnerabilities"]))
        self.assertTrue(checked_package["vulnerabilities"][0]["is_failing"])

    def test_scanpipe_compliance_check_project_vulnerabilities_merged_values(self):
        project = make_project()
        advisories = [
            {
                "advisory_id": "PYSEC-1",
                "aliases": ["CVE-1"],
                "risk_score": None,
                "fixed_by_packages": ["pkg:pypi/a@1.1"],
            },
            {
                "advisory_id": "GHSA-1",
                "aliases": ["CVE-1"],
                "risk_score": 2.4,
                "fixed_by_packages": [],
            },
        ]
        make_package(
            project,
            package_url="pkg:pypi/a@1.0",
            affected_by_vulnerabilities=advisories,
        )

        def is_failing(**criteria):
            checked_packages = check_project_vulnerabilities(project, **criteria)
            (vulnerability,) = checked_packages["pkg:pypi/a@1.0"]["vulnerabilities"]
            return vulnerability["is_failing"]

        # The score of an advisory applies to the ones without a score
        self.assertFalse(is_failing(min_scores={"risk_score": 3.0}))
        # The score and the fix are provided by different advisories
        criteria = {"only_fixed": True, "ignore_unscored": True}
        self.assertTrue(is_failing(min_scores={"risk_score": 2.0}, **criteria))

    def test_scanpipe_compliance_group_advisories(self):
        advisories = [
            {"advisory_id": "A", "aliases": ["B", ""]},
            {"advisory_id": "C", "aliases": ["D", ""]},
            {"advisory_id": "D", "aliases": ["B"]},
            {"advisory_uid": "E", "aliases": None},
            {"vulnerability_id": "VCID-1"},
            {"summary": "No identifier", "risk_score": None},
            {"summary": "No identifier", "risk_score": 0.1},
        ]
        merged_identifiers = [
            merge_advisories(group)["identifiers"]
            for group in group_advisories(advisories)
        ]
        expected = [["A", "B", "C", "D"], ["E"], ["VCID-1"], ["unknown"], ["unknown"]]
        self.assertEqual(expected, merged_identifiers)

    def test_scanpipe_compliance_check_project_vulnerabilities_imported_score(self):
        project = make_project()
        purl_data = {"type": "deb", "name": "curl", "version": "8.14.1"}
        make_package(
            project,
            package_url="pkg:deb/curl@8.14.1",
            affected_by_vulnerabilities=[
                {"advisory_id": "CVE-1", "risk_score": None},
            ],
        )
        # The unpinned dependencies are not looked up, those values are imported
        imported = {"advisory_id": "X", "aliases": ["CVE-1"]}
        make_dependency(
            project,
            **purl_data,
            dependency_uid="dependency1",
            affected_by_vulnerabilities=[{**imported, "risk_score": 0.1}],
        )

        checked_packages = check_project_vulnerabilities(
            project, min_scores={"risk_score": 3.0}
        )
        (vulnerability,) = checked_packages["pkg:deb/curl@8.14.1"]["vulnerabilities"]
        self.assertEqual(["CVE-1", "X"], vulnerability["identifiers"])
        self.assertTrue(vulnerability["is_failing"])

    def test_scanpipe_compliance_check_project_vulnerabilities_several_cves(self):
        project = make_project()
        several_cves = {"advisory_id": "X", "aliases": ["CVE-1", "CVE-2"]}
        advisories = [
            {"advisory_id": "CVE-1", "risk_score": None},
            {**several_cves, "risk_score": 0.1},
            {"advisory_id": "CVE-2", "risk_score": 0.2},
            {"advisory_id": "Y", "aliases": ["CVE-2"], "risk_score": None},
        ]
        for package_uid in ["1", "2"]:
            make_package(
                project,
                package_url="pkg:pypi/a@1.0",
                package_uid=package_uid,
                affected_by_vulnerabilities=advisories,
            )

        checked_packages = check_project_vulnerabilities(
            project, min_scores={"risk_score": 3.0}
        )
        vulnerabilities = [
            (vulnerability["identifiers"], vulnerability["is_failing"])
            for vulnerability in checked_packages["pkg:pypi/a@1.0"]["vulnerabilities"]
        ]
        expected = [
            (["CVE-1"], True),
            (["X", "CVE-1", "CVE-2"], False),
            (["CVE-2", "Y"], False),
        ]
        self.assertEqual(expected, vulnerabilities)

    def test_scanpipe_compliance_group_advisories_several_cves(self):
        several_cves = {"advisory_id": "GHSA-X", "aliases": ["CVE-1", "CVE-2"]}
        advisory1 = {"advisory_id": "PYSEC-1", "aliases": ["CVE-1", "GHSA-X"]}
        advisory2 = {"advisory_id": "PYSEC-2", "aliases": ["CVE-2", "GHSA-X"]}
        related_to_both = {"advisory_id": "A", "aliases": ["GHSA-X"]}
        related_to_first = {"advisory_id": "B", "aliases": ["PYSEC-1"]}
        advisories = [
            several_cves,
            advisory1,
            advisory2,
            related_to_both,
            related_to_first,
        ]
        expected = [
            [several_cves],
            [advisory1, related_to_first],
            [advisory2],
            [related_to_both],
        ]
        self.assertEqual(expected, group_advisories(advisories))

    def test_scanpipe_compliance_merge_advisories(self):
        advisories = [
            {
                "advisory_id": "GHSA-1",
                "aliases": ["CVE-2", "CVE-1"],
                "risk_score": "2.5",
                "exploitability": 1.0,
                "is_reachable": "no",
                "fixed_by_packages": [],
                "related_ssvc_trees": [{"decision": "Track"}],
                "resource_url": "javascript:alert(1)",
            },
            {
                "advisory_id": "PYSEC-1",
                "risk_score": 3.6,
                "exploitability": 0.5,
                "ssvc_trees": [{"decision": "Attend"}],
                "resource_url": "https://host/PYSEC-1",
            },
        ]
        expected = {
            "identifiers": ["GHSA-1", "CVE-2", "CVE-1", "PYSEC-1"],
            "risk_score": 3.6,
            "exploitability": 1.0,
            "weighted_severity": 0.0,
            "ssvc_trees": [{"decision": "Track"}, {"decision": "Attend"}],
            "is_reachable": "unknown",
            "fixed_by_packages": None,
            "resource_url": "https://host/PYSEC-1",
        }
        self.assertEqual(expected, merge_advisories(advisories))

        advisories[1]["fixed_by_packages"] = ["pkg:pypi/a@1.1"]
        merged_vulnerability = merge_advisories(advisories)
        self.assertEqual(["pkg:pypi/a@1.1"], merged_vulnerability["fixed_by_packages"])
        merged_vulnerability = merge_advisories(advisories[:1])
        self.assertEqual([], merged_vulnerability["fixed_by_packages"])
        self.assertEqual("no", merged_vulnerability["is_reachable"])
