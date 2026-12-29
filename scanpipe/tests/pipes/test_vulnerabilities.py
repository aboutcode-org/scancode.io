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

from scanpipe.pipes.vulnerabilities import check_project_vulnerabilities
from scanpipe.pipes.vulnerabilities import get_fixed_by_label
from scanpipe.pipes.vulnerabilities import get_report
from scanpipe.pipes.vulnerabilities import group_advisories
from scanpipe.pipes.vulnerabilities import is_failing_vulnerability
from scanpipe.pipes.vulnerabilities import merge_advisories
from scanpipe.tests import make_dependency
from scanpipe.tests import make_package
from scanpipe.tests import make_project
from scanpipe.tests import make_resource_file


def is_failing_advisory(advisory, *args, **criteria):
    vulnerability = merge_advisories([advisory])
    return is_failing_vulnerability(vulnerability, *args, **criteria)


def make_checked_package(label, advisories, locations=(), is_failing=True):
    """Return the ``check_project_vulnerabilities`` result of a package."""
    vulnerabilities = [
        {**merge_advisories(group), "is_failing": is_failing}
        for group in group_advisories(advisories).values()
    ]
    return {
        "label": label,
        "locations": list(locations),
        "vulnerabilities": vulnerabilities,
    }


class ScanPipeVulnerabilitiesPipesTest(TestCase):
    pip_locations = [
        "image/opt/.venv/lib/site-packages/fetchcode/vcs/pip.ABOUT",
        "image/other/pip.ABOUT",
    ]
    pip_pypa_advisory = {
        "advisory_id": "PYSEC-2026-196",
        "aliases": ["CVE-2026-8643"],
        "risk_score": 3.6,
        "exploitability": 0.5,
        "weighted_severity": 7.2,
        "ssvc_trees": [{"decision": "Track"}],
        "fixed_by_packages": ["pkg:pypi/pip@26.2"],
    }
    pip_github_advisory = {
        "advisory_id": "GHSA-wf93-45jw-7689",
        "aliases": ["CVE-2026-8643"],
        "risk_score": 2.5,
        "exploitability": 1.0,
        "ssvc_trees": [{"decision": "Attend"}],
        "fixed_by_packages": ["pkg:pypi/pip@26.1.2?file_name=pip.whl"],
    }
    pip_low_advisory = {
        "advisory_id": "PYSEC-2026-1796",
        "risk_score": 0.9,
        "fixed_by_packages": [],
    }
    curl_advisory = {
        "advisory_id": "CVE-2025-10966",
        "risk_score": None,
        "exploitability": 0.5,
        "weighted_severity": 0.0,
        "fixed_by_packages": ["pkg:deb/debian/curl@8.24.0~rc2-1?distro=trixie"],
    }
    packages = [
        make_checked_package(
            "pkg:deb/debian/curl@8.14.1-2%2Bdeb13u7",
            [curl_advisory, {"advisory_id": "CVE-2025-14017"}],
            locations=["layer/var/lib/dpkg/status"],
            is_failing=False,
        ),
        make_checked_package(
            "pkg:deb/debian/attr@1:2.5.2-3",
            [{"advisory_id": "CVE-2026-54371"}],
            is_failing=False,
        ),
        make_checked_package(
            "pkg:pypi/pip@24.2",
            [pip_low_advisory, pip_pypa_advisory, pip_github_advisory],
            locations=pip_locations,
        ),
    ]
    packages[2]["vulnerabilities"][0]["is_failing"] = False

    def test_scanpipe_vulnerabilities_is_failing_vulnerability_min_scores(self):
        vulnerability = {
            "risk_score": 3.9,
            "exploitability": 0.5,
            "weighted_severity": 7.8,
        }
        self.assertTrue(is_failing_advisory(vulnerability))

        min_scores = {"risk_score": 3.9}
        self.assertTrue(is_failing_advisory(vulnerability, min_scores))
        min_scores = {"risk_score": 4.0}
        self.assertFalse(is_failing_advisory(vulnerability, min_scores))

        # All the criteria need to match
        min_scores = {"weighted_severity": 7.0, "exploitability": 0.5}
        self.assertTrue(is_failing_advisory(vulnerability, min_scores))
        min_scores = {"weighted_severity": 7.0, "exploitability": 1.0}
        self.assertFalse(is_failing_advisory(vulnerability, min_scores))

    def test_scanpipe_vulnerabilities_is_failing_vulnerability_min_ssvc_decision(self):
        vulnerability = {"ssvc_trees": [{"decision": "Track*"}]}

        for decision in ["Track", "Track*"]:
            self.assertTrue(
                is_failing_advisory(vulnerability, min_ssvc_decision=decision)
            )

        for decision in ["Attend", "Act"]:
            self.assertFalse(
                is_failing_advisory(vulnerability, min_ssvc_decision=decision)
            )

    def test_scanpipe_vulnerabilities_is_failing_vulnerability_unscored(self):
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
            self.assertTrue(is_failing_advisory(vulnerability, **criteria))
            self.assertFalse(
                is_failing_advisory(vulnerability, ignore_unscored=True, **criteria)
            )

        min_scores = {"exploitability": 0.5}
        self.assertTrue(
            is_failing_advisory(vulnerability, min_scores, ignore_unscored=True)
        )

    def test_scanpipe_vulnerabilities_is_failing_vulnerability_paginated_data(self):
        # Shape of the advisories fetched from the affected_by_vulnerabilities_url
        vulnerability = {
            "risk_score": "3.9",
            "exploitability": "0.5",
            "weighted_severity": "0.0",
            "fixed_by_packages": ["pkg:deb/debian/linux@6.12.122-1?distro=trixie"],
            "related_ssvc_trees": [{"decision": "Act"}],
        }

        min_scores = {"risk_score": 3.9}
        self.assertTrue(is_failing_advisory(vulnerability, min_scores))
        min_scores = {"risk_score": 4.0}
        self.assertFalse(is_failing_advisory(vulnerability, min_scores))

        min_scores = {"weighted_severity": 7.0}
        self.assertTrue(is_failing_advisory(vulnerability, min_scores))
        self.assertFalse(
            is_failing_advisory(vulnerability, min_scores, ignore_unscored=True)
        )

        self.assertTrue(
            is_failing_advisory(
                vulnerability, min_ssvc_decision="Act", ignore_unscored=True
            )
        )

    def test_scanpipe_vulnerabilities_is_failing_vulnerability_only_fixed(self):
        vulnerability = {"fixed_by_packages": ["pkg:pypi/django@5.0.7"]}
        self.assertTrue(is_failing_advisory(vulnerability, only_fixed=True))

        vulnerability = {"fixed_by_packages": []}
        self.assertFalse(is_failing_advisory(vulnerability, only_fixed=True))
        self.assertTrue(is_failing_advisory(vulnerability))

        # The fixes are unknown, for example when loaded from an SBOM
        self.assertTrue(is_failing_advisory({}, only_fixed=True))

    def test_scanpipe_vulnerabilities_check_project_vulnerabilities(self):
        project = make_project()
        self.assertEqual([], check_project_vulnerabilities(project))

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
            return [
                package["label"]
                for package in check_project_vulnerabilities(project, **criteria)
                if package["vulnerabilities"][0]["is_failing"]
            ]

        with self.assertNumQueries(2):
            packages = check_project_vulnerabilities(project)
        locations = {package["label"]: package["locations"] for package in packages}
        curl, django = "pkg:deb/debian/curl@8.14.1", "pkg:pypi/django@5.0"
        expected = {
            curl: ["var/lib/dpkg/status"],
            "dependency2": [],
            django: ["requirements.txt"],
        }
        self.assertEqual(expected, locations)
        self.assertEqual(
            [{**merge_advisories([curl_vulnerability]), "is_failing": True}],
            packages[0]["vulnerabilities"],
        )

        self.assertEqual([curl, "dependency2", django], get_failing_labels())
        failing_labels = get_failing_labels(min_scores={"risk_score": 5.0})
        self.assertEqual([curl], failing_labels)
        failing_labels = get_failing_labels(excluded_package_types=["pypi"])
        self.assertEqual([curl, "dependency2"], failing_labels)

    def test_scanpipe_vulnerabilities_check_project_vulnerabilities_same_package(self):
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

        (checked_package,) = check_project_vulnerabilities(project, only_fixed=True)
        self.assertEqual("pkg:pypi/a@1.0", checked_package["label"])
        self.assertEqual(["a.ABOUT", "b.ABOUT"], checked_package["locations"])
        (vulnerability,) = checked_package["vulnerabilities"]
        self.assertTrue(vulnerability["is_failing"])

    def test_scanpipe_vulnerabilities_check_project_vulnerabilities_source_package(
        self,
    ):
        project = make_project()
        for name in ["libsqlite3-0", "libsqlite3-dev"]:
            make_package(
                project,
                package_url=f"pkg:deb/debian/{name}@3.46.1-7?arch=amd64",
                source_packages=["pkg:deb/debian/sqlite3"],
                affected_by_vulnerabilities=[{"advisory_id": "CVE-1"}],
            )

        (checked_package,) = check_project_vulnerabilities(project)
        self.assertEqual("pkg:deb/debian/sqlite3@3.46.1-7", checked_package["label"])
        self.assertEqual(1, len(checked_package["vulnerabilities"]))

    def test_scanpipe_vulnerabilities_check_project_vulnerabilities_merged_values(self):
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
            (checked_package,) = check_project_vulnerabilities(project, **criteria)
            (vulnerability,) = checked_package["vulnerabilities"]
            return vulnerability["is_failing"]

        # The score of an advisory applies to the ones without a score
        self.assertFalse(is_failing(min_scores={"risk_score": 3.0}))
        # The score and the fix are provided by different advisories
        criteria = {"only_fixed": True, "ignore_unscored": True}
        self.assertTrue(is_failing(min_scores={"risk_score": 2.0}, **criteria))

    def test_scanpipe_vulnerabilities_check_project_vulnerabilities_imported_score(
        self,
    ):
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

        (checked_package,) = check_project_vulnerabilities(
            project, min_scores={"risk_score": 3.0}
        )
        (vulnerability,) = checked_package["vulnerabilities"]
        self.assertEqual(["CVE-1", "X"], vulnerability["identifiers"])
        self.assertTrue(vulnerability["is_failing"])

    def test_scanpipe_vulnerabilities_group_advisories(self):
        cve1_pypa = {"advisory_id": "PYSEC-1", "aliases": ["CVE-1", "GHSA-1"]}
        cve1_github = {"advisory_id": "GHSA-1", "aliases": ["CVE-1"]}
        several_cves = {"advisory_id": "GHSA-2", "aliases": ["CVE-1", "CVE-2"]}
        cve2 = {"advisory_id": "CVE-2", "aliases": ["GHSA-2"]}
        cve2_debian = {"advisory_id": "linux/CVE-2", "aliases": []}
        no_cve = {"advisory_uid": "A", "aliases": ["B"]}
        same_no_cve = {"vulnerability_id": "B", "aliases": ["A"]}
        advisories = [
            cve1_pypa,
            several_cves,
            cve1_github,
            cve2,
            cve2_debian,
            no_cve,
            same_no_cve,
        ]
        expected = [
            [cve1_pypa, cve1_github],
            [several_cves],
            [cve2, cve2_debian],
            [no_cve, same_no_cve],
        ]
        self.assertEqual(expected, list(group_advisories(advisories).values()))

    def test_scanpipe_vulnerabilities_merge_advisories(self):
        advisories = [
            {
                "advisory_id": "GHSA-1",
                "aliases": ["CVE-1"],
                "risk_score": "2.5",
                "exploitability": 1.0,
                "fixed_by_packages": [],
                "related_ssvc_trees": [{"decision": "Track"}, {"decision": "Other"}],
            },
            {
                "advisory_id": "PYSEC-1",
                "aliases": ["CVE-1"],
                "risk_score": 3.6,
                "exploitability": 0.5,
                "ssvc_trees": [{"decision": "Attend"}],
            },
        ]
        expected = {
            "identifiers": ["CVE-1", "GHSA-1", "PYSEC-1"],
            "risk_score": 3.6,
            "exploitability": 1.0,
            "weighted_severity": 0.0,
            "ssvc_decision": "Attend",
            "fixed_by_packages": [],
            "has_unknown_fixes": True,
        }
        self.assertEqual(expected, merge_advisories(advisories))

        vulnerability = merge_advisories([{"advisory_id": "linux/CVE-1"}])
        self.assertEqual(["CVE-1", "linux/CVE-1"], vulnerability["identifiers"])

        advisories[1]["fixed_by_packages"] = ["pkg:pypi/a@1.1"]
        vulnerability = merge_advisories(advisories)
        self.assertEqual(["pkg:pypi/a@1.1"], vulnerability["fixed_by_packages"])
        self.assertFalse(vulnerability["has_unknown_fixes"])
        vulnerability = merge_advisories(advisories[:1])
        self.assertFalse(vulnerability["has_unknown_fixes"])

    def test_scanpipe_vulnerabilities_get_fixed_by_label(self):
        def get_label(fixed_by_packages):
            advisory = {"advisory_id": "A", "fixed_by_packages": fixed_by_packages}
            return get_fixed_by_label(merge_advisories([advisory]), "pkg:pypi/a@1.0")

        self.assertEqual("fix unknown", get_label(None))
        self.assertEqual("no fix", get_label([]))
        self.assertEqual("no fix", get_label(["pkg:deb/debian/a@0?distro=sid"]))
        fixes = [
            "pkg:pypi/other@2.0",
            "pkg:pypi/a@0?b=c",
            "pkg:pypi/a@1.3",
            "pkg:pypi/a@1.2%2Bfix?b=c",
        ]
        expected = "fixed by 1.2+fix, 1.3, pkg:pypi/other@2.0"
        self.assertEqual(expected, get_label(fixes))

    def test_scanpipe_vulnerabilities_get_report(self):
        expected = """\
Failing vulnerabilities: 1 of 5, in 1 of 3 packages
Criteria: risk score >= 3

pkg:pypi/pip@24.2
  found in: .../site-packages/fetchcode/vcs/pip.ABOUT (+1)
  CVE-2026-8643  risk 3.6  fixed by 26.1.2, 26.2  PYSEC-2026-196, GHSA-wf93-45jw-7689

Other vulnerabilities: 4, in 3 packages
  pkg:pypi/pip@24.2                       1  max risk 0.9
  pkg:deb/debian/curl@8.14.1-2%2Bdeb13u7  2  no score
  pkg:deb/debian/attr@1:2.5.2-3           1  no score"""
        self.assertEqual(expected, get_report(self.packages, "risk score >= 3"))

    def test_scanpipe_vulnerabilities_get_report_show_details(self):
        report = get_report(self.packages, "risk score >= 3", show_details=True)
        expected = """\
Other vulnerabilities: 4, in 3 packages
pkg:pypi/pip@24.2
  found in: image/opt/.venv/lib/site-packages/fetchcode/vcs/pip.ABOUT
  found in: image/other/pip.ABOUT
  PYSEC-2026-1796  risk 0.9  no exploitability   no weighted severity  \
no SSVC  no fix
pkg:deb/debian/curl@8.14.1-2%2Bdeb13u7
  found in: layer/var/lib/dpkg/status
  CVE-2025-10966   no score  exploitability 0.5  no weighted severity  \
no SSVC  fixed by 8.24.0~rc2-1
  CVE-2025-14017   no score  no exploitability   no weighted severity  \
no SSVC  fix unknown
pkg:deb/debian/attr@1:2.5.2-3
  CVE-2026-54371   no score  no exploitability   no weighted severity  \
no SSVC  fix unknown"""
        self.assertIn("  weighted severity 7.2  SSVC Attend  ", report)
        self.assertEqual(expected, report[report.index("Other vulnerabilities") :])

    def test_scanpipe_vulnerabilities_get_report_escape(self):
        vulnerability = {"advisory_id": "::error::x\n###vso[task]\x1b[2J"}
        locations = ["##[group]", "café/Foo::Bar\u202e"]
        package = make_checked_package("::add-mask::x", [vulnerability], locations)
        report = get_report([package], "none")
        expected = """\
: :add-mask::x
  found in: # #[group] (+1)
  : :error::x\\n# # #vso[task]\\x1b[2J  no score  fix unknown"""
        self.assertEqual(expected, report.split("\n\n")[1])

        report = get_report([package], "none", show_details=True)
        self.assertIn("  found in: café/Foo::Bar\\u202e\n", report)
