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

from unittest import mock

from django.test import TestCase

import requests
from scorecode.models import PackageScore

from scanpipe.pipes import scorecard
from scanpipe.tests import make_mock_response
from scanpipe.tests import make_package
from scanpipe.tests import make_project


class ScanPipeScorecardPipesTest(TestCase):
    @mock.patch("scorecode.ossf_scorecard.fetch_scorecard")
    def test_scanpipe_pipes_scorecard_fetch_packages_scores(self, mock_fetch):
        project = make_project()
        scored_package = make_package(
            project, "pkg:npm/scored@1.0", vcs_url="https://github.com/ossf/scorecard"
        )
        lookalike_package = make_package(
            project,
            "pkg:npm/lookalike@1.0",
            vcs_url="https://github.com.example.org/ossf/scorecard",
        )
        invalid_url_package = make_package(
            project,
            "pkg:npm/invalid-url@1.0",
            vcs_url="https://[github.com/ossf/scorecard",
        )
        mock_fetch.return_value = PackageScore(
            scoring_tool="ossf-scorecard",
            scoring_tool_version="v5.2.1",
            score="8.3",
            scoring_tool_documentation_url="https://github.com/ossf/scorecard",
            score_date="2025-07-24T18:50:16Z",
        )

        scorecard.fetch_packages_scores(project)

        mock_fetch.assert_called_once_with(
            platform="github.com", org="ossf", repo="scorecard"
        )
        self.assertEqual(
            ["8.3"], [score.score for score in scored_package.scores.all()]
        )
        self.assertFalse(lookalike_package.scores.exists())
        self.assertFalse(invalid_url_package.scores.exists())

    @mock.patch("scorecode.ossf_scorecard.fetch_scorecard")
    def test_scanpipe_pipes_scorecard_fetch_packages_scores_error_response(
        self, mock_fetch
    ):
        project = make_project()
        # The packages are processed in uuid order: the failure comes first.
        failed_package = make_package(
            project,
            "pkg:npm/failed@1.0",
            uuid="00000000-0000-0000-0000-000000000001",
            vcs_url="https://github.com/ossf/failed",
        )
        scored_package = make_package(
            project,
            "pkg:npm/scored@1.0",
            uuid="00000000-0000-0000-0000-000000000002",
            vcs_url="https://github.com/ossf/scorecard",
        )
        package_score = PackageScore(score="8.3")
        error_response = make_mock_response(url="", status_code=503)

        def fetch_scorecard(platform, org, repo):
            if repo == "failed":
                raise requests.HTTPError(
                    "503 Server Error: Service Unavailable", response=error_response
                )
            return package_score

        mock_fetch.side_effect = fetch_scorecard

        scorecard.fetch_packages_scores(project)

        self.assertFalse(failed_package.scores.exists())
        self.assertEqual(
            ["8.3"], [score.score for score in scored_package.scores.all()]
        )
        error = project.projectmessages.get()
        self.assertEqual("error", error.severity)
        self.assertEqual(
            "Cannot fetch the OpenSSF Scorecard data: "
            "503 Server Error: Service Unavailable",
            error.description,
        )
        self.assertEqual("fetch_packages_scores", error.model)
        self.assertEqual(failed_package.package_url, error.details["package_url"])
