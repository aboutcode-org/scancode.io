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

import logging
from logging.config import DictConfigurator

from django.conf import settings
from django.test import SimpleTestCase

from scancodeio.console import escape_lines
from scancodeio.console import escape_text


class ScanCodeIOConsoleTest(SimpleTestCase):
    def test_scancodeio_console_escape_text(self):
        self.assertEqual("café/\\x1b\\u202e", escape_text("café/\x1b\u202e"))
        self.assertEqual("a\\n::b", escape_text("a\n::b"))
        self.assertEqual("  : :error::a", escape_text("  ::error::a"))
        self.assertEqual("a # # #vso[b]", escape_text("a ###vso[b]"))
        self.assertEqual("pkg:cpan/Foo::Bar", escape_text("pkg:cpan/Foo::Bar"))
        self.assertEqual("aaa...", escape_text("a" * 4, max_length=3))

    def test_scancodeio_console_escape_lines(self):
        self.assertEqual("a\n: :b\n  c", escape_lines("a\r\n::b\n  c\n"))

    def test_scancodeio_console_logging_formatter(self):
        console_handler = settings.LOGGING["handlers"]["console"]
        formatter_config = settings.LOGGING["formatters"][console_handler["formatter"]]
        configurator = DictConfigurator(settings.LOGGING)
        formatter = configurator.configure_formatter(dict(formatter_config))

        message = "[error] path\n::error::a ##vso[b]"
        record = logging.LogRecord(
            "scanpipe", logging.INFO, "", 1, message, args=None, exc_info=None
        )
        expected = "INFO [error] path\n: :error::a # #vso[b]"
        self.assertEqual(expected, formatter.format(record))
