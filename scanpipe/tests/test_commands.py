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

import datetime
import json
import socket
import tempfile
import uuid
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest import mock

from django.apps import apps
from django.contrib.auth import get_user_model
from django.core.exceptions import ObjectDoesNotExist
from django.core.management import CommandError
from django.core.management import call_command
from django.core.management.base import BaseCommand
from django.test import TestCase
from django.test import override_settings
from django.utils import timezone

import openpyxl
from scancode_config import __version__ as scancode_toolkit_version

from scancodeio import __version__ as scancodeio_version
from scancodeio import command_line
from scanpipe.management import commands
from scanpipe.management.commands.run import Command as RunCommand
from scanpipe.models import CodebaseResource
from scanpipe.models import DiscoveredPackage
from scanpipe.models import Project
from scanpipe.models import Run
from scanpipe.models import WebhookSubscription
from scanpipe.pipes import flag
from scanpipe.pipes import purldb
from scanpipe.tests import filter_warnings
from scanpipe.tests import make_dependency
from scanpipe.tests import make_mock_response
from scanpipe.tests import make_package
from scanpipe.tests import make_project
from scanpipe.tests import make_resource_file

scanpipe_app = apps.get_app_config("scanpipe")


def task_success(run_pk, start_next_run=True):
    run = Run.objects.get(pk=run_pk)
    run.task_exitcode = 0
    run.save()


def task_failure(run_pk, start_next_run=True):
    run = Run.objects.get(pk=run_pk)
    run.task_output = "Error log"
    run.task_exitcode = 1
    run.save()


def raise_interrupt(run_pk, start_next_run=True):
    raise KeyboardInterrupt


class ScanPipeManagementCommandTest(TestCase):
    data = Path(__file__).parent / "data"
    pipeline_name = "analyze_docker_image"
    pipeline_class = scanpipe_app.pipelines.get(pipeline_name)

    def test_scanpipe_management_command_line_version(self):
        output = StringIO()
        with mock.patch("sys.argv", ["scanpipe", "--version"]):
            with redirect_stdout(output), self.assertRaises(SystemExit) as context:
                command_line()

        self.assertEqual(0, context.exception.code)
        expected = (
            f"ScanCode.io version: {scancodeio_version}\n"
            f"ScanCode-toolkit version: v{scancode_toolkit_version}\n"
        )
        self.assertEqual(expected, output.getvalue())

    def test_scanpipe_management_command_create_project_base(self):
        out = StringIO()

        expected = "Error: the following arguments are required: name"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("create-project")

        call_command("create-project", "my_project", stdout=out)
        self.assertIn("Project my_project created", out.getvalue())
        self.assertTrue(Project.objects.get(name="my_project"))

        expected = "Project with this Name already exists."
        with self.assertRaisesMessage(CommandError, expected):
            call_command("create-project", "my_project")

    def test_scanpipe_management_command_create_project_verbosity(self):
        out = StringIO()
        call_command("create-project", "my_project", verbosity=0, stdout=out)
        self.assertEqual("", out.getvalue())
        self.assertTrue(Project.objects.get(name="my_project"))

    def test_scanpipe_management_command_create_project_labels(self):
        out = StringIO()
        options = ["--label", "label1", "--label", "label2"]

        call_command("create-project", "my_project", *options, stdout=out)
        self.assertIn("Project my_project created", out.getvalue())
        project = Project.objects.get(name="my_project")
        self.assertEqual(["label1", "label2"], project.labels)

    def test_scanpipe_management_command_create_project_notes(self):
        out = StringIO()
        notes = "Some notes about my project"
        options = ["--notes", notes]

        call_command("create-project", "my_project", *options, stdout=out)
        self.assertIn("Project my_project created", out.getvalue())
        project = Project.objects.get(name="my_project")
        self.assertEqual(notes, project.notes)

    def test_scanpipe_management_command_create_project_pipelines(self):
        out = StringIO()

        options = ["--pipeline", "non-existing"]
        expected = "non-existing is not a valid pipeline"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("create-project", "my_project", *options)

        options = [
            "--pipeline",
            self.pipeline_name,
            "--pipeline",
            "analyze_root_filesystem_or_vm_image:group1,group2",
            "--pipeline",
            "scan_package",  # old name backward compatibility
        ]
        call_command("create-project", "my_project", *options, stdout=out)
        self.assertIn("Project my_project created", out.getvalue())
        project = Project.objects.get(name="my_project")
        expected = [
            self.pipeline_name,
            "analyze_root_filesystem_or_vm_image",
            "scan_single_package",
        ]
        self.assertEqual(expected, project.pipelines)
        run = project.runs.get(pipeline_name="analyze_root_filesystem_or_vm_image")
        self.assertEqual(["group1", "group2"], run.selected_groups)

    def test_scanpipe_management_command_create_project_inputs(self):
        out = StringIO()

        options = ["--input-file", "non-existing"]
        expected = "non-existing not found or not a file"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("create-project", "my_project", *options)

        parent_path = Path(__file__).parent
        options = [
            "--input-file",
            str(parent_path / "test_commands.py"),
            "--input-file",
            str(parent_path / "test_models.py:tag"),
        ]
        call_command("create-project", "my_project", *options, stdout=out)
        self.assertIn("Project my_project created", out.getvalue())
        project = Project.objects.get(name="my_project")
        expected = sorted(["test_commands.py", "test_models.py"])
        self.assertEqual(expected, sorted(project.input_files))
        tagged_source = project.inputsources.get(filename="test_models.py")
        self.assertEqual("tag", tagged_source.tag)

    def test_scanpipe_management_command_create_project_purl_from_input_url(self):
        lodash_url = "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"

        # Single URL -> purl auto-filled
        call_command(
            "create-project",
            "purl-project",
            "--input-url",
            lodash_url,
            stdout=StringIO(),
        )
        project = Project.objects.get(name="purl-project")
        self.assertEqual("pkg:npm/lodash@4.17.21", project.purl)

        # Multiple URLs -> no auto-fill
        call_command(
            "create-project",
            "multi-url-project",
            "--input-url",
            lodash_url,
            "--input-url",
            "https://registry.npmjs.org/react/-/react-18.0.0.tgz",
            stdout=StringIO(),
        )
        project2 = Project.objects.get(name="multi-url-project")
        self.assertEqual("", project2.purl)

    def test_scanpipe_management_command_create_project_execute(self):
        options = ["--execute"]
        expected = "The --execute option requires one or more pipelines."
        with self.assertRaisesMessage(CommandError, expected):
            call_command("create-project", "my_project", *options)

        pipeline = "load_inventory"
        options = [
            "--pipeline",
            pipeline,
            "--execute",
        ]

        out = StringIO()
        with mock.patch("scanpipe.tasks.execute_pipeline_task", task_success):
            call_command("create-project", "my_project", *options, stdout=out)

        self.assertIn("Project my_project created", out.getvalue())
        self.assertIn(f"Start the {pipeline} pipeline execution...", out.getvalue())
        self.assertIn("successfully executed on project my_project", out.getvalue())

        options.append("--async")
        out = StringIO()
        expected = "SCANCODEIO_ASYNC=False is not compatible with --async option."
        with override_settings(SCANPIPE={"ASYNC": False}):
            with self.assertRaisesMessage(CommandError, expected):
                call_command("create-project", "other_project", *options, stdout=out)
        self.assertIn(
            "Project other_project created with work directory", out.getvalue()
        )

    @override_settings(
        SCANPIPE={"GLOBAL_WEBHOOK": {"target_url": "https://webhook.url"}}
    )
    @mock.patch.object(Project, "setup_global_webhook")
    def test_scanpipe_management_command_create_project_no_global_webhook(
        self, mock_setup_webhook
    ):
        out = StringIO()
        options = ["--no-global-webhook"]
        call_command("create-project", "my_project", *options, stdout=out)
        self.assertIn("Project my_project created", out.getvalue())
        mock_setup_webhook.assert_not_called()

        options = []
        call_command("create-project", "my_project_v2", *options, stdout=out)
        self.assertIn("Project my_project_v2 created", out.getvalue())
        mock_setup_webhook.assert_called()

    def test_scanpipe_management_command_batch_create(self):
        expected = "You must provide either --input-directory or --input-list as input."
        with self.assertRaisesMessage(CommandError, expected):
            call_command("batch-create")

        input_directory = self.data / "commands" / "batch-create-directory"
        options = [
            "--input-directory",
            str(input_directory),
            "--pipeline",
            "scan_package",
            "--note",
            "Some notes",
            "--label",
            "label1",
            "--label",
            "label2",
            "--project-name-suffix",
            "suffix",
        ]

        out = StringIO()
        call_command("batch-create", *options, stdout=out)
        self.assertIn("Project a.txt suffix created", out.getvalue())
        self.assertIn("Project b.txt suffix created", out.getvalue())
        self.assertIn("2 projects created.", out.getvalue())

        self.assertEqual(2, Project.objects.count())
        project = Project.objects.get(name="a.txt suffix")
        self.assertEqual("Some notes", project.notes)
        self.assertEqual(["label1", "label2"], project.labels)
        self.assertEqual("scan_single_package", project.runs.get().pipeline_name)
        self.assertEqual(["a.txt"], project.input_files)

    def test_scanpipe_management_command_batch_create_input_list_csv(self):
        input_list = self.data / "commands" / "batch-create-list" / "project_list.csv"
        options = [
            "--input-list",
            str(input_list),
            "--pipeline",
            "map_deploy_to_develop",
        ]

        out = StringIO()
        call_command("batch-create", *options, stdout=out)
        self.assertIn("Project project-v1", out.getvalue())
        self.assertIn("Project project-v2", out.getvalue())
        self.assertIn("URL(s) added as project input sources", out.getvalue())
        self.assertIn("https://example.com/source.zip#from", out.getvalue())
        self.assertIn("https://example.com/binary.bin#to", out.getvalue())
        self.assertIn("https://example.com/filename.zip", out.getvalue())
        self.assertIn("2 projects created.", out.getvalue())

        self.assertEqual(2, Project.objects.count())
        project1 = Project.objects.filter(name__contains="project-v1")[0]
        self.assertEqual("map_deploy_to_develop", project1.runs.get().pipeline_name)

        input_source1 = project1.inputsources.get(
            download_url="https://example.com/source.zip#from"
        )
        self.assertFalse(input_source1.is_uploaded)
        self.assertEqual("from", input_source1.tag)
        self.assertFalse(input_source1.exists())
        input_source2 = project1.inputsources.get(
            download_url="https://example.com/binary.bin#to"
        )
        self.assertFalse(input_source2.is_uploaded)
        self.assertEqual("to", input_source2.tag)
        self.assertFalse(input_source2.exists())

        project2 = Project.objects.filter(name__contains="project-v2")[0]
        self.assertEqual("map_deploy_to_develop", project1.runs.get().pipeline_name)
        input_source3 = project2.inputsources.get()
        self.assertEqual("https://example.com/filename.zip", input_source3.download_url)
        self.assertFalse(input_source3.is_uploaded)
        self.assertEqual("", input_source3.tag)
        self.assertFalse(input_source3.exists())

    @override_settings(
        SCANPIPE={"GLOBAL_WEBHOOK": {"target_url": "https://webhook.url"}}
    )
    @mock.patch.object(Project, "setup_global_webhook")
    def test_scanpipe_management_command_batch_create_global_webhook(
        self, mock_setup_webhook
    ):
        input_directory = self.data / "commands" / "batch-create-directory"
        options = ["--input-directory", str(input_directory)]
        out = StringIO()
        call_command("batch-create", *options, stdout=out)
        self.assertIn("2 projects created.", out.getvalue())
        mock_setup_webhook.assert_not_called()

        options += [
            "--create-global-webhook",
            "--project-name-suffix",
            "with-webhook",
        ]
        out = StringIO()
        call_command("batch-create", *options, stdout=out)
        self.assertIn("2 projects created.", out.getvalue())
        mock_setup_webhook.assert_called()

    def test_scanpipe_management_command_add_input_file(self):
        out = StringIO()

        project = make_project(name="my_project")
        parent_path = Path(__file__).parent
        options = [
            "--input-file",
            str(parent_path / "test_commands.py"),
            "--input-file",
            str(parent_path / "test_models.py:tag"),
        ]

        expected = "the following arguments are required: --project"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("add-input", *options, stdout=out)

        options.extend(["--project", project.name])
        call_command("add-input", *options, stdout=out)
        self.assertIn("Files copied to the project inputs directory", out.getvalue())
        expected = sorted(["test_commands.py", "test_models.py"])
        self.assertEqual(expected, sorted(project.input_files))
        tagged_source = project.inputsources.get(filename="test_models.py")
        self.assertEqual("tag", tagged_source.tag)

        options = ["--project", project.name, "--input-file", "non-existing.py"]
        expected = "non-existing.py not found or not a file"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("add-input", *options, stdout=out)

    def test_scanpipe_management_command_add_input_url(self):
        project = make_project(name="my_project")
        options = [
            "--input-url",
            "https://example.com/archive.zip",
            "--project",
            project.name,
        ]
        out = StringIO()
        call_command("add-input", *options, stdout=out)
        self.assertIn("URL(s) added as project input sources:", out.getvalue())
        self.assertIn("- https://example.com/archive.zip", out.getvalue())

        input_source = project.inputsources.get()
        self.assertEqual("https://example.com/archive.zip", input_source.download_url)
        self.assertEqual("", input_source.filename)
        self.assertFalse(input_source.is_uploaded)
        self.assertEqual("", input_source.tag)
        self.assertFalse(input_source.exists())

    def test_scanpipe_management_command_add_input_copy_codebase(self):
        out = StringIO()

        project = make_project(name="my_project")

        options = ["--copy-codebase", "non-existing", "--project", project.name]
        expected = "non-existing not found"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("add-input", *options)

        parent_path = Path(__file__).parent
        options = [
            "--copy-codebase",
            str(parent_path / "data" / "codebase"),
            "--project",
            project.name,
        ]

        call_command("add-input", *options, stdout=out)
        self.assertIn("content copied in", out.getvalue())

        expected = ["a.txt", "b.txt", "c.txt"]
        self.assertEqual(
            expected, sorted([path.name for path in project.codebase_path.iterdir()])
        )

    def test_scanpipe_management_command_handle_copy_codebase_keeps_symlinks(self):
        project = make_project(name="my_project")
        copy_from = Path(tempfile.mkdtemp())
        (copy_from / "outside_link").symlink_to(Path(__file__))

        commands.handle_copy_codebase(project, copy_from)

        copied_link = project.codebase_path / "outside_link"
        self.assertTrue(copied_link.is_symlink())
        self.assertEqual(Path(__file__), copied_link.readlink())

    @filter_warnings("ignore", category=DeprecationWarning, module="scanpipe")
    def test_scanpipe_management_command_add_pipeline(self):
        out = StringIO()

        project = make_project(name="my_project")

        pipelines = [
            self.pipeline_name,
            "analyze_root_filesystem_or_vm_image:group1,group2",
            "scan_package",  # old name backward compatibility
        ]

        options = pipelines[:]
        expected = "the following arguments are required: --project"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("add-pipeline", *options, stdout=out)

        options.extend(["--project", project.name])
        call_command("add-pipeline", *options, stdout=out)
        expected = (
            "Pipelines analyze_docker_image, analyze_root_filesystem_or_vm_image, "
            "scan_single_package added to the project"
        )
        self.assertIn(expected, out.getvalue())
        expected = [
            "analyze_docker_image",
            "analyze_root_filesystem_or_vm_image",
            "scan_single_package",
        ]
        self.assertEqual(expected, project.pipelines)
        run = project.runs.get(pipeline_name="analyze_root_filesystem_or_vm_image")
        self.assertEqual(["group1", "group2"], run.selected_groups)

        options = ["--project", project.name, "non-existing"]
        expected = "non-existing is not a valid pipeline"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("add-pipeline", *options, stdout=out)

    @mock.patch("socket.getaddrinfo")
    def test_scanpipe_management_command_add_webhook(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))
        ]
        out = StringIO()

        project = make_project(name="my_project")

        options = ["https://example.com/webhook"]
        expected = "the following arguments are required: --project"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("add-webhook", *options, stdout=out)

        options = ["invalid-url", "--project", project.name]
        expected = "Invalid URL: invalid-url"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("add-webhook", *options, stdout=out)

        options = ["https://example.com/webhook", "--project", project.name]
        call_command("add-webhook", *options, stdout=out)

        self.assertIn(
            f"Webhook successfully added to project '{project.name}' (active).",
            out.getvalue(),
        )
        webhook = WebhookSubscription.objects.get(project=project)
        self.assertEqual(webhook.target_url, "https://example.com/webhook")
        self.assertTrue(webhook.is_active)
        self.assertFalse(webhook.trigger_on_each_run)
        self.assertFalse(webhook.include_summary)
        self.assertFalse(webhook.include_results)

        # Test adding a webhook with all options enabled and inactive
        out = StringIO()
        options.extend(
            [
                "--trigger-on-each-run",
                "--include-summary",
                "--include-results",
                "--inactive",
            ]
        )
        call_command("add-webhook", *options, stdout=out)

        self.assertIn(
            f"Webhook successfully added to project '{project.name}' (inactive).",
            out.getvalue(),
        )
        webhook = WebhookSubscription.objects.filter(project=project).first()
        self.assertEqual(webhook.target_url, "https://example.com/webhook")
        self.assertFalse(webhook.is_active)
        self.assertTrue(webhook.trigger_on_each_run)
        self.assertTrue(webhook.include_summary)
        self.assertTrue(webhook.include_results)

    @mock.patch("socket.getaddrinfo")
    def test_scanpipe_management_command_add_webhook_unsafe_url(self, mock_getaddrinfo):
        mock_getaddrinfo.return_value = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", 0))
        ]
        project = make_project(name="my_project")
        target_url = "http://dejacode.internal:8000/hook"
        options = [target_url, "--project", project.name]

        expected = f"Unsafe URL: {target_url}. Enter an http:// or https:// URL"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("add-webhook", *options, stdout=StringIO())
        self.assertFalse(project.webhooksubscriptions.exists())

        allowed_hosts = ["dejacode.internal:8000"]
        with override_settings(SCANPIPE={"ALLOWED_PRIVATE_HOSTS": allowed_hosts}):
            call_command("add-webhook", *options, stdout=StringIO())
        self.assertEqual(target_url, project.webhooksubscriptions.get().target_url)

    def test_scanpipe_management_command_show_pipeline(self):
        pipeline_names = [
            self.pipeline_name,
            "analyze_root_filesystem_or_vm_image",
        ]

        project = make_project(name="my_project")
        for pipeline_name in pipeline_names:
            project.add_pipeline(pipeline_name)

        options = ["--project", project.name, "--no-color"]
        out = StringIO()
        call_command("show-pipeline", *options, stdout=out)
        expected = (
            " [NOT_STARTED] analyze_docker_image\n"
            " [NOT_STARTED] analyze_root_filesystem_or_vm_image\n"
        )
        self.assertEqual(expected, out.getvalue())

        project.runs.filter(pipeline_name=pipeline_names[0]).update(
            task_exitcode=0, selected_groups=["group1", "group2"]
        )
        project.runs.filter(pipeline_name=pipeline_names[1]).update(task_exitcode=1)

        out = StringIO()
        call_command("show-pipeline", *options, stdout=out)
        expected = (
            " [SUCCESS] analyze_docker_image (group1,group2)\n"
            " [FAILURE] analyze_root_filesystem_or_vm_image\n"
        )
        self.assertEqual(expected, out.getvalue())

    def test_scanpipe_management_command_execute(self):
        project = make_project(name="my_project")
        options = ["--project", project.name]

        out = StringIO()
        expected = "No pipelines to run on project my_project"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("execute", *options, stdout=out)

        out = StringIO()
        run1 = project.add_pipeline(self.pipeline_name)
        with mock.patch("scanpipe.tasks.execute_pipeline_task", task_success):
            call_command("execute", *options, stdout=out)
        expected = "Start the analyze_docker_image pipeline execution..."
        self.assertIn(expected, out.getvalue())
        expected = "successfully executed on project my_project"
        self.assertIn(expected, out.getvalue())
        run1.refresh_from_db()
        self.assertTrue(run1.task_succeeded)
        self.assertEqual("", run1.task_output)
        run1.delete()

        err = StringIO()
        run2 = project.add_pipeline(self.pipeline_name)

        expected = "Error during analyze_docker_image execution:\nError log"
        with mock.patch("scanpipe.tasks.execute_pipeline_task", task_failure):
            with self.assertRaisesMessage(CommandError, expected):
                call_command("execute", *options, stdout=out, stderr=err)
        run2.refresh_from_db()
        self.assertTrue(run2.task_failed)
        self.assertEqual("Error log", run2.task_output)
        run2.delete()

        err = StringIO()
        run3 = project.add_pipeline(self.pipeline_name)
        with mock.patch("scanpipe.tasks.execute_pipeline_task", raise_interrupt):
            with self.assertRaisesMessage(CommandError, "Pipeline execution stopped."):
                call_command("execute", *options, stdout=out, stderr=err)
        run3.refresh_from_db()
        run3 = Run.objects.get(pk=run3.pk)
        self.assertTrue(run3.task_stopped)
        self.assertEqual("", run3.task_output)

    def test_scanpipe_management_command_execute_escape(self):
        project = make_project(name="my_project")
        run = project.add_pipeline("do_nothing")
        run.set_task_ended(exitcode=0)
        run.update(log="::error::log\n##vso[task]")
        project.add_input_source(filename="##vso[file]", is_uploaded=True)

        project.add_pipeline("do_nothing")
        output = "##vso[task]\n::error::x\nTraceback:\n  line"
        expected = (
            "Error during do_nothing execution:\n"
            "# #vso[task]\n: :error::x\nTraceback:\n  line"
        )
        with mock.patch("scanpipe.pipelines.Pipeline.execute") as mock_execute:
            mock_execute.return_value = 1, output
            with self.assertRaises(CommandError) as cm:
                commands.execute_project(project)
        self.assertEqual(expected, str(cm.exception))

        project.add_pipeline("do_nothing")
        exception = ValueError("\n::error::x ##vso[task]")
        with mock.patch("scanpipe.tasks.execute_pipeline_task", side_effect=exception):
            with self.assertRaises(CommandError) as cm:
                commands.execute_project(project)
        self.assertTrue(str(cm.exception).endswith("\n: :error::x # #vso[task]"))

        out = StringIO()
        options = ["--project", project.name, "--no-color"]
        call_command("status", *options, verbosity=3, stdout=out)
        self.assertIn("\n   : :error::log\n   # #vso[task]\n", out.getvalue())
        self.assertIn("\n - # #vso[file] [source=uploaded]", out.getvalue())
        self.assertNotIn("##vso[", out.getvalue())

    def test_scanpipe_management_command_escape_values(self):
        project = make_project(name="##vso[name]")
        make_resource_file(project, path="path", status="##vso[status]")
        project.add_input_source(download_url="https://host/##vso[url]")
        project.add_pipeline("do_nothing")

        out = StringIO()
        with mock.patch("scanpipe.tasks.execute_pipeline_task", task_success):
            call_command("execute", "--project", project.name, stdout=out)
        options = ["--project", project.name, "--no-color"]
        call_command("status", *options, verbosity=3, stdout=out)
        self.assertIn("successfully executed on project # #vso[name]", out.getvalue())
        self.assertIn("   - # #vso[status]: 1\n", out.getvalue())
        self.assertIn("[download_url=https://host/# #vso[url]]", out.getvalue())
        call_command("flush-projects", "--dry-run", stdout=out)
        self.assertIn("\n- # #vso[name]\n", out.getvalue())
        self.assertNotIn("##vso[", out.getvalue())

        out = StringIO()
        with tempfile.TemporaryDirectory() as directory:
            input_file = Path(directory) / "##vso[file]"
            input_file.write_text("content")
            options = ["--input-file", str(input_file)]
            options += ["--input-url", "https://host/##vso[url]"]
            call_command("create-project", "##vso[other]", *options, stdout=out)
        self.assertIn("Project # #vso[other] created", out.getvalue())
        self.assertIn("\n- # #vso[file]\n", out.getvalue())
        self.assertIn("\n- https://host/# #vso[url]\n", out.getvalue())
        self.assertNotIn("##vso[", out.getvalue())

    @mock.patch("scanpipe.pipes.purldb.update_status")
    @mock.patch("scanpipe.pipes.purldb.get_next_download_url")
    def test_scanpipe_management_command_purldb_scan_worker_escape(
        self, mock_download_url, mock_update_status
    ):
        mock_download_url.return_value = {
            "scannable_uri_uuid": "::error::uuid",
            "download_url": "https://host/##vso[url]",
            "pipelines": ["::error::pipeline"],
            "webhook_url": "",
        }
        out = StringIO()
        options = ["--max-loops", 1]
        call_command("purldb-scan-worker", *options, stdout=out, stderr=out)
        self.assertIn("\n\t\t: :error::uuid\n", out.getvalue())
        self.assertIn("\n\t\thttps://host/# #vso[url]\n", out.getvalue())
        self.assertIn("\n\t\t: :error::pipeline\n", out.getvalue())
        self.assertIn("Exception occurred during scan project:", out.getvalue())
        self.assertNotIn("##vso[", out.getvalue())
        mock_update_status.assert_called_once()

    def test_scanpipe_management_command_execute_project_function(self):
        project = make_project(name="my_project")

        expected = "No pipelines to run on project my_project"
        with self.assertRaisesMessage(CommandError, expected):
            commands.execute_project(project)

        run1 = project.add_pipeline(self.pipeline_name)
        with mock.patch("scanpipe.tasks.execute_pipeline_task", task_success):
            returned_value = commands.execute_project(project, run_async=False)
        self.assertIsNone(returned_value)
        run1.refresh_from_db()
        self.assertTrue(run1.task_succeeded)
        run1.delete()

        project.add_pipeline(self.pipeline_name)
        expected = "SCANCODEIO_ASYNC=False is not compatible with --async option."
        with override_settings(SCANPIPE={"ASYNC": False}):
            with self.assertRaisesMessage(CommandError, expected):
                commands.execute_project(project, run_async=True)

        with override_settings(SCANPIPE={"ASYNC": True}):
            with mock.patch("scanpipe.models.Run.start") as mock_start:
                returned_value = commands.execute_project(project, run_async=True)
                mock_start.assert_called_once()
        self.assertIsNone(returned_value)

    @mock.patch("scanpipe.pipelines.Pipeline.execute")
    def test_scanpipe_management_command_execute_project_function_all_runs(
        self, mock_execute
    ):
        project = make_project(name="my_project")
        run1 = project.add_pipeline("do_nothing")
        run2 = project.add_pipeline("do_nothing")
        run3 = project.add_pipeline("do_nothing")

        mock_execute.side_effect = [(0, ""), (1, "Error log")]
        expected = "Error during do_nothing execution:\nError log"
        with self.assertRaisesMessage(CommandError, expected):
            commands.execute_project(project)

        run1.refresh_from_db()
        run2.refresh_from_db()
        run3.refresh_from_db()
        self.assertEqual(Run.Status.SUCCESS, run1.status)
        self.assertEqual(Run.Status.FAILURE, run2.status)
        self.assertEqual(Run.Status.NOT_STARTED, run3.status)

    @mock.patch("scanpipe.pipes.fetch.send_safe_request")
    @mock.patch("scanpipe.pipelines.Pipeline.execute")
    def test_scanpipe_management_command_execute_project_function_subscriptions(
        self, mock_execute, mock_post
    ):
        mock_post.return_value = mock.Mock(status_code=200, text="Ok")

        project = make_project(name="success")
        project.add_webhook_subscription(target_url="https://localhost")
        project.add_pipeline("do_nothing")
        run2 = project.add_pipeline("do_nothing")
        mock_execute.return_value = 0, ""
        commands.execute_project(project)
        self.assertEqual(run2, project.webhookdeliveries.get().run)

        project = make_project(name="failure")
        project.add_webhook_subscription(target_url="https://localhost")
        project.add_pipeline("do_nothing")
        run2 = project.add_pipeline("do_nothing")
        project.add_pipeline("do_nothing")
        mock_execute.side_effect = [(0, ""), (1, "Error log")]
        with self.assertRaises(CommandError):
            commands.execute_project(project)
        self.assertEqual(run2, project.webhookdeliveries.get().run)

        project = make_project(name="exception")
        project.add_webhook_subscription(target_url="https://localhost")
        run1 = project.add_pipeline("do_nothing")
        project.add_pipeline("do_nothing")
        exception = ValueError("Error log")
        with mock.patch("scanpipe.tasks.execute_pipeline_task", side_effect=exception):
            with self.assertRaisesMessage(CommandError, "Error log"):
                commands.execute_project(project)
        self.assertEqual(run1, project.webhookdeliveries.get().run)
        self.assertEqual(3, mock_post.call_count)

    @override_settings(SCANPIPE={"ASYNC": True})
    @mock.patch("django_rq.enqueue")
    @mock.patch("scanpipe.pipelines.Pipeline.execute")
    def test_scanpipe_management_command_execute_project_function_async_setting(
        self, mock_execute, mock_enqueue
    ):
        project = make_project(name="my_project")
        run1 = project.add_pipeline("do_nothing")
        run2 = project.add_pipeline("do_nothing")

        mock_execute.return_value = 0, ""
        commands.execute_project(project)

        mock_enqueue.assert_not_called()
        run1.refresh_from_db()
        run2.refresh_from_db()
        self.assertEqual(Run.Status.SUCCESS, run1.status)
        self.assertEqual(Run.Status.SUCCESS, run2.status)

    def test_scanpipe_management_command_status(self):
        project = make_project(name="my_project")
        run = project.add_pipeline(self.pipeline_name)

        options = ["--project", project.name, "--no-color"]
        out = StringIO()
        call_command("status", *options, stdout=out)

        output = out.getvalue()
        self.assertIn("my_project", output)
        self.assertIn("- CodebaseResource: 0", output)
        self.assertIn("- DiscoveredPackage: 0", output)
        self.assertIn("- ProjectMessage: 0", output)
        self.assertIn("[NOT_STARTED] analyze_docker_image", output)

        run.task_id = uuid.uuid4()
        run.save()
        out = StringIO()
        call_command("status", *options, stdout=out)
        output = out.getvalue()
        self.assertIn("[QUEUED] analyze_docker_image", output)

        run.task_start_date = timezone.now()
        run.log = (
            "[1611839665826870/start/1 (pid 65890)] Task finished successfully.\n"
            "[1611839665826870/extract_images/2 (pid 65914)] Task is starting.\n"
        )
        run.save()
        out = StringIO()
        call_command("status", *options, stdout=out)

        output = out.getvalue()
        self.assertIn("[RUNNING] analyze_docker_image", output)
        for line in run.log.splitlines():
            self.assertIn(line, output)

        run.task_end_date = run.task_start_date + datetime.timedelta(0, 42)
        run.task_exitcode = 0
        run.save()
        out = StringIO()
        call_command("status", *options, stdout=out)
        output = out.getvalue()
        expected = (
            f"[SUCCESS] analyze_docker_image (executed in {run.execution_time} seconds)"
        )
        self.assertIn(expected, output)

    def test_scanpipe_management_command_list_pipelines(self):
        options = []
        out = StringIO()
        call_command("list-pipelines", *options, stdout=out)
        output = out.getvalue()
        self.assertIn("analyze_docker_image", output)
        self.assertIn("Analyze Docker images.", output)
        self.assertIn("(addon)", output)
        self.assertNotIn("[extract_images]", output)
        self.assertNotIn("Extract images from input tarballs.", output)

        options = ["--verbosity=2"]
        out = StringIO()
        call_command("list-pipelines", *options, stdout=out)
        output = out.getvalue()
        self.assertIn("[extract_images]", output)
        self.assertIn("Extract images from input tarballs.", output)

        options = ["--verbosity=0"]
        out = StringIO()
        call_command("list-pipelines", *options, stdout=out)
        output = out.getvalue()
        self.assertIn("analyze_docker_image", output)
        self.assertNotIn("Analyze Docker images.", output)
        self.assertIn("(addon)", output)

    def test_scanpipe_management_command_list_project(self):
        project1 = make_project(name="project1")
        project2 = make_project(name="project2")
        project3 = make_project(name="archived", is_archived=True)

        options = []
        out = StringIO()
        call_command("list-project", *options, stdout=out)
        output = out.getvalue()
        self.assertIn(project1.name, output)
        self.assertIn(project2.name, output)
        self.assertNotIn(project3.name, output)

        options = ["--search", project2.name]
        out = StringIO()
        call_command("list-project", *options, stdout=out)
        output = out.getvalue()
        self.assertNotIn(project1.name, output)
        self.assertIn(project2.name, output)
        self.assertNotIn(project3.name, output)

        options = ["--include-archived"]
        out = StringIO()
        call_command("list-project", *options, stdout=out)
        output = out.getvalue()
        self.assertIn(project1.name, output)
        self.assertIn(project2.name, output)
        self.assertIn(project3.name, output)

    def test_scanpipe_management_command_output(self):
        project = make_project(name="my_project")
        make_package(project, package_url="pkg:generic/name@1.0")

        out = StringIO()
        options = ["--project", project.name, "--no-color"]
        call_command("output", *options, stdout=out)
        out_value = out.getvalue().strip()
        self.assertTrue(out_value.endswith(".json"))
        filename = out_value.split("/")[-1]
        self.assertIn(filename, project.output_root)

        out = StringIO()
        options = ["--project", project.name, "--no-color"]
        options.extend(["--format", "csv"])
        call_command("output", *options, stdout=out)
        out_value = out.getvalue().strip()
        for output_file in out_value.splitlines():
            filename = output_file.split("/")[-1]
            self.assertIn(filename, project.output_root)

        out = StringIO()
        options = ["--project", project.name, "--no-color"]
        options.extend(["--format", "spdx", "xlsx"])
        call_command("output", *options, stdout=out)
        out_value = out.getvalue().strip()
        for output_file in out_value.splitlines():
            filename = output_file.split("/")[-1]
            self.assertIn(filename, project.output_root)

        out = StringIO()
        options = ["--project", project.name, "--no-color"]
        options.extend(["--format", "WRONG"])
        message = "Error: argument --format: invalid choice: 'WRONG'"
        with self.assertRaisesMessage(CommandError, message):
            call_command("output", *options, stdout=out)

        out = StringIO()
        options = ["--project", project.name, "--no-color"]
        options.extend(["--format", "xlsx", "--print"])
        message = "--print is not compatible with xlsx and csv formats."
        with self.assertRaisesMessage(CommandError, message):
            call_command("output", *options, stdout=out)

        out = StringIO()
        options = ["--project", project.name, "--no-color"]
        options.extend(["--format", "json:1.0"])
        message = (
            'The ":" version syntax is only supported for the cyclonedx and '
            "spdx formats."
        )
        with self.assertRaisesMessage(CommandError, message):
            call_command("output", *options, stdout=out)

        out = StringIO()
        options = ["--project", project.name, "--no-color"]
        options.extend(["--format", "json", "--print"])
        call_command("output", *options, stdout=out)
        out_value = out.getvalue().strip()
        self.assertIn('"tool_name": "ScanCode.io"', out_value)
        self.assertIn('"notice": "Generated with ScanCode.io', out_value)

        out = StringIO()
        options = ["--project", project.name, "--no-color"]
        options.extend(["--format", "cyclonedx", "--print"])
        call_command("output", *options, stdout=out)
        out_value = out.getvalue().strip()
        self.assertIn('"bomFormat": "CycloneDX"', out_value)
        self.assertIn('"specVersion": "1.6",', out_value)

        out = StringIO()
        options = ["--project", project.name, "--no-color"]
        options.extend(["--format", "cyclonedx:1.5", "--print"])
        call_command("output", *options, stdout=out)
        out_value = out.getvalue().strip()
        self.assertIn('"bomFormat": "CycloneDX"', out_value)
        self.assertIn('"specVersion": "1.5",', out_value)

    def test_scanpipe_management_command_output_with_sections(self):
        project = make_project(name="my_project")
        make_package(project, package_url="pkg:generic/name@1.0")

        out = StringIO()
        options = ["--project", project.name, "--no-color"]
        options.extend(["--format", "json", "--print", "--sections", "packages"])
        call_command("output", *options, stdout=out)
        results = json.loads(out.getvalue().strip())
        self.assertEqual(["headers", "packages"], sorted(results.keys()))

        options = ["--project", project.name, "--no-color"]
        options.extend(["--format", "xlsx", "--sections", "packages"])
        message = "--sections is only supported for the json format."
        with self.assertRaisesMessage(CommandError, message):
            call_command("output", *options)

        options = ["--project", project.name, "--no-color"]
        options.extend(["--format", "json", "--sections", "bogus"])
        message = "Error: argument --sections: invalid choice: 'bogus'"
        with self.assertRaisesMessage(CommandError, message):
            call_command("output", *options)

    def test_scanpipe_management_command_delete_project(self):
        project = make_project(name="my_project")
        work_path = project.work_path
        self.assertTrue(work_path.exists())

        out = StringIO()
        options = ["--project", project.name, "--no-color", "--no-input"]
        call_command("delete-project", *options, stdout=out)
        out_value = out.getvalue().strip()

        expected = "All the my_project project data have been removed."
        self.assertEqual(expected, out_value)

        self.assertFalse(Project.objects.filter(name="my_project").exists())
        self.assertFalse(work_path.exists())

    def test_scanpipe_management_command_delete_project_run_in_progress(self):
        project = make_project(name="my_project")
        run = project.add_pipeline("analyze_docker_image")
        run.set_task_started(task_id=1)

        options = ["--project", project.name, "--no-color", "--no-input"]
        expected_error = (
            "Cannot execute this action until all associated pipeline runs are "
            "completed."
        )
        with self.assertRaisesMessage(CommandError, expected_error):
            call_command("delete-project", *options)

    def test_scanpipe_management_command_archive_project(self):
        project = make_project(name="my_project")
        (project.input_path / "input_file").touch()
        (project.codebase_path / "codebase_file").touch()
        self.assertEqual(1, len(Project.get_root_content(project.input_path)))
        self.assertEqual(1, len(Project.get_root_content(project.codebase_path)))

        out = StringIO()
        options = [
            "--project",
            project.name,
            "--remove-codebase",
            "--no-color",
            "--no-input",
        ]
        call_command("archive-project", *options, stdout=out)
        out_value = out.getvalue().strip()

        project.refresh_from_db()
        self.assertTrue(project.is_archived)

        expected = "The my_project project has been archived."
        self.assertEqual(expected, out_value)

        self.assertEqual(1, len(Project.get_root_content(project.input_path)))
        self.assertEqual(0, len(Project.get_root_content(project.codebase_path)))

    def test_scanpipe_management_command_reset_project(self):
        project = make_project(name="my_project")
        project.add_pipeline("analyze_docker_image")
        CodebaseResource.objects.create(project=project, path="filename.ext")
        DiscoveredPackage.objects.create(project=project)
        project.add_webhook_subscription(target_url="https://localhost")

        self.assertEqual(1, project.runs.count())
        self.assertEqual(1, project.codebaseresources.count())
        self.assertEqual(1, project.discoveredpackages.count())
        self.assertEqual(1, project.webhooksubscriptions.count())

        (project.input_path / "input_file").touch()
        (project.codebase_path / "codebase_file").touch()
        self.assertEqual(1, len(Project.get_root_content(project.input_path)))
        self.assertEqual(1, len(Project.get_root_content(project.codebase_path)))

        out = StringIO()
        options = [
            "--project",
            project.name,
            "--no-color",
            "--no-input",
        ]
        call_command("reset-project", *options, stdout=out)
        out_value = out.getvalue().strip()
        self.assertEqual("The my_project project has been reset.", out_value)

        self.assertEqual(0, project.runs.count())
        self.assertEqual(0, project.codebaseresources.count())
        self.assertEqual(0, project.discoveredpackages.count())
        self.assertEqual(1, len(Project.get_root_content(project.input_path)))
        self.assertEqual(0, len(Project.get_root_content(project.codebase_path)))
        self.assertEqual(1, project.webhooksubscriptions.count())

        project.add_pipeline("analyze_docker_image")
        self.assertEqual(1, project.runs.count())
        out = StringIO()
        options += [
            "--remove-input",
            "--remove-webhook",
            "--restore-pipelines",
        ]
        call_command("reset-project", *options, stdout=out)
        out_value = out.getvalue().strip()
        self.assertEqual("The my_project project has been reset.", out_value)

        self.assertEqual(1, project.runs.count())
        self.assertEqual(0, project.codebaseresources.count())
        self.assertEqual(0, project.discoveredpackages.count())
        self.assertEqual(0, len(Project.get_root_content(project.input_path)))
        self.assertEqual(0, len(Project.get_root_content(project.codebase_path)))
        self.assertEqual(0, project.webhooksubscriptions.count())

    def test_scanpipe_management_command_flush_projects(self):
        project1 = make_project("project1")
        project2 = make_project("project2")
        ten_days_ago = timezone.now() - datetime.timedelta(days=10)
        project2.update(created_date=ten_days_ago)

        out = StringIO()
        options = ["--retain-days", 7, "--no-color", "--no-input"]
        call_command("flush-projects", *options, stdout=out)
        out_value = out.getvalue().strip()
        expected = "1 project and its related data have been removed."
        self.assertEqual(expected, out_value)
        self.assertEqual(project1, Project.objects.get())

        make_project("project2")
        out = StringIO()
        options = ["--no-color", "--no-input", "--dry-run"]
        call_command("flush-projects", *options, stdout=out)
        out_value = out.getvalue().strip()
        expected = "2 projects would be deleted:\n- project2\n- project1"
        self.assertEqual(expected, out_value)

        out = StringIO()
        options = ["--no-color", "--no-input"]
        call_command("flush-projects", *options, stdout=out)
        out_value = out.getvalue().strip()
        expected = "2 projects and their related data have been removed."
        self.assertEqual(expected, out_value)

    def test_scanpipe_management_command_flush_projects_filters(self):
        label1 = "label1"
        label2 = "label2"
        make_project("project1", labels=[label1])
        make_project("project2", labels=[label1, label2])
        make_project("project3", pipelines=["scan_single_package"])

        base_options = ["--no-color", "--no-input", "--dry-run"]

        out = StringIO()
        options = base_options + ["--label", label1]
        call_command("flush-projects", *options, stdout=out)
        out_value = out.getvalue().strip()
        expected = "2 projects would be deleted:\n- project2\n- project1"
        self.assertEqual(expected, out_value)

        out = StringIO()
        options = base_options + ["--label", label2]
        call_command("flush-projects", *options, stdout=out)
        out_value = out.getvalue().strip()
        expected = "1 projects would be deleted:\n- project2"
        self.assertEqual(expected, out_value)

        out = StringIO()
        options = base_options + ["--label", label1, "--label", label2]
        call_command("flush-projects", *options, stdout=out)
        out_value = out.getvalue().strip()
        expected = "2 projects would be deleted:\n- project2\n- project1"
        self.assertEqual(expected, out_value)

        out = StringIO()
        options = base_options + ["--pipeline", "scan_single_package"]
        call_command("flush-projects", *options, stdout=out)
        out_value = out.getvalue().strip()
        expected = "1 projects would be deleted:\n- project3"
        self.assertEqual(expected, out_value)

    def test_scanpipe_management_command_flush_projects_skips_active_runs(self):
        running = make_project("running")
        run = running.add_pipeline("analyze_docker_image")
        run.set_task_started(task_id=run.pk)
        running.add_pipeline("analyze_docker_image").set_task_queued()
        queued = make_project("queued")
        queued.add_pipeline("analyze_docker_image").set_task_queued()
        eligible = make_project("eligible")

        warnings = (
            "Skipping queued: queued or running pipeline\n"
            "Skipping running: queued or running pipeline\n"
        )
        out = StringIO()
        call_command("flush-projects", "--no-color", "--dry-run", stdout=out)
        expected = warnings + "1 projects would be deleted:\n- eligible"
        self.assertEqual(expected, out.getvalue().strip())
        self.assertTrue(Project.objects.filter(pk=eligible.pk).exists())

        out = StringIO()
        with mock.patch("builtins.input", return_value="yes") as confirm:
            call_command("flush-projects", "--no-color", stdout=out)
        confirm.assert_called_once()
        self.assertIn(
            "You have requested the deletion of 1 project.\n", confirm.call_args.args[0]
        )
        expected = warnings + "1 project and its related data have been removed."
        self.assertEqual(expected, out.getvalue().strip())
        self.assertCountEqual(Project.objects.all(), [running, queued])

    def test_scanpipe_management_command_flush_projects_skips_newly_queued_run(self):
        eligible = make_project("eligible")
        make_project("to_delete")

        def queue_during_confirm(_prompt):
            eligible.add_pipeline("analyze_docker_image").set_task_queued()
            return "yes"

        out = StringIO()
        with mock.patch("builtins.input", side_effect=queue_during_confirm) as confirm:
            call_command("flush-projects", "--no-color", stdout=out)
        confirm.assert_called_once()
        expected = (
            "Skipping eligible: queued or running pipeline\n"
            "1 project and its related data have been removed."
        )
        self.assertEqual(expected, out.getvalue().strip())
        self.assertEqual([eligible], list(Project.objects.all()))

    def test_scanpipe_management_command_create_user(self):
        out = StringIO()

        expected = "Error: the following arguments are required: username"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("create-user", "--no-input")

        username = "my_username"
        call_command("create-user", "--no-input", username, stdout=out)
        self.assertIn(f"User {username} created.", out.getvalue())
        self.assertNotIn("API key", out.getvalue())
        user = get_user_model().objects.get(username=username)
        self.assertFalse(user.is_staff)
        self.assertFalse(user.is_superuser)

        message = "User has no api_token"
        self.assertRaisesMessage(
            ObjectDoesNotExist, message, getattr, user, "api_token"
        )

        username = "verbosity_issue"
        options = ["--no-input", "--generate-api-key", "--verbosity=0"]
        expected = (
            "Cannot display the API key with verbosity disabled. "
            "The key is only shown once at generation time."
        )
        with self.assertRaisesMessage(CommandError, expected):
            call_command("create-user", username, *options)

        expected = "Error: That username is already taken."
        with self.assertRaisesMessage(CommandError, expected):
            call_command("create-user", "--no-input", user.username)

        username = "^&*"
        expected = (
            "Enter a valid username. This value may contain only letters, numbers, "
            "and @/./+/-/_ characters."
        )
        with self.assertRaisesMessage(CommandError, expected):
            call_command("create-user", "--no-input", username)

    def test_scanpipe_management_command_create_user_admin_superuser(self):
        out = StringIO()
        username = "my_username"
        call_command("create-user", "--no-input", "--admin", username, stdout=out)
        user = get_user_model().objects.get(username=username)
        self.assertTrue(user.is_staff)
        self.assertFalse(user.is_superuser)

        out = StringIO()
        username = "user2"
        call_command("create-user", "--no-input", "--super", username, stdout=out)
        user = get_user_model().objects.get(username=username)
        self.assertTrue(user.is_staff)
        self.assertTrue(user.is_superuser)

    def test_scanpipe_management_command_run(self):
        expected = (
            "Error: the following arguments are required: PIPELINE_NAME, input_location"
        )
        with self.assertRaisesMessage(CommandError, expected):
            call_command("run")

        expected = "wrong_pipeline is not a valid pipeline."
        with self.assertRaisesMessage(CommandError, expected):
            call_command("run", "wrong_pipeline", str(self.data))

        expected = "bad_location not found."
        with self.assertRaisesMessage(CommandError, expected):
            call_command("run", "scan_single_package", "bad_location")

        out = StringIO()
        input_location = self.data / "codebase"
        with redirect_stdout(out):
            call_command("run", "inspect_packages", input_location)

        json_data = json.loads(out.getvalue())
        self.assertEqual(3, len(json_data["files"]))

        # Multiple pipeline and selected_groups are supported
        out = StringIO()
        with redirect_stdout(out):
            options = [
                "inspect_packages:StaticResolver",
                "do_nothing:Group1,Group2",
                input_location,
            ]
            call_command("run", *options)

        json_data = json.loads(out.getvalue())
        runs = json_data["headers"][0]["runs"]
        self.assertEqual("inspect_packages", runs[0]["pipeline_name"])
        self.assertEqual(["StaticResolver"], runs[0]["selected_groups"])

        self.assertEqual("do_nothing", runs[1]["pipeline_name"])
        self.assertEqual(["Group1", "Group2"], runs[1]["selected_groups"])

    def test_scanpipe_management_command_run_format(self):
        input_location = self.data / "codebase"

        for output_format in ["xlsx", "csv", "WRONG", "xlsx:1.0"]:
            options = ["inspect_packages", input_location, "--format", output_format]
            expected = (
                f"argument --format: invalid choice: '{output_format}' "
                "(choose from json, attribution, spdx, cyclonedx, ort-package-list)"
            )
            with self.assertRaisesMessage(CommandError, expected):
                call_command("run", *options)
        self.assertFalse(Project.objects.exists())

        out = StringIO()
        options = ["inspect_packages", input_location, "--format", "cyclonedx:1.5"]
        with redirect_stdout(out):
            call_command("run", *options)

        bom_data = json.loads(out.getvalue())
        self.assertEqual("CycloneDX", bom_data["bomFormat"])
        self.assertEqual("1.5", bom_data["specVersion"])

    @mock.patch("scanpipe.pipelines.Pipeline.execute")
    def test_scanpipe_management_command_run_later_pipeline_failure(self, mock_execute):
        mock_execute.side_effect = [(0, ""), (1, "Error log")]
        input_location = self.data / "codebase"

        out = StringIO()
        expected = "Error during do_nothing execution:\nError log"
        with redirect_stdout(out):
            with self.assertRaisesMessage(CommandError, expected):
                call_command("run", "inspect_packages", "do_nothing", input_location)
        self.assertEqual("", out.getvalue())

    def test_scanpipe_management_command_run_get_input_options_package_url(self):
        input_file = str(self.data / "d2d" / "jars" / "from-flume-ng-node-1.9.0.zip")
        package_urls = [
            "pkg:npm/lodash@4.17.21",
            "pkg:deb/debian/curl@7.50.3?checksums=sha1:abc%2Csha256:def",
        ]
        input_location = ",".join([*package_urls, input_file])

        input_options = RunCommand.get_input_options(input_location)

        expected = {"input_urls": package_urls, "input_files": [input_file]}
        self.assertEqual(expected, dict(input_options))

    @mock.patch("scanpipe.pipes.fetch.is_safe_url", return_value=True)
    @mock.patch("scanpipe.pipes.fetch.check_url")
    @mock.patch("requests.sessions.Session.get")
    def test_scanpipe_management_command_run_multiple_inputs(
        self, mock_get, mock_check_url, mock_is_safe_url
    ):
        mock_check_url.return_value = True
        source_download_url = "https://example.com/z-source.zip#from"
        bin_download_url = "https://example.com/z-bin.zip#to"
        mock_get.side_effect = [
            make_mock_response(url=source_download_url),
            make_mock_response(url=bin_download_url),
        ]

        out = StringIO()
        inputs = [
            # copy_codebase option
            str(self.data / "codebase"),
            # input_files option
            str(self.data / "d2d" / "jars" / "from-flume-ng-node-1.9.0.zip"),
            str(self.data / "d2d" / "jars" / "to-flume-ng-node-1.9.0.zip"),
            # input_urls option
            source_download_url,
            bin_download_url,
        ]
        joined_locations = ",".join(inputs)
        with redirect_stdout(out):
            call_command("run", "download_inputs", joined_locations)

        json_data = json.loads(out.getvalue())
        headers = json_data["headers"]
        project_uuid = headers[0]["uuid"]
        project = Project.objects.get(uuid=project_uuid)

        expected = [
            "from-flume-ng-node-1.9.0.zip",
            "to-flume-ng-node-1.9.0.zip",
            "z-bin.zip",
            "z-source.zip",
        ]
        self.assertEqual(expected, sorted(project.input_files))

        input_sources = headers[0]["input_sources"]
        self.assertEqual("z-bin.zip", input_sources[2]["filename"])
        self.assertEqual("to", input_sources[2]["tag"])
        self.assertEqual("z-source.zip", input_sources[3]["filename"])
        self.assertEqual("from", input_sources[3]["tag"])

        codebase_files = [path.name for path in project.codebase_path.glob("*")]
        expected = ["a.txt", "b.txt", "c.txt"]
        self.assertEqual(expected, sorted(codebase_files))

    @mock.patch("scanpipe.models.Project.get_latest_output")
    @mock.patch("requests.post")
    @mock.patch("requests.sessions.Session.get")
    @mock.patch("scanpipe.pipes.purldb.request_get")
    def test_scanpipe_management_command_purldb_scan_queue_worker(
        self,
        mock_request_get,
        mock_download_get,
        mock_request_post,
        mock_get_latest_output,
    ):
        scannable_uri_uuid = "97627c6e-9acb-43e0-b8df-28bd92f2b7e5"
        download_url = "https://registry.npmjs.org/asdf/-/asdf-1.2.2.tgz"
        webhook_url = "http://server/api/scan_queue/index_package_scan/IjEi:1sZEvv:_br-G-VikC19M5RS2ToNZTGt81GLc6co7w72XHRmCKY/"
        mock_request_get.return_value = {
            "scannable_uri_uuid": scannable_uri_uuid,
            "download_url": download_url,
            "pipelines": ["scan_single_package"],
            "webhook_url": webhook_url,
        }
        mock_request_post.return_value = {
            "status": f"scan results for scannable_uri {scannable_uri_uuid} "
            "have been queued for indexing"
        }
        mock_get_latest_output.return_value = (
            self.data / "scancode" / "is-npm-1.0.0_summary.json"
        )
        mock_download_get.return_value = make_mock_response(url=download_url)

        self.assertFalse(WebhookSubscription.objects.exists())

        options = [
            "--max-loops",
            1,
        ]
        out = StringIO()
        with mock.patch("scanpipe.tasks.execute_pipeline_task", task_success):
            call_command("purldb-scan-worker", *options, stdout=out)

        out_value = out.getvalue()
        self.assertIn(
            "Project httpsregistrynpmjsorgasdf-asdf-122tgz-97627c6e created", out_value
        )
        self.assertIn(
            "scan_single_package successfully executed on project "
            "httpsregistrynpmjsorgasdf-asdf-122tgz-97627c6e",
            out_value,
        )

        project_name = purldb.create_project_name(download_url, scannable_uri_uuid)
        project = Project.objects.get(name=project_name)
        self.assertEqual(scannable_uri_uuid, project.extra_data["scannable_uri_uuid"])
        # Ensure a webhook subscription is created
        self.assertEqual(1, project.webhooksubscriptions.count())
        webhook_subscription = project.webhooksubscriptions.first()
        self.assertEqual(webhook_url, webhook_subscription.target_url)

    @mock.patch("scanpipe.pipes.purldb.request_post")
    @mock.patch("requests.sessions.Session.get")
    @mock.patch("scanpipe.pipes.purldb.request_get")
    def test_scanpipe_management_command_purldb_scan_queue_worker_failure(
        self, mock_request_get, mock_download_get, mock_request_post
    ):
        download_url = "https://registry.npmjs.org/asdf/-/asdf-1.2.2.tgz"
        scannable_uri_uuid = "97627c6e-9acb-43e0-b8df-28bd92f2b7e5"
        mock_request_get.return_value = {
            "scannable_uri_uuid": scannable_uri_uuid,
            "download_url": download_url,
            "pipelines": ["scan_single_package"],
            "webhook_url": "http://server/api/scan_queue/index_package_scan/IjEi:1sZEvv:_br-G-VikC19M5RS2ToNZTGt81GLc6co7w72XHRmCKY/",
        }
        mock_request_post.return_value = {
            "status": f"updated scannable_uri {scannable_uri_uuid} "
            "scan_status to 'failed'"
        }
        mock_download_get.return_value = make_mock_response(url=download_url)

        options = [
            "--max-loops",
            1,
        ]
        out = StringIO()
        with mock.patch("scanpipe.tasks.execute_pipeline_task", task_failure):
            call_command("purldb-scan-worker", *options, stdout=out, stderr=out)

        out_value = out.getvalue()
        self.assertIn("Exception occurred during scan project:", out_value)
        self.assertIn("Error during scan_single_package execution:", out_value)
        self.assertIn("Error log", out_value)

        mock_request_post.assert_called_once()
        mock_request_post_call = mock_request_post.mock_calls[0]
        mock_request_post_call_kwargs = mock_request_post_call.kwargs
        purldb_update_status_url = (
            f"{purldb.PURLDB_API_URL}scan_queue/{scannable_uri_uuid}/update_status/"
        )
        self.assertEqual(purldb_update_status_url, mock_request_post_call_kwargs["url"])
        self.assertEqual("failed", mock_request_post_call_kwargs["data"]["scan_status"])
        self.assertIn(
            "Exception occurred during scan project:",
            mock_request_post_call_kwargs["data"]["scan_log"],
        )

    @mock.patch("scanpipe.pipes.purldb.request_post")
    @mock.patch("requests.sessions.Session.get")
    @mock.patch("scanpipe.pipes.purldb.request_get")
    def test_scanpipe_management_command_purldb_scan_queue_worker_continue_after_fail(
        self, mock_request_get, mock_download_get, mock_request_post
    ):
        scannable_uri_uuid1 = "97627c6e-9acb-43e0-b8df-28bd92f2b7e5"
        scannable_uri_uuid2 = "0bbdcf88-ad07-4970-9272-7d5f4c82cc7b"
        download_url1 = "https://registry.npmjs.org/asdf/-/asdf-1.2.2.tgz"
        download_url2 = "https://registry.npmjs.org/asdf/-/asdf-1.2.1.tgz"
        mock_request_get.side_effect = [
            {
                "scannable_uri_uuid": scannable_uri_uuid1,
                "download_url": download_url1,
                "pipelines": ["scan_single_package"],
                "webhook_url": "http://server/api/scan_queue/index_package_scan/IjEi:1sZEvv:_br-G-VikC19M5RS2ToNZTGt81GLc6co7w72XHRmCKY/",
            },
            {
                "scannable_uri_uuid": scannable_uri_uuid2,
                "download_url": download_url2,
                "pipelines": ["scan_single_package"],
                "webhook_url": "http://server/api/scan_queue/index_package_scan/IjEi:1sZEvv:_br-G-VikC19M5RS2ToNZTGt21GLc6co7w72XHRmabc/",
            },
        ]

        mock_download_get.side_effect = [
            make_mock_response(url=download_url1),
            make_mock_response(url=download_url2),
        ]

        mock_request_post.side_effect = [
            {
                "status": f"updated scannable uri {scannable_uri_uuid1} "
                "scan_status to failed"
            },
            {"status": f"scan indexed for scannable uri {scannable_uri_uuid2}"},
        ]

        options = [
            "--max-loops",
            2,
        ]
        out = StringIO()
        with mock.patch("scanpipe.tasks.execute_pipeline_task", task_failure):
            call_command("purldb-scan-worker", *options, stdout=out, stderr=out)

        out_value = out.getvalue()
        self.assertIn(
            "Project httpsregistrynpmjsorgasdf-asdf-122tgz-97627c6e created", out_value
        )
        self.assertIn(
            "Project httpsregistrynpmjsorgasdf-asdf-121tgz-0bbdcf88 created", out_value
        )
        self.assertIn("Exception occurred during scan project:", out_value)
        self.assertIn("Error during scan_single_package execution:", out_value)
        self.assertIn("Error log", out_value)

        update_status_url1 = (
            f"{purldb.PURLDB_API_URL}scan_queue/{scannable_uri_uuid1}/update_status/"
        )
        mocked_post_calls = mock_request_post.call_args_list
        self.assertEqual(2, len(mocked_post_calls))

        mock_post_call1 = mocked_post_calls[0]
        self.assertEqual(update_status_url1, mock_post_call1.kwargs["url"])
        self.assertEqual("failed", mock_post_call1.kwargs["data"]["scan_status"])
        self.assertIn(
            "Exception occurred during scan project:",
            mock_post_call1.kwargs["data"]["scan_log"],
        )

        update_status_url2 = (
            f"{purldb.PURLDB_API_URL}scan_queue/{scannable_uri_uuid2}/update_status/"
        )
        mock_post_call2 = mocked_post_calls[1]
        self.assertEqual(update_status_url2, mock_post_call2.kwargs["url"])
        self.assertEqual("failed", mock_post_call1.kwargs["data"]["scan_status"])
        self.assertIn(
            "Exception occurred during scan project:",
            mock_post_call2.kwargs["data"]["scan_log"],
        )

    def test_scanpipe_management_command_check_compliance(self):
        project = make_project(name="my_project")

        out = StringIO()
        options = ["--project", project.name]
        with self.assertRaises(SystemExit) as cm:
            call_command("check-compliance", *options, stdout=out)
        self.assertEqual(cm.exception.code, 0)
        out_value = out.getvalue().strip()
        self.assertEqual("", out_value)

        make_resource_file(
            project,
            path="warning",
            compliance_alert=CodebaseResource.Compliance.WARNING,
        )
        make_package(
            project,
            package_url="pkg:generic/name@1.0",
            compliance_alert=CodebaseResource.Compliance.ERROR,
        )

        out = StringIO()
        options = ["--project", project.name]
        with self.assertRaises(SystemExit) as cm:
            call_command("check-compliance", *options, stderr=out)
        self.assertEqual(cm.exception.code, 1)
        out_value = out.getvalue().strip()
        expected = "1 compliance issues detected.\n[packages]\n > ERROR: 1"
        self.assertEqual(expected, out_value)

        out = StringIO()
        options = ["--project", project.name, "--fail-level", "WARNING"]
        with self.assertRaises(SystemExit) as cm:
            call_command("check-compliance", *options, stderr=out)
        self.assertEqual(cm.exception.code, 1)
        out_value = out.getvalue().strip()
        expected = (
            "2 compliance issues detected."
            "\n[packages]\n > ERROR: 1"
            "\n[resources]\n > WARNING: 1"
        )
        self.assertEqual(expected, out_value)

    def test_scanpipe_management_command_check_clarity_compliance_only(self):
        project = make_project(name="my_project_clarity")

        project.extra_data = {"license_clarity_compliance_alert": "error"}
        project.save(update_fields=["extra_data"])

        out = StringIO()
        options = ["--project", project.name]
        with self.assertRaises(SystemExit) as cm:
            call_command("check-compliance", *options, stderr=out)
        self.assertEqual(cm.exception.code, 1)
        out_value = out.getvalue().strip()
        expected = "1 compliance issues detected.\n[license clarity]\n > ERROR"
        self.assertEqual(expected, out_value)

    def test_scanpipe_management_command_check_both_compliance_and_clarity(self):
        project = make_project(name="my_project_both")

        make_package(
            project,
            package_url="pkg:generic/name@1.0",
            compliance_alert=CodebaseResource.Compliance.ERROR,
        )
        project.extra_data = {"license_clarity_compliance_alert": "warning"}
        project.save(update_fields=["extra_data"])

        out = StringIO()
        options = ["--project", project.name, "--fail-level", "WARNING"]
        with self.assertRaises(SystemExit) as cm:
            call_command("check-compliance", *options, stderr=out)
        self.assertEqual(cm.exception.code, 1)
        out_value = out.getvalue().strip()
        expected = (
            "2 compliance issues detected."
            "\n[packages]\n > ERROR: 1"
            "\n[license clarity]\n > WARNING"
        )
        self.assertEqual(expected, out_value)

    def test_scanpipe_management_command_check_scorecard_compliance_only(self):
        project = make_project(name="my_project_scorecard")

        project.extra_data = {"scorecard_compliance_alert": "error"}
        project.save(update_fields=["extra_data"])

        out = StringIO()
        options = ["--project", project.name]
        with self.assertRaises(SystemExit) as cm:
            call_command("check-compliance", options, stderr=out)
        self.assertEqual(cm.exception.code, 1)
        out_value = out.getvalue().strip()
        expected = "1 compliance issues detected.\n[scorecard compliance]\n > ERROR"
        self.assertEqual(expected, out_value)

    def test_scanpipe_management_command_check_compliance_warning_fail_level(self):
        extra_data = {
            "license_clarity_compliance_alert": "warning",
            "scorecard_compliance_alert": "warning",
        }
        project = make_project(name="my_project", extra_data=extra_data)

        out = StringIO()
        options = ["--project", project.name, "--fail-level", "ERROR"]
        with self.assertRaises(SystemExit) as cm:
            call_command("check-compliance", *options, stderr=out)
        self.assertEqual(cm.exception.code, 0)
        self.assertEqual("", out.getvalue())

        expected = (
            "2 compliance issues detected."
            "\n[license clarity]\n > WARNING"
            "\n[scorecard compliance]\n > WARNING"
        )

        out = StringIO()
        options = ["--project", project.name, "--fail-level", "WARNING"]
        with self.assertRaises(SystemExit) as cm:
            call_command("check-compliance", *options, stderr=out)
        self.assertEqual(cm.exception.code, 1)
        self.assertEqual(expected, out.getvalue().strip())

        out = StringIO()
        options = ["--project", project.name, "--fail-level", "MISSING"]
        with self.assertRaises(SystemExit) as cm:
            call_command("check-compliance", *options, stderr=out)
        self.assertEqual(cm.exception.code, 1)
        self.assertEqual(expected, out.getvalue().strip())

    def test_scanpipe_management_command_check_all_compliance_types(self):
        project = make_project(name="my_project_all")

        make_package(
            project,
            package_url="pkg:generic/name@1.0",
            compliance_alert=CodebaseResource.Compliance.ERROR,
        )
        project.extra_data = {
            "license_clarity_compliance_alert": "warning",
            "scorecard_compliance_alert": "error",
        }
        project.save(update_fields=["extra_data"])

        out = StringIO()
        options = ["--project", project.name, "--fail-level", "WARNING"]
        with self.assertRaises(SystemExit) as cm:
            call_command("check-compliance", options, stderr=out)
        self.assertEqual(cm.exception.code, 1)
        out_value = out.getvalue().strip()
        expected = (
            "3 compliance issues detected."
            "\n[packages]\n > ERROR: 1"
            "\n[license clarity]\n > WARNING"
            "\n[scorecard compliance]\n > ERROR"
        )
        self.assertEqual(expected, out_value)

    def test_scanpipe_management_command_check_compliance_vulnerabilities(self):
        project = make_project(name="my_project")
        package1 = make_package(project, package_url="pkg:generic/name@1.0")

        out = StringIO()
        options = ["--project", project.name, "--fail-on-vulnerabilities"]
        with self.assertRaises(SystemExit) as cm:
            call_command("check-compliance", *options, stdout=out)
        self.assertEqual(cm.exception.code, 0)
        out_value = out.getvalue().strip()
        self.assertEqual("No vulnerabilities found", out_value)

        vulnerability_data = [{"advisory_uid": "ID-cah8-awtr-aaad"}]
        package1.update(affected_by_vulnerabilities=vulnerability_data)
        make_dependency(
            project,
            dependency_uid="dependency1",
            affected_by_vulnerabilities=vulnerability_data,
        )
        out = StringIO()
        options = ["--project", project.name, "--fail-on-vulnerabilities"]
        with self.assertRaises(SystemExit) as cm:
            call_command("check-compliance", *options, stderr=out)
        self.assertEqual(cm.exception.code, 1)
        out_value = out.getvalue().strip()
        expected = (
            "1 vulnerabilities found:\n"
            "ID-cah8-awtr-aaad\n"
            " > pkg:generic/name@1.0\n"
            " > dependency1"
        )
        self.assertEqual(expected, out_value)

    def test_scanpipe_management_command_check_compliance_escape(self):
        project = make_project(name="my_project")
        make_package(
            project,
            package_url="pkg:generic/name@1.0",
            affected_by_vulnerabilities=[{"advisory_uid": "::error::x\n##vso[task]"}],
        )
        make_dependency(
            project,
            dependency_uid="##[group]",
            affected_by_vulnerabilities=[{"advisory_uid": "I" * 600}],
        )
        resource = make_resource_file(project, path="::error::path")
        CodebaseResource.objects.filter(pk=resource.pk).update(
            compliance_alert=CodebaseResource.Compliance.ERROR
        )

        out = StringIO()
        options = ["--project", project.name, "--fail-on-vulnerabilities"]
        with self.assertRaises(SystemExit) as cm:
            call_command("check-compliance", *options, verbosity=2, stderr=out)
        self.assertEqual(1, cm.exception.code)
        expected = (
            "1 compliance issues detected.\n"
            "[resources]\n"
            " > ERROR: 1\n"
            "   : :error::path\n"
            "2 vulnerabilities found:\n"
            ": :error::x\\n# #vso[task]\n"
            " > pkg:generic/name@1.0\n"
            f"{'I' * 600}\n"
            " > # #[group]\n"
        )
        self.assertEqual(expected, out.getvalue())

    def test_scanpipe_management_command_check_vulnerabilities(self):
        project = make_project(name="my_project")
        package1 = make_package(project, package_url="pkg:pypi/django@5.0")

        options = ["--project", project.name]
        run = project.add_pipeline("find_vulnerabilities")
        run.set_task_ended(exitcode=0)
        out, err = StringIO(), StringIO()
        with self.assertRaises(SystemExit) as cm:
            call_command(
                "check-vulnerabilities", *options, "--markdown", stdout=out, stderr=err
            )
        self.assertEqual(0, cm.exception.code)
        self.assertEqual("No vulnerabilities found\n", err.getvalue())
        self.assertEqual("## No vulnerabilities found\n", out.getvalue())

        package1.update(
            affected_by_vulnerabilities=[
                {
                    "advisory_id": "PYSEC-2024-56",
                    "aliases": ["CVE-2024-38875"],
                    "risk_score": 3.9,
                    "exploitability": 0.5,
                    "weighted_severity": 7.8,
                    "ssvc_trees": [{"decision": "Track"}],
                    "fixed_by_packages": ["pkg:pypi/django@5.0.7"],
                }
            ]
        )
        make_dependency(
            project,
            type="deb",
            name="curl",
            version="8.14.1",
            dependency_uid="dependency1",
            affected_by_vulnerabilities=[
                {
                    "advisory_id": "CVE-2025-1",
                    "risk_score": None,
                    "exploitability": 0.5,
                    "weighted_severity": 0.0,
                    "fixed_by_packages": [],
                }
            ],
        )
        django_row = "  CVE-2024-38875  risk 3.9  fixed by 5.0.7  PYSEC-2024-56\n"

        # Without criteria, any vulnerability fails the check
        out, err = StringIO(), StringIO()
        with self.assertRaises(SystemExit) as cm:
            call_command("check-vulnerabilities", *options, stdout=out, stderr=err)
        self.assertEqual(1, cm.exception.code)
        expected = (
            "Failing vulnerabilities: 2 of 2, in 2 of 2 packages\n"
            "Criteria: any vulnerability\n\n"
            f"pkg:pypi/django@5.0\n{django_row}"
            "pkg:deb/curl@8.14.1\n"
            "  CVE-2025-1      no score  no fix\n"
        )
        self.assertEqual(expected, err.getvalue())
        self.assertEqual("", out.getvalue())

        options += ["--only-fixed", "--markdown"]
        out, err = StringIO(), StringIO()
        with self.assertRaises(SystemExit) as cm:
            call_command("check-vulnerabilities", *options, stdout=out, stderr=err)
        self.assertEqual(1, cm.exception.code)
        expected = (
            "Failing vulnerabilities: 1 of 2, in 1 of 2 packages\n"
            "Criteria: unfixed ignored\n\n"
            f"pkg:pypi/django@5.0\n{django_row}\n"
            "Other vulnerabilities: 1, in 1 packages\n"
            "  pkg:deb/curl@8.14.1  1  no score\n"
        )
        self.assertEqual(expected, err.getvalue())
        self.assertTrue(out.getvalue().startswith("## Failing vulnerabilities: 1 of 2"))

        options += ["--min-risk-score", "4", "--ignore-unscored", "--verbosity", "0"]
        out, err = StringIO(), StringIO()
        with self.assertRaises(SystemExit) as cm:
            call_command("check-vulnerabilities", *options, stdout=out, stderr=err)
        self.assertEqual(0, cm.exception.code)
        self.assertEqual("", err.getvalue())
        self.assertTrue(out.getvalue().startswith("## Failing vulnerabilities: 0 of 2"))

    def test_scanpipe_management_command_check_vulnerabilities_pipeline(self):
        project = make_project(name="my_project")
        package = make_package(project, package_url="pkg:pypi/django@5.0")
        options = ["--project", project.name, "--ignore-unscored"]
        options += ["--min-risk-score", "7", "--verbosity", "0"]
        expected = "the find_vulnerabilities pipeline was not executed"

        with self.assertRaisesMessage(CommandError, expected):
            call_command("check-vulnerabilities", *options)

        # Loaded from an SBOM, the other packages were not looked up
        package.update(affected_by_vulnerabilities=[{"advisory_uid": "ID-1"}])
        with self.assertRaisesMessage(CommandError, expected):
            call_command("check-vulnerabilities", *options)

        run1 = project.add_pipeline("find_vulnerabilities")
        run1.set_task_ended(exitcode=0)
        with self.assertRaises(SystemExit) as cm:
            call_command("check-vulnerabilities", *options)
        self.assertEqual(0, cm.exception.code)

        project.add_pipeline("analyze_symbols_reachability")
        with self.assertRaises(SystemExit) as cm:
            call_command("check-vulnerabilities", *options)
        self.assertEqual(0, cm.exception.code)

        # The packages added by those pipelines were not looked up
        for pipeline_name in ["scan_codebase", "find_origins", "match_to_matchcode"]:
            run = project.add_pipeline(pipeline_name)
            with self.assertRaisesMessage(CommandError, "needs to be executed again"):
                call_command("check-vulnerabilities", *options)
            run.delete()

        run = project.add_pipeline("scan_for_virus")
        run.update(pipeline_name="not_available_anymore")
        with self.assertRaisesMessage(CommandError, "needs to be executed again"):
            call_command("check-vulnerabilities", *options)

        run2 = project.add_pipeline("find_vulnerabilities")
        run2.set_task_ended(exitcode=1)
        expected = "the find_vulnerabilities pipeline was not successfully executed"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("check-vulnerabilities", *options)

    def test_scanpipe_management_command_check_vulnerabilities_failed_scan(self):
        project = make_project(name="my_project")
        options = ["--project", project.name, "--verbosity", "0"]
        scan_run = project.add_pipeline("scan_codebase")
        scan_run.set_task_ended(exitcode=1)
        run = project.add_pipeline("find_vulnerabilities")
        run.set_task_ended(exitcode=0)

        # Some packages can be missing from the project
        expected = "the scan_codebase pipeline was not successfully executed"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("check-vulnerabilities", *options)

        scan_run.update(task_exitcode=0)
        with self.assertRaises(SystemExit) as cm:
            call_command("check-vulnerabilities", *options)
        self.assertEqual(0, cm.exception.code)

    def test_scanpipe_management_command_check_vulnerabilities_criteria(self):
        project = make_project(name="my_project")
        run = project.add_pipeline("find_vulnerabilities")
        run.set_task_ended(exitcode=0)
        make_package(project, package_url="pkg:npm/express@4.18.2")
        make_package(
            project,
            package_url="pkg:pypi/django@5.0",
            affected_by_vulnerabilities=[
                {
                    "advisory_uid": "pypa/django/PYSEC-2024-56",
                    "risk_score": 3.9,
                    "exploitability": 0.5,
                    "weighted_severity": 7.8,
                    "ssvc_trees": [{"decision": "Track*"}],
                    "fixed_by_packages": ["pkg:pypi/django@5.0.7"],
                }
            ],
        )
        options = ["--project", project.name, "--verbosity", "0"]

        failing_criteria = [
            ["--min-risk-score", "3.9"],
            ["--min-exploitability", "0.5"],
            ["--min-weighted-severity", "7.8"],
            ["--min-ssvc-decision", "Track*"],
            ["--package-type", "npm", "--package-type", "pypi"],
            ["--exclude-package-type", "npm"],
            ["--exclude-unreachable"],
        ]
        for criteria in failing_criteria:
            with self.assertRaises(SystemExit) as cm:
                call_command("check-vulnerabilities", *options, *criteria)
            self.assertEqual(1, cm.exception.code, msg=criteria)

        passing_criteria = [
            ["--min-risk-score", "4"],
            ["--min-exploitability", "1"],
            ["--min-weighted-severity", "8"],
            ["--min-ssvc-decision", "Attend"],
            ["--package-type", "npm"],
            ["--exclude-package-type", "npm", "--exclude-package-type", "pypi"],
        ]
        for criteria in passing_criteria:
            with self.assertRaises(SystemExit) as cm:
                call_command("check-vulnerabilities", *options, *criteria)
            self.assertEqual(0, cm.exception.code, msg=criteria)

    def test_scanpipe_management_command_check_vulnerabilities_report(self):
        project = make_project(name="my_project")
        make_package(
            project,
            package_url="pkg:alpine/busybox@1.0",
            affected_by_vulnerabilities=[{"advisory_id": "ID-1"}],
        )
        options = ["--project", project.name]
        criteria = [
            "--min-risk-score=3",
            "--min-weighted-severity=7.5",
            "--min-ssvc-decision=Attend",
            "--only-fixed",
            "--exclude-unreachable",
            "--package-type=alpine",
            "--exclude-package-type=deb",
        ]

        out = StringIO()
        with self.assertRaises(SystemExit):
            call_command("check-vulnerabilities", *options, *criteria, stderr=out)
        expected = (
            "Failing vulnerabilities: 1 of 1, in 1 of 1 packages\n"
            "Criteria: risk score >= 3, weighted severity >= 7.5, "
            "SSVC decision >= Attend, unscored included, unfixed ignored, "
            "unreachable ignored, only alpine packages, deb packages excluded\n\n"
            "pkg:alpine/busybox@1.0\n"
            "  ID-1  no score  no weighted severity  no SSVC  reachable unknown  "
            "fix unknown\n"
        )
        self.assertEqual(expected, out.getvalue())

        out = StringIO()
        criteria = ["--min-weighted-severity=0"]
        with self.assertRaises(SystemExit):
            call_command("check-vulnerabilities", *options, *criteria, stderr=out)
        self.assertIn(
            "  ID-1  no score  no weighted severity  fix unknown\n", out.getvalue()
        )

        out = StringIO()
        with self.assertRaises(SystemExit):
            call_command("check-vulnerabilities", *options, verbosity=2, stderr=out)
        expected = "  ID-1  no score  no exploitability  no weighted severity  no SSVC"
        self.assertIn(expected, out.getvalue())

        out = StringIO()
        options = ["--project", project.name, "--verbosity", "0"]
        options += ["--package-type", "debian", "--package-type", "alpine"]
        with self.assertRaises(SystemExit) as cm:
            call_command("check-vulnerabilities", *options, stderr=out)
        self.assertEqual(1, cm.exception.code)
        expected = "Warning: No package or dependency of type: debian\n"
        self.assertEqual(expected, out.getvalue())

    def test_scanpipe_management_command_check_vulnerabilities_invalid_score(self):
        project = make_project(name="my_project")
        package = make_package(project, package_url="pkg:pypi/django@5.0")
        options = ["--project", project.name]

        for value in ["##vso[task.setvariable variable=X]y", "nan", ["1"], 10**400]:
            vulnerability = {"advisory_id": "CVE-1", "risk_score": value}
            package.update(affected_by_vulnerabilities=[vulnerability])
            with self.assertRaises(CommandError) as cm:
                call_command("check-vulnerabilities", *options)
            expected = (
                "pkg:pypi/django@5.0: "
                "Invalid risk_score value in the vulnerabilities data."
            )
            self.assertEqual(expected, str(cm.exception))

        package.update(affected_by_vulnerabilities=[])
        make_dependency(
            project,
            dependency_uid="##vso[task]",
            affected_by_vulnerabilities=[vulnerability],
        )
        with self.assertRaisesMessage(CommandError, "# #vso[task]: Invalid risk_score"):
            call_command("check-vulnerabilities", *options)

    def test_scanpipe_management_command_check_vulnerabilities_invalid_options(self):
        project = make_project(name="my_project")
        options = ["--project", project.name]

        for value in ["11", "-1", "nan"]:
            expected = f"argument --min-risk-score: {value} is not between 0 and 10"
            with self.assertRaisesMessage(CommandError, expected):
                call_command(
                    "check-vulnerabilities", *options, f"--min-risk-score={value}"
                )

        expected = "argument --min-risk-score: invalid score value: 'high'"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("check-vulnerabilities", *options, "--min-risk-score=high")

        expected = "argument --min-exploitability: 3 is not between 0 and 2"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("check-vulnerabilities", *options, "--min-exploitability=3")

        expected = "No package or dependency of type: debian"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("check-vulnerabilities", *options, "--package-type=debian")

        expected = "The same type is provided to --package-type and"
        package_types = ["--package-type=deb", "--exclude-package-type=deb"]
        with self.assertRaisesMessage(CommandError, expected):
            call_command("check-vulnerabilities", *options, *package_types)

        expected = "--ignore-unscored requires one of the --min-* options."
        with self.assertRaisesMessage(CommandError, expected):
            call_command("check-vulnerabilities", *options, "--ignore-unscored")

    def test_scanpipe_management_command_report(self):
        label1 = "label1"
        project1 = make_project("project1", labels=[label1])
        make_resource_file(project1, path="file.ext", status=flag.REQUIRES_REVIEW)
        make_project("project2")

        expected = "Error: the following arguments are required: --model"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("report")

        options = ["--model", "UNKNOWN"]
        expected = "Error: argument --model: invalid choice: 'UNKNOWN'"
        with self.assertRaisesMessage(CommandError, expected):
            call_command("report", *options)

        options = ["--model", "todo"]
        expected = "You must provide either --label or --search to select projects."
        with self.assertRaisesMessage(CommandError, expected):
            call_command("report", *options)

        expected = "No projects found for the provided criteria."
        with self.assertRaisesMessage(CommandError, expected):
            call_command("report", *options, *["--label", "UNKNOWN"])

        output_directory = Path(tempfile.mkdtemp())
        options.extend(["--output-directory", str(output_directory), "--label", label1])
        out = StringIO()
        call_command("report", *options, stdout=out)
        self.assertIn("1 project(s) will be included in the report.", out.getvalue())
        output_file = list(output_directory.glob("*.xlsx"))[0]
        self.assertIn(f"Report generated at {output_file}", out.getvalue())

        workbook = openpyxl.load_workbook(output_file, read_only=True, data_only=True)
        self.assertEqual(["TODOS"], workbook.sheetnames)
        todos_sheet = workbook["TODOS"]
        header = list(todos_sheet.values)[0]

        self.assertNotIn("extra_data", header)
        row1 = list(todos_sheet.values)[1]
        expected = ("project1", "file.ext", "file", "file.ext", "requires-review")
        self.assertEqual(expected, row1[0:5])

    def test_scanpipe_management_command_verify_project(self):
        project = make_project(name="my_project")
        make_package(project, package_url="pkg:generic/name@1.0")
        make_dependency(project)

        out = StringIO()
        options = [
            "verify-project",
            "--project",
            project.name,
            "--packages",
            "1",
            "--vulnerable-packages",
            "0",
            "--dependencies",
            "1",
            "--vulnerable-dependencies",
            "0",
        ]
        call_command(*options, stdout=out)
        self.assertIn("Project verification passed.", out.getvalue())

        options = [
            "verify-project",
            "--project",
            project.name,
            "--packages",
            "5",
            "--vulnerable-packages",
            "10",
            "--dependencies",
            "5",
            "--vulnerabilities",
            "13",
        ]
        expected = (
            "Project verification failed:\n"
            "Expected at least 5 packages, found 1\n"
            "Expected at least 10 vulnerable packages, found 0\n"
            "Expected at least 5 dependencies, found 1\n"
            "Expected at least 13 vulnerabilities on the project, found 0"
        )
        with self.assertRaisesMessage(CommandError, expected):
            call_command(*options)

    def test_scanpipe_management_command_extract_tag_from_input_file(self):
        extract_tag = commands.extract_tag_from_input_file
        expected = ("file.ext", "")
        self.assertEqual(expected, extract_tag("file.ext"))
        expected = ("file.ext", "")
        self.assertEqual(expected, extract_tag("file.ext:"))
        expected = ("file.ext", "tag")
        self.assertEqual(expected, extract_tag("file.ext:tag"))
        expected = ("file.ext", "tag1:tag2")
        self.assertEqual(expected, extract_tag("file.ext:tag1:tag2"))
        expected = ("file.ext", "tag1,tag2")
        self.assertEqual(expected, extract_tag("file.ext:tag1,tag2"))

    @mock.patch("scanpipe.pipes.kubernetes.get_images_from_kubectl")
    def test_scanpipe_management_command_analyze_kubernetes_from_kubectl(
        self, mock_get_images
    ):
        mock_get_images.return_value = ["nginx:latest", "redis:alpine"]

        project_name = "kube-from-cluster-single"
        out = StringIO()
        call_command(
            "analyze-kubernetes",
            project_name,
            "--label",
            "label1",
            "--notes",
            "Notes",
            "--find-vulnerabilities",
            stdout=out,
        )
        self.assertIn("Extracting images from Kubernetes cluster", out.getvalue())
        self.assertEqual(1, Project.objects.count())
        project = Project.objects.get(name=project_name)
        self.assertEqual(["label1"], project.labels)
        self.assertEqual("Notes", project.notes)
        self.assertEqual(
            ["analyze_docker_image", "find_vulnerabilities"], project.pipelines
        )
        expected = ["docker://nginx:latest", "docker://redis:alpine"]
        download_urls = project.inputsources.values_list("download_url", flat=True)
        self.assertEqual(expected, sorted(download_urls))
        project.delete()

        project_name = "kube-from-cluster-multi"
        out = StringIO()
        call_command(
            "analyze-kubernetes",
            project_name,
            "--multi",
            stdout=out,
        )
        self.assertIn("Extracting images from Kubernetes cluster", out.getvalue())
        self.assertEqual(2, Project.objects.count())
        expected = [
            "kube-from-cluster-multi: nginx:latest",
            "kube-from-cluster-multi: redis:alpine",
        ]
        names = Project.objects.values_list("name", flat=True)
        self.assertEqual(expected, sorted(names))
        for project in Project.objects.all():
            self.assertEqual(1, project.inputsources.count())

        mock_get_images.return_value = ["::error::x", "##vso[image]"]
        out = StringIO()
        with self.assertRaises(SystemExit):
            call_command("analyze-kubernetes", "name", "--dry-run", stdout=out)
        self.assertIn("\n: :error::x\n# #vso[image]\n", out.getvalue())


class ScanPipeManagementCommandMixinTest(TestCase):
    class CreateProjectCommand(
        commands.CreateProjectCommandMixin, commands.AddInputCommandMixin, BaseCommand
    ):
        verbosity = 0

    create_project_command = CreateProjectCommand()
    pipeline_name = "analyze_docker_image"
    pipeline_class = scanpipe_app.pipelines.get(pipeline_name)

    def test_scanpipe_management_command_mixin_create_project_base(self):
        expected = "This field cannot be blank."
        with self.assertRaisesMessage(CommandError, expected):
            self.create_project_command.create_project(name="")

        project = self.create_project_command.create_project(name="my_project")
        self.assertTrue("my_project", project.name)

        expected = "Project with this Name already exists."
        with self.assertRaisesMessage(CommandError, expected):
            self.create_project_command.create_project(name="my_project")

    def test_scanpipe_management_command_mixin_create_project_notes(self):
        notes = "Some notes about my project"
        project = self.create_project_command.create_project(
            name="my_project", notes=notes
        )
        self.assertEqual(notes, project.notes)

    @filter_warnings("ignore", category=DeprecationWarning, module="scanpipe")
    def test_scanpipe_management_command_mixin_create_project_pipelines(self):
        expected = "non-existing is not a valid pipeline"
        with self.assertRaisesMessage(CommandError, expected):
            self.create_project_command.create_project(
                name="my_project", pipelines=["non-existing"]
            )

        pipelines = [
            self.pipeline_name,
            "analyze_root_filesystem_or_vm_image:group1,group2",
            "scan_package",
        ]
        project = self.create_project_command.create_project(
            name="my_project", pipelines=pipelines
        )
        expected = [
            self.pipeline_name,
            "analyze_root_filesystem_or_vm_image",
            "scan_single_package",
        ]
        self.assertEqual(expected, project.pipelines)
        run = project.runs.get(pipeline_name="analyze_root_filesystem_or_vm_image")
        self.assertEqual(["group1", "group2"], run.selected_groups)

    def test_scanpipe_management_command_mixin_create_project_inputs(self):
        expected = "non-existing not found or not a file"
        with self.assertRaisesMessage(CommandError, expected):
            self.create_project_command.create_project(
                name="my_project", input_files=["non-existing"]
            )

        parent_path = Path(__file__).parent
        input_files = [
            str(parent_path / "test_commands.py"),
            str(parent_path / "test_models.py:tag"),
        ]
        project = self.create_project_command.create_project(
            name="my_project", input_files=input_files
        )
        expected = sorted(["test_commands.py", "test_models.py"])
        self.assertEqual(expected, sorted(project.input_files))
        tagged_source = project.inputsources.get(filename="test_models.py")
        self.assertEqual("tag", tagged_source.tag)

    def test_scanpipe_management_command_mixin_create_project_execute(self):
        expected = "The --execute option requires one or more pipelines."
        with self.assertRaisesMessage(CommandError, expected):
            self.create_project_command.create_project(name="my_project", execute=True)

        pipeline = "load_inventory"
        with mock.patch("scanpipe.tasks.execute_pipeline_task", task_success):
            project = self.create_project_command.create_project(
                name="my_project", pipelines=[pipeline], execute=True
            )
        run = project.runs.first()
        self.assertTrue(run.task_succeeded)

        expected = "SCANCODEIO_ASYNC=False is not compatible with --async option."
        with override_settings(SCANPIPE={"ASYNC": False}):
            with self.assertRaisesMessage(CommandError, expected):
                self.create_project_command.create_project(
                    name="other_project",
                    pipelines=[pipeline],
                    execute=True,
                    run_async=True,
                )

    @override_settings(
        SCANPIPE={"GLOBAL_WEBHOOK": {"target_url": "https://webhook.url"}}
    )
    @mock.patch.object(Project, "setup_global_webhook")
    def test_scanpipe_management_command_mixin_create_project_no_global_webhook(
        self, mock_setup_webhook
    ):
        project = self.create_project_command.create_project(
            name="no global webhook",
            create_global_webhook=False,
        )
        self.assertTrue(project.pk)
        mock_setup_webhook.assert_not_called()

        project = self.create_project_command.create_project(name="with global webhook")
        self.assertTrue(project.pk)
        mock_setup_webhook.assert_called()
