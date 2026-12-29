# Contributing to ScanCode.io

Thank you for your interest in contributing to AboutCode projects.
Please **read the following guidelines carefully before opening an issue or a pull
request**.

**The most valuable contribution is a well-described issue**: a clearly stated problem
is often most of the solution.

## Issues first

- **Describe the problem before any solution.** State what you were trying to do,
  what happened, and why it matters.

- **Make it reproducible.** Include the ScanCode.io version, the pipeline, a minimal
  input file, the expected and actual results, and the full error message.

- **One problem per issue.** Search existing issues first, and comment on an existing
  one rather than opening a duplicate.

## Pull request rules

- **Start with an existing issue.** Discuss the approach in the issue before writing
  any code. You do not need to ask to be assigned: present your approach in the issue.
  The PR must link to the issue in its description.

- **Understand your code changes.** You must be able to explain them clearly. If you
  cannot walk a reviewer through your changes, the PR will not be accepted.

- **Disclose any AI usage.** Say which tools you used and for which parts.

- **Include tests.** Any code change or addition must be accompanied by proper unit
  tests. Untested code will not be merged.

**Any PR that violates these rules will be closed.**

## Pull request title

Pull requests are squash merged: the PR title becomes the commit message on `main`.
It must follow the [Conventional Commits](https://www.conventionalcommits.org/)
format, `<type>(<optional scope>): <description>`.
For example: `feat: add the scan_package pipeline`.

## Pull request tips

To maximize your chances of a successful contribution:

- **Keep changes focused.** Address only what the issue requires. Do not bundle
  unrelated or structural changes, such as adding type hints.

- **Be patient.** Do not solicit maintainers for a review.

## Ways to contribute

See the [contributing documentation](https://scancodeio.readthedocs.io/en/latest/contributing.html)
for more ways to contribute.
