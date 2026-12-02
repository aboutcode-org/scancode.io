# Release instructions for `ScanCode.io`

## Automated release workflow

- Create a new `release-x.x.x` branch
- Update the version in:
  - `pyproject.toml`
  - `scancodeio/__init__.py`
  - `docker-compose.yml` (the `vx.x.x-full` image tag of the `web` and `worker` services)
  - `CHANGELOG.rst` (set date)
- Run `$ make lock` to update the version in the `uv.lock` file
- Commit and push this branch: "chore: bump version to vx.x.x for release"
- Create a PR and merge once approved
- Tag and push that tag. This will trigger the `pypi-release.yml` GitHub workflow that
  takes care of building the dist release files and upload those to pypi:

  ```sh
  VERSION=vx.x.x  # <- Set the new version here
  git tag -a $VERSION -m ""
  git push origin $VERSION
  ```

- Review the [GitHub release](https://github.com/aboutcode-org/scancode.io/releases)
  created by the workflow
- Once the `publish-docker-image.yml` workflow is completed, update
  [scancode-action](https://github.com/aboutcode-org/scancode-action) to the new image,
  following its
  [release instructions](https://github.com/aboutcode-org/scancode-action/blob/main/RELEASE.md).

## Manual build

```sh
cd scancode.io
source .venv/bin/activate
python -m pip install build
python -m build --sdist --wheel --outdir dist/ .
```

The distribution files will be available in the local `dist/` directory.
