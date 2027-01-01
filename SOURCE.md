# Source for this router release

Download the core source archive from this router at
`/static/licenses/gadnet/core-source.tar.gz`. The same archive is inside the
OTA bundle at `api/static/licenses/gadnet/core-source.tar.gz` and in the image
under `/opt/gadnet/api/static/licenses/gadnet/`. Images and updates issued
before this mechanism was introduced retain their original notices.

Extract the archive and read `README.md`. It includes editable core code,
configuration, dependency pins, build recipes and installation scripts.
Prebuilt security APKs are supplied in the outer OTA under
`api/.gadnet-scripts/lib/security-apk/` or on the router under
`/opt/gadnet/scripts/lib/security-apk/`. Copy those APKs into
`scripts/lib/security-apk/` in the extracted tree when using the bundled builds.
Initialize the extracted tree as a local Git repository and commit the files
before running the image builder, which uses Git to package sources.
Use your own signing keys for a modified release.

For help obtaining source for a particular build, email michal@gadnet.pl with
the router version and, if available, its release digest. The code portal
offers a searchable selection of runtime files. Separate services and
third-party components have their own license terms as described in NOTICE.
