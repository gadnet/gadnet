# Release notes

One file per published version: `release/notes/<GADNET_VERSION>.json`. Its
presence is what makes an image build publish (Phase 12, see
`scripts/deployment/README.md`); without it the build is a dev build. Commit it
together with the version bump - Phase 12 refuses an uncommitted one.

```json
{
  "kind": "security",
  "summary": "One public sentence in English.",
  "summary_pl": "To samo zdanie po polsku.",
  "fix": ["unbound 1.25.2"],
  "min_from": "0.1.2",
  "reboot_required": true
}
```

- `kind`: `security` or `feature`.
- `summary`, `summary_pl`: shown on updates.gadnet.pl and in every router's panel.
- `fix`: public list of what changed. **No CVE ids** - the driver refuses them.
- `min_from`: oldest version that may install this bundle.
- `reboot_required`: `true` when init scripts in the overlay changed (they load
  only on reboot).

Validated by `release/publishing/sign_release.py` before anything is
signed; unknown keys are refused.
