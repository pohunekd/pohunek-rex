# Release

The release workflow is `.github/workflows/release.yml`. A `vX.Y.Z` tag runs
the full pipeline; `workflow_dispatch` runs the same build and attest jobs as a
dry run and stops before `publish`. The archives are built natively on
`ubuntu-22.04`, `ubuntu-22.04-arm` and `macos-15`, and each gets a `.sha256`
file beside it. The README carries the compatibility pins and the commands to
download, checksum and verify a published archive.

## What the workflow enforces

- The tag is exactly `v<version>` from `crates/pohunek-rex/Cargo.toml`, and
  both crates carry that one version.
- The tagged commit is reachable from `main` (`meta` checks
  `git merge-base --is-ancestor` after fetching `main`). A tag pushed at the
  head of an unmerged branch is refused before anything is built.
- The README and docs still carry the Pohunek version and commit derived from
  `Cargo.lock`, the Rex server version, the API revision and the literal
  `` `v<version>` ``; a doc that drifted from the workflow fails the run.
- `verify` runs `cargo fmt --all --check`, clippy with `-D warnings` and the
  workspace tests on the tagged commit, because a tag push does not run
  `ci.yml`.
- `attest` checks every archive against its `.sha256`, checks that the built
  archives match `RELEASE_TARGETS` (so matrix drift fails on a dry run too),
  and attests the exact bytes with `actions/attest-build-provenance`.
- `publish` verifies the provenance of every file with the signer workflow,
  signer digest, source ref and source digest. It refuses a moved tag or any
  release that already exists for the tag, creates a draft, requires exactly
  one draft for the tag (the id comes from the draft-filtered release list),
  uploads exactly the downloaded assets, verifies their names, digests and
  sizes through the API, and only then publishes. A failure removes the draft
  it created; it never touches a published release.

## What is not enforced: the release GO

Nothing in this repository requires a human approval before a tag publishes.
The repository has no environments and no rulesets, so GitHub creates the
`release` environment named by `publish` on first use with no protection
rules, and the job waits on nothing. The release GO (plan decision D4) is
therefore procedural: the owner decides when to push the tag, and the tag is
the decision. Anyone who can push a tag can publish; the checks above limit
what can be published and to where, not who may publish it.

This is not a gate the workflow can invent for itself. To make the GO
enforced, an owner would have to set up one of:

- Settings -> Environments -> `release` -> required reviewers (optionally a
  deployment tag rule limited to `v*`), so a tag run pauses until a reviewer
  approves it; or
- a repository ruleset for tags that restricts who may create `v*` tags.

Until one of those exists, the only enforced gates are the tag/version match,
the main-reachability check and the draft, digest and provenance checks.
`docs/release.md` is the place to record the change once an owner sets one up.

## Dry run and the first tag

A `workflow_dispatch` run on a branch builds and attests everything and
uploads the attested set as the `release-assets` workflow artifact; it
publishes nothing. It is also the way to check the pipeline after a workflow
change. The acceptance sequence for a dry run is in the pull request that
introduced the workflow.

The first tag, `v0.1.0`, is pushed only after the owner's release GO (plan
decision D4). Tagging is not part of a workflow run and cannot be undone
silently, so it stays a separate, human action.

## Verifying a published release

The README and the release notes carry the download, checksum and
`gh attestation verify` commands. The verification needs both
`--signer-workflow pohunekd/pohunek-rex/.github/workflows/release.yml` and
`--source-ref refs/tags/v<version>`; `--repo` alone would also accept a
dry-run attestation from a branch.
