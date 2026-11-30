# Changelog

One section per release, newest first. Each section is copied word for word into the
GitHub release when its tag is pushed (`.github/workflows/release.yml`), and the workflow
adds the commit SHA to pin, which this file cannot hold: the file lives in the commit being
tagged, and a commit cannot contain its own hash.

Write each paragraph or bullet on one line: GitHub shows every line break in a release as a
real break.

Each section's heading is `## vX.Y.Z (date): Headline`. The headline is a few plain words
saying what the release is about, and becomes the GitHub release title.

Every section answers the same four questions, under these exact headings, and
`selftest.sh` fails if the version in `CITATION.cff` has no section or a section is
missing one:

- **What changed**: in plain words.
- **Should I upgrade**: yes, no, or only if something applies to you.
- **What to pin**: which version, and where the SHA comes from.
- **Does anything break**: what a caller has to change, or "nothing".

The full history, including releases before this file existed, is the Releases table in
`README.md`. That table stays the authority on which versions are safe to use.

## v1.3.2 (2026-11-27): Cleaner first PR in a new repo

### What changed
- `init` now also writes a small workflow that re-runs the "no session link" check when a pull request's title or description is edited. Before, an edit was not re-checked. It is written only if the repo has none, and never overwritten.
- The project gates skip green, and say so, in a repo that has never had a `package.json`. A repo that deleted its `package.json` is red, not skipped.
- The draft reviewer also runs when a ready pull request is turned back into a draft.
- The gates, the reviewer and the standing-orders check are the same as v1.3.1.

### Should I upgrade
Yes. This is the release to use.

### What to pin
v1.3.2. Pin the commit SHA shown at the bottom of this release, never the tag name. Bump the pin by running `init` from this release, in the same pull request.

### Does anything break
No. But a pin bump alone does not bring the new behaviour to a repo that already has its workflows: `init` changes only their pin lines. Run `init` to add the edited-PR check, and regenerate or hand-edit the repo's Tier 1 workflow to get the new project-gates behaviour. In a brand-new repo, the first pull request is clean apart from one expected `UNKNOWN [review] no REVIEW.md at the base revision`.

## v1.3.1 (2026-11-26): Repos without Node no longer go red

### What changed
- The Tier 1 workflow that `init` writes now skips its Node steps, and says so, when a repo has no `package.json`. Before, such a repo went red on a missing `.nvmrc`.
- A repo with a `package.json` runs every step as before.
- The gates, the reviewer, `gates init` and the standing-orders check are the same as v1.3.0.

### Should I upgrade
Yes, if you are on v1.3.0. v1.3.2 is newer and is the one to use.

### What to pin
v1.3.1. Pin the commit SHA shown at the bottom of this release, never the tag name.

### Does anything break
No. The skip is green but checks nothing, so it is not a pass for any stack. It reaches a repo only through a workflow `init` writes: a repo whose workflow was written by v1.3.0 keeps the old behaviour until it is regenerated from this release or edited by hand.

## v1.3.0 (2026-11-25): gates init and the standing-orders check

### What changed
- New `gates init`: it writes a repo's standing orders (the team-safe copy, protocol v8.2) and its workflow callers, pinned to this release.
- New Tier 1 step, the standing-orders check: red when a repo's `CLAUDE.md`, `AGENTS.md` or `REVIEW.md` is behind or ahead of the release it pins, or when its toolkit pins are missing, malformed, unpaired or disagree with each other.
- The gates and the reviewer are unchanged from v1.2.2.

### Should I upgrade
Yes, unless a repo's standing-orders files have no template-owned region or read the standing orders live. Those repos cannot adopt it yet and stay on v1.2.2. v1.3.2 is newer and is the one to use.

### What to pin
v1.3.0. Pin the commit SHA shown at the bottom of this release, never the tag name.

### Does anything break
Yes. Adopting it turns a repo red until `init` has been run in it from this release, so run `init` in the same pull request as the pin bump. On a repo with no `package.json`, the project-gates job it writes goes red; v1.3.1 fixes that.

## v1.2.2 (2026-10-28): New home at Chiibitsu-Labs

### What changed
- The toolkit moved from `chiibitsu/gates` to `Chiibitsu-Labs/gates`. The shared workflow now checks itself out under the new name.
- The npm-audit gate is removed. It was never in a release; dependency auditing lives in `Chiibitsu-Labs/security-checks`, so security has one home.
- The gates themselves are otherwise identical to v1.2.1.

### Should I upgrade
Yes. Every caller should name the toolkit at its new address.

### What to pin
v1.2.2. Pin the commit SHA shown at the bottom of this release, never the tag name.

### Does anything break
Callers must change `chiibitsu/gates` to `Chiibitsu-Labs/gates` in their `uses:` lines. GitHub Actions does not follow a renamed repository for `uses:`, so the old name stops working. Nothing else changes.
