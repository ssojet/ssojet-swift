# Releasing

**Swift Package Manager** has no registry to publish to: a pushed `vX.Y.Z` tag
on this repository is the release, and `.package(url:
"https://github.com/ssojet/ssojet-swift.git", from: "0.1.0")` resolves it.

**CocoaPods** is optional. `.github/workflows/release.yml` runs on every `v*`
tag, checks the tag against `SSOJet.podspec`, runs the tests on Linux and
macOS, and then runs `pod trunk push` only if the `COCOAPODS_TRUNK_TOKEN`
secret is set. Without it the CocoaPods step is skipped and the run still
succeeds.

## One-time setup (CocoaPods only)

1. Register a trunk session for the account that will own the pod (an
   SSOJet address, not a personal one):

   ```sh
   pod trunk register releases@ssojet.com 'SSOJet' --description='CI'
   ```

   Click the link in the email, then copy the token from `~/.netrc` (the
   `password` on the `trunk.cocoapods.org` line).
2. In this repository: Settings, Secrets and variables, Actions, New
   repository secret `COCOAPODS_TRUNK_TOKEN` with that token.

The first `pod trunk push` claims the pod name `SSOJet` for that account.

## Releasing a version

1. Set `s.version` in `SSOJet.podspec` and update `CHANGELOG.md`, in a pull
   request. Merge it to `main`.
2. Tag the merged commit on `main` and push the tag:

   ```sh
   git checkout main && git pull
   git tag v0.1.0 && git push origin v0.1.0
   ```

The podspec's `source` points at the tag `v#{s.version}`, so the tag must
carry the `v` prefix. The workflow fails before anything is published if the
tag (minus the `v`) differs from the podspec version, or if the tests fail.
