# Worker releases and signing

Workers verify a minisign signature of the release `checksums.txt` before they
trust a SHA-256 or download a binary. The signed trusted comment must be
`huginn-worker version=<tag>` and must match the version the hub requests.
Downgrades are refused unless a root-only one-shot exception is set.

The private keys are never on the hub, in CI or on a worker. CI only builds the
artifacts and creates a draft GitHub release. A maintainer signs the checksums
on a workstation outside CI with the offline private key.

## Creating the keys

Create both keys on a maintainer workstation, outside CI and outside the
deployment hosts:

```bash
mkdir -p ~/.minisign
chmod 700 ~/.minisign
minisign -G -p current.pub -s ~/.minisign/huginn-worker.key
minisign -G -p next.pub -s ~/.minisign/huginn-worker-next.key
chmod 600 ~/.minisign/huginn-worker.key ~/.minisign/huginn-worker-next.key
```

`minisign` asks for a password for each secret key. Keep the private keys
encrypted and backed up offline. Never commit them, copy them to the hub, put
them in a worker, or add them as CI secrets.

Copy the generated `current.pub` into `worker-rs/release-keys/current.pub`
exactly as generated, including its `untrusted comment:` line and the
56-character base64 key line starting with `RW`. Store the `next` key pair
offline for rotation. The `next.pub` file stays a placeholder until the
rotation below starts, or you can provision it early. The release workflow
validates both `current.pub` and `next.pub` with the same minisign public-key
syntax (blank lines, `#` comments, an optional `untrusted comment:` line, and
at most one 56-character key line starting with `RW`). It fails before
building anything when a file is malformed or when `current.pub` has no key.

The worker embeds both `current.pub` and `next.pub` at compile time and accepts
a signature verified by either key.

## Signing a GitHub release

Pushing a tag `vX.Y.Z` runs `.github/workflows/release.yml`. The `release-key`
job fails clearly when either key file is malformed or `current.pub` has no key.
The build jobs depend on it, then publish the container images. The worker job
builds the binaries and `checksums.txt` and creates the GitHub release as a
draft. CI never signs and never has a signing secret.

The worker job runs the Rust tests and clippy before the cross-compilation. The
hub and MCP images are built locally and checked by a startup smoke test before
the workflow logs in to GHCR and pushes them. The `:latest` tag is moved only
when the pushed tag is the highest stable `vX.Y.Z` tag in the repository.

On the maintainer workstation, once the workflow has created the draft release:

```bash
scripts/sign-release.sh --key ~/.minisign/huginn-worker.key vX.Y.Z
```

The script uses `gh repo view` unless `--repo OWNER/REPO` is given. It refuses
a release that is already published, downloads the draft assets, verifies every
binary against `checksums.txt`, and refuses a binary that is missing from the
manifest or present on disk without a manifest entry. It also refuses an
existing `checksums.txt.minisig` unless `--replace` is passed. It shows the
verified list, asks for confirmation, signs `checksums.txt` with `minisign`
using the trusted comment `huginn-worker version=vX.Y.Z`, verifies the
signature with the repository public key, and uploads
`checksums.txt.minisig`. The script never reads, writes or prints the private
key, and `minisign` asks for its password directly.

The script prints the publication command and does not publish by itself:

```bash
gh release edit vX.Y.Z --repo OWNER/REPO --draft=false
```

## Verifying build provenance

The `build-worker-rs` job creates a GitHub build provenance attestation for
each worker binary and for `checksums.txt`. Verify a downloaded artifact with:

```bash
gh attestation verify huginn-worker-linux-amd64 --repo OWNER/REPO
gh attestation verify checksums.txt --repo OWNER/REPO
```

The attestation records the workflow run that built the artifact and the commit
it came from. It does not prove that the artifact is safe or that a maintainer
approved the release. The minisign signature over `checksums.txt` is still the
approval, and the attestation does not cover the self-hosted artifacts in
`deploy/artifacts/`. A compromised workflow run or repository identity can
still produce a valid attestation.

## Signing the self-hosted hub artifacts

The hub serves self-hosted artifacts at `/dist`, from `deploy/artifacts/`. The
private key is never on the hub, so the signature is always made on your
workstation.

The safest way is to build on the workstation too, from a checkout you trust,
then copy the whole `deploy/artifacts/` directory to the hub:

```bash
cd deploy
./build-artifacts.sh vX.Y.Z
cd ..
scripts/sign-release.sh --key ~/.minisign/huginn-worker.key \
  --file deploy/artifacts/checksums.txt --version vX.Y.Z
```

You can also build on the hub, copy the files to your workstation, sign them
there and send back only the signature. You then sign what the hub gives you: if
the hub was compromised before the build, the signature does not protect the
workers.

```bash
scp -r user@hub:/path/to/deploy/artifacts deploy/
scripts/sign-release.sh --key ~/.minisign/huginn-worker.key \
  --file deploy/artifacts/checksums.txt --version vX.Y.Z
scp deploy/artifacts/checksums.txt.minisig user@hub:/path/to/deploy/artifacts/
```

The installer does not verify the minisign signature. A new installation trusts
the hub, with the installer's SHA-256 fingerprint pinned in the command; the
signature protects updates after the worker is installed.

Without a version argument, `deploy/build-artifacts.sh` takes the latest git tag
with `git describe --tags --abbrev=0`, prints it, and stops when there is no
tag. It removes any previous `checksums.txt.minisig` in the output directory,
because the old signature no longer covers the new manifest, and prints the
exact signing command. In `--file` mode `sign-release.sh` needs no `gh` and
writes `checksums.txt.minisig` next to `checksums.txt`. The workers fetch
`/dist/checksums.txt` and `/dist/checksums.txt.minisig` together, so both must
come from the same build and version.

## Rotating a key

1. Generate the new key pair offline if you have not done so already. Put its
   public key in `worker-rs/release-keys/next.pub`, and release a worker version
   signed with the current key. Workers that install it now trust both keys.
2. Wait until the fleet runs a worker version that has the new `next.pub`
   embedded. A worker that never received that version cannot verify a
   signature made with the new key yet.
3. Replace `worker-rs/release-keys/current.pub` with the new public key and
   clear `next.pub` in the same commit. Build and release that version signed
   with the new private key (`--key ~/.minisign/huginn-worker-next.key`). The
   workflow accepts the new `current.pub`, and workers that embed the new key
   as `next` still accept the signature.
4. Keep the old private key only long enough to sign any pending release, then
   retire and destroy it.

## Losing a key

If the `current` private key is lost, releases signed with it cannot be made
again. If deployed workers already embed a `next.pub` whose private key you
still hold, promote that `next.pub` to `current.pub` and sign the next release
with the matching private key. If no second key is embedded, signed workers
cannot trust a new signature until you re-run the installer on each host from a
hub you trust. Do not reuse a lost key.

## Key theft and its limit

A stolen private key lets an attacker sign malicious checksums and binaries
that workers will accept as a newer version while that key remains trusted. It
does not let the attacker replace the public keys embedded in a worker, and it
does not let them force a downgrade to an older vulnerable version, because
versions below the current one are refused unless the root-only exception
below is set. The attacker still needs a way to make the worker download the
artifacts, through the hub or an allowlisted release host.

Rotate immediately to a key the attacker does not hold, using the rotation
steps above, and remove the stolen key from `current.pub` and `next.pub`. Until
a worker has received a version that no longer embeds the stolen key, it still
accepts signatures made with that key.

## Upgrading older workers

Workers installed before signed updates existed still accept an unsigned update
until they have this version. The first passage to a signed worker therefore
happens one last time through the old unsigned path, or by re-running the
installer on each host. After a worker has this version, every update must have
a valid signature and downgrades are refused.

## Intentional rollback

A signed worker refuses to update to a lower version by default. To roll back
on purpose, first make sure the older version has a valid release with a
matching `checksums.txt.minisig` whose trusted comment names that older tag.
For self-hosted artifacts, sign that build with the matching version:

```bash
scripts/sign-release.sh --key ~/.minisign/huginn-worker.key \
  --file deploy/artifacts/checksums.txt --version v1.2.3
```

Then, as root on the worker host, allow the one target version. The version
must be a final `vX.Y.Z` release tag. `1.2.3` and `v1.2.3` are both accepted and
stored as `v1.2.3`, while pre-releases (`-rc1`) and build metadata (`+x`) are
refused because the hub and `sign-release.sh` only use `vX.Y.Z`:

```bash
huginn-worker set-allow-downgrade-to v1.2.3 --state-dir /var/lib/huginn
```

Trigger the update to `v1.2.3`. The exception is stored in the root-only
worker state and is cleared automatically after a successful update. To cancel
it without updating, run `huginn-worker set-allow-downgrade-to --clear`.
