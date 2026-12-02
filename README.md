# Wilburtia Packages

The official APT repository for Wilburtia's iOS packages, intended for Sileo, Zebra, and compatible package managers.

**Repository URL:** <https://wilburtia.github.io/packages/>

## What is published

Packages are imported from stable releases of [`realtweety/Tellus-OITUI`](https://github.com/realtweety/Tellus-OITUI), starting at `v0.4.2`, the first release with a signed `SHA256SUMS` manifest.

Only these package IDs and architecture are accepted:

- `com.wilburt.oitcore` (OITCore)
- `com.wilburt.oiti` (Insula)
- `com.wilburt.tellus` (Tellus)
- Architecture: `iphoneos-arm64`

Stable package versions from signed releases are retained. Repeated package/version pairs must have identical bytes. Litus/OITS is not included.

## Publishing and security

`.github/workflows/publish.yml` currently builds the feed on demand. A scheduled refresh can be enabled after the first signed deployment is configured. It downloads public GitHub Release assets, verifies the raw Ed25519 signature of each source `SHA256SUMS` against the two public keys already trusted by Tellus, checks every package SHA-256, validates package metadata, then creates the APT indexes.

The APT repository metadata is signed separately with OpenPGP. The workflow requires two repository Actions secrets:

- `APT_SIGNING_KEY`: ASCII-armored private OpenPGP key dedicated to this repository.
- `APT_SIGNING_PASSPHRASE`: its passphrase (may be empty only when the key was deliberately created without a passphrase).

Never commit or publish the private key. The public key and fingerprint are deployed as `apt.gpg`, `apt.asc`, and `KEY-FINGERPRINT.txt`.

In **Settings → Pages**, set the publishing source to **GitHub Actions**. Add the two secrets under **Settings → Secrets and variables → Actions**, then run **Actions → Publish APT repository → Run workflow**.

The OpenPGP key used for APT metadata is independent of Tellus's Ed25519 release-manifest keys.

## Adding the source

The flat repository URL is:

```
https://wilburtia.github.io/packages/
```

For a traditional APT source entry, use the flat distribution `./` and the package architecture `iphoneos-arm64`. Import the published APT public key into the package manager's trust store before allowing installs.

Tellus's built-in updater currently checks GitHub Releases directly. Creating this APT feed does not change Tellus's updater behavior.

## Published layout

```text
index.html
Packages
Packages.gz
Packages.bz2
Packages.xz
Release
InRelease
Release.gpg
apt.gpg
apt.asc
KEY-FINGERPRINT.txt
pool/
  <verified .deb assets>
```
