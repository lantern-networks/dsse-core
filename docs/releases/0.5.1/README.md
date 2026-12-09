# 0.5.1 preview

**Preview release; not certified for production.** 0.5.1 keeps the root key of an
inspection authority the deployment makes and renews the issuing CA under the same root,
writes a deployment to one sealed backup and makes it again on the same or new machines,
keeps a fail-closed device closed while its agent stops unexpectedly or is replaced, and
lets an administrator ask one device to try a failed update again. A deployment made by
0.5.0 is moved to 0.5.1 with `dsse-install -upgrade`, one machine at a time; a 0.5.0
agent is moved by installing the 0.5.1 package over it. Read
[Changes since 0.5.0](changes.md), [Moving from 0.5.0](upgrade.md) and
[Acceptance](verification.md) before installing. Use the `release-manifest.json`
published with the release to identify the exact assets.

## Distribution

| Asset | Contents |
|---|---|
| `dsse-install-0.5.1-linux-amd64`, `dsse-install-0.5.1-linux-arm64` | The installer for the first machine of a deployment, and the command that upgrades, backs up and restores one; a static binary that needs Docker and nothing else |
| `LanternDsseAgent-0.5.1-20261209210544.pkg` | Apple silicon agent, Network Extension, steering guard and helpers; Developer ID signed, notarized and stapled |
| `DsseAgent-0.5.1-windows-x64.msi` | Generic x64 agent and helpers; EV Authenticode signatures and timestamps; the Microsoft-signed driver is the same file as in 0.4.0 |
| `dsse-0.5.1-source.tar.gz` | Complete OSS tree of the release tag, English documentation, source build recipes and licenses; no Git history or deployment state |
| `dsse-0.5.1-docs-en.tar.gz` | English operator documentation and example plans from that tree |
| `dsse-0.5.1-source-sbom.cdx.json` | Root Go-module dependency inventory; scope and omissions declared in the manifest |
| `release-manifest.json` | Source content identity, artifact sizes and hashes, image references, signature, scan and acceptance status; `dsse-install -release-manifest` reads it |
| `SHA256SUMS` | SHA256 of every other asset, including the manifest |

The six server images, the installer binaries, the MSI and the PKG were all built from
one source tree: the public commit `8487b72b29a21119f89ca00336a6e8b5b1b750cf`, whose content identity is
`source-e845d3cbab6ebfd26b688eafb2b66814d7f1ebf8d34dc25e70b798fec1ed3d24`. The release
tag adds documentation, a step of the macOS CI job and one corrected test; no file that is
built into an artifact differs. Checksums alone do not establish authenticity; verify the
signed packages and obtain checksums through a trusted channel. The source SBOM does not
inventory every native dependency, kernel driver or container base image.

## Server container images

0.5.1 publishes six server images as linux/amd64 container images. HAProxy, which 0.5.0
ran from its upstream image, is now built by the release as `dsse-haproxy`. They are the
exact images, by digest, that the acceptance of the release ran: a deployment of the
published 0.5.0 moved to them with `-upgrade`. See [Acceptance](verification.md).

| Plan setting | Image |
|---|---|
| `service_image` | `ghcr.io/lantern-networks/dsse-service@sha256:92016adbf4865a3d3591639aed67b0737159fde0f48119bb4cc8277f181e1f01` |
| `console_image` | `ghcr.io/lantern-networks/dsse-console@sha256:7220fec1fc759d32387b84b9982f8cf6c29f7957ef3cb34ebe7bbbb7696e7989` |
| `data_layer.etcd_image` | `ghcr.io/lantern-networks/dsse-etcd@sha256:e5ebead32cb4cc929339c53dbfa5dd741f98fec5bdbc650eb271a1a704740a53` |
| `data_layer.postgres_image` | `ghcr.io/lantern-networks/dsse-postgres@sha256:b3e6f211554b8249dc947252110534a57af5c18b0db98b259c6803ac77c0639f` |
| `data_layer.postgres_tools_image` | `ghcr.io/lantern-networks/dsse-postgres-tools@sha256:79a4c726ad6086a9137479662591ae4b712ad7761e74d6bc23d4f1ba3c087242` |
| `data_layer.haproxy_image` | `ghcr.io/lantern-networks/dsse-haproxy@sha256:ca019f872db13a73f78c75bfbe6cceb80e8d90fe79a4368d0fe7be388ad44db6` |

The `0.5.1` tag names the same images. The service and Console images carry the label
`org.opencontainers.image.revision` set to
`source-e845d3cbab6ebfd26b688eafb2b66814d7f1ebf8d34dc25e70b798fec1ed3d24`, and setup
preflight refuses them unless the plan's `image_revision` has that value. ClickHouse is
used from its upstream image at the digest the installer pins; see
[Dependency versions](../../dependency-versions.md).

### Using the published images

Pass the published manifest to the installer; it supplies the image references, the
packages' publisher (`M4U8GSBL6C`) and the PostgreSQL major:

```sh
dsse-install -up -deployment dsse.example.com -address 10.20.1.10 \
  -admin-email admin@example.com -dir /opt/dsse/region-a \
  -release-manifest release-manifest.json
```

`dsse-install -upgrade` reads the same manifest; see [Moving from 0.5.0](upgrade.md).
[Deployment](../../deployment.md#run-the-order-with--up) describes the names to create
first and the plans with several machines. A plan may still carry the values itself. It
must then name all four data-layer images: a `data_layer` without `haproxy_image` is
refused.

```json
{
  "image_revision": "source-e845d3cbab6ebfd26b688eafb2b66814d7f1ebf8d34dc25e70b798fec1ed3d24",
  "service_image": "ghcr.io/lantern-networks/dsse-service@sha256:92016adbf4865a3d3591639aed67b0737159fde0f48119bb4cc8277f181e1f01",
  "console_image": "ghcr.io/lantern-networks/dsse-console@sha256:7220fec1fc759d32387b84b9982f8cf6c29f7957ef3cb34ebe7bbbb7696e7989",
  "data_layer": {
    "etcd_image": "ghcr.io/lantern-networks/dsse-etcd@sha256:e5ebead32cb4cc929339c53dbfa5dd741f98fec5bdbc650eb271a1a704740a53",
    "postgres_image": "ghcr.io/lantern-networks/dsse-postgres@sha256:b3e6f211554b8249dc947252110534a57af5c18b0db98b259c6803ac77c0639f",
    "postgres_tools_image": "ghcr.io/lantern-networks/dsse-postgres-tools@sha256:79a4c726ad6086a9137479662591ae4b712ad7761e74d6bc23d4f1ba3c087242",
    "haproxy_image": "ghcr.io/lantern-networks/dsse-haproxy@sha256:ca019f872db13a73f78c75bfbe6cceb80e8d90fe79a4368d0fe7be388ad44db6",
    "postgres_major": 18
  }
}
```

The published images run on x86-64 (linux/amd64) hosts.

### Checking the packages

Check each package before installing it, in addition to `SHA256SUMS`:

- macOS: `pkgutil --check-signature LanternDsseAgent-0.5.1-20261209210544.pkg` reports
  `Developer ID Installer: Lantern Networks, Inc. (M4U8GSBL6C)` and
  `Notarization: trusted by the Apple notary service`, and
  `spctl -a -vvv -t install` on the package reports `accepted` with
  `source=Notarized Developer ID`.
- Windows: `Get-AuthenticodeSignature .\DsseAgent-0.5.1-windows-x64.msi` reports
  `Valid`, and the signer certificate's thumbprint is
  `0E10AB8EC192B4313E472A3CA0723B2D07123923`.

### Checking the images yourself

You can check the images with this repository and the registry alone:

- **Digest.** `docker pull` by the digests above, or `docker buildx imagetools
  inspect`, needs no sign-in. A digest names exactly one image.
- **Source.** The installer binaries do not carry a content identity; `release-manifest.json`
  records the source they were built from. The images, the MSI and the PKG carry the content
  identity `source-e845d3cb…` of the public commit `8487b72b29a21119f89ca00336a6e8b5b1b750cf`, which you can
  check from a clone:

  ```sh
  mkdir /tmp/dsse-0.5.1-source
  git archive 8487b72b29a21119f89ca00336a6e8b5b1b750cf | tar -x -C /tmp/dsse-0.5.1-source
  cd /tmp/dsse-0.5.1-source
  go run ./scripts/verify_source_content_id.go -root . \
    -expected source-e845d3cbab6ebfd26b688eafb2b66814d7f1ebf8d34dc25e70b798fec1ed3d24
  ```

  `git diff 8487b72b29a21119f89ca00336a6e8b5b1b750cf v0.5.1-preview` shows what the release tag adds:
  documentation; a macOS CI step that trusts a control root, whose key was never kept; and
  the test that a trusted interception root is held, which now uses that root.
- **Vulnerabilities.** Scan the same digests with your own scanner, for example
  `trivy image --platform linux/amd64 <image>@sha256:<digest>`. The release gate found no
  blocking high or critical finding; the one version-mapping exception is described in
  [Dependency versions](../../dependency-versions.md).

The images are not bit-for-bit reproducible: the service binaries embed their build
time, and the builds install the OS package updates current at build time. A rebuild
from the same commit has a different digest. It is not the verified release image:
generate its inventory and scan it before use.

`dsse-postgres` is built from Zalando Spilo on Ubuntu 22.04 with PostgreSQL 18.7,
Patroni 4.1.5 and WAL-G built from source; the build recipe is in the source archive
(`deploy/spilo-4.1-p2.patch`, `scripts/build_spilo_source.sh`). `dsse-haproxy` is the
pinned upstream HAProxy 3.4.9 Alpine image with its Alpine packages upgraded when it is
built (`deploy/Dockerfile.haproxy`).

### Third-party software in the images

Every server image contains third-party software under its own licenses. The images
built on Alpine Linux (`dsse-service`, `dsse-console`, `dsse-etcd`,
`dsse-postgres-tools` and `dsse-haproxy`) contain BusyBox and apk-tools, licensed under
the GNU GPL version 2. `dsse-haproxy` also contains HAProxy, socat and GNU Readline,
and `dsse-postgres-tools` contains GNU Bash and other GPL-licensed packages.
`dsse-postgres` contains GPL-licensed Ubuntu packages. Each image lists its packages:
`apk info -v` in the images built on Alpine Linux, `dpkg -l` in `dsse-postgres`.

For at least three years from the date of this release, Lantern Networks, Inc. will
give anyone who asks a complete machine-readable copy of the corresponding source code
of any component licensed under the GNU GPL or LGPL in a server image published with
this release or an earlier one, for a charge no more than the cost of providing it. Ask
in an issue on this repository, naming the image, its digest and the component.

## Deployment material remains separate

The same signed endpoint package works across independent deployments and
organizations. Profiles, enrolment tokens, organization CAs, verification pins, device
identities and recovery destinations are provisioned separately through the verified
installation path; they are not in any public asset. A new organization does not need
a new PKG or MSI.
