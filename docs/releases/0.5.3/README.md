# 0.5.3 preview

**Preview release.** 0.5.3 changes the servers, the Console and the help. Rules, risk and
inspection by device apply to devices whose name has capital letters; uploads that wait
for `100 Continue` are inspected without a delay; and a risk raised by a DLP policy is
shown in the Console, applied by every DSSE Edge and cleared from **Devices**. The agents
are those of 0.5.2: their packages did not change and are attached again. A deployment made
by 0.5.2 is moved to 0.5.3 with `dsse-install -upgrade`, one machine at a time. Read
[Changes since 0.5.2](changes.md), [Moving from 0.5.2](upgrade.md) and
[Acceptance](verification.md) before installing. Use the `release-manifest.json`
published with the release to identify the exact assets.

## Distribution

| Asset | Contents |
|---|---|
| `dsse-install-0.5.3-linux-amd64`, `dsse-install-0.5.3-linux-arm64` | The installer for the first machine of a deployment, and the command that upgrades, backs up and restores one; a static binary that needs Docker and nothing else |
| `LanternDsseAgent-0.5.2-20261220083539.pkg` | The 0.5.2 package. Apple silicon agent, Network Extension, steering guard and helpers; Developer ID signed, notarized and stapled |
| `DsseAgent-0.5.2-windows-x64.msi` | The 0.5.2 package. Generic x64 agent and helpers; EV Authenticode signatures and timestamps; the Microsoft-signed driver is the same file as in 0.4.0 |
| `dsse-0.5.3-source.tar.gz` | Complete OSS tree of the release tag, English documentation, the Console's help in English and Japanese, source build recipes and licenses; no Git history or deployment state |
| `dsse-0.5.3-docs-en.tar.gz` | English operator documentation and example plans from that tree |
| `dsse-0.5.3-source-sbom.cdx.json` | Root Go-module dependency inventory; scope and omissions declared in the manifest |
| `<image>-sha256-<digest>.tar` | The corresponding source of the GNU GPL and LGPL components of one server image, one archive for each image digest; see [Third-party software in the images](#third-party-software-in-the-images) |
| `release-manifest.json` | Source content identity, artifact sizes and hashes, image references, signature, scan and acceptance status; `dsse-install -release-manifest` reads it |
| `SHA256SUMS` | SHA256 of every other asset, including the manifest |

The six server images and the installer binaries were built from one source tree: the
public commit `23c4d23e97bba2cff383d364c32b8500651c87de`, whose content identity is
`source-42c62d1d715f36f3b595e91aafbc44387a6ce2ffc8ec17f48987e733cc396bad`. The release
tag adds the release documentation; no file that is built into an artifact differs.
The MSI and the PKG are the files published with 0.5.2, byte for byte. They were built from
the public commit `70de2069cb4bbde6bdc200eb894ffbe228cc63c9`; no package or
module their programs are built from changed since.
Checksums alone do not establish authenticity; verify the signed packages and obtain
checksums through a trusted channel. The source SBOM does not inventory every native
dependency, kernel driver or container base image.

## Server container images

0.5.3 publishes the same six server images as 0.5.2, as linux/amd64 container images. They
are the exact images, by digest, that the acceptance of the release ran: a deployment of
the published 0.5.2 moved to them with `-upgrade`. See [Acceptance](verification.md).

| Plan setting | Image |
|---|---|
| `service_image` | `ghcr.io/lantern-networks/dsse-service@sha256:37a6dcfce6bc19c21203a54c80881b6288330241674cc6661411526bdbe018af` |
| `console_image` | `ghcr.io/lantern-networks/dsse-console@sha256:8e54cf7156ae81dfa1ba21d5ddacc42f60a68ac2ffeb359a97e29c107876b3d4` |
| `data_layer.etcd_image` | `ghcr.io/lantern-networks/dsse-etcd@sha256:1ae183c800ef45c2ddd112bbd02732a1e469e99a01e4584637614d81f68ca878` |
| `data_layer.postgres_image` | `ghcr.io/lantern-networks/dsse-postgres@sha256:30a654c137a017f625bddb694f4cc33d37ff2ea52b7ed915e68d7383924bac3b` |
| `data_layer.postgres_tools_image` | `ghcr.io/lantern-networks/dsse-postgres-tools@sha256:2f35f2fa6f1d39ff0401b7d777319d65d4b533c3adb9beabf8a26b9cbbee74c7` |
| `data_layer.haproxy_image` | `ghcr.io/lantern-networks/dsse-haproxy@sha256:0f6f0928ace4aa8a9880e9bfb7da649ee706dbf64dab2fdb1c08388340fdd4c3` |

The `0.5.3` tag names the same images. The service and Console images carry the label
`org.opencontainers.image.revision` set to
`source-42c62d1d715f36f3b595e91aafbc44387a6ce2ffc8ec17f48987e733cc396bad`, and setup
preflight refuses them unless the plan's `image_revision` has that value. ClickHouse is
used from its upstream image, 26.8.73.10, at the digest the installer pins; see
[Dependency versions](../../dependency-versions.md).

### Using the published images

Pass the published manifest to the installer; it supplies the image references, the
packages' publisher (`M4U8GSBL6C`) and the PostgreSQL major:

```sh
dsse-install -up -deployment dsse.example.com -address 10.20.1.10 \
  -admin-email admin@example.com -dir /opt/dsse/region-a \
  -release-manifest release-manifest.json
```

`dsse-install -upgrade` reads the same manifest; see [Moving from 0.5.2](upgrade.md).
[Deployment](../../deployment.md#run-the-order-with--up) describes the names to create
first and the plans with several machines. A plan may still carry the values itself. It
must then name all four data-layer images: a `data_layer` without `haproxy_image` is
refused.

```json
{
  "image_revision": "source-42c62d1d715f36f3b595e91aafbc44387a6ce2ffc8ec17f48987e733cc396bad",
  "service_image": "ghcr.io/lantern-networks/dsse-service@sha256:37a6dcfce6bc19c21203a54c80881b6288330241674cc6661411526bdbe018af",
  "console_image": "ghcr.io/lantern-networks/dsse-console@sha256:8e54cf7156ae81dfa1ba21d5ddacc42f60a68ac2ffeb359a97e29c107876b3d4",
  "data_layer": {
    "etcd_image": "ghcr.io/lantern-networks/dsse-etcd@sha256:1ae183c800ef45c2ddd112bbd02732a1e469e99a01e4584637614d81f68ca878",
    "postgres_image": "ghcr.io/lantern-networks/dsse-postgres@sha256:30a654c137a017f625bddb694f4cc33d37ff2ea52b7ed915e68d7383924bac3b",
    "postgres_tools_image": "ghcr.io/lantern-networks/dsse-postgres-tools@sha256:2f35f2fa6f1d39ff0401b7d777319d65d4b533c3adb9beabf8a26b9cbbee74c7",
    "haproxy_image": "ghcr.io/lantern-networks/dsse-haproxy@sha256:0f6f0928ace4aa8a9880e9bfb7da649ee706dbf64dab2fdb1c08388340fdd4c3",
    "postgres_major": 18
  }
}
```

The published images run on x86-64 (linux/amd64) hosts.

### Checking the packages

Check each package before installing it, in addition to `SHA256SUMS`:

- macOS: `pkgutil --check-signature LanternDsseAgent-0.5.2-20261220083539.pkg` reports
  `Developer ID Installer: Lantern Networks, Inc. (M4U8GSBL6C)` and
  `Notarization: trusted by the Apple notary service`, and
  `spctl -a -vvv -t install` on the package reports `accepted` with
  `source=Notarized Developer ID`.
- Windows: `Get-AuthenticodeSignature .\DsseAgent-0.5.2-windows-x64.msi` reports
  `Valid`, and the signer certificate's thumbprint is
  `0E10AB8EC192B4313E472A3CA0723B2D07123923`.

### Checking the images yourself

You can check the images with this repository and the registry alone:

- **Digest.** `docker pull` by the digests above, or `docker buildx imagetools
  inspect`, needs no sign-in. A digest names exactly one image.
- **Source.** `release-manifest.json` records the source every artifact was built from.
  The images and the installer binaries were built from the content identity
  `source-42c62d1d715f36f3b595e91aafbc44387a6ce2ffc8ec17f48987e733cc396bad`
  of the public commit `23c4d23e97bba2cff383d364c32b8500651c87de`; `dsse-install -version`
  prints it for the installer. You can check that identity from a clone:

  ```sh
  mkdir /tmp/dsse-0.5.3-source
  git archive 23c4d23e97bba2cff383d364c32b8500651c87de | tar -x -C /tmp/dsse-0.5.3-source
  cd /tmp/dsse-0.5.3-source
  go run ./scripts/verify_source_content_id.go -root . \
    -expected source-42c62d1d715f36f3b595e91aafbc44387a6ce2ffc8ec17f48987e733cc396bad
  ```

  `git diff 23c4d23e97bba2cff383d364c32b8500651c87de v0.5.3-preview` shows what the release tag adds: the
  release documentation.
- **Vulnerabilities.** Scan the same digests with your own scanner, for example
  `trivy image --platform linux/amd64 <image>@sha256:<digest>`. The release gate found no
  blocking high or critical finding; the one version-mapping exception is described in
  [Dependency versions](../../dependency-versions.md).

The images are not bit-for-bit reproducible: the service binaries embed their build
time, and the builds install the OS package updates current at build time. A rebuild
from the same commit has a different digest. It is not the verified release image:
generate its inventory and scan it before use.

`dsse-postgres` is built from Zalando Spilo (tag `4.1-p2`) on Ubuntu 22.04 with
PostgreSQL 18.7, Patroni 5.0.0 and WAL-G 3.0.10 built from source; the build recipe is in
the source archive (`deploy/spilo-4.1-p2.patch`, `scripts/build_spilo_source.sh`).
`dsse-haproxy` is the pinned upstream HAProxy 3.4.10 image on Alpine 3.25 with its Alpine
packages upgraded when it is built (`deploy/Dockerfile.haproxy`).

### Third-party software in the images

Every server image contains third-party software under its own licenses. The images
built on Alpine Linux (`dsse-service`, `dsse-console`, `dsse-etcd`,
`dsse-postgres-tools` and `dsse-haproxy`) contain BusyBox and apk-tools, licensed under
the GNU GPL version 2. `dsse-haproxy` also contains HAProxy, socat and GNU Readline,
and `dsse-postgres-tools` contains GNU Bash and other GPL-licensed packages.
`dsse-postgres` contains GPL-licensed Ubuntu packages. Each image lists its packages:
`apk info -v` in the images built on Alpine Linux, `dpkg -l` in `dsse-postgres`.

The corresponding source of every component licensed under the GNU GPL or LGPL in each
server image is attached to this release, one archive for each image digest, named after
the image and its digest (`<image>-sha256-<digest>.tar`). Each archive holds the
sources, a `manifest.json` that says which package or component each one is for, the
image's build history and a `SHA256SUMS`:

- `dsse-console-sha256-8e54cf7156ae81dfa1ba21d5ddacc42f60a68ac2ffeb359a97e29c107876b3d4.tar` (0.5.3)
- `dsse-etcd-sha256-1ae183c800ef45c2ddd112bbd02732a1e469e99a01e4584637614d81f68ca878.tar` (0.5.3)
- `dsse-haproxy-sha256-0f6f0928ace4aa8a9880e9bfb7da649ee706dbf64dab2fdb1c08388340fdd4c3.tar` (0.5.3)
- `dsse-postgres-sha256-30a654c137a017f625bddb694f4cc33d37ff2ea52b7ed915e68d7383924bac3b.tar` (0.5.3)
- `dsse-postgres-tools-sha256-2f35f2fa6f1d39ff0401b7d777319d65d4b533c3adb9beabf8a26b9cbbee74c7.tar` (0.5.3)
- `dsse-service-sha256-37a6dcfce6bc19c21203a54c80881b6288330241674cc6661411526bdbe018af.tar` (0.5.3)

The archives for the server images published with 0.4.0 to 0.5.2 are attached to the
[0.5.2 release](https://github.com/lantern-networks/dsse-core/releases/tag/v0.5.2-preview).

For at least three years from the date of this release, Lantern Networks, Inc. will
also give anyone who asks a complete machine-readable copy of the corresponding source
code of any component licensed under the GNU GPL or LGPL in a server image published
with this release or an earlier one, for a charge no more than the cost of providing it.
Ask in an issue on this repository, naming the image, its digest and the component.

## Deployment material remains separate

The same signed endpoint package works across independent deployments and
organizations. Profiles, enrolment tokens, organization CAs, verification pins, device
identities and recovery destinations are provisioned separately through the verified
installation path; they are not in any public asset. A new organization does not need
a new PKG or MSI.
