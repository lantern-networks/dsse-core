# 0.5.5 preview

**Preview release.** 0.5.5 changes the servers, the Console and the agents. Every web connection is
decided by the site it is for, also where several sites share an address, so a rule for one site
is no longer applied to another. A site that asks for a sign-in asks once, and the sign-in
covers every request to it. A download that an application takes slowly, or pauses, is no longer
cut; this needs the new macOS and Windows packages as well as the new servers. A deployment made
by 0.5.4 is moved to 0.5.5 with `dsse-install -upgrade`, one machine at a time, and then its
devices. Read [Changes since 0.5.4](changes.md), [Moving from 0.5.4](upgrade.md) and
[Acceptance](verification.md) before installing. Use the `release-manifest.json`
published with the release to identify the exact assets.

## Distribution

| Asset | Contents |
|---|---|
| `dsse-install-0.5.5-linux-amd64`, `dsse-install-0.5.5-linux-arm64` | The installer for the first machine of a deployment, and the command that upgrades, backs up and restores one; a static binary that needs Docker and nothing else |
| `LanternDsseAgent-0.5.5-20261227232941.pkg` | Apple silicon agent, Network Extension, steering guard and helpers; Developer ID signed, notarized and stapled |
| `DsseAgent-0.5.5-windows-x64.msi` | Generic x64 agent and helpers; EV Authenticode signatures and timestamps; the Microsoft-signed driver is the same file as in 0.4.0 |
| `dsse-0.5.5-source.tar.gz` | Complete OSS tree of the release tag, English documentation, the Console's help in English and Japanese, source build recipes and licenses; no Git history or deployment state |
| `dsse-0.5.5-docs-en.tar.gz` | English operator documentation and example plans from that tree |
| `dsse-0.5.5-source-sbom.cdx.json` | Root Go-module dependency inventory; scope and omissions declared in the manifest |
| `<image>-sha256-<digest>.tar` | The corresponding source of the GNU GPL and LGPL components of one server image, one archive for each image digest; see [Third-party software in the images](#third-party-software-in-the-images) |
| `release-manifest.json` | Source content identity, artifact sizes and hashes, image references, signature, scan and acceptance status; `dsse-install -release-manifest` reads it |
| `SHA256SUMS` | SHA256 of every other asset, including the manifest |

The six server images and the installer binaries were built from one source tree: the
public commit `cc2414e877a8252a9b66464c45b18368908f61d5`, whose content identity is
`source-55f5033e4678cc31e2e31540144336189b3d1c37c08777c892edcef6495d4f82`. The release
tag adds the release documentation; no file that is built into an artifact differs.
The macOS and Windows packages were built from an earlier state of the 0.5.5 source, with the content identity
`source-8f621b11094450484723462861849817312e416a852b9f94dc9c2f8895737d5f`,
which the agents report as their build. The corrections made after it are to the servers; none of
the files they changed is built into a package.
Checksums alone do not establish authenticity; verify the signed packages and obtain
checksums through a trusted channel. The source SBOM does not inventory every native
dependency, kernel driver or container base image.

## Server container images

0.5.5 publishes the same six server images as 0.5.4, as linux/amd64 container images. They
are the exact images, by digest, that the acceptance of the release ran: a deployment of
the published 0.5.4 moved to them with `-upgrade`. See [Acceptance](verification.md).

| Plan setting | Image |
|---|---|
| `service_image` | `ghcr.io/lantern-networks/dsse-service@sha256:c561d03c04c0d60e44af6b102d43f5f70361b984d42b894b5f3f9a5317accf9b` |
| `console_image` | `ghcr.io/lantern-networks/dsse-console@sha256:c18b2343ea692553ba8d7a64a0a7f4f830ace09985f3695ddbfda94a963aa874` |
| `data_layer.etcd_image` | `ghcr.io/lantern-networks/dsse-etcd@sha256:b96a67e58b2ba332844ecf1341842c608d5539285323077c6e307aa7db9f80dc` |
| `data_layer.postgres_image` | `ghcr.io/lantern-networks/dsse-postgres@sha256:ea6b1288c4753048b44fdeafc5a912408ff7979fea515d888937e3b4347fe524` |
| `data_layer.postgres_tools_image` | `ghcr.io/lantern-networks/dsse-postgres-tools@sha256:edcaf48f05b039986de55713acda6f53304e2b0fd50d4f8519fe6afa9898450c` |
| `data_layer.haproxy_image` | `ghcr.io/lantern-networks/dsse-haproxy@sha256:a97fced1c2302eeecbda2c109a89a859af9d2d8909dae7f9abd73318e0e35298` |

The `0.5.5` tag names the same images. The service and Console images carry the label
`org.opencontainers.image.revision` set to
`source-55f5033e4678cc31e2e31540144336189b3d1c37c08777c892edcef6495d4f82`, and setup
preflight refuses them unless the plan's `image_revision` has that value. ClickHouse is
used from its upstream image, 26.8.77.10, at the digest the installer pins; see
[Dependency versions](../../dependency-versions.md).

### Using the published images

Pass the published manifest to the installer; it supplies the image references, the
packages' publisher (`M4U8GSBL6C`) and the PostgreSQL major:

```sh
dsse-install -up -deployment dsse.example.com -address 10.20.1.10 \
  -admin-email admin@example.com -dir /opt/dsse/region-a \
  -release-manifest release-manifest.json
```

`dsse-install -upgrade` reads the same manifest; see [Moving from 0.5.4](upgrade.md).
[Deployment](../../deployment.md#run-the-order-with--up) describes the names to create
first and the plans with several machines. A plan may still carry the values itself. It
must then name all four data-layer images: a `data_layer` without `haproxy_image` is
refused.

```json
{
  "image_revision": "source-55f5033e4678cc31e2e31540144336189b3d1c37c08777c892edcef6495d4f82",
  "service_image": "ghcr.io/lantern-networks/dsse-service@sha256:c561d03c04c0d60e44af6b102d43f5f70361b984d42b894b5f3f9a5317accf9b",
  "console_image": "ghcr.io/lantern-networks/dsse-console@sha256:c18b2343ea692553ba8d7a64a0a7f4f830ace09985f3695ddbfda94a963aa874",
  "data_layer": {
    "etcd_image": "ghcr.io/lantern-networks/dsse-etcd@sha256:b96a67e58b2ba332844ecf1341842c608d5539285323077c6e307aa7db9f80dc",
    "postgres_image": "ghcr.io/lantern-networks/dsse-postgres@sha256:ea6b1288c4753048b44fdeafc5a912408ff7979fea515d888937e3b4347fe524",
    "postgres_tools_image": "ghcr.io/lantern-networks/dsse-postgres-tools@sha256:edcaf48f05b039986de55713acda6f53304e2b0fd50d4f8519fe6afa9898450c",
    "haproxy_image": "ghcr.io/lantern-networks/dsse-haproxy@sha256:a97fced1c2302eeecbda2c109a89a859af9d2d8909dae7f9abd73318e0e35298",
    "postgres_major": 18
  }
}
```

The published images run on x86-64 (linux/amd64) hosts.

### Checking the packages

Check each package before installing it, in addition to `SHA256SUMS`:

- macOS: `pkgutil --check-signature LanternDsseAgent-0.5.5-20261227232941.pkg` reports
  `Developer ID Installer: Lantern Networks, Inc. (M4U8GSBL6C)` and
  `Notarization: trusted by the Apple notary service`, and
  `spctl -a -vvv -t install` on the package reports `accepted` with
  `source=Notarized Developer ID`.
- Windows: `Get-AuthenticodeSignature .\DsseAgent-0.5.5-windows-x64.msi` reports
  `Valid`, and the signer certificate's thumbprint is
  `0E10AB8EC192B4313E472A3CA0723B2D07123923`.

### Checking the images yourself

You can check the images with this repository and the registry alone:

- **Digest.** `docker pull` by the digests above, or `docker buildx imagetools
  inspect`, needs no sign-in. A digest names exactly one image.
- **Source.** `release-manifest.json` records the source every artifact was built from.
  The images and the installer binaries were built from the content identity
  `source-55f5033e4678cc31e2e31540144336189b3d1c37c08777c892edcef6495d4f82`
  of the public commit `cc2414e877a8252a9b66464c45b18368908f61d5`; `dsse-install -version`
  prints it for the installer. You can check that identity from a clone:

  ```sh
  mkdir /tmp/dsse-0.5.5-source
  git archive cc2414e877a8252a9b66464c45b18368908f61d5 | tar -x -C /tmp/dsse-0.5.5-source
  cd /tmp/dsse-0.5.5-source
  go run ./scripts/verify_source_content_id.go -root . \
    -expected source-55f5033e4678cc31e2e31540144336189b3d1c37c08777c892edcef6495d4f82
  ```

  `git diff cc2414e877a8252a9b66464c45b18368908f61d5 v0.5.5-preview` shows what the release tag adds: the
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
`dsse-haproxy` is HAProxy 3.4.11 built from its release source on Alpine 3.25, with the build
options of the Docker official image (`deploy/Dockerfile.haproxy`).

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

- `dsse-console-sha256-c18b2343ea692553ba8d7a64a0a7f4f830ace09985f3695ddbfda94a963aa874.tar` (0.5.5)
- `dsse-etcd-sha256-b96a67e58b2ba332844ecf1341842c608d5539285323077c6e307aa7db9f80dc.tar` (0.5.5)
- `dsse-haproxy-sha256-a97fced1c2302eeecbda2c109a89a859af9d2d8909dae7f9abd73318e0e35298.tar` (0.5.5)
- `dsse-postgres-sha256-ea6b1288c4753048b44fdeafc5a912408ff7979fea515d888937e3b4347fe524.tar` (0.5.5)
- `dsse-postgres-tools-sha256-edcaf48f05b039986de55713acda6f53304e2b0fd50d4f8519fe6afa9898450c.tar` (0.5.5)
- `dsse-service-sha256-c561d03c04c0d60e44af6b102d43f5f70361b984d42b894b5f3f9a5317accf9b.tar` (0.5.5)

The archives for the server images published with 0.4.0 to 0.5.2 are attached to the
[0.5.2 release](https://github.com/lantern-networks/dsse-core/releases/tag/v0.5.2-preview), and
those for 0.5.3 and 0.5.4 to the
[0.5.3 release](https://github.com/lantern-networks/dsse-core/releases/tag/v0.5.3-preview) and the
[0.5.4 release](https://github.com/lantern-networks/dsse-core/releases/tag/v0.5.4-preview).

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
