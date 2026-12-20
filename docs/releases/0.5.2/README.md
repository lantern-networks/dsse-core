# 0.5.2 preview

**Preview release.** 0.5.2 applies rules that name people or
IdP groups to connections from devices, and names each person with their source; decides
requests for a published application by the **Connector Access** rules alone; applies the
Incoming Connections exceptions on Windows devices; excludes a Windows program by its
signature only when administrators alone can change it; makes both agents' updaters refuse
a package unless the device's configuration names a usable publisher; and publishes the
Console's help in English and Japanese. A deployment made by 0.5.1 is moved to 0.5.2 with
`dsse-install -upgrade`, one machine at a time; 0.5.1 agents update themselves once 0.5.2
is published through the Console. Several changes alter what existing rules and settings
do: read [Changes since 0.5.1](changes.md), [Moving from 0.5.1](upgrade.md) and
[Acceptance](verification.md) before installing. Use the `release-manifest.json`
published with the release to identify the exact assets.

## Distribution

| Asset | Contents |
|---|---|
| `dsse-install-0.5.2-linux-amd64`, `dsse-install-0.5.2-linux-arm64` | The installer for the first machine of a deployment, and the command that upgrades, backs up and restores one; a static binary that needs Docker and nothing else |
| `LanternDsseAgent-0.5.2-20261220083539.pkg` | Apple silicon agent, Network Extension, steering guard and helpers; Developer ID signed, notarized and stapled |
| `DsseAgent-0.5.2-windows-x64.msi` | Generic x64 agent and helpers; EV Authenticode signatures and timestamps; the Microsoft-signed driver is the same file as in 0.4.0 |
| `dsse-0.5.2-source.tar.gz` | Complete OSS tree of the release tag, English documentation, the Console's help in English and Japanese, source build recipes and licenses; no Git history or deployment state |
| `dsse-0.5.2-docs-en.tar.gz` | English operator documentation and example plans from that tree |
| `dsse-0.5.2-source-sbom.cdx.json` | Root Go-module dependency inventory; scope and omissions declared in the manifest |
| `<image>-sha256-<digest>.tar` | The corresponding source of the GNU GPL and LGPL components of one server image, one archive for each image digest; see [Third-party software in the images](#third-party-software-in-the-images) |
| `release-manifest.json` | Source content identity, artifact sizes and hashes, image references, signature, scan and acceptance status; `dsse-install -release-manifest` reads it |
| `SHA256SUMS` | SHA256 of every other asset, including the manifest |

The six server images, the installer binaries, the MSI and the PKG were all built from
one source tree: the public commit `70de2069cb4bbde6bdc200eb894ffbe228cc63c9`, whose content identity is
`source-d985b42f6ee6ff7b9e7c37d0bff23180883a5591866801f1e253b9e2c4113817`. The release
tag adds the release documentation and one corrected test; no file that is built into an
artifact differs.
Checksums alone do not establish authenticity; verify the signed packages and obtain
checksums through a trusted channel. The source SBOM does not inventory every native
dependency, kernel driver or container base image.

## Server container images

0.5.2 publishes the same six server images as 0.5.1, as linux/amd64 container images. They
are the exact images, by digest, that the acceptance of the release ran: a deployment of
the published 0.5.1 moved to them with `-upgrade`. See [Acceptance](verification.md).

| Plan setting | Image |
|---|---|
| `service_image` | `ghcr.io/lantern-networks/dsse-service@sha256:14a9975d77cd62fb15f134655e234fa82c68c69e03ab41f24a45640352a0c311` |
| `console_image` | `ghcr.io/lantern-networks/dsse-console@sha256:59599f6d014250298d0b07d7a9be626fa58002c715df6df54bf6a989d32441e5` |
| `data_layer.etcd_image` | `ghcr.io/lantern-networks/dsse-etcd@sha256:33821c7d9657e65a921e2d44cb3be13013bdd585fa964273df56781e378f4e85` |
| `data_layer.postgres_image` | `ghcr.io/lantern-networks/dsse-postgres@sha256:1827fbf3dddec7ce7ab7e7895fa01c012c6e8d1b94a498bbb0b46b92e7d2de34` |
| `data_layer.postgres_tools_image` | `ghcr.io/lantern-networks/dsse-postgres-tools@sha256:08d09344856f98beb0869946908252844ae30c200f725d060c683681d147cd80` |
| `data_layer.haproxy_image` | `ghcr.io/lantern-networks/dsse-haproxy@sha256:f919d3e01facc3d6ed25b432dae78b8d7bb812420ad61b9214118f5fc2474cec` |

The `0.5.2` tag names the same images. The service and Console images carry the label
`org.opencontainers.image.revision` set to
`source-d985b42f6ee6ff7b9e7c37d0bff23180883a5591866801f1e253b9e2c4113817`, and setup
preflight refuses them unless the plan's `image_revision` has that value. ClickHouse is
used from its upstream image, 26.8.70.13, at the digest the installer pins; see
[Dependency versions](../../dependency-versions.md).

### Using the published images

Pass the published manifest to the installer; it supplies the image references, the
packages' publisher (`M4U8GSBL6C`) and the PostgreSQL major:

```sh
dsse-install -up -deployment dsse.example.com -address 10.20.1.10 \
  -admin-email admin@example.com -dir /opt/dsse/region-a \
  -release-manifest release-manifest.json
```

`dsse-install -upgrade` reads the same manifest; see [Moving from 0.5.1](upgrade.md).
[Deployment](../../deployment.md#run-the-order-with--up) describes the names to create
first and the plans with several machines. A plan may still carry the values itself. It
must then name all four data-layer images: a `data_layer` without `haproxy_image` is
refused.

```json
{
  "image_revision": "source-d985b42f6ee6ff7b9e7c37d0bff23180883a5591866801f1e253b9e2c4113817",
  "service_image": "ghcr.io/lantern-networks/dsse-service@sha256:14a9975d77cd62fb15f134655e234fa82c68c69e03ab41f24a45640352a0c311",
  "console_image": "ghcr.io/lantern-networks/dsse-console@sha256:59599f6d014250298d0b07d7a9be626fa58002c715df6df54bf6a989d32441e5",
  "data_layer": {
    "etcd_image": "ghcr.io/lantern-networks/dsse-etcd@sha256:33821c7d9657e65a921e2d44cb3be13013bdd585fa964273df56781e378f4e85",
    "postgres_image": "ghcr.io/lantern-networks/dsse-postgres@sha256:1827fbf3dddec7ce7ab7e7895fa01c012c6e8d1b94a498bbb0b46b92e7d2de34",
    "postgres_tools_image": "ghcr.io/lantern-networks/dsse-postgres-tools@sha256:08d09344856f98beb0869946908252844ae30c200f725d060c683681d147cd80",
    "haproxy_image": "ghcr.io/lantern-networks/dsse-haproxy@sha256:f919d3e01facc3d6ed25b432dae78b8d7bb812420ad61b9214118f5fc2474cec",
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
  The images, the installer binaries, the MSI and the PKG carry the content identity
  `source-d985b42f…` of the public commit `70de2069cb4bbde6bdc200eb894ffbe228cc63c9`; `dsse-install -version`
  prints it for the installer. You can check that identity from a clone:

  ```sh
  mkdir /tmp/dsse-0.5.2-source
  git archive 70de2069cb4bbde6bdc200eb894ffbe228cc63c9 | tar -x -C /tmp/dsse-0.5.2-source
  cd /tmp/dsse-0.5.2-source
  go run ./scripts/verify_source_content_id.go -root . \
    -expected source-d985b42f6ee6ff7b9e7c37d0bff23180883a5591866801f1e253b9e2c4113817
  ```

  `git diff 70de2069cb4bbde6bdc200eb894ffbe228cc63c9 v0.5.2-preview` shows what the release tag adds: the release
  documentation, and the test of the Connector Access stages through a real connector, which now
  sends its stage checks as an enrolled device and checks that a request from no device is denied
  in observe (the behaviour this release introduced).
- **Vulnerabilities.** Scan the same digests with your own scanner, for example
  `trivy image --platform linux/amd64 <image>@sha256:<digest>`. The release gate found no
  blocking high or critical finding; the one version-mapping exception is described in
  [Dependency versions](../../dependency-versions.md).

The images are not bit-for-bit reproducible: the service binaries embed their build
time, and the builds install the OS package updates current at build time. A rebuild
from the same commit has a different digest. It is not the verified release image:
generate its inventory and scan it before use.

`dsse-postgres` is built from Zalando Spilo (tag `4.1-p2`) on Ubuntu 22.04 with
PostgreSQL 18.7, Patroni 4.1.5 and WAL-G 3.0.10 built from source; the build recipe is in
the source archive (`deploy/spilo-4.1-p2.patch`, `scripts/build_spilo_source.sh`).
`dsse-haproxy` is the pinned upstream HAProxy 3.4.9 image on Alpine 3.25 with its Alpine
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
the image and its digest (`<image>-sha256-<digest>.tar`). The archives for the server
images published with 0.4.0 to 0.5.1 are attached as well. Each archive holds the
sources, a `manifest.json` that says which package or component each one is for, the
image's build history and a `SHA256SUMS`:

- `dsse-console-sha256-59599f6d014250298d0b07d7a9be626fa58002c715df6df54bf6a989d32441e5.tar` (0.5.2)
- `dsse-etcd-sha256-33821c7d9657e65a921e2d44cb3be13013bdd585fa964273df56781e378f4e85.tar` (0.5.2)
- `dsse-haproxy-sha256-f919d3e01facc3d6ed25b432dae78b8d7bb812420ad61b9214118f5fc2474cec.tar` (0.5.2)
- `dsse-postgres-sha256-1827fbf3dddec7ce7ab7e7895fa01c012c6e8d1b94a498bbb0b46b92e7d2de34.tar` (0.5.2)
- `dsse-postgres-tools-sha256-08d09344856f98beb0869946908252844ae30c200f725d060c683681d147cd80.tar` (0.5.2)
- `dsse-service-sha256-14a9975d77cd62fb15f134655e234fa82c68c69e03ab41f24a45640352a0c311.tar` (0.5.2)
- `dsse-console-sha256-7220fec1fc759d32387b84b9982f8cf6c29f7957ef3cb34ebe7bbbb7696e7989.tar` (0.5.1)
- `dsse-etcd-sha256-e5ebead32cb4cc929339c53dbfa5dd741f98fec5bdbc650eb271a1a704740a53.tar` (0.5.1)
- `dsse-haproxy-sha256-ca019f872db13a73f78c75bfbe6cceb80e8d90fe79a4368d0fe7be388ad44db6.tar` (0.5.1)
- `dsse-postgres-sha256-b3e6f211554b8249dc947252110534a57af5c18b0db98b259c6803ac77c0639f.tar` (0.5.1)
- `dsse-postgres-tools-sha256-79a4c726ad6086a9137479662591ae4b712ad7761e74d6bc23d4f1ba3c087242.tar` (0.5.1)
- `dsse-service-sha256-92016adbf4865a3d3591639aed67b0737159fde0f48119bb4cc8277f181e1f01.tar` (0.5.1)
- `dsse-console-sha256-b035705b9a6621b5f5858f24c1c91dd6f52e82b6a0fcab6018f71cc9518957f4.tar` (0.5.0)
- `dsse-etcd-sha256-bef2b82721e58720e166d153da5ee82f153c882d33cf476b23d6909ab00d7247.tar` (0.5.0)
- `dsse-postgres-sha256-416e4e73a09f7093329938d82d63394f3e652384d909422365b2f1304e9f8e01.tar` (0.5.0)
- `dsse-postgres-tools-sha256-83be5c3ac01b44c70f8d220017e4dc01dc20d1f97925763269fb8d1937d676ae.tar` (0.5.0)
- `dsse-service-sha256-eca1f976d3ff0ab662e2c5a36b2b4b1800c1bc4dedc7bd4fe8ffc60becfeb187.tar` (0.5.0)
- `dsse-console-sha256-ca50f7e44e24781c2e45be2bbb2939e7cdfece38d4deb9cc8d0fe67a1722365c.tar` (0.4.3)
- `dsse-etcd-sha256-3f195e59100f5bb515fa679ec422574f20f6cb4eda9860a818a80d19658e2197.tar` (0.4.3)
- `dsse-postgres-sha256-110c4d06c377bfbdb7e69295186d13fd95626dc88b30d9b94c0ab8dd2f50df00.tar` (0.4.3)
- `dsse-postgres-tools-sha256-1b1c214f6d9e22baff697500ee60fec4cd2f7b0d54c99e90a11c86af2e976b4c.tar` (0.4.3)
- `dsse-service-sha256-284d08999f8e7be0aec2d9f3551b2f61d87e7bf6fe98b838e29052beaf308697.tar` (0.4.3)
- `dsse-console-sha256-6a28211aa41e5e2a1b07f873083aa8b560f92fb9d5c105e73a98ba512b9ec9f3.tar` (0.4.2)
- `dsse-etcd-sha256-769e9fd01ee099cddfd9ef84ef66d857e11a50b1aa4457e947e183f8dd686cd4.tar` (0.4.2)
- `dsse-postgres-sha256-a7c3052b009b128b0e2c7ddb5e8e6c4ce4c06e0be8a2e7338fc008efca080703.tar` (0.4.2)
- `dsse-postgres-tools-sha256-0410d151ba037d8b64229f07548ce8ca34f1090225d4e8a4a25f9ed13011c5cb.tar` (0.4.2)
- `dsse-service-sha256-467712bcc31f99b1d1b30ca5d934fb44043c41870836ef16c3da542464582bdb.tar` (0.4.2)
- `dsse-console-sha256-e090bd58ef1d92a2c0a4ef630f311db5d4c17c0a398b58ca4daaafa3218457d9.tar` (0.4.1)
- `dsse-etcd-sha256-27b748ee6c6fa6ddf48c4481151ab4258d59d34d6d8a6c8fedaf1c4f32da13a9.tar` (0.4.1)
- `dsse-postgres-sha256-9ce0dea526d1a401be8d28701a9585f0f9b1bd2eb236b0baa2a90eec85f3e5fe.tar` (0.4.1)
- `dsse-postgres-tools-sha256-c1fd6f2ac9c448daba984dbec7f200be9baba6b5a42a4d5882eb15ac866fa36f.tar` (0.4.1)
- `dsse-service-sha256-74cb1b4735c6fd11c1569363285c7d7ef2c3eede8953a1cb8fa26b4626b6a4b6.tar` (0.4.1)
- `dsse-console-sha256-bd729ef7776cb38c53d149dcf69e8471c95a580e9213cbce0ed6f6f0268a9c97.tar` (0.4.0)
- `dsse-etcd-sha256-0c85129c93c3dcd0bb4d00c44c8cb7db749c256f36d39fbcf323b9bfaab0c24f.tar` (0.4.0)
- `dsse-postgres-sha256-7b6559a1ffd064428cd11b5e3a041fa1ad97d433e0f77f1718f70ede00b11396.tar` (0.4.0)
- `dsse-postgres-tools-sha256-2285f9b3ca3b949b9113fd8564715777466c1d9d1ee21690ccb29667df5dfc74.tar` (0.4.0)
- `dsse-service-sha256-9d7d0f62365c59398dc3ea83ef09aab67e1650cd22a395d197047ff9cb6a5118.tar` (0.4.0)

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
