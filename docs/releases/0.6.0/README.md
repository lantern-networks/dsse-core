# 0.6.0 preview

**Preview release.** 0.6.0 changes the servers and the Console. A rule can restrict Anthropic Claude,
ChatGPT, Google Workspace and Microsoft 365 to the organization's own accounts, together with a DLP
policy, for the devices and people of that rule. DLP reads files that are sent inside a form, and records
a file it cannot read. The database is PostgreSQL 19. Security problems found in a review of 0.5.5
are corrected; see [Security](changes.md#security). The macOS and Windows agents are those of 0.5.5.
A deployment made by 0.5.5 is moved to 0.6.0 with `dsse-install -upgrade`, one machine at a time; its
devices need nothing. Read [Changes since 0.5.5](changes.md), [Moving from 0.5.5](upgrade.md) and
[Acceptance](verification.md) before installing. Use the `release-manifest.json`
published with the release to identify the exact assets.

## Distribution

| Asset | Contents |
|---|---|
| `dsse-install-0.6.0-linux-amd64`, `dsse-install-0.6.0-linux-arm64` | The installer for the first machine of a deployment, and the command that upgrades, backs up and restores one; a static binary that needs Docker and nothing else |
| `LanternDsseAgent-0.5.5-20261227232941.pkg` | Apple silicon agent, Network Extension, steering guard and helpers; Developer ID signed, notarized and stapled |
| `DsseAgent-0.5.5-windows-x64.msi` | Generic x64 agent and helpers; EV Authenticode signatures and timestamps; the Microsoft-signed driver is the same file as in 0.4.0 |
| `dsse-0.6.0-source.tar.gz` | Complete OSS tree of the release tag, English documentation, the Console's help in English and Japanese, source build recipes and licenses; no Git history or deployment state |
| `dsse-0.6.0-docs-en.tar.gz` | English operator documentation and example plans from that tree |
| `dsse-0.6.0-source-sbom.cdx.json` | Root Go-module dependency inventory; scope and omissions declared in the manifest |
| `<image>-sha256-<digest>.tar` | The corresponding source of the GNU GPL and LGPL components of one server image, one archive for each image digest; see [Third-party software in the images](#third-party-software-in-the-images) |
| `release-manifest.json` | Source content identity, artifact sizes and hashes, image references, signature, scan and acceptance status; `dsse-install -release-manifest` reads it |
| `SHA256SUMS` | SHA256 of every other asset, including the manifest |

The six server images and the installer binaries were built from one source tree: the
public commit `ed2499410a3c56618a73d7f6d4b4b609e4de2e5a`, whose content identity is
`source-fc5e645cd366240b75b6867f4f41bc18c55c0351bfc77f25807f326344c0c1b8`. The release
tag adds the release documentation; no file that is built into an artifact differs.
The macOS and Windows packages are the files published with 0.5.5, whose source
[0.5.5 preview](../0.5.5/README.md#distribution) states.
Checksums alone do not establish authenticity; verify the signed packages and obtain
checksums through a trusted channel. The source SBOM does not inventory every native
dependency, kernel driver or container base image.

## Server container images

0.6.0 publishes the same six server images as 0.5.5, as linux/amd64 container images. They
are the exact images, by digest, that the acceptance of the release ran: a deployment of
the published 0.5.5 moved to them with `-upgrade`. See [Acceptance](verification.md).

| Plan setting | Image |
|---|---|
| `service_image` | `ghcr.io/lantern-networks/dsse-service@sha256:0a05cb33dc0657883163b375ee617789dcc4541f6fca7983515ee2570df9f4ab` |
| `console_image` | `ghcr.io/lantern-networks/dsse-console@sha256:4228079a31687d8c1b9db7f7b5582314f049ddfb28c4b2c7a0c6d4ec44364e81` |
| `data_layer.etcd_image` | `ghcr.io/lantern-networks/dsse-etcd@sha256:9baaf500fd27af41b281ad6b306eaeb215369e211f68f51b4bae4e8e5df8d5ef` |
| `data_layer.postgres_image` | `ghcr.io/lantern-networks/dsse-postgres@sha256:47a7acb43072e2cce8a1b71c9c1ff1df0c7f40672ce5e2ba4831fd6182782ef4` |
| `data_layer.postgres_tools_image` | `ghcr.io/lantern-networks/dsse-postgres-tools@sha256:4e417281f492d6c72152e8e88c3d8fd2939c3582f48d10f301ddb2be67f4e815` |
| `data_layer.haproxy_image` | `ghcr.io/lantern-networks/dsse-haproxy@sha256:2d2c1cfd77b925b7f338f0b6c205beeb39e7cf30de395315f78f065e18f95e1a` |

The `0.6.0` tag names the same images. The service and Console images carry the label
`org.opencontainers.image.revision` set to
`source-fc5e645cd366240b75b6867f4f41bc18c55c0351bfc77f25807f326344c0c1b8`, and setup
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

`dsse-install -upgrade` reads the same manifest; see [Moving from 0.5.5](upgrade.md).
[Deployment](../../deployment.md#run-the-order-with--up) describes the names to create
first and the plans with several machines. A plan may still carry the values itself. It
must then name all four data-layer images: a `data_layer` without `haproxy_image` is
refused.

```json
{
  "image_revision": "source-fc5e645cd366240b75b6867f4f41bc18c55c0351bfc77f25807f326344c0c1b8",
  "service_image": "ghcr.io/lantern-networks/dsse-service@sha256:0a05cb33dc0657883163b375ee617789dcc4541f6fca7983515ee2570df9f4ab",
  "console_image": "ghcr.io/lantern-networks/dsse-console@sha256:4228079a31687d8c1b9db7f7b5582314f049ddfb28c4b2c7a0c6d4ec44364e81",
  "data_layer": {
    "etcd_image": "ghcr.io/lantern-networks/dsse-etcd@sha256:9baaf500fd27af41b281ad6b306eaeb215369e211f68f51b4bae4e8e5df8d5ef",
    "postgres_image": "ghcr.io/lantern-networks/dsse-postgres@sha256:47a7acb43072e2cce8a1b71c9c1ff1df0c7f40672ce5e2ba4831fd6182782ef4",
    "postgres_tools_image": "ghcr.io/lantern-networks/dsse-postgres-tools@sha256:4e417281f492d6c72152e8e88c3d8fd2939c3582f48d10f301ddb2be67f4e815",
    "haproxy_image": "ghcr.io/lantern-networks/dsse-haproxy@sha256:2d2c1cfd77b925b7f338f0b6c205beeb39e7cf30de395315f78f065e18f95e1a",
    "postgres_major": 19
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
  `source-fc5e645cd366240b75b6867f4f41bc18c55c0351bfc77f25807f326344c0c1b8`
  of the public commit `ed2499410a3c56618a73d7f6d4b4b609e4de2e5a`; `dsse-install -version`
  prints it for the installer. You can check that identity from a clone:

  ```sh
  mkdir /tmp/dsse-0.6.0-source
  git archive ed2499410a3c56618a73d7f6d4b4b609e4de2e5a | tar -x -C /tmp/dsse-0.6.0-source
  cd /tmp/dsse-0.6.0-source
  go run ./scripts/verify_source_content_id.go -root . \
    -expected source-fc5e645cd366240b75b6867f4f41bc18c55c0351bfc77f25807f326344c0c1b8
  ```

  `git diff ed2499410a3c56618a73d7f6d4b4b609e4de2e5a v0.6.0-preview` shows what the release tag adds: the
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
PostgreSQL 19.0, Patroni 5.0.0 and WAL-G 3.0.10 built from source; the build recipe is in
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

- `dsse-console-sha256-4228079a31687d8c1b9db7f7b5582314f049ddfb28c4b2c7a0c6d4ec44364e81.tar` (0.6.0)
- `dsse-etcd-sha256-9baaf500fd27af41b281ad6b306eaeb215369e211f68f51b4bae4e8e5df8d5ef.tar` (0.6.0)
- `dsse-haproxy-sha256-2d2c1cfd77b925b7f338f0b6c205beeb39e7cf30de395315f78f065e18f95e1a.tar` (0.6.0)
- `dsse-postgres-sha256-47a7acb43072e2cce8a1b71c9c1ff1df0c7f40672ce5e2ba4831fd6182782ef4.tar` (0.6.0)
- `dsse-postgres-tools-sha256-4e417281f492d6c72152e8e88c3d8fd2939c3582f48d10f301ddb2be67f4e815.tar` (0.6.0)
- `dsse-service-sha256-0a05cb33dc0657883163b375ee617789dcc4541f6fca7983515ee2570df9f4ab.tar` (0.6.0)

The archives for the server images published with 0.4.0 to 0.5.2 are attached to the
[0.5.2 release](https://github.com/lantern-networks/dsse-core/releases/tag/v0.5.2-preview), and
those for 0.5.3, 0.5.4 and 0.5.5 to the
[0.5.3 release](https://github.com/lantern-networks/dsse-core/releases/tag/v0.5.3-preview), the
[0.5.4 release](https://github.com/lantern-networks/dsse-core/releases/tag/v0.5.4-preview) and the
[0.5.5 release](https://github.com/lantern-networks/dsse-core/releases/tag/v0.5.5-preview).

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
