# 0.5.0 preview

**Preview release; not certified for production.** 0.5.0 keeps a deployment's registrations
one row for each record, renews the certificates the installer issues, keeps one replicated
log store on every machine that holds state, and gives each organization its own lifetime
and network ids. It is installed on new machines: a deployment made by an earlier release is
not moved to 0.5.0, and deployments made from 0.5.0 onward are moved to later releases with
`dsse-install -upgrade`. Read [Changes since 0.5.0](changes.md),
[Moving from 0.5.0](upgrade.md) and [Acceptance](verification.md) before installing. Use the
`release-manifest.json` published with the release to identify the exact assets.

## Distribution

| Asset | Contents |
|---|---|
| `dsse-install-0.5.0-linux-amd64`, `dsse-install-0.5.0-linux-arm64` | The installer for the first machine of a deployment; a static binary that needs Docker and nothing else |
| `LanternDsseAgent-0.5.0-20261130024227.pkg` | Apple silicon agent, Network Extension and helpers; Developer ID signed, notarized and stapled |
| `DsseAgent-0.5.0-windows-x64.msi` | Generic x64 agent and helpers; EV Authenticode signatures and timestamps; the Microsoft-signed driver is the same file as in 0.4.0 |
| `dsse-0.5.0-source.tar.gz` | Complete OSS tree of the release tag, English documentation, source build recipes and licenses; no Git history or deployment state |
| `dsse-0.5.0-docs-en.tar.gz` | English operator documentation and example plans from that tree |
| `dsse-0.5.0-source-sbom.cdx.json` | Root Go-module dependency inventory; scope and omissions declared in the manifest |
| `release-manifest.json` | Source content identity, artifact sizes and hashes, image references, signature, scan and acceptance status; `dsse-install -release-manifest` reads it |
| `SHA256SUMS` | SHA256 of every other asset, including the manifest |

The five server images, the installer binaries, the MSI and the PKG were all built from
one source tree: the public commit `4e4acb7edefae297b0da8b976254f7eee65f1257`, whose content identity is
`source-fd608bd4ce4251165465099544563d7d8da0b3fce202b990c5f2b23feb1d18b6`. The release
tag adds documentation, the runner image of the macOS CI job and two corrected tests; no
file that is built into an artifact differs. Checksums alone do not establish authenticity; verify the
signed packages and obtain checksums through a trusted channel. The source SBOM does not
inventory every native dependency, kernel driver or container base image.

## Server container images

0.5.0 publishes the five server images as linux/amd64 container images. They are the
exact images, by digest, that the acceptance installations ran.

| Plan setting | Image |
|---|---|
| `service_image` | `ghcr.io/lantern-networks/dsse-service@sha256:eca1f976d3ff0ab662e2c5a36b2b4b1800c1bc4dedc7bd4fe8ffc60becfeb187` |
| `console_image` | `ghcr.io/lantern-networks/dsse-console@sha256:b035705b9a6621b5f5858f24c1c91dd6f52e82b6a0fcab6018f71cc9518957f4` |
| `data_layer.etcd_image` | `ghcr.io/lantern-networks/dsse-etcd@sha256:bef2b82721e58720e166d153da5ee82f153c882d33cf476b23d6909ab00d7247` |
| `data_layer.postgres_image` | `ghcr.io/lantern-networks/dsse-postgres@sha256:416e4e73a09f7093329938d82d63394f3e652384d909422365b2f1304e9f8e01` |
| `data_layer.postgres_tools_image` | `ghcr.io/lantern-networks/dsse-postgres-tools@sha256:83be5c3ac01b44c70f8d220017e4dc01dc20d1f97925763269fb8d1937d676ae` |

The `0.5.0` tag names the same images. The service and Console images carry the label
`org.opencontainers.image.revision` set to
`source-fd608bd4ce4251165465099544563d7d8da0b3fce202b990c5f2b23feb1d18b6`, and setup
preflight refuses them unless the plan's `image_revision` has that value. HAProxy and
ClickHouse are used from their upstream images at the digests the installer pins; see
[Dependency versions](../../dependency-versions.md).

### Using the published images

Pass the published manifest to the installer; it supplies the image references, the
packages' publisher (`M4U8GSBL6C`) and the PostgreSQL major:

```sh
dsse-install -up -deployment dsse.example.com -address 10.20.1.10 \
  -admin-email admin@example.com -dir /opt/dsse/region-a \
  -release-manifest release-manifest.json
```

[Deployment](../../deployment.md#run-the-order-with--up) describes the names to create
first and the plans with several machines. A plan may still carry the values itself:

```json
{
  "image_revision": "source-fd608bd4ce4251165465099544563d7d8da0b3fce202b990c5f2b23feb1d18b6",
  "service_image": "ghcr.io/lantern-networks/dsse-service@sha256:eca1f976d3ff0ab662e2c5a36b2b4b1800c1bc4dedc7bd4fe8ffc60becfeb187",
  "console_image": "ghcr.io/lantern-networks/dsse-console@sha256:b035705b9a6621b5f5858f24c1c91dd6f52e82b6a0fcab6018f71cc9518957f4",
  "data_layer": {
    "etcd_image": "ghcr.io/lantern-networks/dsse-etcd@sha256:bef2b82721e58720e166d153da5ee82f153c882d33cf476b23d6909ab00d7247",
    "postgres_image": "ghcr.io/lantern-networks/dsse-postgres@sha256:416e4e73a09f7093329938d82d63394f3e652384d909422365b2f1304e9f8e01",
    "postgres_tools_image": "ghcr.io/lantern-networks/dsse-postgres-tools@sha256:83be5c3ac01b44c70f8d220017e4dc01dc20d1f97925763269fb8d1937d676ae",
    "postgres_major": 18
  }
}
```

The published images run on x86-64 (linux/amd64) hosts.

### Checking the packages

Check each package before installing it, in addition to `SHA256SUMS`:

- macOS: `pkgutil --check-signature LanternDsseAgent-0.5.0-20261130024227.pkg` reports
  `Developer ID Installer: Lantern Networks, Inc. (M4U8GSBL6C)` and
  `Notarization: trusted by the Apple notary service`, and
  `spctl -a -vvv -t install` on the package reports `accepted` with
  `source=Notarized Developer ID`.
- Windows: `Get-AuthenticodeSignature .\DsseAgent-0.5.0-windows-x64.msi` reports
  `Valid`, and the signer certificate's thumbprint is
  `0E10AB8EC192B4313E472A3CA0723B2D07123923`.

### Checking the images yourself

You can check the images with this repository and the registry alone:

- **Digest.** `docker pull` by the digests above, or `docker buildx imagetools
  inspect`, needs no sign-in. A digest names exactly one image.
- **Source.** The installer binaries do not carry a content identity; `release-manifest.json`
  records the source they were built from. The images, the MSI and the PKG carry the content
  identity `source-fd608bd4…` of the public commit `4e4acb7edefae297b0da8b976254f7eee65f1257`, which you can check
  from a clone:

  ```sh
  mkdir /tmp/dsse-0.5.0-source
  git archive 4e4acb7edefae297b0da8b976254f7eee65f1257 | tar -x -C /tmp/dsse-0.5.0-source
  cd /tmp/dsse-0.5.0-source
  go run ./scripts/verify_source_content_id.go -root . \
    -expected source-fd608bd4ce4251165465099544563d7d8da0b3fce202b990c5f2b23feb1d18b6
  ```

  `git diff 4e4acb7edefae297b0da8b976254f7eee65f1257 v0.5.0-preview` shows what the release tag adds:
  documentation, the runner image of the macOS CI job and two corrected tests.
- **Vulnerabilities.** Scan the same digests with your own scanner, for example
  `trivy image --platform linux/amd64 <image>@sha256:<digest>`. The release gate found no
  blocking high or critical finding; the one version-mapping exception is described in
  [Dependency versions](../../dependency-versions.md).

The images are not bit-for-bit reproducible: the service binaries embed their build
time, and the builds install the OS package updates current at build time. A rebuild
from the same commit has a different digest. It is not the verified release image:
generate its inventory and scan it before use.

`dsse-postgres` is built from Zalando Spilo on Ubuntu 22.04 with PostgreSQL 18.7,
Patroni 4.1.5 and WAL-G built from source. It contains third-party software under its
own licenses, including GPL-licensed packages. Their sources are available from Ubuntu
and the respective upstream projects; the build recipe is in the source archive
(`deploy/spilo-4.1-p2.patch`, `scripts/build_spilo_source.sh`).

## Deployment material remains separate

The same signed endpoint package works across independent deployments and
organizations. Profiles, enrolment tokens, organization CAs, verification pins, device
identities and recovery destinations are provisioned separately through the verified
installation path; they are not in any public asset. A new organization does not need
a new PKG or MSI.
