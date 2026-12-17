# caddy-docker

Build and publish a multi-platform Caddy image with your own Go modules. The workflow uses the official Caddy Alpine images and publishes one image index to GitHub Container Registry (GHCR). AMD64 and ARM64 are enabled by default.

## How the image is built

1. **Select the base images.** GitHub Actions resolves the official `caddy:2-builder-alpine` and `caddy:2-alpine` tags to immutable digests and verifies that they use the same Caddy version.
2. **Resolve and compile Caddy.** The official builder supplies Go and xcaddy. The selected module list feeds xcaddy, which prepares the Go workspace. Go resolves the dependencies under the configured update policy. Buildx cross-compiles Caddy on the AMD64 runner using that workspace and the builder's bundled Go toolchain. The default targets are `linux/amd64` and `linux/arm64`. [Module list](modules.txt) · [Build settings](build.toml) · [Platform list](platforms.txt)
3. **Assemble the runtime image.** The build resolves updates for all installed Alpine packages from the official base image's signed repositories for each platform. It applies available updates in the same layer that installs Caddy. When the official base already contains the resolved packages, the layer installs only Caddy. The official `caddy:2-alpine` base provides Alpine packages, CA certificates, the default Caddyfile, the standard startup command, and the `/data` and `/config` paths. The Dockerfile installs the custom executable at `/usr/bin/caddy` and grants it permission to bind to low ports in the same layer. Go and xcaddy stay in the builder stage. The stock Caddy executable remains in an inherited base layer. [Dockerfile](Dockerfile)
4. **Test and publish.** The workflow checks the Caddy version, registered modules, executable capability, Caddyfile, and HTTP response for each platform. QEMU runs the non-native smoke tests. Passing builds are published as one multi-platform image index in GHCR. The image contains the notices, and its metadata links to the corresponding source bundle in GHCR. [Build workflow](.github/workflows/build.yml)

## Build from your own fork

1. Open the upstream repository on GitHub. Select **Fork → Create fork**, choose your account or organization, and keep the default branch.
2. In your fork, open **Actions** and enable workflows if GitHub prompts you. In **Settings → Actions → General**, check that the repository policy allows the pinned GitHub and Docker actions. GitHub uses the built-in `GITHUB_TOKEN` for publishing.
3. Open [`modules.txt`](modules.txt) in your fork, select **Edit this file**, and commit your module changes. The build starts when the change reaches your fork's default branch. To run the first build without editing files, select **Actions → Build Caddy → Run workflow**.
4. Open the run's **Summary** and check the published tag and digest. The target is `ghcr.io/<fork-owner>/caddy-custom`, with the owner in lowercase. Every repository under the same owner that uses this workflow targets that same package name. If it already belongs to another repository, review **Package settings → Manage Actions access** before publishing.
5. GHCR initially creates the package as private. Before enabling anonymous pulls, review the [distribution policy](#build-and-distribution-modes) and the contents of the package, including any older tags. To allow anonymous pulls, change the package visibility to **Public** in **Package settings**, then verify a pull without signing in. If you keep it private, configure Docker with a GHCR credential that has `read:packages`.
6. Run **Actions → Clean GHCR history → Run workflow** with `apply` unchecked to review the dry-run.

GitHub disables scheduled workflows by default in forks. Enable the build and cleanup workflows in your fork if you want them to run on schedule. Use the fork's **Sync fork** control to review upstream changes and keep your own module edits.

## Choose the modules

See [`modules.txt`](modules.txt) for the current list of modules. Edit that file to change which modules the build includes.

Add one Go import path per line. Prefix a line with `#` to disable it. Blank lines and trailing comments are accepted.

- A path without `@` resolves to the version Go selects for `@latest`.
- A version such as `@v0.1.0` pins a release. A commit hash pins a commit, which Go records as a version or pseudoversion.
- A branch such as `@main` follows that branch on subsequent checks. The resolved version is fixed for that build.
- Imports that belong to the same Go module must request compatible versions. Incompatible constraints stop the build.

The root CrowdSec import includes the core app, HTTP bouncer, AppSec handler, and Layer 4 matcher. To include only selected CrowdSec components, replace the root import with the `/http`, `/appsec`, or `/layer4` imports you need. Configure those components in Caddy to use them.

## Choose the platforms

Edit [`platforms.txt`](platforms.txt) in your fork to choose the Linux platforms in the image. Use one Docker platform per line. To enable an optional platform, uncomment its line. Changes to the active platforms trigger a build after reaching the default branch. The summary shows the platforms tested for the published image.

The current official Caddy Alpine images provide `linux/amd64`, `linux/arm64`, `linux/arm/v6`, `linux/arm/v7`, `linux/ppc64le`, `linux/riscv64`, and `linux/s390x`. Each requested platform must be present in the pinned official runtime. A missing platform or a failed compilation or smoke test stops publication for that major version. Additional platforms increase build time.

## Build and dependency updates

The build runs daily at 19:18 UTC, on pushes to the default branch that change build inputs, and on manual request. To publish a fresh build with the same fingerprint, check **force** when starting a manual run.

- `dependency_update` in [`build.toml`](build.toml) accepts `none`, `patch`, or `minor`. The default is `patch`. Go's minimal version selection can raise transitive versions as required by other upgrades. The workflow checks the exact versions of Caddy and the selected plugins before publishing.
- The fingerprint includes both base digests, Go and xcaddy versions, the resolved Go graph, resolved Alpine package versions on each platform, selected modules, platforms, license mode, and build recipe. An unchanged fingerprint skips compilation and publication. Retention settings and the default major selection are outside the fingerprint. Changing the default major can point `latest` at an existing build.
- The workflow publishes the immutable image and GitHub release before updating the moving image tags. A registry error can interrupt updates to the release tags. A later run checks the tags again.

`caddy_major_versions` controls the build matrix. `caddy_default_major` selects which major version receives `latest`. The current build recipe supports Caddy 2. Before adding a future major version, verify the official image, xcaddy, import path and smoke test interface. If a future major needs a different plugin set, an optional `modules-<major>.txt` replaces the shared list for that major. A major can also use its own `tests/Caddyfile-<major>`.

Standard GitHub-hosted runners are free for public repositories and use the plan allowance for private repositories. Host and package limits are documented in the links below.

## Vulnerability scanning

Each release candidate is scanned with Trivy on every built platform. A fixable HIGH or CRITICAL finding blocks publication when it is new or has become more severe relative to the previous published image on that architecture. The first build of a platform must have no fixable HIGH or CRITICAL findings. Trivy compares both images with the same database snapshot. The scheduled security workflow scans the published major tags daily and keeps JSON reports for seven days. [Published image scan](.github/workflows/security.yml)

The build also checks hourly for retryable failures. It can make two automatic attempts within 24 hours, at least two hours apart. Temporary network or registry failures and release gates waiting for fixed Alpine packages qualify. Every attempt runs the full build and security checks.

## Release notes

Each newly published build has a GitHub release with the same identifier as its immutable image tag. The notes compare the build with the image previously published under its major tag, covering changes to Caddy, Go, xcaddy, the base images, plugins, resolved Go module versions, and bundled notices. Public release notes list vulnerability IDs detected in the previous build and absent from every scanned platform in the new build. Both images are scanned with the same Trivy database snapshot. Arcane uses the image version label to find these notes. Keep using the major image tag in Compose.

The workflow keeps the newest managed GitHub release per Caddy major. It leaves unrelated releases, Git tags, and GHCR image retention alone.

## Image tags

| Tag | Purpose |
| --- | --- |
| `latest` | Latest published build for the selected default major |
| `2` | Latest published Caddy 2.x build |
| `2.11` | Latest published Caddy 2.11.x build while retained |
| `2.11.9` | Latest build of that exact Caddy release while retained |
| `2.11.9-build.123456789.1` | Immutable build tag with workflow run ID and attempt |
| `keep-*` | Tag that protects its image from cleanup |

## Run with Docker Compose

Create `compose.yaml` in your project directory.

```yaml
services:
  caddy:
    image: ghcr.io/tensilq-app/caddy-custom:2
    restart: unless-stopped
    ports:
      - "80:80/tcp"
      - "443:443/tcp"
      - "443:443/udp"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - ./data:/data
      - ./config:/config
```

| Host path | Container path | Purpose |
| --- | --- | --- |
| `./Caddyfile` | `/etc/caddy/Caddyfile` | Your Caddy configuration. Mount read-only. |
| `./data` | `/data` | Persistent data including TLS certificates, private keys, and ACME account data. Caddy needs write access. Protect backups of this directory. |
| `./config` | `/config` | Caddy's writable configuration storage, including its autosaved JSON configuration. |
| `./site` | `/srv` | Optional static website files. Add `./site:/srv:ro` and configure `root * /srv` with `file_server` to serve them. |

Relative paths are resolved from the Compose project. Absolute paths also work, for example `/opt/caddy/data:/data`. If you use multiple config files, mount `./etc-caddy:/etc/caddy:ro` in place of the individual config file and keep the Caddyfile and its imports in that directory.

Create the writable directories and the Caddyfile before starting the container.

```sh
mkdir -p data config
```

Use this Caddyfile for a quick HTTP check.

```caddyfile
:80 {
	respond "Caddy is running"
}
```

```sh
docker compose pull caddy
docker compose up -d caddy
docker compose logs --tail=100 caddy
curl -fsS http://localhost/
```

UDP port 443 is for HTTP/3. Adjust published ports if another proxy handles incoming connections. For a public site with automatic HTTPS, use the site's hostname in your Caddyfile and configure DNS and reachability for your ACME challenge.

### Run as UID and GID 1000

On Linux with rootful Docker and no user namespace remapping, Compose can run Caddy as UID 1000 and GID 1000. Caddy then writes new files to your bind-mounted directories with that identity, subject to the filesystem's group inheritance and permissions. Add the following keys to the existing `caddy` service.

```yaml
    user: "1000:1000"
    sysctls:
      net.ipv4.ip_unprivileged_port_start: "0"
```

The sysctl allows the unprivileged process to bind ports 80 and 443 inside the container's network namespace. This example assumes a Linux bridge network and host ports published with `ports`. Host networking cannot use this per-container setting. With rootless Docker or user namespace remapping, container UID 1000 can map to a different host UID. Check the mapping and host port permissions in those deployments.

Prepare the host directories before starting Compose. Run this in the project directory.

```sh
mkdir -p data config
sudo chown 1000:1000 ./data ./config
```

If these directories already contain files from a previous run, stop Caddy and update ownership recursively on those dedicated directories with `sudo chown -R 1000:1000 ./data ./config`. UID 1000 also needs read access to the Caddyfile and any files it imports or serves.

```sh
docker compose up -d caddy
docker compose exec caddy id
ls -ldn data config
```

### Update or roll back

To update the current tag, run `docker compose pull caddy` followed by `docker compose up -d caddy`. To roll back, edit the `image` in `compose.yaml` and use a retained immutable tag or a reference such as `ghcr.io/owner/caddy-custom@sha256:DIGEST`, then run the same two commands.

A package maintainer can protect a rollback image from cleanup by tagging its digest.

```sh
docker buildx imagetools create \
  -t ghcr.io/owner/caddy-custom:keep-before-upgrade \
  ghcr.io/owner/caddy-custom@sha256:DIGEST
```

## Inspect the image

Check the modules in a running container.

```sh
docker compose exec caddy caddy list-modules --skip-standard --packages --versions
```

Check a published image before deploying it. Use its immutable tag when checking a specific build.

```sh
docker buildx imagetools inspect ghcr.io/owner/caddy-custom:2
docker run --rm ghcr.io/owner/caddy-custom:2 caddy version
docker run --rm ghcr.io/owner/caddy-custom:2 caddy list-modules --skip-standard --packages --versions
docker run --rm ghcr.io/owner/caddy-custom:2 cat /usr/share/caddy-custom/pins.tsv
docker run --rm ghcr.io/owner/caddy-custom:2 cat /usr/share/caddy-custom/go-graph.txt
```

OCI metadata records the build ID, Git revision, fingerprint, and base images. The directory `/usr/share/caddy-custom` also contains Go and xcaddy version information, resolved module versions, and the full Go graph. The image index includes minimal Buildx provenance.

## GHCR retention

The cleanup workflow runs weekly on Sundays at 19:49 UTC and can be run manually. By default, it keeps 30 days of successful builds and at least 10 successful builds per major. Major tags, `latest`, `keep-*`, and unrecognized tags protect their image versions. A historical minor or patch tag by itself does not extend retention. Unreferenced untagged versions are eligible after 7 days.

The cleanup checks the Packages and Registry APIs and follows OCI references so retained image indexes keep their platform images and attestations. The workflow stops if package metadata is inconsistent or the manifest graph cannot be verified. The workflow requires package administrator access to delete versions. Run a dry-run first, then manually run with `apply` and the exact `plan_sha256` shown in the summary. To allow scheduled deletion after reviewing the behavior, set the repository Actions variable `CLEANUP_APPLY=true`. Set `cleanup_enabled=false` in `build.toml` to disable cleanup. Keep other package writers paused during an applied cleanup.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Builder and runtime versions differ | An official tag may have updated while the other still points to an earlier version. Read the versions shown by the run. |
| Go reports a constraint conflict | Check the exact plugin versions and the Go toolchain requirement in the resolution log. |
| A module is missing from the image | Check the Go import path and the Caddy module ID. Confirm that any major-specific module list includes the plugin. |
| GHCR returns 403 or 404 | Check the package namespace, package visibility, and the fork's Actions access to any existing package. |
| No new build was published | Check the fingerprint in the run summary. Use a manual forced build when a new digest is required with the same inputs. |
| Cleanup reports a tag mismatch | Wait for the registry and Packages API to synchronize, then generate a fresh dry-run. |

## Build and distribution modes

Set `license_mode` in [`build.toml`](build.toml). The default branch setting applies to scheduled, push, and manual runs.

| Mode | License handling |
| --- | --- |
| `strict` (default) | Publication requires license and notice material to match the reviewed fingerprints in [`license-policy.json`](license-policy.json). A failed check leaves the existing release tags in place. |
| `report` | Skips the reviewed fingerprint check. Missing license texts produce warnings and available notices are included in the release. |

Both modes use the same build, tests, GHCR publication, release tags, and retention policy. Both verify the exact sources and publish them with the available notices. The workflow uses the package visibility configured by its owner. It never changes the visibility of the GitHub repository or its GHCR package.

If a component's terms permit personal or internal use and prohibit public redistribution in third-party builds, use `report` only in a setup whose package access and source sharing comply with those terms. GHCR package access is configured separately from repository visibility. The package owner is responsible for reviewing the terms for the image and source bundle before sharing either.

The strict check compares SHA-256 fingerprints of collected license and notice text for each Go module, Go toolchain, and Alpine source package, including Alpine's license declarations. Known text can pass across version updates. New components, changed material, or missing required evidence need review, even if the filename is still `LICENSE`. The check uses Python and upstream sources and requires no AI service, paid scanner, or OpenAI credentials. It does not interpret license terms or detect every restriction in upstream documentation, source headers, or separate agreements.

If a run requests review, examine the exact upstream versions in the error and verify both the right to redistribute those components and the obligations for the image as a whole. Once the bundle satisfies those obligations, add only the reviewed SHA-256 fingerprints to the matching entries in `license-policy.json` and document what you reviewed in the commit. If redistribution is prohibited or unclear, leave the fingerprints unapproved and exclude the component from public builds. Use `strict` for public releases that rely on this repository's reviewed policy.

## License

The original files in this repository are licensed under the [Apache License 2.0](LICENSE). Caddy, Alpine, Go, xcaddy, and third-party modules retain their upstream licenses.

Each new published image has an OCI annotation and container label named `io.github.caddy-custom.source-artifact`. The referenced `source-<immutable-build-tag>` is in the same GHCR package, so both the image and its source use the same access permissions. The sources are stored separately from the runtime image layers. A copy of the notice archive is available inside each image at `/usr/share/caddy-custom/notices.tar.gz`.

To retrieve the bundle, follow the reference from the image's metadata. For example:

```sh
docker buildx imagetools inspect ghcr.io/owner/caddy-custom:2 --raw |
  jq -r '.annotations["io.github.caddy-custom.source-artifact"]'

oras pull ghcr.io/owner/caddy-custom:source-IMMUTABLE_BUILD_TAG
```

Use `oras login ghcr.io` first for a private package. The initial image predates the source annotation. Its verified companion is available under `source-2.11.9-build.48995611831.1` in its original GHCR package.

The bundle contains:

| File | Contents |
| --- | --- |
| `notices.tar.gz` | Upstream license, copyright, patent, and notice files and the exact linked Go and installed Alpine inventories |
| `sources.tar` | Checksum-verified Go module archives and toolchain sources, Alpine build recipes, patches and distfiles, and the generated Caddy build inputs and build recipe snapshot |

The workflow verifies the source artifact before uploading and promoting a new image. It preserves source tags during scheduled cleanup. Review the license effects of any new plugins before public distribution, and account for any older images that were published without a source artifact before changing package visibility.

## References

- [Official Caddy image](https://hub.docker.com/_/caddy), [Caddy file locations](https://caddyserver.com/docs/conventions), [xcaddy](https://github.com/caddyserver/xcaddy), [CrowdSec Caddy plugins](https://github.com/hslatman/caddy-crowdsec-bouncer)
- [Go module reference](https://go.dev/ref/mod), [Go toolchains](https://go.dev/doc/toolchain)
- [Docker Compose services](https://docs.docker.com/reference/compose-file/services/), [Docker user namespace remapping](https://docs.docker.com/engine/security/userns-remap/), [Docker rootless tips](https://docs.docker.com/engine/security/rootless/tips/), [Buildx multi-platform builds](https://docs.docker.com/build/ci/github-actions/multi-platform/)
- [Forking a GitHub repository](https://docs.github.com/en/pull-requests/collaborating-with-pull-requests/working-with-forks/fork-a-repo), [Scheduled workflows](https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows#schedule), [GitHub Container Registry](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry), [GitHub Actions billing](https://docs.github.com/en/billing/concepts/product-billing/github-actions)
