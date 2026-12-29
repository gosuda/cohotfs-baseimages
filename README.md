# cohotfs-baseimages

Public `linux/amd64` and `linux/arm64` workspace images for `cohotfs`, published to `ghcr.io/gosuda/cohotfs-baseimages`.

One rule before inheriting from these images: leave `USER` unset (root). `cohotfs` starts `cohotfs-shim` as PID 1 to merge `/run/cohotfs/ca-bundle.crt` and set up `/home/dev` and `/workspace` ownership, then runs shells and commands as `dev` (UID 1000). The images deliberately leave out `openssh-server`, `cohotfs-shim`, `.gitconfig`, host keys, and `/etc/apt/apt.conf.d/` proxy files.

## Image layout

All images start from a digest-pinned `debian:trixie-slim` base.

| Tier | Images | Parent | Contents |
| --- | --- | --- | --- |
| 1 | `base` | `debian:trixie-slim` | Shell and CLI tools (`images/base/Containerfile`), `dev` (1000:1000), passwordless `sudo` with CA `env_keep` |
| 2 | `dev-go`, `dev-rust`, `dev-web`, `dev-full` | `base` | C/C++ build tools plus Go/`gopls`, Rust, or Node.js/`uv`; `dev-full` merges them via multi-stage `COPY --from=` |
| 3 | `dev-cli`, `dev-agents` | `dev-full` / `dev-cli` | Pinned `gh` binary (`dev-cli`) and an empty lockfile-driven agent layer (`dev-agents`) |

Putting `gh` and optional agent CLIs in Tier 3 keeps frequent updates from invalidating the larger compiler layers underneath.

Compilers sit under `/opt/toolchains`, while Go, Cargo, `uv`, and npm caches point into `/home/dev/.cache`. `/etc/profile.d/10-cohotfs-toolchains.sh` puts those `bin` directories back onto `PATH` after `/etc/profile` resets it in login shells such as `bash -l` and `tmux`. When you run `cohotfs upgrade --recreate-root`, the OS root overlay gets replaced cleanly while `/home/dev` stays intact on its own `ext4lite` volume.

After populating `versions.lock.json`, pass the pinned Debian digest when building `base` locally from the repository root:

```bash
docker build -f images/base/Containerfile \
  --build-arg DEBIAN_IMAGE="$(jq -r .base.debian_image versions.lock.json)" .
```

If Debian mirrors drop connections during a build, add a `snapshot.debian.org` fallback URL:

```bash
docker build -f images/base/Containerfile \
  --build-arg DEBIAN_IMAGE="$(jq -r .base.debian_image versions.lock.json)" \
  --build-arg SNAPSHOT_URL=https://snapshot.debian.org/archive/debian/20261220T000000Z .
```

## Updating versions

`versions.lock.json` records the Debian digest, compiler versions, and per-arch SHA-256 sums. A fresh clone has zeroed placeholder digests; builds fail until real checksums are populated:

```bash
python3 scripts/check-versions.py \
  --lock-file versions.lock.json \
  --base-containerfile images/base/Containerfile \
  --agents-lock images/dev-agents/agents.lock.json \
  --update
```

To run the offline tests for the checker:

```bash
python3 -m unittest discover -s scripts -p 'test_*.py'
```

The daily workflow (`.github/workflows/daily-check.yml`) scans `base:stable` with Trivy and runs `check-versions.py --update`. Debian base bumps wait for the weekly cadence unless Trivy flags a fixable Critical or High CVE or `images/base/Containerfile` changed. Only changed tiers are rebuilt.

## Candidate builds and smoke gate

`.github/workflows/build.yml` builds native `linux/amd64` and `linux/arm64` images on separate runners and merges them into `:cand-YYYYMMDD`. Partial rebuilds pin their unchanged `:stable` parent digest once in `prepare`.

Each runner downloads a pinned `rungvx` release, verifies `SHA256SUMS` and its SLSA v1 provenance bundle, and runs `scripts/smoke-rungvx.sh` under `rungvx run --backend=systrap`. The smoke checks cover:

- Root PID 1 boot with `/run` on `tmpfs` and read-only host mounts
- Non-root `dev` execution, passwordless `sudo`, and preserved CA environment variables
- HTTPS verification via `/run/cohotfs/ca-bundle.crt` against a local self-signed server
- Language toolchains and CLIs matching each image flavor in both non-login and login shells

After both architectures pass, the promote job tags `:stable-YYYYMMDD` and `:stable`, attaches GitHub Artifact Attestations, and deletes `:cand-*` tags older than 7 days. `daily-check.yml` commits the updated `versions.lock.json` back to `main` only after promotion succeeds.

## Private images and `dev-agents`

Keep internal root CAs and private binaries in a separate repository pinned to a public GHCR digest:

```dockerfile
FROM ghcr.io/gosuda/cohotfs-baseimages/dev-cli@sha256:<digest>

COPY internal-ca.crt /usr/local/share/ca-certificates/internal-ca.crt
RUN update-ca-certificates

COPY mytool /usr/local/bin/mytool
RUN chmod 0755 /usr/local/bin/mytool
```

`cohotfs-shim` merges the container's `/etc/ssl/certs/ca-certificates.crt` with `/run/cohotfs/profile-ca.crt` on boot, so CAs installed via `update-ca-certificates` stay trusted alongside the broker CA.

If you want coding agent CLIs layered on top of `dev-cli`, populate `images/dev-agents/agents.lock.json` in a fork or derivative build. See `images/dev-agents/Containerfile` for the exact lockfile fields (`npm` packages require a hash-verified `package-lock.json` installed via `npm ci --ignore-scripts`).
