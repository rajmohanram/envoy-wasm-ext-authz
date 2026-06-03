# Releasing (authz-service)

Releases are **automated from Conventional Commits** using
[release-please](https://github.com/googleapis/release-please). You never pick a
version number or cut a tag by hand — the version is derived from commit
messages, and merging a generated "Release PR" publishes everything.

## How the version is decided

release-please scans the commits merged to `main` since the last release that
touch `authz-service/` and picks the bump from the commit **types**:

| Commit | Bump (pre-1.0, `0.x`) | Bump (1.0+) |
| --- | --- | --- |
| `fix: …` | patch (`0.1.0 → 0.1.1`) | patch |
| `feat: …` | **minor** (`0.1.0 → 0.2.0`) | minor |
| `feat!: …` or a `BREAKING CHANGE:` footer | **minor** while `0.x` | **major** |
| `chore:`/`docs:`/`test:`/`ci:`/`build:` | none | none |

> The project is bootstrapped at **v0.1.0** and is pre-1.0, so breaking changes
> bump the minor (this is the `bump-minor-pre-major` setting in
> `release-please-config.json`). Promote to `1.0.0` with a
> `Release-As: 1.0.0` commit footer when the contract is stable.

## The flow

```text
merge feature PRs (conventional titles)
        │
        ▼
release-please opens/updates a "Release PR"   ← bumps version + CHANGELOG
        │   (you review the changelog and version)
        ▼
merge the Release PR
        │
        ▼
tag authz-service-vX.Y.Z + GitHub Release created
        │
        ▼
CI builds & publishes:
  • server binaries  authz-service-<ver>-linux-{amd64,arm64}.tar.gz  → release assets
  • Docker images    ghcr.io/<owner>/<repo>/authz-service:{X.Y.Z, X.Y, X, latest}  (amd64+arm64)
```

All of this lives in `.github/workflows/release-please.yml`. The binary build
jobs run **in the same workflow** (gated on `release_created`) because tags
created by `GITHUB_TOKEN` do not trigger a separate tag-triggered workflow.

## What you do

1. Land PRs with **Conventional Commit titles** (enforced by the `PR Title`
   check; squash-merges use the PR title as the commit on `main`).
2. When you want to ship, **merge the open Release PR** that release-please
   maintains. That's the only manual step.

## Tags & artifacts

- **Tag:** `authz-service-vX.Y.Z` (component-prefixed so `authz-service` and
  `wasm-plugin` can version independently).
- **Binaries:** attached to the GitHub Release, version-stamped via
  `-ldflags "-X main.Version=<semver>"`. Confirm a running build with
  `GET /health` → `{"version": "..."}` or the startup log line.
- **Images:** `ghcr.io/<owner>/<repo>/authz-service`, multi-arch
  (`linux/amd64`, `linux/arm64`), tagged `X.Y.Z`, `X.Y`, `X`, and `latest`.

## Config files

| File | Purpose |
| --- | --- |
| `release-please-config.json` | Components, bump rules, changelog sections |
| `.release-please-manifest.json` | Last released version per component (release-please updates this) |
| `.github/workflows/release-please.yml` | Release PR automation + artifact builds |
| `.github/workflows/pr-title.yml` | Conventional PR-title enforcement |

## Adding wasm-plugin later

Add a second entry under `packages` in `release-please-config.json` (e.g.
`"wasm-plugin": { "release-type": "rust", "component": "wasm-plugin" }`), seed it
in the manifest, and add a build job gated on its own `release_created` output.
It will then version and release independently as `wasm-plugin-vX.Y.Z`.
