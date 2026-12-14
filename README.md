<p align="center">
  <img src="assets/logo.png" width="96" height="96" alt="OMC ZCode OAuth logo">
</p>

<h1 align="center">OMC ZCode OAuth</h1>

<p align="center">
  <a href="https://github.com/WizisCool/oh-my-cpa">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/WizisCool/oh-my-cpa/main/apps/web/src/shared/assets/brand/omc-wordmark-dark.svg">
      <img src="https://raw.githubusercontent.com/WizisCool/oh-my-cpa/main/apps/web/src/shared/assets/brand/omc-wordmark-light.svg" alt="Oh-My-CPA" height="22">
    </picture>
  </a>
</p>

<p align="center">
  Native Z.ai / BigModel OAuth login adapted for Oh-My-CPA, compatible with
  <a href="https://github.com/router-for-me/CLIProxyAPI">CLIProxyAPI</a>
</p>

<p align="center">
  <a href="https://github.com/omc-community/omc-zcode-oauth/releases"><img src="https://img.shields.io/github/v/release/omc-community/omc-zcode-oauth?label=release" alt="Release"></a>
  <a href="https://github.com/omc-community/omc-zcode-oauth/actions/workflows/build.yml"><img src="https://github.com/omc-community/omc-zcode-oauth/actions/workflows/build.yml/badge.svg" alt="CI"></a>
  <img src="https://img.shields.io/badge/CLIProxyAPI-v8+-4f46e5" alt="CLIProxyAPI v8+">
  <img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license">
</p>

<p align="center">
  <a href="README.md">English</a> · <a href="README.zh-CN.md">简体中文</a>
</p>

OMC ZCode OAuth adds the `zcode` provider to CLIProxyAPI. Sign in with a Z.ai or
BigModel.cn account from your panel's OAuth flow, and CPA gains model discovery,
Anthropic Messages execution, Coding Plan / team / gift routing and normalized
quota — no separate process, no local ZCode client.

The plugin is developed and maintained as part of the
[Oh-My-CPA](https://github.com/WizisCool/oh-my-cpa) ecosystem — the self-hosted
control plane and usage console for CLIProxyAPI.

## Two portals, one provider

> v0.1.5 fixes Issue #1 by removing the dynamic public OAuth resources. v0.1.3 and
> v0.1.4 remain affected; upgrade before exposing either older build.

ZCode accounts can sign in through two portals. Both produce the same credential
(`"type": "zcode"`) and share one executor, but they are different login hosts
and different brands, so 0.2.0 registers them as two separate OAuth entries
instead of one entry plus a `site` dropdown.

| Portal | Login entry | Authorize endpoint |
| --- | --- | --- |
| Z.AI | `zcode-zai` | `https://chat.z.ai/api/oauth/authorize` |
| BigModel | `zcode-bigmodel` | `https://bigmodel.cn/login?appId=zcode` |

On a panel that renders per-entry metadata (CPA v8.0.51+) each entry appears as
its own card with its own name and logo. Those need **CPA v8.0.49+ to load**, and
v8.0.51+ for the separate names and artwork. A quota `429` cools the whole
credential on **CPA v8.0.62+**; an older host cools only the reporting model.

- Pick the portal by picking its entry. The entry wins over any `site` hint.
- `site` (default `zai`) is now only the fallback for a login request that names
  no entry — for example a legacy panel that knows just the singular identifier.
- A request-scoped `?site=` parameter still overrides that fallback for a single
  authenticated login. Invalid overrides are rejected. A missing, empty or legacy
  `auto` selection resolves to Z.AI.

## Panel-agnostic by design

Everything user-facing is rendered by the host: the OAuth tile, config fields,
static assets and quota views all go through CPA's plugin ABI and management
API. The plugin is first-class in [Oh-My-CPA](https://github.com/WizisCool/oh-my-cpa)
and works the same in CPA's own Management Center or any other panel that speaks
CPA's management API.

OAuth starts and polling use CPA's authenticated management API. Public plugin
resources contain only static logos and the optional description declaration.
`public_base_url` is a legacy compatibility setting and no longer affects login.

The login flow keeps the authorization URL returned by ZCode CLI init unchanged.
Z.ai and BigModel send the browser back to ZCode's server-side CLI callback;
CPA polls that flow and saves the credential. No VS Code or ZCode desktop app,
local callback listener, or manual callback URL submission is required.

## Features

- Z.ai and BigModel OAuth through native authenticated login, defaulting to Z.AI.
- Personal Coding Plan, team-seat and gift-only credentials, including automatic
  short-lived project access token fallback when copying a project secret key is
  forbidden (HTTP 403).
- Model discovery from ZCode's client catalogue.
- Gift-only credentials route ordinary vendor model names through the gift service.
- Streaming and non-streaming Anthropic Messages requests with downstream
  WebSocket transport header isolation.
- Normalized subscription, 5-hour, weekly (`TOKENS_LIMIT` and `CREDIT_LIMIT`),
  MCP and gift-bucket quota.
- Manual 5-hour or weekly reset-card redemption for personal Coding Plans.
- Per-credential concurrency control.
- Bounded retry for ZCode concurrency errors and fail-closed handling for risk
  controls. A quota or concurrency refusal also states how long it still runs when
  ZCode sends `Retry-After`, so CPA rests the credential instead of retrying inside
  the window.

## Installation

Add the official OMC plugin source:

```yaml
plugins:
  enabled: true
  dir: /path/to/plugins
  store-sources:
    - https://raw.githubusercontent.com/omc-community/omc-plugins/main/official.json
  configs:
    omc-zcode-oauth:
      enabled: true
      mode: own
```

Then install `omc-zcode-oauth` from the plugin store and open its OAuth tile in
your panel. The store and shared-library name is `omc-zcode-oauth`; the CPA
credential provider identifier remains `zcode`. See
[docs/USAGE.md](docs/USAGE.md) for login, configuration, quota and
troubleshooting.

Releases are created by GitHub Actions whenever a `v*` tag is pushed.

## Configuration

| Field | Type | Default | Values |
| --- | --- | --- | --- |
| `site` | enum | `zai` | Fallback portal when a login request names no entry: `zai`, `bigmodel` |
| `mode` | enum | `own` | `own`, `team` |
| `max_concurrency` | integer | `3` | 1–100 requests per credential |
| `app_version` | string | `4.1.2` | ZCode client version |
| `team_language` | enum | `en` | `zh`, `en` |
| `public_base_url` | string | empty | Legacy URL, accepted and validated for compatibility; unused by native OAuth |

> **Upgrading from older versions:** If you previously pinned `app_version: 3.16.3`
> in your config, remove the override or update it to `4.1.2`. If an earlier build
> wrote `.zcode-risk-*.blocked` on a client-version `405` + `3012` rejection,
> verify the account is not under genuine risk control before deleting the marker.

## Development

The plugin implementation lives in [`go/`](go/). Tests run without network
access after modules are downloaded:

```sh
cd go
go mod download
GOPROXY=off GOSUMDB=off go test ./...
GOPROXY=off GOSUMDB=off go vet ./...
```

CI builds these release artifacts from a tag:

```text
omc-zcode-oauth_<version>_linux_amd64.zip
omc-zcode-oauth_<version>_linux_arm64.zip
omc-zcode-oauth_<version>_darwin_amd64.zip
omc-zcode-oauth_<version>_darwin_arm64.zip
omc-zcode-oauth_<version>_windows_amd64.zip
omc-zcode-oauth_<version>_windows_arm64.zip
checksums.txt
```

Each archive contains the correctly named `omc-zcode-oauth.so`,
`omc-zcode-oauth.dylib`, or `omc-zcode-oauth.dll`. CI builds all six targets;
local native builds use `make build`, and `make package` creates the same
archive format.

See [CONTRIBUTING.md](CONTRIBUTING.md) for commit conventions, test expectations, and
ecosystem development standards.

## Project layout

```text
.github/workflows/   CI tests, native builds and tagged releases
.github/scripts/     Release archive packager
assets/logo.png      Plugin sticker: the plugin's face in a store
assets/bigmodel.png  BigModel.cn sign-in logo
go/                  Go/cgo plugin implementation and tests
docs/USAGE.md        Operator installation and usage guide
```

The Go implementation is independent. ZCode prompt compatibility data is taken
from the official ZCode `v4.1.2` distribution; see [NOTICE.md](NOTICE.md).

## License

[MIT](LICENSE)
