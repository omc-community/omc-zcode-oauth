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
  专为 Oh-My-CPA 适配，兼容
  <a href="https://github.com/router-for-me/CLIProxyAPI">CLIProxyAPI</a>
  的原生 Z.ai / BigModel OAuth 登录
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

OMC ZCode OAuth 为 CLIProxyAPI 增加 `zcode` provider。在面板的 OAuth 流程里用
Z.ai 或 BigModel.cn 账号登录后，CPA 即获得模型发现、Anthropic Messages 执行、
Coding Plan / 团队 / 礼包路由和标准化配额——无需独立进程，也无需本地 ZCode 客户端。

本项目是 [Oh-My-CPA](https://github.com/WizisCool/oh-my-cpa) 生态的一部分——
Oh-My-CPA 是 CLIProxyAPI 的自托管控制面板与用量观测台。

## 两个门户，一个 provider

> v0.1.5 已修复 Issue #1，移除公共动态 OAuth 资源。v0.1.3/v0.1.4 仍受影响，
> 对外开放前请先升级并阅读 [安全说明](docs/USAGE.md)。

ZCode 账号可以通过两个门户登录。两者产生同一种凭证（`"type": "zcode"`）并共用
同一个 executor，但登录域名不同、品牌也不同，因此 0.2.0 把它们注册为两个独立的
OAuth 入口，而不是一个入口加一个 `site` 下拉框。

| 门户 | 登录入口 | 授权端点 |
| --- | --- | --- |
| Z.AI | `zcode-zai` | `https://chat.z.ai/api/oauth/authorize` |
| BigModel | `zcode-bigmodel` | `https://bigmodel.cn/login?appId=zcode` |

在支持逐入口元数据的面板（CPA v8.0.51+）上，每个入口各自成为一张卡片，带自己的
名称和 logo。加载本插件需要 **CPA v8.0.49+**，独立的名称与图标需要 v8.0.51+。配额
`429` 会在 **CPA v8.0.62+** 上冷却整个凭证；更旧的宿主只冷却上报的模型。

- 选入口即选门户。入口优先于任何 `site` 提示。
- `site`（默认 `zai`）现在只是未指定入口时的兜底——例如只认识单数标识符的旧面板。
- 受认证请求的 `?site=` 参数仍可对单次登录覆盖该兜底值；无效值直接拒绝。
  缺失、为空或旧版 `auto` 的站点选择一律归为 Z.AI。

## 面板无关

所有面向用户的部分都由宿主渲染：OAuth 卡片、配置字段、静态资源和配额视图都通过
CPA 的插件 ABI 与管理 API 呈现。插件在 [Oh-My-CPA](https://github.com/WizisCool/oh-my-cpa)
中是一等公民，在 CPA 自带的 Management Center 或任何对接 CPA 管理 API 的面板中
表现一致。

OAuth 发起和轮询使用 CPA 原生受认证管理 API，公共插件资源仅提供静态 Logo 与可选
描述声明。`public_base_url` 为兼容旧配置保留并继续校验，但不再影响登录流程。

登录流程原样保留 ZCode CLI 初始化接口返回的授权 URL。Z.ai 与 BigModel 登录完成后，
浏览器返回 ZCode 服务端的 CLI 回调，CPA 通过轮询取得并保存凭证。无需安装 VS Code
或 ZCode 桌面应用，也无需本地回调监听器或手动粘贴回调地址。

## 功能

- Z.ai 与 BigModel OAuth，通过原生受认证入口登录，默认站点 Z.AI。
- 个人 Coding Plan、团队席位与纯礼包凭证；当复制项目永久密钥被禁止（HTTP 403）时，
  自动回退到短期项目访问令牌（project access token）并按凭证并发刷新。
- 基于 ZCode 客户端目录的模型发现。
- 纯礼包凭证将普通厂商模型名路由到礼包服务。
- 流式与非流式 Anthropic Messages 请求，并隔离下游 WebSocket 握手头。
- 标准化的订阅、5 小时、每周（同时兼容 `TOKENS_LIMIT` 与 `CREDIT_LIMIT`）、MCP 与礼包桶配额。
- 个人 Coding Plan 的 5 小时与每周重置卡手动兑换。
- 按凭证的并发控制。
- ZCode 并发错误的有限重试，风控失效关闭（fail-closed）处理。ZCode 在配额或并发报错
  上给出 `Retry-After` 时，错误同时带上还剩多久，CPA 因此会让凭证休息，而不是在窗口内
  继续重试。

## 安装

使用 OMC 官方插件源：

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

然后在插件商店安装 `omc-zcode-oauth`，并在面板中打开它的 OAuth 卡片。商店与
共享库名称为 `omc-zcode-oauth`；CPA 凭证 provider 标识保持为 `zcode`。登录、配置、
配额与故障排查见 [docs/USAGE.md](docs/USAGE.md)。

推送 `v*` 标签时由 GitHub Actions 创建发布。

## 配置

| 字段 | 类型 | 默认值 | 可选值 |
| --- | --- | --- | --- |
| `site` | 枚举 | `zai` | 未指定入口时的兜底门户：`zai`、`bigmodel` |
| `mode` | 枚举 | `own` | `own`、`team` |
| `max_concurrency` | 整数 | `3` | 每凭证 1–100 个并发请求 |
| `app_version` | 字符串 | `4.1.2` | ZCode 客户端版本 |
| `team_language` | 枚举 | `en` | `zh`、`en` |
| `public_base_url` | 字符串 | 空 | 兼容旧配置的 URL，仍校验但不用于原生 OAuth |

> **升级说明：** 如果此前在配置中手动固定了 `app_version: 3.16.3`，升级后请移除该固定项或改为 `4.1.2`。若旧版本曾因客户端版本不匹配触发 `405` + `3012` 而写入 `.zcode-risk-*.blocked` 导致无法请求，请在核实账号并非真实风控后清理对应的标记文件。

## 开发

插件实现位于 [`go/`](go/)。模块下载完成后，测试无需网络：

```sh
cd go
go mod download
GOPROXY=off GOSUMDB=off go test ./...
GOPROXY=off GOSUMDB=off go vet ./...
```

CI 从标签构建以下发布产物：

```text
omc-zcode-oauth_<version>_linux_amd64.zip
omc-zcode-oauth_<version>_linux_arm64.zip
omc-zcode-oauth_<version>_darwin_amd64.zip
omc-zcode-oauth_<version>_darwin_arm64.zip
omc-zcode-oauth_<version>_windows_amd64.zip
omc-zcode-oauth_<version>_windows_arm64.zip
checksums.txt
```

每个压缩包内含命名正确的 `omc-zcode-oauth.so`、`omc-zcode-oauth.dylib` 或
`omc-zcode-oauth.dll`。CI 构建全部六个目标；本地原生构建使用 `make build`，
`make package` 生成相同格式的压缩包。

提交规范、测试要求与生态开发习惯参见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 项目结构

```text
.github/workflows/   CI 测试、原生构建与标签发布
.github/scripts/     发布压缩包打包脚本
assets/logo.png      插件贴纸：插件在商店中的标识
assets/bigmodel.png  BigModel.cn 登录 logo
go/                  Go/cgo 插件实现与测试
docs/USAGE.md        部署安装与使用指南
```

Go 实现独立于面板。ZCode 提示词兼容性数据取自官方 ZCode `v4.1.2` 发行包；
参见 [NOTICE.md](NOTICE.md)。

## 许可证

[MIT](LICENSE)
