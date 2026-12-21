# Signed static Web apps (phase one)

> 历史快照。文件路径、功能与测试记录仅适用于当时的实现。当前版本请查阅[项目状态](../STATUS.md)。

> Historical desktop feature. The terminal-only Salp client does not install or serve these browser apps. Package tooling remains available; existing profile files are not deleted.

An independently packaged page can be installed from **插件与应用 → 管理签名 Web 应用** in a local Salp desktop profile. Download the package outside Salp and obtain the publisher's Ed25519 public key from a trusted separate channel. Select the package, paste the public key and install. The page appears in the app list after verification; uninstall removes it and its local URL no longer opens. The same desktop profile retains its installed apps across restarts.

A package contains one UTF-8 HTML file (at most 256 KiB). Scripts, forms, browser-origin storage, and Salp APIs are not available to that page. It is rendered in a sandboxed frame with no same-origin permission, without the console token. This phase supports no service processes, updates in place, runtime capabilities, app marketplace, or node-to-node publication.

## Package a page outside the node

With a local, private file containing a 32-byte random Ed25519 seed represented as hex, run from a Salp source checkout:

```sh
go run ./tools/sign-web-app -id hello -version 0.1.0 -name Hello \
  -seed /secure/path/publisher-seed.hex -html hello.html -out hello.salp-web.json
```

Keep the seed off release systems and never distribute it. Give users the printed public key separately from the package. The node accepts only a key explicitly supplied on install; there is no implied trust from Salp network membership, plugin signing, or core release keys.

Format v1 uses JSON. The Ed25519 message is the ASCII domain `salp.static-web-app.v1` and a zero byte, followed by compact Go JSON for the manifest in field order `format,id,version,name,sha256`. Use Go's standard JSON escaping for these fields. `sha256` is lowercase SHA-256 hex of the exact HTML bytes; the outer package's `html` and `signature` fields are standard base64. There are no permission fields: an install cannot grant any capabilities.
