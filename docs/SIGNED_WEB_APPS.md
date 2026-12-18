# Signed static Web apps (phase one)

Open **插件与应用 → 应用中心** in a local Salp desktop profile. When a signed catalog is configured, choose **下载并启用**. An independently packaged page can also be installed from a local file with its publisher's independently verified Ed25519 public key. Enabled apps open in a separate tab at `<id>.salp.localhost` on the console's port. Enable and disable persist across restarts. Uninstall also removes the app from the local origin.

A v1 package contains one UTF-8 HTML file (at most 256 KiB). The app origin serves no console session, permission grants, Salp APIs, scripts, or forms. Authors can optionally link `/_salp/theme.css` from the app document for the same light/dark palette, fonts, and radius as the console. The stylesheet defines variables only and does not impose a layout. Service processes, tunnel presets, Web capabilities, and package upgrades are not supported yet.

## Configure a signed catalog

Set `app_registry_url` to an HTTPS static `registry.json` and configure 3–32 distinct pinned Ed25519 roots through `app_registry_root_public_keys` (unpadded base64url). These keys must not overlap `root_public_keys` or `update_root_public_keys`; neither setting is used as a fallback. The node accepts the registry only with signatures from at least two thirds of those roots and future expiry no more than 30 days away. Keep root private keys offline; publish only the signed catalog and packages. There is no built-in public registry endpoint in this change.

The top-level keys are `registry` and `signatures` (standard-base64 signatures). The signature input is `salp.app-registry.v1` followed by one zero byte and the compact JSON from `appmgr.Registry.SigningBytes()`. Registry fields: `format` (1), `expires_unix` (seconds), and `entries`. Entry fields: `id`, `name`, `version`, `type` (currently `web`), HTTPS `url`, lowercase hex `sha256` (entire downloaded package), lowercase hex `publisher` (Ed25519 public key). The catalog cannot install or update anything on its own: a local console action is required, and the node re-fetches and re-verifies the catalog, package digest, metadata, and publisher signature on each installation.

## Package a page outside the node

With a local, private file containing a 32-byte random Ed25519 seed represented as hex, run from a Salp source checkout:

```sh
go run ./tools/sign-web-app -id hello -version 0.1.0 -name Hello \
  -seed /secure/path/publisher-seed.hex -html hello.html -out hello.salp-web.json
```

Keep the seed off release systems and never distribute it. Give users the printed public key separately from the package. The node accepts only a key explicitly supplied on install; there is no implied trust from Salp network membership, plugin signing, or core release keys.

Format v1 uses JSON. The Ed25519 message is the ASCII domain `salp.static-web-app.v1` and a zero byte, followed by compact Go JSON for the manifest in field order `format,id,version,name,sha256`. Use Go's standard JSON escaping for these fields. `sha256` is lowercase SHA-256 hex of the exact HTML bytes; the outer package's `html` and `signature` fields are standard base64. There are no permission fields: an install cannot grant any capabilities.
