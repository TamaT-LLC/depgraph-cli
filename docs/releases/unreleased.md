# 未リリース

v0.7.7 以降の変更と互換性は [v0.7.8 リリースノート](v0.7.8.md) に収録しています。

## `cloudflare:workers` をランタイム提供の外部依存として扱う

- Web の解析計画とワーカーは、specifier が `cloudflare:workers` と完全に一致する通常の import と type-only import を、ランタイムが提供する外部依存 `package://cloudflare:workers` として解決します。辺は `resolution_status: external`、`precision: exact` で、根拠位置を保持します。
- `declare module` などで型宣言を与えても、`.d.ts` への実装辺は作りません。
- `cloudflare:worker` や `workerd:workers` など、完全一致しない specifier は従来どおり `unknown` のままです。
