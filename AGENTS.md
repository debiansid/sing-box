# sing-box 维护约定

## stable 分支维护（2026-12-12）

本文件同时记载 testing 与 stable 的维护方法与历史；维护 stable 时以下差异优先：

- `stable-base` 建立在 SagerNet `stable`（`45705f2fd5aaece9b64ee55802b5ec04e658c6a0`，`v1.14.9`）上；源提交采用 reF1nd `reF1nd-stable`（`800e0710b1b10759fc2c22f9f07076ae6d349553`，`v1.14.9-reF1nd`），按祖先顺序裁剪重放。
- `stable-ebpf` 严格建立在 `stable-base` 上，按“CHIZI 基础 eBPF 代码 → CHIZI eBPF 文档与工作流 → CHIZI PR #22~#25（`common/udpio` / `protocol/ebpf` 缓冲与 verifier 修补）→ debiansid vpn-server bypass 与衍生扩展”分层推进。维护文档放在 `stable-base`。
- `sing-ebpf` `main` 已对齐 `CHIZI-0618/sing-ebpf:main`（`b07c0a50c056c8343852f2e942a4cbb915561fd6`），`debiansid/sing-ebpf:main-vpn-server-bypass` 为 `8f5f6f3ab73e4f2125e36c640a27c97b374c7499`（模块伪版本 `v0.1.0-beta.4.0.20261209095110-8f5f6f3ab73e`）。
- stable 模块替换（主模块与 `test/go.mod` 保持一致）：
  - `github.com/sagernet/sing` => `github.com/reF1nd/sing v0.9.7-0.20261206174525-8efcaf2d7aee`
  - `github.com/sagernet/sing-tun` => `github.com/reF1nd/sing-tun v0.9.7-0.20261211072345-dd6cfb405854`
  - `github.com/anytls/sing-anytls` => `github.com/reF1nd/sing-anytls-old v0.0.14-0.20261009171641-358fdab236d2`
  - `github.com/sagernet/sing-snell` => `github.com/reF1nd/sing-snell v0.0.0-20261203075542-b932e92962e3`
  - `github.com/sagernet/quic-go` => `github.com/reF1nd/quic-go v0.61.0-sing-box-mod.16.0.20261203102705-dbe82d0ff22f`
  - `github.com/sagernet/sing-quic` => `github.com/reF1nd/sing-quic v0.7.2-0.20261211072346-3479572e33a3`
- 保留 `07e744d91 feature: TLS certificate pinning`（provider 指纹依赖）、`544c370ca`（`generate warp-wireguard`）、`7fe00a36d`（WireGuard 断网恢复/暂停定时器修复）与 `800e0710b`（endpoint 冷启动惰性拉起）；排除 `certificate_server_name`、`loadbalance`、`pass`、`inner_domain_resolver`、`rcode`、`sniff-override-destination`、GSO 开关、Observability/Grafana、外部 UI 自动更新及进程查询优化等不在裁剪范围的扩展。
- 保留 `protocol/anytls/outbound.go` 初始化前保护与回归测试，保留 `de190b27a clash-api: Prefer Android package name in connections` 与 CHIZI Android Wi-Fi 两条提交。

本轮 `reF1nd-stable` 源提交（按祖先顺序）：

- `d65a60484` Tidy test module dependencies
- `17e928660` Fix some sing-tun issues
- `d2772ce35` Fix DNS waiters bypassing deduplication on retry
- `453666210` Initialize SS2022 requests before concurrent I/O
- `02af05d5e` Fall back to resolv.conf for implicit local DNS
- `2e83ae62d` Fix default HTTP client resolution before startup
- `91c6fe2c9` Add HTTP transport, VLESS and Trojan regression tests
- `f14be4fa9` Avoid closing DNS outbound packet connections twice
- `1f99c53f1` DNS: Fix some cache issues
- `e0d2ca85d` Revert "Disable TCP slow open for anytls"
- `b2ee4f7ef` Restore proxy protocol
- `88bacec07` Add `direct_domain_strategy` option to direct outbound
- `9326c298f` Improve sniffer
- `e999a4632` Add `domain_match_strategy` and `default_domain_match_strategy`
- `840d10184` Add `match_only` option for resolve action
- `d886b0443` Add fallback support for AnyTLS inbound
- `83ba2c636` clash-api: Add DNS rules support
- `933f850d2` DNS: Add group transport for concurrent multi-server querying
- `6fcc07216` Add domain alias support for DNS hosts server
- `7fe00a36d` Recover WireGuard after network loss and fix paused timer deadlocks
- `bca1955ce` Extend Snell protocol compatibility
- `07e744d91` feature: TLS certificate pinning
- `09031fb13` clash-api: Add restart support
- `ec9d99645` add outbound provider
- `9b3316a75` Add reload support
- `cba13699f` use static file instead of cache file
- `5f0bce0cc` add rule-provider clash-api
- `66fdaa34f` support multi `clash_mode` item in rule item
- `86e0818de` set correct inbound type when using `auto_redirect`
- `2169c0f73` Support temporary disable rule
- `87304dc9b` Fix selector interrupt existing connections not working
- `696804eae` Fix packet I/O forwarding in tracked PacketConn
- `b53ce1269` Update anytls v0.0.13
- `5590ab570` Add JSON schema support for AnyTLS `disable_reuse`
- `b77add23c` Reset AnyTLS sessions on network changes
- `9a436988f` Use native AnyTLS client metadata support
- `977cff8fd` Update AnyTLS to fix fallback buffer ownership
- `3a5e1942c` Respect `disable_reuse` in AnyTLS URLTest
- `c0cdbbec3` Support AnyTLS provider overrides
- `5eae4ad9f` dns/fakeip: Restart allocation pools on store reset
- `c39c13cd3` clash-api: Check configuration before reloading
- `72877b428` Update sing for cached packet read waiters
- `544c370ca` Add sing-box generate warp-wireguard command
- `800e0710b` Allow endpoints to lazily start for cold-start outbound dials
- `bc5decb5e` feat(settings): support Wi-Fi state on Android
- `3717eab13` feat(route): support network_type wifi on Android core
- `de190b27a` clash-api: Prefer Android package name in connections
- `dbc7fc3e4` fix(base): adapt trimmed stable providers and tests on v1.14.9
- `docs(repo): document trimmed stable base maintenance`
