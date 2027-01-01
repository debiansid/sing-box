# sing-box 维护约定

## stable 分支维护（2027-01-01）

本文件同时记载 testing 与 stable 的维护方法与历史；维护 stable 时以下差异优先：

- `stable-base` 建立在 SagerNet `stable`（`e154af25aba0511eb2d8efd89178c5e2ed619007`，`v1.14.13`）上；源提交采用 reF1nd `reF1nd-stable`（`3e6fe3b12c`，`v1.14.13-reF1nd`），按祖先顺序裁剪重放。
- `stable-ebpf` 严格建立在 `stable-base` 上，按“CHIZI 基础 eBPF 代码 → CHIZI eBPF 文档与工作流 → CHIZI PR #22~#25（`common/udpio` / `protocol/ebpf` 缓冲与 verifier 修补）→ debiansid vpn-server bypass 与衍生扩展”分层推进。维护文档放在 `stable-base`。
- `sing-ebpf` `main` 已对齐 `CHIZI-0618/sing-ebpf:main`（`956123f`），`debiansid/sing-ebpf:main-vpn-server-bypass` 为 `d6907c4009f9b29d3580f2662d2789385cb2d999`（模块伪版本 `v0.1.0-beta.4.0.20261209095110-8f5f6f3ab73e`）。
- stable 模块替换（主模块与 `test/go.mod` 保持一致）：
  - `github.com/sagernet/sing` => `github.com/reF1nd/sing v0.9.7-0.20261224064013-297cf42fddf0`
  - `github.com/sagernet/sing-tun` => `github.com/reF1nd/sing-tun v0.9.7-0.20261224062824-c61bb34c175b`
  - `github.com/anytls/sing-anytls` => `github.com/reF1nd/sing-anytls-old v0.0.14-0.20261009171641-358fdab236d2`
  - `github.com/sagernet/sing-snell` => `github.com/reF1nd/sing-snell v0.0.0-20261224063941-1d3bb6504f95`
  - `github.com/sagernet/quic-go` => `github.com/reF1nd/quic-go v0.61.0-sing-box-mod.16.0.20261203102705-dbe82d0ff22f`
  - `github.com/sagernet/sing-quic` => `github.com/reF1nd/sing-quic v0.7.2-0.20261224062824-210bbe4b6293`
- 保留 `6e637ab502 feature: TLS certificate pinning`（provider 指纹依赖）、`16d1aa5baa`（`generate warp-wireguard`）、`8867c2b2ab`（WireGuard 断网恢复/暂停定时器修复）与 `80e09ed258`（endpoint 冷启动惰性拉起）；排除 `certificate_server_name`、`loadbalance`、`pass`、`inner_domain_resolver`、`rcode`、`sniff-override-destination`、GSO 开关、Observability/Grafana、外部 UI 自动更新、进程查询优化及 `a1d29cbbd3`（本地 endpoint 自访问）等不在裁剪范围的扩展。
- 保留 `protocol/anytls/outbound.go` 初始化前保护与回归测试，保留 `clash-api: Prefer Android package name in connections` 与 CHIZI Android Wi-Fi 两条提交。

本轮 `reF1nd-stable` 源提交（按祖先顺序）：

- `a748378677` Fix some sing-tun issues
- `7a01210c54` Fix DNS waiters bypassing deduplication on retry
- `eb18466427` Fix DNS query timeouts interrupting concurrent queries
- `f7021a00ed` Initialize SS2022 requests before concurrent I/O
- `bfecad54aa` Fall back to resolv.conf for implicit local DNS
- `b9b0b54b3b` Fix default HTTP client resolution before startup
- `8fe6cbcc5d` Add HTTP transport, VLESS and Trojan regression tests
- `e8aa5f7516` Avoid closing DNS outbound packet connections twice
- `116e21cb0b` DNS: Fix some cache issues
- `c89e5c1cfa` Revert "Disable TCP slow open for anytls"
- `37b9f19a57` Restore proxy protocol
- `ff25c72ae5` Add `direct_domain_strategy` option to direct outbound
- `60958c02a5` Improve sniffer
- `f958c42c3d` Add `domain_match_strategy` and `default_domain_match_strategy`
- `47b8279dc9` Enhance route-only domain resolution
- `bea195e544` Add fallback support for AnyTLS inbound
- `b265e2c394` clash-api: Add DNS rules support
- `92d8e21491` DNS: Add group transport for concurrent multi-server querying
- `732bf59c44` Add domain alias support for DNS hosts server
- `8867c2b2ab` Recover WireGuard after network loss and fix paused timer deadlocks
- `7b33d6e4d8` Extend Snell protocol compatibility
- `6e637ab502` feature: TLS certificate pinning
- `b502d111e6` clash-api: Add restart support
- `ea037222c9` add outbound provider
- `e0090117e0` Add reload support
- `c24c946c53` use static file instead of cache file
- `f2875f9768` add rule-provider clash-api
- `f3d8e71819` support multi `clash_mode` item in rule item
- `e64a158138` set correct inbound type when using `auto_redirect`
- `54fd7cdcc1` Support temporary disable rule
- `65cb9f0776` Fix selector interrupt existing connections not working
- `492513d43e` Fix packet I/O forwarding in tracked PacketConn
- `35cf07d28c` Update anytls v0.0.13
- `372510217c` Add JSON schema support for AnyTLS `disable_reuse`
- `39c9583142` Reset AnyTLS sessions on network changes
- `40bd4e2adc` Use native AnyTLS client metadata support
- `c304029944` Update AnyTLS to fix fallback buffer ownership
- `7b98a8e3aa` Respect `disable_reuse` in AnyTLS URLTest
- `92e7954f89` Support AnyTLS provider overrides
- `cd3ad40ead` dns/fakeip: Restart allocation pools on store reset
- `b707a762ea` clash-api: Check configuration before reloading
- `5bc6216564` Update sing for cached packet read waiters and empty UDP packet reads
- `bbd8b2a448` Update sing for LRU cache clear and read locking
- `13ad4b1517` Update sing-quic for empty UDP packet reads
- `16d1aa5baa` Add sing-box generate warp-wireguard command
- `80e09ed258` Allow endpoints to lazily start for cold-start outbound dials
- `3e6fe3b12c` Document openvpn-client and openconnect support in preferred_by
- `feat(settings): support Wi-Fi state on Android`
- `feat(route): support network_type wifi on Android core`
- `clash-api: Prefer Android package name in connections`
- `fix(base): adapt trimmed stable providers and tests on v1.14.13`
- `docs(repo): document trimmed stable base maintenance`
