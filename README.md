# RM2100 / Redmi AC2100 精简 Padavan

这是为 128MB 内存的 Redmi AC2100（构建目标 `RM2100`）准备的轻量固件：保留基础路由、中文界面、SSH、Cloudflare DDNS、Shadowsocks 分流框架和 Xray 节点核心。

## 一键构建

1. 打开仓库的 **Actions** 页面。
2. 选择 **Build RM2100 Padavan Lite**。
3. 点击 **Run workflow**。
4. 构建完成后下载 `RM2100-Padavan-Lite`，用 `SHA256SUMS` 校验固件。

修改 workflow 或 `scripts/` 后推送到 `master` 也会自动构建。源码固定在已验证的 Padavan 版本，避免上游更新导致补丁静默失效。

## 代理组件

- 保留 `Shadowsocks` 的轻量透明代理、GFWList、ChinaDNS-NG 和节点管理页面。
- 只保留 `Xray` 核心，用于机场的 VMess/VLESS 节点。
- 不包含 V2Ray 重复核心、Trojan 独立核心、simple-obfs、Clash/Mihomo、v2rayA 或 SSR Plus+。
- SSR Plus+ 只是 OpenWrt 的管理界面；使用 VMess/VLESS 时底层仍会运行 Xray，并不会比当前组合更省内存。

订阅地址、节点、密码均在刷机后从路由器页面填写，仓库和固件不预置任何机场信息。

## Cloudflare DDNS 简易模式

在 **外部网络（WAN）→ 动态域名解析（DDNS）** 中选择 `cloudflare.com` 后，只显示：

- **完整域名列表**：每行一个，最多 8 个，例如 `jzfwsh.ltd`、`m.jzfwsh.ltd`、`0391.cc.cd`。
- **Cloudflare API Token**：只需 `Zone / Zone / Read` 和 `Zone / DNS / Edit` 权限。
- **公网 IP 接口**：默认自动，可改为 `api-ipv4.ip.sb` 或 `api.ipify.org`。

固件会从每个完整域名自动识别 Cloudflare Zone，因此不同根域可以放在同一个列表；无需填写邮箱、Zone ID、用户名、HTTPS 开关或更新周期。默认每 10 分钟检测 IPv4，并通过 HTTPS 更新。

不要把 API Token、机场订阅或微信推送密钥提交到这个公开仓库。之前暴露过的 Cloudflare Token 应当在 Cloudflare 后台撤销并重新创建最小权限 Token。

## 精简内容

固件关闭 OpenSSH（改用 Dropbear）、V2Ray 重复核心、Trojan、广告过滤、SmartDNS、AdGuard Home、ZeroTier、DDNSTO、SQM、WireGuard、FRP、VLMCSD、htop、iperf3、mtr、socat 和 IPv6。保留 `curl`，可供订阅更新和自建微信推送脚本使用。

全局服务守护加入了低内存保护：空闲内存低于 12MB，或无法生成完整进程快照时跳过本轮检查，避免把 `fork` 失败误判成 V2Ray、ss_tproxy 死亡并并发重启，造成 dnsmasq 的 53 端口竞争和短时断网。内存恢复后守护会继续正常自愈。

刷机前备份当前配置并确认设备确实是 Redmi AC2100 / `RM2100`。不要把该固件刷到小米 AC2100（`R2100`）或其他机型。
