# lna-doctor

**结论先说：** Chrome 142 起，网页访问本机（`127.0.0.1`、`localhost`）和局域网（`192.168.x.x`、`10.x`、`.local`）要用户点“允许”；**页面本身是 `http://` 的一律自动拒绝，连弹窗都没有**；Chrome 147 起 WebSocket 也管。网页打单调 C-Lodop、菜鸟打印组件，网页读身份证读卡器、连电子秤，内网 http 系统访问设备——这些都是网页连本机端口，所以 Chrome/Edge 一升级就“打印没反应”“读卡失败”。

网上流传的两个修法都有问题：

- **改 `chrome://flags/#local-network-access-check` 为 Disabled、或下发临时豁免策略 `LocalNetworkAccessRestrictionsTemporaryOptOut`**：Chromium 源码写明临时策略 “will be removed after M163”，4 个相关 flags 的到期版本也是 163。按 Chromium 的 flag 到期规则，**Chrome 164（2027-03-02 稳定版）起这两条退路都没了**。
- **服务器加 `Access-Control-Allow-Private-Network: true` 响应头**：这是旧的 PNA 方案，Google 官方指南写明已弃用、“was never enforced as a blocking requirement”，加了不解决问题。

本工具有 4 个子命令：`scan` 只读扫描你的前端代码、页面模板、服务器配置和运维脚本，逐条说清“这一处在 http/https 页面下会怎样、怎么改”；`policy` 生成 Chrome/Edge 白名单策略 `.reg`（附撤销文件）；`explain` 贴报错原话告诉你是不是这个问题；`timeline` 按版本列出变化和截止日。

纯 Python 3 标准库，一个文件，不改你的文件，不联网。

> English: **lna-doctor** is a read-only, stdlib-only Python 3 checker for Chrome/Edge **Local Network Access (LNA)** breakage — web pages that talk to local print agents, card readers or LAN devices over `http://127.0.0.1`, `ws://localhost` or private IPs. It reports, per call site, what happens on an `http://` vs `https://` page (auto-denied vs prompt), flags `targetAddressSpace` mistakes, `WebSocket` option objects (SyntaxError), the legacy `local-network-access` permission name, Service Worker calls, useless `Access-Control-Allow-Private-Network` headers, and reliance on the `local-network-access-check` flags or the `LocalNetworkAccessRestrictionsTemporaryOptOut` policy — both of which stop working in Chrome 164 (stable 2027-03-02) according to the Chromium source. It also generates `.reg` files for the `LocalNetworkAccessAllowedForUrls` / `LoopbackNetworkAllowedForUrls` / `LocalNetworkAllowedForUrls` allowlist policies for Chrome and Edge.

```bash
python lna_doctor.py scan ./webroot --page http://erp.example.com      # 按页面实际网址判断
python lna_doctor.py scan ./webroot                                    # 不知道页面网址也能扫，结论按 http/https 两种写
python lna_doctor.py scan ./webroot --page https://erp.example.com --md report.md --json
python lna_doctor.py policy --allow https://erp.example.com --allow http://192.168.1.20:8080 --out lna-allow.reg
python lna_doctor.py timeline                                          # 版本时间线 + 距 2027-03-02 还有几天
python lna_doctor.py explain "net::ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS"
```

退出码：0 没问题（只有提示）；1 有“注意”；2 有“严重”；3 工具出错。

## 遇到这些情况，多半就是 LNA

| 现象 / 控制台报错 | 原因 | 怎么办 |
|---|---|---|
| `net::ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS` | LNA 拦了这次请求（147 起 WebSocket 也报这个） | 看页面是不是 http；https 就在网站设置里允许，企业电脑下发白名单 |
| 控制台说 `blocked by CORS policy`，但本地组件日志里根本没收到请求、Network 面板没有状态码 | LNA 拦截常显示成 CORS 报错，其实请求没发出去 | 加 `Access-Control-Allow-*` 头没用，看报错末尾有没有 `address space`、`secure context` |
| 报错里有 `The request client is not a secure context` | 页面是 http://，访问更“私密”的地址空间 | 页面上 https，或企业白名单 |
| 同一个网页，有的电脑能打印有的不能 | Google 分批放量；有人点过“阻止”；有的电脑被组策略管着 | 地址栏左边“网站设置”看“本地网络”“设备上的应用”两项 |
| 打单页面 Chrome 146 能用、147 不能用了 | 147 起 WebSocket 纳入检查，打印组件多是 `ws://127.0.0.1:端口` | 同上 |
| 照网上改了 flags 能用了，过段时间又不行 | 浏览器更新会重置 flags；flags 163 到期 | 改用白名单策略 |
| `SyntaxError` 出在 `new WebSocket(...)` 那行 | 给 WebSocket 传了 `{targetAddressSpace}` | 删掉，WebSocket 不收这个参数 |
| fetch 一直 `TypeError: Failed to fetch`，写了 `targetAddressSpace` | 声明的空间和实际地址不符（比如 127.0.0.1 写成 `'local'`） | 本机写 `'loopback'`，局域网写 `'local'` |

（`ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS` 和 `not a secure context` 来自 Chromium 问题单和社区报告，具体措辞以你的控制台为准。）

## 它查什么

| 规则 | 级别 | 查什么 |
|---|---|---|
| LN010 | 严重 | 给了 `--page` 且是 `http://`（含 `http://内网IP`），代码里访问本机/局域网：Chrome 142+ 自动拒绝、不弹窗 |
| LN011 | 注意 | 没给 `--page`，访问本机/局域网：说明 http、https 两种结果 |
| LN001 / LN002 | 提示 | https 页面访问本机 / 局域网：首次会弹授权框，点了“阻止”就一直失败 |
| LN020 | 注意 | https 页面 `fetch('http://192.168.…')` 没写 `targetAddressSpace: 'local'`，会先被混合内容拦掉 |
| LN021 | 严重 | `targetAddressSpace` 不是 `'local'`/`'loopback'`，或和目标地址不符 |
| LN022 | 注意 | XHR / `$.ajax` / axios 访问 `http://局域网IP`：这些写不了 `targetAddressSpace` |
| LN023 | 注意 | `<script>`/`<img>` 等标签直接引用 `http://局域网IP` |
| LN030 | 严重 | `new WebSocket(url, {targetAddressSpace})` 会抛 SyntaxError |
| LN031 | 注意 | `ws://` 连自定义域名（不是 IP、localhost、`.local`），https 页面会被混合内容拦 |
| LN040 / LN041 | 注意 | `permissions.query({name: 'local-network-access'})`（老版本会让页面进程崩溃）或写错权限名 |
| LN050 / LN051 | 注意 / 提示 | iframe 访问本地地址没授权；`allow` / `Permissions-Policy` 里用旧名 |
| LN060 | 注意 | Service Worker / Shared Worker 里访问本地地址（不能弹授权框） |
| LN070 | 注意 | 服务器配置里 `Access-Control-Allow-Private-Network`（对 LNA 没用） |
| LN080 | 注意 | 文档、脚本里改 `chrome://flags`（2027-03-02 起失效） |
| LN083 | 注意 | 启动参数 `--disable-features=LocalNetworkAccessChecks`：命令行开关不在 flag 到期流程里，没有日期也没有保证 |
| LN081 | 注意 | 依赖 `LocalNetworkAccessRestrictionsTemporaryOptOut`（2027-03-02 起失效） |
| LN082 | 提示 | 还在设 `LocalNetworkAccessRestrictionsEnabled`（只在 138～144 有效） |

还会认出两种常见打印组件并给出针对性建议：C-Lodop（`CLodopfuncs.js`）、菜鸟打印组件（`ws://127.0.0.1:13528`）。端口以组件官方文档为准。

说明两件容易搞错的事：

- **本机不算混合内容，局域网算。** Chrome 53 起，https 页面请求 `http://127.0.0.1`、`http://localhost` 不算混合内容；请求 `http://192.168.x.x` 算。所以本机打印组件在 https 页面上要的只是用户授权（“设备上的应用”），局域网设备还要过混合内容这一关（`fetch` 加 `targetAddressSpace: 'local'` 可以过，XHR 不行）。`ws://` 连 IP、localhost、`.local` 在 https 页面上放行。
- **页面在本机就不受限。** 页面本身开在 `http://localhost`（本地开发、本地客户端内嵌页）访问本机不触发检查；页面开在 `http://192.168.1.5` 访问同网段设备也不触发，但访问本机 `127.0.0.1` 仍要过 loopback 检查，而 http 页面会被自动拒绝。

## 白名单策略（给管电脑的人）

```bash
python lna_doctor.py policy --allow https://erp.example.com --allow "[*.]shop.example.cn" --out lna-allow.reg
```

会写出三个文件：

- `lna-allow.reg`：Chrome 写到 `HKLM\SOFTWARE\Policies\Google\Chrome\LocalNetworkAccessAllowedForUrls`，Edge 写到 `HKLM\SOFTWARE\Policies\Microsoft\Edge\LocalNetworkAccessAllowedForUrls`，值名 1、2、3…。UTF-16 编码，管理员身份双击就能导入。
- `lna-allow-undo.reg`：撤销（删掉整个键）。
- `lna-allow-linux-chrome.json`：Linux 版 Chrome 放到 `/etc/opt/chrome/policies/managed/`。

`--scope` 选策略：`both`（默认，`LocalNetworkAccessAllowedForUrls`，Chrome 139+，本机+局域网都放）、`loopback`（`LoopbackNetworkAllowedForUrls`，146+，只放本机，打印组件/读卡器用这个最小授权）、`local`（`LocalNetworkAllowedForUrls`，146+，只放局域网）。导入后打开 `chrome://policy`（Edge 是 `edge://policy`）点“重新加载策略”核对。该键下已有编号值会被覆盖，先看一眼注册表，必要时用 `--start` 换起始编号。

白名单对 http 页面也有效，可以先救急；长期还是建议页面上 https。

## 时间线（日期取自 chromiumdash，2026-12-10）

| Chrome | 稳定版 | 变化 |
|---|---|---|
| 139 | 2025-08-05 | `LocalNetworkAccessAllowedForUrls` 等企业策略可用 |
| 142 | 2025-10-28 | 正式拦截 fetch/XHR/子资源/iframe；http 页面自动拒绝 |
| 145 | 2026-02-10 | 权限拆成 `local-network`、`loopback-network` |
| 146 | 2026-03-10 | 新增 `LoopbackNetworkAllowedForUrls` 等 4 条策略 |
| 147 | 2026-04-07 | WebSocket 纳入检查 |
| 163 | 2027-02-16 | 临时豁免策略、4 个 flags 的最后一版 |
| 164 | 2027-03-02 | 临时豁免策略失效；flags 默认失效（164、165 可用 `temporary-unexpire-flags-m163` 临时找回） |
| 166 | 2027-03-30 | flags 彻底找不回 |

另：Chromium 官方的 chromestatus 功能页写过“156 删除临时豁免策略”，和源码策略 yaml、企业策略表写的 M163 之后不一致，本工具按源码。Edge 跟随 Chromium 同步（台湾有银行公告 Edge 143 起受影响）。

## 依据

- Google 官方指南：<https://developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access>
- Google 博客：<https://developer.chrome.com/blog/local-network-access>
- Chromium 企业策略定义（含 “will be removed after M163”）：<https://chromium.googlesource.com/chromium/src/+/main/components/policy/resources/templates/policy_definitions/LocalNetworkAccessSettings/>
- flags 到期版本：`chrome/browser/flag-metadata.json`；到期规则：<https://chromium.googlesource.com/chromium/src/+/main/docs/flag_expiry.md>
- 版本日期：<https://chromiumdash.appspot.com/schedule>
- Edge 策略：<https://learn.microsoft.com/en-us/deployedge/ms-edge-local-network-access>、<https://learn.microsoft.com/en-us/deployedge/microsoft-edge-policies/loopbacknetworkallowedforurls>
- Chrome 53 起 `http://127.0.0.1` 不算混合内容：<https://codereview.chromium.org/1931063004>
- WebSocket 纳入后 localhost 间歇失败的问题单：<https://issues.chromium.org/issues/529829553>

## 局限

- 静态扫描，按字符串和就近调用判断，拼接出来的地址（`'ws://' + host + ':' + port`）认不出来；扫不到的不等于没有。
- 不判断自定义内网域名解析到哪里：页面用内网域名时请加 `--page-space local`。
- 规则按 2026-12 的 Chrome 行为写；Chrome 后续再改，以官方指南为准。
- 不碰浏览器设置、不改注册表：`.reg` 只是生成，导不导入由你决定。

## 示例

`examples/` 里有一个老 ERP 打印页、一个 Service Worker、一份 nginx 配置、一个“关检查”的运维脚本和一份按官方写法改好的 `modern-print.js`，`examples/sample-report.md` 是按 https 页面扫出来的报告。

```bash
python -m unittest discover -s tests     # 31 项测试
```

MIT License

## 作者

格里灰丝 · [myagilab.com](https://myagilab.com)：做 AI 落地和业务自动化。有问题欢迎提 Issue。
