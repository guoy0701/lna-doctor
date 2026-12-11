# lna-doctor 扫描报告

- 版本 0.1.1，扫描文件 5 个，问题 24 处
- 页面来源：https://erp.example.com
- 规则说明见 https://developer.chrome.com/docs/modern-web-guidance/guides/security/local-network-access

| 级别 | 规则 | 位置 | 代码 | 建议 |
|---|---|---|---|---|
| 严重 | LN030 | erp-print.html:15 | `var sock2 = new WebSocket('wss://localhost:13529', {targetAddressSpace: 'loopback'});` | WebSocket 构造函数不接受 {targetAddressSpace}，会抛 SyntaxError；删掉这个参数，ws:// 连 IP/localhost/.local 在 https 页面本来就放行混合内容。 |
| 严重 | LN021 | erp-print.html:21 | `fetch("http://127.0.0.1:5000/print", {method: 'POST', targetAddressSpace: 'local'});` | 目标 127.0.0.1 属于 loopback，却声明成 'local'；Chrome 解析后发现不符会直接中止（TypeError）。 |
| 注意 | LN050 | erp-print.html:10 | `<iframe src="http://192.168.1.20:8080/label/preview"></iframe>` | 跨源 iframe 默认没有本地网络权限：父页面要写 <iframe allow="local-network; loopback-network">，或在父页面响应头里写 Permissions-Policy: local-network=(self "https://子页面源"), loopback-network=(...)。 |
| 注意 | LN031 | erp-print.html:16 | `var dev = new WebSocket("ws://scale.factory.lan:9001");` | https 页面里 ws:// 只对 IP、localhost、.local 放行；自定义域名请改 wss://（组件要有证书）。 |
| 注意 | LN020 | erp-print.html:19 | `fetch("http://192.168.1.50/api/status");` | 页面 https 时这条 http:// 请求会先被混合内容拦掉。加 {targetAddressSpace: 'local'}：fetch(url, {targetAddressSpace: 'local'})，用户允许后就能走 http。 |
| 注意 | LN040 | erp-print.html:22 | `navigator.permissions.query({name: 'local-network-access'}).then(function (r) { console.log(r.state); });` | 改成先查 'loopback-network' / 'local-network'，并 try/catch；官方指南提醒老版本 Chrome 查旧名会让渲染进程崩溃。 |
| 注意 | LN081 | fix-chrome.bat:3 | `reg add "HKLM\SOFTWARE\Policies\Google\Chrome" /v LocalNetworkAccessRestrictionsTemporaryOptOut /t REG_DWORD …` | Chromium 源码写明该策略“will be removed after M163”，2027-03-02 起不再生效；迁到 LocalNetworkAccessAllowedForUrls（139+）或 LoopbackNetworkAllowedForUrls（146+）。 |
| 注意 | LN083 | fix-chrome.bat:5 | `start chrome --disable-features=LocalNetworkAccessChecks` | 这是命令行开关，不是 chrome://flags：Chromium 的 flag 到期规则（docs/flag_expiry.md）写明不管命令行开关、对它们“no guarantees”，没有到期日，背后的功能开关代码一删就悄悄失效。改用企业白名单：python lna_doctor.py policy --allow <你的网址>。 |
| 注意 | LN070 | nginx.conf:5 | `add_header Access-Control-Allow-Private-Network true;` | Private-Network 预检头是旧的 PNA 方案，Google 指南写明已弃用、从未作为拦截条件；加了不能解除 LNA 拦截。真正要做的是页面 https + 用户授权或企业白名单。 |
| 注意 | LN060 | sw.js:4 | `e.respondWith(fetch('http://127.0.0.1:13528/status'));` | Service Worker / Shared Worker 不能触发授权弹窗，只有页面已获授权时才成功；把本地请求挪到页面主线程，或先在页面里请求一次拿到授权。 |
| 提示 | LN001 | erp-print.html:6 | `<script src="http://localhost:8000/CLodopfuncs.js"></script>` | https 页面访问 loopback 地址：首次会弹“loopback-network（本机/设备上的应用）”授权，用户点了“阻止”就一直失败。企业电脑可下发白名单免弹窗。（看起来是C-Lodop 打印控件：C-Lodop 常见端口 8000/18000（http）、8443（https）；https 页面引 http://localhost:8000 不算混合内容，关键是页面本身要 https，并让用户在站点设置里允许“设备上的应用”或下发企业白名单） |
| 提示 | LN001 | erp-print.html:7 | `<script src="https://localhost:8443/CLodopfuncs.js"></script>` | https 页面访问 loopback 地址：首次会弹“loopback-network（本机/设备上的应用）”授权，用户点了“阻止”就一直失败。企业电脑可下发白名单免弹窗。（看起来是C-Lodop 打印控件：C-Lodop 常见端口 8000/18000（http）、8443（https）；https 页面引 http://localhost:8000 不算混合内容，关键是页面本身要 https，并让用户在站点设置里允许“设备上的应用”或下发企业白名单） |
| 提示 | LN002 | erp-print.html:10 | `<iframe src="http://192.168.1.20:8080/label/preview"></iframe>` | https 页面访问 local 地址：首次会弹“local-network（局域网）”授权，用户点了“阻止”就一直失败。企业电脑可下发白名单免弹窗。 |
| 提示 | LN051 | erp-print.html:11 | `<iframe src="https://cdn.example.com/widget" allow="local-network-access"></iframe>` | 145 起旧名 local-network-access 只是别名；建议改写成 local-network 和 loopback-network 两项。（Chromium 问题 474738661：旧名曾能覆盖新名的显式拒绝。） |
| 提示 | LN001 | erp-print.html:14 | `var sock = new WebSocket("ws://127.0.0.1:13528");` | https 页面访问 loopback 地址：首次会弹“loopback-network（本机/设备上的应用）”授权，用户点了“阻止”就一直失败。企业电脑可下发白名单免弹窗。（看起来是菜鸟打印组件：菜鸟打印组件常见 ws 13528 / wss 13529；https 页面连 ws://127.0.0.1 本身放行，关键是用户允许“设备上的应用”或企业白名单） |
| 提示 | LN001 | erp-print.html:15 | `var sock2 = new WebSocket('wss://localhost:13529', {targetAddressSpace: 'loopback'});` | https 页面访问 loopback 地址：首次会弹“loopback-network（本机/设备上的应用）”授权，用户点了“阻止”就一直失败。企业电脑可下发白名单免弹窗。（看起来是菜鸟打印组件：菜鸟打印组件常见 ws 13528 / wss 13529；https 页面连 ws://127.0.0.1 本身放行，关键是用户允许“设备上的应用”或企业白名单） |
| 提示 | LN001 | erp-print.html:18 | `$.ajax({url: "http://127.0.0.1:19196/readcard", type: "GET"});` | https 页面访问 loopback 地址：首次会弹“loopback-network（本机/设备上的应用）”授权，用户点了“阻止”就一直失败。企业电脑可下发白名单免弹窗。 |
| 提示 | LN002 | erp-print.html:19 | `fetch("http://192.168.1.50/api/status");` | https 页面访问 local 地址：首次会弹“local-network（局域网）”授权，用户点了“阻止”就一直失败。企业电脑可下发白名单免弹窗。 |
| 提示 | LN002 | erp-print.html:20 | `fetch("http://192.168.1.50/api/ok", {targetAddressSpace: 'local'});` | https 页面访问 local 地址：首次会弹“local-network（局域网）”授权，用户点了“阻止”就一直失败。企业电脑可下发白名单免弹窗。 |
| 提示 | LN001 | erp-print.html:21 | `fetch("http://127.0.0.1:5000/print", {method: 'POST', targetAddressSpace: 'local'});` | https 页面访问 loopback 地址：首次会弹“loopback-network（本机/设备上的应用）”授权，用户点了“阻止”就一直失败。企业电脑可下发白名单免弹窗。 |
| 提示 | LN082 | fix-chrome.bat:4 | `reg add "HKLM\SOFTWARE\Policies\Google\Chrome" /v LocalNetworkAccessRestrictionsEnabled /t REG_DWORD /d 0 /f` | 该策略只在 Chrome 138～144 有效，现在设了没用，删掉即可。 |
| 提示 | LN001 | modern-print.js:3 | `const r = await fetch('http://127.0.0.1:5000/print', {` | https 页面访问 loopback 地址：首次会弹“loopback-network（本机/设备上的应用）”授权，用户点了“阻止”就一直失败。企业电脑可下发白名单免弹窗。 |
| 提示 | LN001 | modern-print.js:11 | `return new WebSocket('ws://127.0.0.1:9001');` | https 页面访问 loopback 地址：首次会弹“loopback-network（本机/设备上的应用）”授权，用户点了“阻止”就一直失败。企业电脑可下发白名单免弹窗。 |
| 提示 | LN001 | sw.js:4 | `e.respondWith(fetch('http://127.0.0.1:13528/status'));` | https 页面访问 loopback 地址：首次会弹“loopback-network（本机/设备上的应用）”授权，用户点了“阻止”就一直失败。企业电脑可下发白名单免弹窗。 |
