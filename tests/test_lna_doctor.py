import os
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import lna_doctor as L  # noqa: E402

EX = os.path.join(ROOT, "examples")


def rules(src, page=None, name="a.js"):
    return sorted({(f.rule, f.sev) for f in L.scan_text(name, src, page)})


def rule_set(src, page=None, name="a.js"):
    return {f.rule for f in L.scan_text(name, src, page)}


class AddrSpace(unittest.TestCase):
    def test_spaces(self):
        for h, sp in [("127.0.0.1", "loopback"), ("localhost", "loopback"), ("a.localhost", "loopback"),
                      ("[::1]", "loopback"), ("192.168.1.2", "local"), ("10.0.0.5", "local"),
                      ("172.20.1.1", "local"), ("172.32.0.1", "public"), ("169.254.1.1", "local"),
                      ("printer.local", "local"), ("[fd00::1]", "local"), ("8.8.8.8", "public"),
                      ("erp.example.com", "unknown")]:
            self.assertEqual(L.addr_space(h), sp, h)


class Scan(unittest.TestCase):
    def test_http_page_is_severe(self):
        s = 'var ws = new WebSocket("ws://127.0.0.1:13528");'
        self.assertIn(("LN010", "严重"), rules(s, "http://erp.example.com"))

    def test_http_intranet_ip_page_to_loopback_is_severe(self):
        s = 'fetch("http://127.0.0.1:8000/x")'
        self.assertIn("LN010", rule_set(s, "http://192.168.1.5:8080"))

    def test_page_on_localhost_not_restricted(self):
        s = 'fetch("http://127.0.0.1:8000/x")'
        r = L.scan_text("a.js", s, "http://localhost:3000")
        self.assertEqual([f.sev for f in r], ["提示"])

    def test_same_space_local_to_local(self):
        s = 'fetch("http://192.168.1.9/x")'
        r = L.scan_text("a.js", s, "http://192.168.1.5")
        self.assertEqual({f.rule for f in r}, {"LN002"})

    def test_unknown_page_gives_ln011(self):
        self.assertIn("LN011", rule_set('fetch("http://127.0.0.1:1/x")'))

    def test_https_page_only_hint(self):
        s = "fetch('http://127.0.0.1:5000/p', {targetAddressSpace: 'loopback'})"
        self.assertEqual(rules(s, "https://a.example.com"), [("LN001", "提示")])

    def test_loopback_http_not_mixed_content(self):
        # Chrome 53 起 http://127.0.0.1 不算混合内容，不该报 LN020/LN022
        s = '$.ajax({url: "http://127.0.0.1:19196/readcard"}); fetch("http://localhost:1/x");'
        rs = rule_set(s, "https://a.example.com")
        self.assertNotIn("LN020", rs)
        self.assertNotIn("LN022", rs)

    def test_local_http_fetch_without_tas(self):
        self.assertIn("LN020", rule_set('fetch("http://192.168.1.50/api")', "https://a.example.com"))

    def test_local_http_xhr(self):
        s = 'xhr.open("GET", "http://10.1.2.3/api");'
        self.assertIn("LN022", rule_set(s, "https://a.example.com"))

    def test_websocket_options_syntaxerror(self):
        s = "new WebSocket('ws://127.0.0.1:1', {targetAddressSpace: 'loopback'})"
        self.assertIn(("LN030", "严重"), rules(s, "https://a.example.com"))

    def test_tas_mismatch(self):
        s = "fetch('http://127.0.0.1:1/x', {targetAddressSpace: 'local'})"
        self.assertIn(("LN021", "严重"), rules(s, "https://a.example.com"))

    def test_tas_bad_value(self):
        s = "fetch('http://192.168.0.2/x', {targetAddressSpace: 'private'})"
        self.assertIn("LN021", rule_set(s, "https://a.example.com"))

    def test_ws_custom_hostname(self):
        s = 'new WebSocket("ws://scale.factory.lan:9001")'
        self.assertIn("LN031", rule_set(s, "https://a.example.com"))
        self.assertNotIn("LN031", rule_set('new WebSocket("wss://scale.factory.lan:9001")', "https://a.example.com"))

    def test_public_urls_ignored(self):
        self.assertEqual(rule_set('fetch("https://api.example.com/x"); new WebSocket("wss://x.example.com")'), set())

    def test_permissions_query(self):
        self.assertIn("LN040", rule_set("navigator.permissions.query({name: 'local-network-access'})"))
        self.assertIn("LN041", rule_set("navigator.permissions.query({name: 'loopback'})"))
        self.assertEqual(rule_set("navigator.permissions.query({name: 'loopback-network'})"), set())

    def test_iframe_and_policy_oldname(self):
        s = '<iframe src="http://192.168.1.20/p"></iframe><iframe src="https://x.com" allow="local-network-access"></iframe>'
        rs = rule_set(s, "https://a.example.com", "p.html")
        self.assertIn("LN050", rs)
        self.assertIn("LN051", rs)

    def test_script_tag_local_ip(self):
        s = '<script src="http://192.168.1.20/x.js"></script>'
        self.assertIn("LN023", rule_set(s, "https://a.example.com", "p.html"))
        s2 = '<script src="http://localhost:8000/CLodopfuncs.js"></script>'
        self.assertNotIn("LN023", rule_set(s2, "https://a.example.com", "p.html"))

    def test_clodop_component_hint(self):
        s = '<script src="http://localhost:8000/CLodopfuncs.js"></script>'
        r = L.scan_text("p.html", s, None)
        self.assertTrue(any("C-Lodop" in f.advice for f in r))

    def test_worker(self):
        s = "self.addEventListener('fetch', e => e.respondWith(fetch('http://127.0.0.1:1/s')));"
        self.assertIn("LN060", rule_set(s, "https://a.example.com", "sw.js"))

    def test_server_header_and_flags(self):
        self.assertIn("LN070", rule_set("add_header Access-Control-Allow-Private-Network true;", None, "nginx.conf"))
        self.assertIn("LN080", rule_set("打开 chrome://flags/#local-network-access-check 改成 Disabled", None, "README.md"))
        self.assertIn("LN083", rule_set("chrome.exe --disable-features=LocalNetworkAccessChecks", None, "a.bat"))
        self.assertNotIn("LN080", rule_set("chrome.exe --disable-features=LocalNetworkAccessChecks", None, "a.bat"))
        self.assertIn("LN081", rule_set("LocalNetworkAccessRestrictionsTemporaryOptOut", None, "a.reg"))
        self.assertIn("LN082", rule_set("LocalNetworkAccessRestrictionsEnabled", None, "a.reg"))

    def test_docs_skip_code_checks(self):
        s = '示例：fetch("http://127.0.0.1:1/x") 和 <iframe src="http://192.168.1.2/"></iframe>'
        self.assertEqual(rule_set(s, None, "notes.md"), set())

    def test_comment_line_skipped(self):
        self.assertEqual(rule_set('// fetch("http://127.0.0.1:1/x")'), set())


class Policy(unittest.TestCase):
    def test_patterns(self):
        self.assertTrue(L.check_pattern("https://erp.example.com")[0])
        self.assertTrue(L.check_pattern("[*.]example.com")[0])
        self.assertTrue(L.check_pattern("http://192.168.1.20:8080")[0])
        self.assertIn("所有网站", L.check_pattern("*")[1])
        self.assertFalse(L.check_pattern("https://")[0])
        self.assertIn("http 和 https 都匹配", L.check_pattern("192.168.1.5:8080")[1])

    def test_reg_content(self):
        reg = L.build_reg(['https://a.example.com', 'x"y'], ["chrome", "edge"], "LoopbackNetworkAllowedForUrls", 3)
        self.assertTrue(reg.startswith("Windows Registry Editor Version 5.00\r\n"))
        self.assertIn(r"[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome\LoopbackNetworkAllowedForUrls]", reg)
        self.assertIn(r"[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Edge\LoopbackNetworkAllowedForUrls]", reg)
        self.assertIn('"3"="https://a.example.com"', reg)
        self.assertIn('"4"="x\\"y"', reg)
        undo = L.build_reg(["a"], ["chrome"], "LocalNetworkAccessAllowedForUrls", remove=True)
        self.assertIn(r"[-HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Google\Chrome\LocalNetworkAccessAllowedForUrls]", undo)

    def test_cli_out_files(self):
        d = tempfile.mkdtemp()
        out = os.path.join(d, "allow.reg")
        rc = L.main(["policy", "--allow", "https://erp.example.com", "--out", out])
        self.assertEqual(rc, 0)
        with open(out, "rb") as fh:
            raw = fh.read()
        self.assertTrue(raw.startswith(b"\xff\xfe"))
        txt = raw.decode("utf-16")
        self.assertNotIn("\r\r", txt)
        self.assertTrue(os.path.exists(os.path.join(d, "allow-undo.reg")))
        with open(os.path.join(d, "allow-linux-chrome.json"), encoding="utf-8") as fh:
            self.assertIn("LocalNetworkAccessAllowedForUrls", fh.read())

    def test_cli_bad_pattern(self):
        self.assertEqual(L.main(["policy", "--allow", "https://"]), 3)


class Misc(unittest.TestCase):
    def test_timeline_dates(self):
        self.assertEqual(L.DEADLINE.isoformat(), "2027-03-02")
        vs = [v for v, _, _ in L.TIMELINE]
        self.assertEqual(vs, sorted(vs))
        self.assertEqual(L.main(["timeline", "--today", "2027-04-01"]), 0)

    def test_explain(self):
        self.assertTrue(any("本地网络" in m for m in L.explain("net::ERR_BLOCKED_BY_LOCAL_NETWORK_ACCESS_CHECKS")))
        self.assertTrue(any("不是 CORS" in m for m in L.explain("has been blocked by CORS policy")))

    def test_examples_exit_codes(self):
        files = [os.path.join(EX, f) for f in ("erp-print.html", "sw.js", "nginx.conf", "fix-chrome.bat")]
        self.assertEqual(L.main(["scan", *files, "--page", "http://erp.example.com", "--json"]), 2)
        self.assertEqual(L.main(["scan", os.path.join(EX, "modern-print.js"), "--page", "https://erp.example.com", "--json"]), 0)

    def test_cli_subprocess(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "lna_doctor.py"), "scan", EX, "--json"],
                           capture_output=True)
        self.assertIn(r.returncode, (1, 2))



class Fixes1211(unittest.TestCase):
    def test_ln050_local_page_to_local_iframe_not_checked(self):
        src = '<iframe src="http://192.168.1.20:8080/label"></iframe>'
        self.assertNotIn("LN050", rule_set(src, "http://192.168.1.10/erp", "a.html"))
        self.assertIn("LN050", rule_set(src, "https://erp.example.com", "a.html"))
        self.assertIn("LN050", rule_set('<iframe src="http://127.0.0.1:8000/x"></iframe>', "http://192.168.1.10/erp", "a.html"))

    def test_ln011_no_internal_label(self):
        fs = L.scan_text("a.js", 'const u = "http://127.0.0.1:8000/print";', None)
        self.assertFalse(any("（other）" in f.advice for f in fs))

    def test_skip_own_report(self):
        import tempfile, os
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "r.md"), "w", encoding="utf-8") as fh:
            fh.write("# lna-doctor 扫描报告\n\nchrome://flags/#local-network-access-check\n")
        finds, n = L.scan_paths([d])
        self.assertEqual((n, finds), (0, []))


if __name__ == "__main__":
    unittest.main()
