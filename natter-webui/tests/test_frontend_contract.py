import unittest
from pathlib import Path


WEBUI_ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = WEBUI_ROOT / "templates"
STATIC = WEBUI_ROOT / "static"


class FrontendContractTests(unittest.TestCase):
    def test_templates_do_not_use_inline_event_handlers(self):
        rendered_sources = "\n".join(
            path.read_text(encoding="utf-8-sig")
            for path in TEMPLATES.glob("*.html")
        )
        for marker in ("onclick=", "onchange=", "onsubmit=", "scrollIntoView"):
            self.assertNotIn(marker, rendered_sources)

    def test_dynamic_ui_avoids_html_string_injection(self):
        javascript = (STATIC / "index.js").read_text(encoding="utf-8-sig")
        for marker in ("innerHTML", "outerHTML", "insertAdjacentHTML", "eval("):
            self.assertNotIn(marker, javascript)
        self.assertIn("textContent", javascript)
        self.assertIn("createElement", javascript)

    def test_log_modal_auto_refreshes_only_while_open(self):
        javascript = (STATIC / "index.js").read_text(encoding="utf-8-sig")

        self.assertIn('const LOG_REFRESH_INTERVAL_MS = 2000;', javascript)
        self.assertIn('addEventListener("shown.bs.modal", startLogAutoRefresh)', javascript)
        self.assertIn('addEventListener("hidden.bs.modal"', javascript)
        self.assertIn('refreshLog({ quiet: true })', javascript)
        self.assertIn('window.clearInterval(logRefreshTimer)', javascript)
        self.assertIn('if (!currentLogId || logRefreshPending) return;', javascript)

    def test_templates_follow_security_contract(self):
        index = (TEMPLATES / "index.html").read_text(encoding="utf-8-sig")
        login = (TEMPLATES / "login.html").read_text(encoding="utf-8-sig")
        register = (TEMPLATES / "register.html").read_text(encoding="utf-8-sig")

        self.assertIn('meta name="csrf-token"', index)
        self.assertIn('meta name="csrf-token"', login)
        self.assertIn('action="/logout" method="post"', index)
        self.assertIn('<form class="modal-content" id="connection-form">', index)
        self.assertIn('name="csrf_token"', register)
        self.assertIn('name="setup_token"', register)
        self.assertIn('nonce="{{ csp_nonce() }}"', login)
        self.assertIn('nonce="{{ csp_nonce() }}"', register)
        self.assertNotIn('cdn.jsdelivr.net', index + login + register)

        for asset in (
            'bootstrap-5.3.8.min.css',
            'bootstrap-5.3.8.bundle.min.js',
            'bootstrap-icons-1.13.1.min.css',
            'fonts/bootstrap-icons.woff2',
        ):
            self.assertTrue((STATIC / 'vendor' / asset).is_file(), asset)

    def test_parameter_form_covers_every_runnable_natter_option(self):
        index = (TEMPLATES / "index.html").read_text(encoding="utf-8-sig")
        javascript = (STATIC / "index.js").read_text(encoding="utf-8-sig")

        for option in ("v", "q", "u", "U", "k", "s", "h", "e", "i", "b", "m", "t", "p", "r"):
            self.assertIn(f'id="param-{option}"', index, option)

        for method in (
            "none", "test", "iptables", "sudo-iptables", "iptables-snat",
            "sudo-iptables-snat", "nftables", "sudo-nftables",
            "nftables-snat", "sudo-nftables-snat", "socat", "gost", "socket",
        ):
            self.assertIn(f'<option value="{method}"', index, method)

        self.assertIn('id="param-b" min="0" max="65535"', index)
        self.assertIn('id="param-p" min="0" max="65535"', index)
        self.assertIn('id="param-k" min="1"', index)
        self.assertNotIn('id="param-k" min="1" max=', index)
        self.assertIn('Array.isArray(value)', javascript)
        self.assertIn('params[key] = servers', javascript)

    def test_password_fields_have_no_minimum_length_rule(self):
        rendered_sources = "\n".join(
            path.read_text(encoding="utf-8-sig")
            for path in TEMPLATES.glob("*.html")
        )
        self.assertNotIn('minlength=', rendered_sources)


if __name__ == "__main__":
    unittest.main()
