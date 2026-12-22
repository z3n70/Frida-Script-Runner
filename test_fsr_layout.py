"""Check shared navigation without importing the application or connecting a device."""
import ast
from pathlib import Path
import unittest

from jinja2 import Environment, FileSystemLoader, StrictUndefined

from fsr_navigation import SIDEBAR_GROUPS

ROOT = Path(__file__).resolve().parent
TEMPLATES = ROOT / "templates"


class LayoutTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sources = [ROOT / "frida_script.py", *sorted((ROOT / "fsr").glob("*.py"))]
        cls.routes = set()
        cls.pages = set()
        for src in sources:
            tree = ast.parse(src.read_text(encoding="utf-8"))
            cls.routes.update(
                node.name for node in tree.body if isinstance(node, ast.FunctionDef)
                if any(isinstance(d, ast.Call) and isinstance(d.func, ast.Attribute)
                       and d.func.attr == "route" for d in node.decorator_list)
            )
            cls.pages.update(
                call.args[0].value for call in ast.walk(tree)
                if isinstance(call, ast.Call) and isinstance(call.func, ast.Name)
                and call.func.id == "render_template" and call.args
                and isinstance(call.args[0], ast.Constant)
            )
        cls.env = Environment(loader=FileSystemLoader(str(TEMPLATES)),
                              undefined=StrictUndefined, autoescape=True)

    def test_page_templates(self):
        self.assertTrue(self.pages)
        for page in self.pages:
            with self.subTest(page=page):
                self.env.get_template(page)

    def test_navigation(self):
        endpoints = [key for _, links in SIDEBAR_GROUPS for key, _, _ in links]
        self.assertTrue(endpoints)
        self.assertEqual(len(endpoints), len(set(endpoints)))
        self.assertFalse(set(endpoints) - self.routes)
        layout = self.env.get_template("base.html")
        for current in endpoints:
            with self.subTest(current=current):
                html = layout.render(sidebar_groups=SIDEBAR_GROUPS,
                                     request={"endpoint": current},
                                     url_for=lambda name, **kw: "/" + name)
                self.assertEqual(html.count('aria-current="page"'), 1)
                self.assertIn('aria-current="page" href="/' + current + '"',
                              " ".join(html.split()))


if __name__ == "__main__":
    unittest.main()
