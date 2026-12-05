"""Every inline handler in the packaged page has to name something the page defines.

`source/gui/web/index.html` is hand-written: 235 `onclick`/`onchange`/`onsubmit`
attributes name a function that the page's own inline script or `key-session.js`
has to define. A handler that names nothing is a control that does nothing when
pressed, and nothing in the build, the linter or the jsdom suite reports one - the
suite clicks the controls it knows about, so an unbound control is exactly what it
does not visit.

An earlier pass read six names here as unbound; they were checked against `ui/src`
alone rather than against the two sources the page actually loads, and all six
resolve. This pins the property instead of the memory of it.
"""
import pathlib
import re
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[2]
PAGE = ROOT / "source" / "gui" / "web" / "index.html"
SCRIPTS = [PAGE, ROOT / "source" / "gui" / "web" / "key-session.js"]

HANDLER = re.compile(r'on(?:click|change|submit|input|keydown|blur|focus)="([^"]+)"')
CALL = re.compile(r"(?<![\w.$])([A-Za-z_$][\w$]*)\s*\(")
# A handler body may branch; these are the language, not functions the page owes.
KEYWORDS = frozenset(
    "if for while switch return typeof function catch new do else try void delete await".split())


def handler_names(text):
    """The functions a page's inline handlers call, in the order they appear."""
    names = []
    for attribute in HANDLER.findall(text):
        for name in CALL.findall(attribute):
            if name not in KEYWORDS and name not in names:
                names.append(name)
    return names


def defined_names(text):
    """Everything a script defines that an `onclick` could reach."""
    names = set(re.findall(r"function\s+([A-Za-z_$][\w$]*)\s*\(", text))
    names |= set(re.findall(r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=", text))
    names |= set(re.findall(r"window\.([A-Za-z_$][\w$]*)\s*=", text))
    names |= set(re.findall(r"^\s*([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:function|\()", text, re.M))
    return names


def undefined_handlers(page_text, script_texts):
    defined = set()
    for text in script_texts:
        defined |= defined_names(text)
    return [name for name in handler_names(page_text) if name not in defined]


class GuiInlineHandlerTest(unittest.TestCase):
    def test_every_inline_handler_names_a_function_the_page_defines(self):
        scripts = [path.read_text(encoding="utf-8") for path in SCRIPTS]
        missing = undefined_handlers(scripts[0], scripts)
        self.assertEqual(missing, [], f"inline handlers name nothing: {', '.join(missing)}")
        # A page this test cannot parse would pass it silently.
        self.assertGreater(len(handler_names(scripts[0])), 100,
                           "the page's inline handlers are no longer being found")

    def test_the_page_loads_only_the_scripts_it_is_checked_against(self):
        # The check above is only complete while these two are the page's only
        # sources: a third <script src> would bring definitions it never reads.
        page = SCRIPTS[0].read_text(encoding="utf-8")
        loaded = re.findall(r'<script[^>]*\bsrc="([^"]+)"', page)
        self.assertEqual(loaded, ["key-session.js"],
                         "the page loads a script this check does not read")

    def test_a_handler_that_names_nothing_fails_the_check(self):
        page = '<button onclick="ghostAction()">Ghost</button>'
        self.assertEqual(undefined_handlers(page, ["function ghostAction() {}"]), [])
        self.assertEqual(undefined_handlers(page, ["function other() {}"]), ["ghostAction"])


if __name__ == "__main__":
    unittest.main()
