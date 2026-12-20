"""Full screen (fullscreen.py, BariStore 1.5.1's own view): off a device there is no runtime, nothing is presented
and the page stays in a-Shell's browser; with a stand-in runtime, the view is presented over a-Shell's window,
themed, closed with the terminal back, and handed from one build to the next."""

import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import helpers  # noqa: E402,F401  (a scratch home)

from sibootx import fullscreen, main, state, web


class Fake:
    """The Objective-C runtime as UIKit answers on an iPhone: one window, its root view controller."""

    def __init__(self, presented=False):
        self.sent, self.made, self.stuck = [], 0, False
        self.presented = presented

    def cls(self, name):
        return "class:" + name

    def string(self, text):
        return "str:" + text

    def text(self, obj):
        return "WINDOW-1" if obj == "persistent" else ""

    def items(self, collection):
        return ["scene"] if collection == "scenes" else []

    def responds(self, obj, name):
        return True

    def main(self, fn, late=None, always=False):
        return fn()

    def send(self, obj, name, *args, **kw):
        self.sent.append((obj, name) + args)
        answers = {"sharedApplication": "app", "connectedScenes": "scenes", "session": "session",
                   "persistentIdentifier": "persistent", "delegate": "delegate", "window": "top",
                   "rootViewController": "root", "activationState": 0, "keyboardLayoutGuide": "guide",
                   "view": "view", "URLWithString:": "nsurl", "requestWithURL:": "request"}
        if name == "presentedViewController":
            return "something" if self.presented else None
        if name == "alloc":
            self.made += 1
            return "%s#%d" % (obj, self.made)
        if name == "init":
            return obj.replace("class:", "")
        return answers.get(name, "obj:" + name)


class FullScreen(unittest.TestCase):
    def test_off_a_device_nothing_is_presented(self):
        v = fullscreen.View.make()
        self.assertIsNone(v.rt)
        self.assertFalse(v.present("http://127.0.0.1:1/k/?view=own", "", "dark"))
        self.assertFalse(v.on)
        self.assertFalse(v.close())
        self.assertEqual(fullscreen.context(), "")

    def test_presented_themed_and_closed_with_the_terminal(self):
        rt = Fake()
        v = fullscreen.View(rt)
        self.assertTrue(v.present("http://127.0.0.1:1/k/?view=own", "WINDOW-1", "dark"))
        self.assertTrue(v.on)
        self.assertEqual(v.window, "WINDOW-1")
        names = [s[1] for s in rt.sent]
        self.assertIn("presentViewController:animated:completion:", names)
        vc = v.vc
        self.assertIn((vc, "setModalPresentationStyle:", fullscreen.FULL_SCREEN), [s[:3] for s in rt.sent])
        self.assertIn((vc, "setOverrideUserInterfaceStyle:", 2), [s[:3] for s in rt.sent])
        self.assertIn(("WKWebView#1", "loadRequest:", "request"), [s[:3] for s in rt.sent])
        self.assertTrue(v.present("http://x", "", "dark"), "presented once")
        self.assertEqual(names.count("presentViewController:animated:completion:"), 1)
        rt.sent.clear()
        v.look("light")
        self.assertEqual(rt.sent[0][:3], (vc, "setOverrideUserInterfaceStyle:", 1))
        rt.sent.clear()
        self.assertTrue(v.close())
        names = [s[1] for s in rt.sent]
        self.assertEqual(names[:2], ["defaultCenter", "postNotificationName:object:"], "the terminal first")
        self.assertIn(("obj:defaultCenter", "postNotificationName:object:", "str:hideWebView", None), rt.sent)
        self.assertIn("dismissViewControllerAnimated:completion:", names)
        self.assertEqual(names.count("release"), 2, "the view controller and its web view let go")
        self.assertFalse(v.on)

    def test_never_over_something_a_shell_shows(self):
        rt = Fake(presented=True)
        v = fullscreen.View(rt)
        self.assertFalse(v.present("http://x", "", "system"))
        self.assertFalse(v.on)

    def test_handed_to_the_next_build(self):
        rt = Fake()
        old = fullscreen.View(rt)
        old.present("http://127.0.0.1:1/k/?view=own", "", "system")
        given = old.hand_over()
        self.assertFalse(old.on)
        self.assertIsNone(old.hand_over())
        new = fullscreen.View(Fake())
        self.assertTrue(new.adopt(given))
        self.assertTrue(new.on)
        self.assertEqual(new.vc, given["vc"])
        # A build that can't keep it (no runtime) closes it with the terminal, through the runtime that made it.
        rt.sent.clear()
        lost = fullscreen.View(None)
        self.assertFalse(lost.adopt(given))
        self.assertIn("dismissViewControllerAnimated:completion:", [s[1] for s in rt.sent])

    def test_main_opens_the_browser_when_full_screen_cannot_be(self):
        state.save_settings({"full_screen": True})
        shown = []
        saved = main.ashell.show_page
        main.ashell.show_page = lambda url: shown.append(url) or True
        try:
            fullscreen._view = None
            r = main.Running(49999, "0" * 32)
            main.open_page(r, False, {}, "")
            self.assertEqual(shown, [r.url()], "off a device: a-Shell's browser")
            shown.clear()
            main.open_page(r, True, {}, "")
            self.assertEqual(shown, [], "after an update the page reloads by itself")
        finally:
            main.ashell.show_page = saved
            state.save_settings({"full_screen": False})

    def test_the_page_turns_it_on_and_off(self):
        rt = Fake()
        fullscreen._view = fullscreen.View(rt)
        shown = []
        saved = web.ashell.show_page
        web.ashell.show_page = lambda url: shown.append(url) or True
        try:
            w = web.Web(None, 49998, "k" * 32, lambda: None)
            w.window = "WINDOW-1"
            out = web.action(None, {"action": "settings", "settings": {"full_screen": True}}, w)
            self.assertEqual(out, {"ok": True, "own": True})
            self.assertTrue(fullscreen.view().on)
            out = web.action(None, {"action": "settings", "settings": {"theme": "dark"}}, w)
            self.assertEqual(out, {"ok": True})
            self.assertEqual(rt.sent[-1][:3], (fullscreen.view().vc, "setOverrideUserInterfaceStyle:", 2))
            out = web.action(None, {"action": "settings", "settings": {"full_screen": False}}, w)
            self.assertEqual(out, {"ok": True, "own": False})
            self.assertFalse(fullscreen.view().on)
            self.assertEqual(shown, ["http://127.0.0.1:49998/%s/" % ("k" * 32)], "back in a-Shell's browser")
        finally:
            web.ashell.show_page = saved
            fullscreen._view = None
            state.save_settings({"full_screen": False, "theme": "system"})


if __name__ == "__main__":
    unittest.main()
