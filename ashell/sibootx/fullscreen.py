"""Full screen (Settings › Appearance), BariStore 1.5.1's own view: the page
in a web view of siboot X's own, in a plain view controller presented full
screen over a-Shell's root one, instead of a-Shell's browser
(`internalbrowser`, its "a-Shell navigator" bar on top). Its web view is
pinned to the top and sides of the view and to the top of its
`keyboardLayoutGuide`, so UIKit keeps the page above the keyboard and turns
it with the device, as in any app (a-Shell lays its own browser out itself:
the page jumps as the keyboard comes and stays at the old size after a
turn). a-Shell stays the app in front, so it keeps running as with its
browser; a-Shell gives its terminal no keyboard while something is
presented over its root (SceneDelegate.swift, read by BariStore in
holzschu/a-shell, 2026-12-15).

Ported from BariStore 1.5.3 (bridge.py, MIT), the own view only: the view
is presented, themed, loaded at an update's new address, handed from one
build to the next (`hand_over`, `adopt`), and closed with the terminal back
in front (a-Shell's own "hideWebView" notification) when siboot X quits or
Full screen is turned off. Public UIKit and WebKit API only, through the
Objective-C runtime and ctypes; UIKit is changed on the main thread only,
in one turn of it inside an autorelease pool (dispatch_sync_f on the main
queue from a thread of its own, MAIN_WAIT at most: a turn that doesn't come
in time is skipped, and one already running undoes what it made). Each step
is checked; one that fails undoes what was done, and the page goes on in
a-Shell's browser. Off a device (Linux, the tests) there is no runtime and
nothing is presented."""

import ctypes
import itertools
import threading

from . import ashell
from .log import line as log

MAIN_WAIT = 3.0         # seconds a turn on the main thread may take
STYLES = {"system": 0, "light": 1, "dark": 2}       # UIUserInterfaceStyle of each theme
FULL_SCREEN, CROSS_DISSOLVE = 0, 2                  # UIModalPresentationFullScreen, UIModalTransitionStyleCrossDissolve

_id, _sel, _bool, _long = ctypes.c_void_p, ctypes.c_void_p, ctypes.c_bool, ctypes.c_long
_turn = ctypes.CFUNCTYPE(None, ctypes.c_void_p)     # dispatch_sync_f's work function (its context)
# The callbacks made, for good: a turn may still be running on the main thread. Kept on ctypes, which outlives an
# update's restart (launcher.py lets siboot X's own modules go).
_kept = vars(ctypes).setdefault("_sibootx_turns", [])


class Missing(Exception):
    """What the view needs is not there (a class, a method, a window)."""


class Runtime:
    """The Objective-C runtime, through ctypes: each message is sent with its own prototype (arm64 needs the exact
    one)."""

    FRAMEWORKS = ("/System/Library/Frameworks/Foundation.framework/Foundation",
                  "/System/Library/Frameworks/UIKit.framework/UIKit",
                  "/System/Library/Frameworks/WebKit.framework/WebKit")

    def __init__(self):
        self.objc = ctypes.CDLL("/usr/lib/libobjc.A.dylib")
        for path in self.FRAMEWORKS:
            ctypes.CDLL(path)
        o = self.objc
        o.objc_getClass.restype, o.objc_getClass.argtypes = _id, [ctypes.c_char_p]
        o.sel_registerName.restype, o.sel_registerName.argtypes = _sel, [ctypes.c_char_p]
        self.send_at = ctypes.cast(o.objc_msgSend, ctypes.c_void_p).value
        self.protos = {}
        self.stuck = False
        self.jobs = {}
        self.keys = itertools.count(1)
        self.dispatch = self.main_queue = self.callback = None

    def cls(self, name):
        c = self.objc.objc_getClass(name.encode())
        if not c:
            raise Missing("no class %s" % name)
        return c

    def sel(self, name):
        return self.objc.sel_registerName(name.encode())

    def send(self, obj, name, *args, restype=_id, argtypes=()):
        """[obj name args…] on this thread."""
        key = (restype, tuple(argtypes))
        fn = self.protos.get(key)
        if fn is None:
            fn = self.protos[key] = ctypes.CFUNCTYPE(restype, _id, _sel, *argtypes)(self.send_at)
        return fn(obj, self.sel(name), *args)

    def responds(self, obj, name):
        return bool(obj) and self.send(obj, "respondsToSelector:", self.sel(name), restype=_bool, argtypes=[_sel])

    def string(self, text):
        return self.send(self.cls("NSString"), "stringWithUTF8String:", text.encode(), argtypes=[ctypes.c_char_p])

    def text(self, obj):
        if not obj:
            return ""
        raw = self.send(obj, "UTF8String", restype=ctypes.c_char_p)
        return raw.decode("utf-8", "replace") if raw else ""

    def items(self, collection):
        """The objects of an NSArray or NSSet."""
        if not collection:
            return []
        if self.responds(collection, "allObjects"):
            collection = self.send(collection, "allObjects")
        n = self.send(collection, "count", restype=ctypes.c_ulong)
        return [self.send(collection, "objectAtIndex:", i, argtypes=[ctypes.c_ulong]) for i in range(n)]

    def main(self, fn, late=None, always=False):
        """`fn()` on the main thread, in one turn of it and inside an autorelease pool; its answer, or what it
        raised. A turn that doesn't come in MAIN_WAIT leaves the runtime stuck and isn't run if the main thread gets
        to it later; one that was running then answers to `late(answer)` there instead. `always`: asked even when
        stuck (the own view is never left over a-Shell)."""
        if self.stuck and not always:
            raise Missing("the main thread did not answer before")
        self._prepare()
        key = next(self.keys)
        job = self.jobs[key] = Turn(fn, late)
        done = threading.Event()

        def ask():
            try:
                self.dispatch(self.main_queue, key, self.callback)
            finally:
                done.set()

        threading.Thread(target=ask, daemon=True, name="fullscreen-main").start()
        if not done.wait(MAIN_WAIT):
            self.stuck = True
            job.skip = True
            raise Missing("the main thread did not answer")
        if job.error is not None:
            raise job.error
        return job.answer

    def _prepare(self):
        if self.dispatch is not None:
            return
        try:
            libc = ctypes.CDLL(None)
            queue_at = ctypes.addressof(ctypes.c_char.in_dll(libc, "_dispatch_main_q"))
            dispatch = libc.dispatch_sync_f
        except (OSError, AttributeError, ValueError) as e:
            raise Missing("no dispatch_sync_f (%s)" % e)
        dispatch.restype, dispatch.argtypes = None, [ctypes.c_void_p, ctypes.c_void_p, _turn]
        self.callback = _turn(self._run)
        _kept.append(self.callback)
        self.main_queue, self.dispatch = queue_at, dispatch

    def _run(self, key):
        """The turn `key`, on the main thread; nothing raised into native code."""
        job = self.jobs.pop(key, None)
        if job is None or job.skip:
            return
        try:
            pool = self.send(self.send(self.cls("NSAutoreleasePool"), "alloc"), "init")
            try:
                job.answer = job.fn()
                if job.skip and job.late is not None:
                    job.late(job.answer)        # the caller gave up while it ran
            finally:
                self.send(pool, "drain", restype=None)
        except BaseException as e:
            job.error = e


class Turn:
    """What `Runtime.main` waits for."""

    def __init__(self, fn, late):
        self.fn, self.late, self.answer, self.error, self.skip = fn, late, None, None, False


def context():
    """This thread's a-Shell window (its scene session's identifier), from ios_system's context, which a-Shell sets
    for a command's own thread; "" elsewhere (one of Python's threads, off a device)."""
    if not ashell.is_ashell():
        return ""
    try:
        get = ctypes.CDLL(None).ios_getContext
    except (OSError, AttributeError):
        return ""
    get.restype, get.argtypes = ctypes.c_void_p, []
    at = get()
    return ctypes.string_at(at).decode("utf-8", "replace") if at else ""


class View:
    """siboot X's own view: what is presented (`vc`, `wv`, both retained while kept) and in which a-Shell window
    (its scene session's identifier); `rt` is None where there is no runtime (tests, a computer)."""

    def __init__(self, rt=None):
        self.rt = rt
        self.lock = threading.RLock()
        self.vc = self.wv = None
        self.window = ""

    @classmethod
    def make(cls):
        """The view where it can be (a-Shell on iOS), else one that never presents."""
        if not ashell.is_ashell():
            return cls(None)
        try:
            return cls(Runtime())
        except (OSError, AttributeError, Missing) as e:
            log("fullscreen: no Objective-C runtime (%s): a-Shell's browser" % e)
            return cls(None)

    @property
    def on(self):
        return self.vc is not None

    def present(self, url, window, theme):
        """The page at `url` in a web view of siboot X's own, presented over a-Shell's window `window` (the
        command's; else the only one, else the one in front); whether it is shown. A step that fails undoes what
        was done, and the caller opens a-Shell's browser."""
        if self.rt is None:
            return False
        with self.lock:
            if self.vc is not None:
                return True
            try:
                vc, wv, where = self.rt.main(lambda: self._present(url, window, theme),
                                             late=lambda made: self._dismiss(made[0], made[1], False))
            except Exception as e:
                log("fullscreen: not shown (%s): a-Shell's browser" % e)
                return False
            self.vc, self.wv, self.window = vc, wv, where
        log("fullscreen: the page in siboot X's own view")
        return True

    def _present(self, url, window, theme):
        """On the main thread: a web view in a view controller, presented over the root one of the window. (the
        view controller, the web view, the window's identifier), each retained."""
        rt = self.rt

        def identifier(scene):
            return rt.text(rt.send(rt.send(scene, "session"), "persistentIdentifier"))

        app = rt.send(rt.cls("UIApplication"), "sharedApplication")
        scenes = rt.items(rt.send(app, "connectedScenes"))
        scene = next((c for c in scenes if window and identifier(c) == window), None)
        if scene is None:
            scene = scenes[0] if len(scenes) == 1 else next(
                (c for c in scenes if rt.send(c, "activationState", restype=_long) == 0), None)
        if scene is None:
            raise Missing("no window")
        delegate = rt.send(scene, "delegate")
        top = rt.send(delegate, "window") if rt.responds(delegate, "window") else None
        root = rt.send(top, "rootViewController") if top else None
        if not root:
            raise Missing("no root view controller")
        if rt.send(root, "presentedViewController"):
            raise Missing("a-Shell shows something over its window")
        wv = vc = None
        try:
            wv = rt.send(rt.send(rt.cls("WKWebView"), "alloc"), "init")
            vc = rt.send(rt.send(rt.cls("UIViewController"), "alloc"), "init")
            if not wv or not vc:
                raise Missing("no web view made")     # UIKit throws at a nil it is given: never sent one
            colours = rt.cls("UIColor")
            rt.send(top, "endEditing:", True, restype=_bool, argtypes=[_bool])     # a-Shell's terminal's keyboard
            rt.send(wv, "setTranslatesAutoresizingMaskIntoConstraints:", False, restype=None, argtypes=[_bool])
            rt.send(wv, "setOpaque:", False, restype=None, argtypes=[_bool])
            rt.send(wv, "setBackgroundColor:", rt.send(colours, "clearColor"), restype=None, argtypes=[_id])
            if rt.responds(wv, "setInspectable:"):
                rt.send(wv, "setInspectable:", True, restype=None, argtypes=[_bool])
            view = rt.send(vc, "view")
            if not view:
                raise Missing("no view")
            # A grey (black in dark) behind the page: nothing white shows before the page paints.
            rt.send(view, "setBackgroundColor:", rt.send(colours, "systemGroupedBackgroundColor"),
                    restype=None, argtypes=[_id])
            rt.send(view, "addSubview:", wv, restype=None, argtypes=[_id])
            if not rt.responds(view, "keyboardLayoutGuide"):
                raise Missing("no keyboard layout guide")
            guide = rt.send(view, "keyboardLayoutGuide")
            if not guide:
                raise Missing("no keyboard layout guide")
            if rt.responds(guide, "setUsesBottomSafeArea:"):
                rt.send(guide, "setUsesBottomSafeArea:", False, restype=None, argtypes=[_bool])
            for edge, to in (("topAnchor", rt.send(view, "topAnchor")),
                             ("leadingAnchor", rt.send(view, "leadingAnchor")),
                             ("trailingAnchor", rt.send(view, "trailingAnchor")),
                             ("bottomAnchor", rt.send(guide, "topAnchor"))):
                fix = rt.send(rt.send(wv, edge), "constraintEqualToAnchor:", to, argtypes=[_id])
                rt.send(fix, "setActive:", True, restype=None, argtypes=[_bool])
            rt.send(vc, "setModalPresentationStyle:", FULL_SCREEN, restype=None, argtypes=[_long])
            rt.send(vc, "setModalTransitionStyle:", CROSS_DISSOLVE, restype=None, argtypes=[_long])
            rt.send(vc, "setOverrideUserInterfaceStyle:", STYLES.get(theme, 0), restype=None, argtypes=[_long])
            self._load(wv, url)
            where = identifier(scene)
            rt.send(root, "presentViewController:animated:completion:", vc, True, None, restype=None,
                    argtypes=[_id, _bool, _id])
            return vc, wv, where
        except BaseException:
            for made in (wv, vc):
                if made:
                    rt.send(made, "release", restype=None)
            raise

    def _load(self, wv, url):
        rt = self.rt
        address = rt.send(rt.cls("NSURL"), "URLWithString:", rt.string(url), argtypes=[_id])
        if not address:
            raise Missing("not an address")
        rt.send(wv, "loadRequest:", rt.send(rt.cls("NSURLRequest"), "requestWithURL:", address, argtypes=[_id]),
                argtypes=[_id])

    def load(self, url):
        """The page's address in the own view (a build that serves it at another address)."""
        with self.lock:
            if self.wv is None:
                return
            wv = self.wv
            try:
                self.rt.main(lambda: self._load(wv, url))
            except Exception as e:
                log("fullscreen: the page wasn't loaded again (%s)" % e)

    def look(self, theme):
        """The own view in the theme (Appearance): its colours, and the status bar's, follow."""
        with self.lock:
            if self.vc is None:
                return
            vc = self.vc
            try:
                self.rt.main(lambda: self.rt.send(vc, "setOverrideUserInterfaceStyle:", STYLES.get(theme, 0),
                                                  restype=None, argtypes=[_long]))
            except Exception as e:
                log("fullscreen: the view keeps its theme (%s)" % e)

    def close(self):
        """The own view closed, a-Shell's terminal coming back first (its own handler of hideWebView gives it the
        keyboard and resets its browser's state). Whether there was one."""
        with self.lock:
            vc, wv, self.vc, self.wv, self.window = self.vc, self.wv, None, None, ""
        if vc is None:
            return False
        try:
            self.rt.main(lambda: self._dismiss(vc, wv, True), always=True)
            log("fullscreen: the view closed, back to the terminal")
        except Exception as e:
            log("fullscreen: the view wasn't closed (%s): a-Shell may need closing from the app switcher" % e)
        return True

    def _dismiss(self, vc, wv, terminal):
        """On the main thread: the view controller dismissed and both let go; with `terminal`, a-Shell's terminal
        comes back first."""
        rt = self.rt
        if terminal:
            rt.send(rt.send(rt.cls("NSNotificationCenter"), "defaultCenter"), "postNotificationName:object:",
                    rt.string("hideWebView"), None, restype=None, argtypes=[_id, _id])
        rt.send(vc, "dismissViewControllerAnimated:completion:", True, None, restype=None, argtypes=[_bool, _id])
        for made in (wv, vc):
            rt.send(made, "release", restype=None)

    def hand_over(self):
        """The own view for the next build of an update (launcher.py's `kept`), and forgotten here."""
        with self.lock:
            if self.vc is None:
                return None
            given = {"vc": self.vc, "wv": self.wv, "window": self.window, "rt": self.rt}
            self.vc = self.wv = None
            self.window = ""
            return given

    def adopt(self, given):
        """The own view an update's last build handed over: kept, as it shows the page already. One this build
        can't keep (no runtime) is closed with the terminal."""
        if not given:
            return False
        if self.rt is None:
            rt = given.get("rt")
            if rt is not None:
                try:
                    rt.main(lambda: View(rt)._dismiss(given["vc"], given["wv"], True), always=True)
                except Exception:
                    pass
            return False
        with self.lock:
            self.vc, self.wv, self.window = given["vc"], given["wv"], given["window"]
        log("fullscreen: the view kept across the update")
        return True


_view = None
_view_lock = threading.Lock()


def view():
    """The one own view of this siboot X."""
    global _view
    with _view_lock:
        if _view is None:
            _view = View.make()
        return _view
