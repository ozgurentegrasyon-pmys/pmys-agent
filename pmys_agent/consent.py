import argparse
import ctypes as c
import math
import os
import stat
import time

Ptr, Int, UInt, Text = c.c_void_p, c.c_int, c.c_uint, c.c_char_p
Clicked = c.CFUNCTYPE(None, Ptr, Ptr)
Event = c.CFUNCTYPE(Int, Ptr, Ptr, Ptr)
Timer = c.CFUNCTYPE(Int, Ptr)
Watch = c.CFUNCTYPE(Int, Int, Int, Ptr)
Signal = c.CFUNCTYPE(None, Ptr, Text, Text, Text, Text, Ptr, Ptr)


def session_path(session):
    encoded = "".join(
        ch if ch.isascii() and (ch.isalpha() or (i and ch.isdigit())) else f"_{ord(ch):02x}"
        for i, ch in enumerate(session)
    )
    return ("/org/freedesktop/login1/session/" + encoded).encode()


def gtk_api():
    lib = c.CDLL("libgtk-3.so.0")
    signatures = {
        "g_bus_get_sync": (Ptr, Int, Ptr, Ptr),
        "g_dbus_connection_signal_subscribe": (
            UInt,
            Ptr,
            Text,
            Text,
            Text,
            Text,
            Text,
            UInt,
            Ptr,
            Ptr,
            Ptr,
        ),
        "g_dbus_connection_signal_unsubscribe": (None, Ptr, UInt),
        "g_object_unref": (None, Ptr),
        "gtk_init_check": (Int, Ptr, Ptr),
        "gtk_main": (None,),
        "gtk_main_quit": (None,),
        "gtk_window_new": (Ptr, Int),
        "gtk_window_set_title": (None, Ptr, Text),
        "gtk_window_set_icon_name": (None, Ptr, Text),
        "gtk_window_set_decorated": (None, Ptr, Int),
        "gtk_window_begin_move_drag": (None, Ptr, Int, Int, Int, UInt),
        "gtk_event_box_new": (Ptr,),
        "gtk_event_box_set_visible_window": (None, Ptr, Int),
        "gtk_widget_set_tooltip_text": (None, Ptr, Text),
        "gdk_event_get_root_coords": (Int, Ptr, Ptr, Ptr),
        "gdk_event_get_time": (UInt, Ptr),
        "gdk_event_get_button": (Int, Ptr, Ptr),
        "gtk_window_set_type_hint": (None, Ptr, Int),
        "gtk_window_set_resizable": (None, Ptr, Int),
        "gtk_window_set_keep_above": (None, Ptr, Int),
        "gtk_window_set_position": (None, Ptr, Int),
        "gtk_window_move": (None, Ptr, Int, Int),
        "gtk_window_get_size": (None, Ptr, Ptr, Ptr),
        "gtk_window_set_default": (None, Ptr, Ptr),
        "gtk_container_add": (None, Ptr, Ptr),
        "gtk_container_set_border_width": (None, Ptr, UInt),
        "gtk_box_new": (Ptr, Int, Int),
        "gtk_box_pack_start": (None, Ptr, Ptr, Int, Int, UInt),
        "gtk_label_new": (Ptr, Text),
        "gtk_label_set_text": (None, Ptr, Text),
        "gtk_label_set_xalign": (None, Ptr, c.c_float),
        "gtk_label_set_line_wrap": (None, Ptr, Int),
        "gtk_label_set_line_wrap_mode": (None, Ptr, Int),
        "gtk_label_set_max_width_chars": (None, Ptr, Int),
        "gtk_button_new_with_label": (Ptr, Text),
        "gtk_widget_set_name": (None, Ptr, Text),
        "gtk_widget_set_can_default": (None, Ptr, Int),
        "gtk_widget_grab_focus": (None, Ptr),
        "gtk_widget_get_style_context": (Ptr, Ptr),
        "gtk_widget_show_all": (None, Ptr),
        "gtk_widget_destroy": (None, Ptr),
        "gtk_style_context_add_class": (None, Ptr, Text),
        "gtk_css_provider_new": (Ptr,),
        "gtk_css_provider_load_from_data": (Int, Ptr, Text, c.c_ssize_t, Ptr),
        "gtk_style_context_add_provider_for_screen": (None, Ptr, Ptr, UInt),
        "gdk_screen_get_default": (Ptr,),
        "gdk_screen_get_primary_monitor": (Int, Ptr),
        "gdk_screen_get_monitor_workarea": (None, Ptr, Int, Ptr),
        "gdk_event_get_keyval": (Int, Ptr, Ptr),
        "g_signal_connect_data": (c.c_ulong, Ptr, Text, Ptr, Ptr, Ptr, UInt),
        "g_timeout_add": (UInt, UInt, Ptr, Ptr),
        "g_unix_fd_add": (UInt, Int, Int, Ptr, Ptr),
    }
    for name, (result, *args) in signatures.items():
        func = getattr(lib, name)
        func.argtypes = args
        func.restype = result
    return lib


class Consent:
    def __init__(self, operator, host):
        self.g = gtk_api()
        self.operator = operator
        self.host = host
        self.callbacks = []
        self.accepted = False
        self.closed = False
        self.remaining = None

    def callback(self, signature, function):
        cb = signature(function)
        self.callbacks.append(cb)
        return cb

    def connect(self, widget, signal, signature, function):
        cb = self.callback(signature, function)
        self.g.g_signal_connect_data(widget, signal, cb, None, None, 0)

    def pack(self, box, child, expand=False):
        self.g.gtk_box_pack_start(box, child, expand, True, 0)
        return child

    def label(self, box, text, name, width=46):
        g = self.g
        widget = self.pack(box, g.gtk_label_new(text.encode()))
        g.gtk_widget_set_name(widget, name)
        g.gtk_label_set_xalign(widget, 0)
        g.gtk_label_set_line_wrap(widget, True)
        g.gtk_label_set_line_wrap_mode(widget, 2)
        g.gtk_label_set_max_width_chars(widget, width)
        return widget

    def button(self, box, text, action, style=None):
        g = self.g
        widget = self.pack(box, g.gtk_button_new_with_label(text.encode()))
        if style:
            g.gtk_style_context_add_class(g.gtk_widget_get_style_context(widget), style)
        self.connect(widget, b"clicked", Clicked, lambda *_: action())
        return widget

    def window(self, margin, centered=True):
        g = self.g
        self.win = g.gtk_window_new(0)
        g.gtk_window_set_title(self.win, "PMYS · Uzaktan destek".encode())
        g.gtk_window_set_icon_name(self.win, b"video-display")
        g.gtk_window_set_resizable(self.win, False)
        g.gtk_window_set_type_hint(self.win, 1)
        g.gtk_window_set_keep_above(self.win, True)
        if centered:
            g.gtk_window_set_position(self.win, 1)
        else:
            g.gtk_window_set_decorated(self.win, False)
            g.gtk_widget_set_name(self.win, b"sharebar")
        g.gtk_container_set_border_width(self.win, margin)
        self.connect(self.win, b"delete-event", Event, lambda *_: self.finish())
        self.connect(self.win, b"key-press-event", Event, self.key)
        return self.win

    def key(self, window, event, data):
        key = UInt()
        self.g.gdk_event_get_keyval(event, c.byref(key))
        if key.value == 0xFF1B or (not self.accepted and key.value in (0xFF0D, 0xFF8D, 0xFE34)):
            return self.finish()
        return False

    def finish(self, reply="reject"):
        if not self.closed:
            self.closed = True
            self.g.gtk_main_quit()
            if not self.accepted or reply == "timeout":
                try:
                    print(reply, flush=True)
                except BrokenPipeError:
                    pass
        return True

    def tick(self, data=None):
        if self.closed:
            return False
        left = math.ceil(self.deadline - time.monotonic())
        if left <= 0:
            self.finish("timeout")
            return False
        if left != self.remaining:
            self.remaining = left
            if self.accepted:
                minutes, seconds = divmod(left, 60)
                msg = f"Ekran paylaşılıyor  ·  {minutes:02d}:{seconds:02d}"
            else:
                msg = f"İstek {left} saniye içinde yanıtlanmazsa reddedilecek."
            self.g.gtk_label_set_text(self.counter, msg.encode())
        return True

    def drag(self, widget, event, data):
        button = UInt()
        g = self.g
        if not g.gdk_event_get_button(event, c.byref(button)) or button.value != 1:
            return False
        x, y = c.c_double(), c.c_double()
        if not g.gdk_event_get_root_coords(event, c.byref(x), c.byref(y)):
            return False
        g.gtk_window_begin_move_drag(
            self.win, 1, round(x.value), round(y.value), g.gdk_event_get_time(event)
        )
        return True

    def allow(self, view_only):
        if self.closed or self.accepted or not self.tick():
            return
        g = self.g
        previous = self.win
        box = g.gtk_box_new(0, 14)
        g.gtk_container_add(self.window(10, centered=False), box)
        handle = self.pack(box, g.gtk_event_box_new(), True)
        g.gtk_event_box_set_visible_window(handle, False)
        g.gtk_widget_set_tooltip_text(handle, "Taşımak için sürükleyin".encode())
        self.connect(handle, b"button-press-event", Event, self.drag)
        info = g.gtk_box_new(0, 10)
        g.gtk_container_add(handle, info)
        self.label(info, "⠿", b"handle")
        details = self.pack(info, g.gtk_box_new(1, 2), True)
        self.counter = self.label(details, "", b"status")
        mode = "Yalnızca izleme" if view_only else "Klavye ve fare açık"
        self.label(details, f"{self.operator}  ·  {mode}", b"operator", 36)
        self.button(box, "Paylaşımı durdur", self.finish, b"destructive-action")
        self.accepted = True
        self.deadline = time.monotonic() + 900
        self.tick()
        screen = g.gdk_screen_get_default()
        monitor = max(0, g.gdk_screen_get_primary_monitor(screen))
        area = (Int * 4)()
        g.gdk_screen_get_monitor_workarea(screen, monitor, area)
        g.gtk_widget_show_all(box)
        width = Int()
        g.gtk_window_get_size(self.win, c.byref(width), None)
        g.gtk_window_move(self.win, area[0] + max(0, (area[2] - width.value) // 2), area[1] + 16)
        g.gtk_widget_show_all(self.win)
        g.gtk_widget_destroy(previous)
        try:
            print("view_only" if view_only else "accept", flush=True)
        except BrokenPipeError:
            self.finish()

    def run(self, session):
        g = self.g
        if not g.gtk_init_check(None, None):
            print("unavailable", flush=True)
            return
        bus = g.g_bus_get_sync(1, None, None)
        if not bus:
            print("unavailable", flush=True)
            return
        watch = g.g_dbus_connection_signal_subscribe(
            bus,
            b"org.freedesktop.login1",
            b"org.freedesktop.login1.Session",
            b"Lock",
            session_path(session),
            None,
            0,
            self.callback(Signal, lambda *_: self.finish()),
            None,
            None,
        )
        try:
            if not watch:
                print("unavailable", flush=True)
                return
            self.show()
        finally:
            if watch:
                g.g_dbus_connection_signal_unsubscribe(bus, watch)
            g.g_object_unref(bus)

    def show(self):
        g = self.g
        css = g.gtk_css_provider_new()
        styles = b"""
            #heading { font-size: 18px; font-weight: 700; }
            #status { font-size: 14px; font-weight: 700; }
            #handle { font-size: 20px; opacity: .6; }
            #sharebar { border: 1px solid alpha(@theme_fg_color,.25); border-top: 3px solid #2563eb; }
            #sharebar #operator, #time { opacity: .78; font-size: 12px; }
            button { padding: 7px 12px; }
            #sharebar button { min-height: 26px; padding: 3px 12px; }
        """
        g.gtk_css_provider_load_from_data(css, styles, -1, None)
        g.gtk_style_context_add_provider_for_screen(g.gdk_screen_get_default(), css, 600)
        box = g.gtk_box_new(1, 14)
        g.gtk_container_add(self.window(22), box)
        self.label(box, "Ekranınızı paylaşmak istiyor musunuz?", b"heading")
        details = self.pack(box, g.gtk_box_new(1, 4))
        self.label(details, f"Yönetici    {self.operator}", b"operator", 52)
        self.label(details, f"Sunucu     {self.host}", b"host", 52)
        self.label(
            box,
            "İzleme modunda klavye ve fare sizde kalır. Paylaşım en fazla 15 dakika sürer. Dilediğiniz an durdurabilirsiniz.",
            b"notice",
            52,
        )
        self.counter = self.label(box, "", b"time", 54)
        actions = self.pack(box, g.gtk_box_new(0, 10))
        deny = self.button(actions, "Reddet", self.finish)
        self.pack(actions, g.gtk_box_new(0, 12), True)
        self.button(actions, "Yalnızca izle", lambda: self.allow(True), b"suggested-action")
        self.button(actions, "Klavye ve fareye izin ver", lambda: self.allow(False))
        g.gtk_widget_set_can_default(deny, True)
        g.gtk_window_set_default(self.win, deny)
        self.deadline = time.monotonic() + 30
        self.tick()
        g.g_timeout_add(200, self.callback(Timer, self.tick), None)
        if stat.S_ISFIFO(os.fstat(0).st_mode):
            g.g_unix_fd_add(0, 8 | 16 | 32, self.callback(Watch, lambda *_: self.finish()), None)
        g.gtk_widget_show_all(self.win)
        g.gtk_widget_grab_focus(deny)
        g.gtk_main()
        g.gtk_widget_destroy(self.win)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--operator", required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--session", required=True)
    options = parser.parse_args()
    if os.geteuid() == 0 or any(
        not s.strip() or not s.isprintable() or len(s) > 255
        for s in (options.operator, options.host)
    ):
        print("unavailable", flush=True)
        return
    try:
        Consent(options.operator, options.host).run(options.session)
    except (OSError, AttributeError):
        print("unavailable", flush=True)


if __name__ == "__main__":
    main()
