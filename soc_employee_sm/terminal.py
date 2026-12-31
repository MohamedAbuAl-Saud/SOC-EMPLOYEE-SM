# SOC-EMPLOYEE-SM
# © 2026 Mohamed Abu Al-Saud Izzat. All rights reserved. @A_Y_TR
import argparse
import sys
import time
from pathlib import Path

from . import attack, settings_registry, setup, texts
from .config import load_settings
from .live_settings import LiveSettings, coerce
from .storage import Store
from .version import VERSION

VIEWS = ("Incidents", "Events", "Sources", "Settings")
MIN_ROWS = 18
MIN_COLUMNS = 70


def open_store(directory):
    settings = LiveSettings(load_settings(str(Path(directory) / ".env")))
    path = settings.database_path
    if path.startswith("/data/"):
        path = str(Path(directory) / "data" / path[len("/data/"):])
    elif not path.startswith("/"):
        path = str(Path(directory) / path)
    store = Store(path)
    apply_stored(settings, store)
    return settings, store


def apply_stored(settings, store):
    changes = {}
    for name, value in store.settings_overrides().items():
        if name in settings_registry.editable() and name not in settings_registry.ENV_NAMES:
            try:
                changes[name] = coerce(name, value)
            except (ValueError, TypeError):
                continue
    if changes:
        settings.update(**changes)
    return changes


def incident_rows(store, state="open", limit=200):
    rows, total = store.incidents(state=state, hours=8760, limit=limit)
    decorated = []
    for row in rows:
        item = dict(row)
        item["technique"] = attack.describe(attack.technique_for(row["rule_id"], row["category"]))
        decorated.append(item)
    return decorated, total


def event_rows(store, limit=200):
    rows, total = store.search(hours=24, limit=limit)
    return rows, total


def sources_state(settings):
    rows = [{"name": "Web proxy", "state": "live", "detail": settings.upstream_url}]
    files = [item.strip() for item in settings.log_sources.split(",") if item.strip()]
    present = [path for path in files if Path(path).is_file()]
    rows.append({
        "name": "Server logs",
        "state": "live" if settings.log_watch_enabled and present else "off",
        "detail": "%d of %d files" % (len(present), len(files)) if settings.log_watch_enabled else "switched off",
    })
    windows = settings.windows_events_path if settings.windows_events_enabled else ""
    rows.append({
        "name": "Windows events",
        "state": "live" if windows and Path(windows).is_file() else "off",
        "detail": windows or "switched off",
    })
    rows.append({
        "name": "Packet capture",
        "state": "on" if settings.packet_capture_enabled else "off",
        "detail": settings.packet_interface or "any interface",
    })
    return rows


def set_state(store, incident_id, state, actor="terminal"):
    store.set_incident_state(int(incident_id), state)
    store.add_audit({
        "ts": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
        "actor": actor,
        "action": "incident.state",
        "target": "#%s" % incident_id,
        "detail": state,
        "ip": "",
    })
    return True


def change_setting(store, settings, name, value, actor="terminal", env_path=""):
    if name not in settings_registry.editable():
        raise ValueError("unknown setting %s" % name)
    if name in settings_registry.ENV_NAMES:
        if not env_path:
            raise ValueError("this installation has no .env file, so %s can only be changed there" % name)
        stored = setup.check(name, value)
        clean = coerce(name, stored)
        setup.write_values(env_path, {settings_registry.ENV_NAMES[name]: _env_text(clean)})
        store.clear_setting(name)
    else:
        clean = coerce(name, value)
        store.set_setting(name, value, actor)
    settings.update(**{name: clean})
    store.add_audit({
        "ts": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
        "actor": actor,
        "action": "settings.update",
        "target": "settings",
        "detail": "%s=%s" % (name, value),
        "ip": "",
    })
    return clean


def _env_text(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def plain_snapshot(settings, store):
    incidents, total = incident_rows(store)
    events, event_total = event_rows(store, limit=10)
    lines = [
        "SOC-EMPLOYEE-SM",
        "Protecting      : %s" % settings.upstream_url,
        "Open incidents  : %d of %d in the database" % (len(incidents), total),
        "Events last 24h : %d" % event_total,
        "",
        "Incidents",
    ]
    for row in incidents[:10]:
        lines.append("  #%-4s %-8s %-9s %s" % (row["id"], row["severity"], row["technique"]["id"], row["title"][:60]))
    lines.append("")
    lines.append("Sources")
    for row in sources_state(settings):
        lines.append("  %-18s %-5s %s" % (row["name"], row["state"], row["detail"]))
    lines.append("")
    lines.append("Recent events")
    for event in events[:10]:
        lines.append("  %s %-8s %-22s %s" % (event["ts"], event["severity"], event["rule_id"][:22], event["ip"]))
    lines.append("")
    lines.append("Run this in a real terminal for the interactive view: soc-employee-sm console")
    return "\n".join(lines)


class TextCanvas:
    def __init__(self, rows, columns):
        self.rows = rows
        self.columns = columns
        self.grid = [[" "] * columns for _ in range(rows)]

    def erase(self):
        self.grid = [[" "] * self.columns for _ in range(self.rows)]

    def refresh(self):
        return None

    def getmaxyx(self):
        return self.rows, self.columns

    def addnstr(self, row, column, text, length, attribute=0):
        if row < 0 or row >= self.rows:
            return
        limit = min(self.columns - 1, column + max(0, length))
        position = column
        for character in str(text):
            if position >= limit:
                break
            if 0 <= position < self.columns:
                self.grid[row][position] = character
            position += 1

    def text(self):
        return "\n".join("".join(line).rstrip() for line in self.grid)


class Screen:
    def __init__(self, settings, store, env_path=""):
        self.settings = settings
        self.store = store
        self.env_path = env_path
        self.view = 0
        self.cursor = {name: 0 for name in VIEWS}
        self.state = "open"
        self.message = ""
        self.editing = None
        self.buffer = ""

    def run(self):
        import curses

        def loop(stdscr):
            curses.curs_set(0)
            stdscr.nodelay(True)
            stdscr.timeout(500)
            while True:
                self.draw(stdscr)
                key = stdscr.getch()
                if key in (ord("q"), 27):
                    return
                self.handle_key(key)
                if key == curses.KEY_RESIZE:
                    stdscr.clear()

        curses.wrapper(loop)

    def handle_key(self, key):
        enter = 10, 13, curses_key_enter()
        if self.editing:
            if key in enter:
                self.commit()
            elif key == 27:
                self.editing = None
                self.buffer = ""
                self.message = "Cancelled."
            elif key in (8, 127, 263):
                self.buffer = self.buffer[:-1]
            elif 32 <= key < 127:
                self.buffer += chr(key)
            return
        if key in (9, ord("l")):
            self.view = (self.view + 1) % len(VIEWS)
            return
        if ord("1") <= key <= ord("4"):
            self.view = key - ord("1")
            return
        if key in (ord("j"), 258):
            self.cursor[VIEWS[self.view]] += 1
        elif key in (ord("k"), 259):
            self.cursor[VIEWS[self.view]] = max(0, self.cursor[VIEWS[self.view]] - 1)
        elif key == ord("h"):
            self.act("handled")
        elif key == ord("i"):
            self.act("ignored")
        elif key == ord("o"):
            self.act("open")
        elif key == ord("s"):
            self.state = "all" if self.state == "open" else "open"
            self.message = "Showing %s incidents." % self.state
        elif key in enter and self.view == 3:
            self.start_edit()

    def act(self, state):
        if self.view != 0:
            self.message = "Incident actions work in the Incidents view."
            return
        rows, _total = incident_rows(self.store, state=self.state)
        index = self.cursor["Incidents"]
        if not rows or index >= len(rows):
            self.message = "Nothing selected."
            return
        set_state(self.store, rows[index]["id"], state)
        self.message = "Incident #%s marked %s." % (rows[index]["id"], state)

    def start_edit(self):
        fields = [field for field in settings_registry.fields() if field[2] != "bool"]
        index = self.cursor["Settings"]
        if index >= len(fields):
            return
        self.editing = fields[index][0]
        self.buffer = str(getattr(self.settings, self.editing, ""))

    def commit(self):
        name = self.editing
        value = self.buffer
        self.editing = None
        self.buffer = ""
        try:
            change_setting(self.store, self.settings, name, value, env_path=self.env_path)
            self.message = "%s saved." % name
        except (ValueError, TypeError) as problem:
            self.message = "Not saved: %s" % problem

    def draw(self, stdscr):
        rows, columns = stdscr.getmaxyx()
        stdscr.erase()
        if rows < MIN_ROWS or columns < MIN_COLUMNS:
            stdscr.addnstr(0, 0, "Terminal too small: %dx%d, need %dx%d. Resize, or run soc-employee-sm status." % (columns, rows, MIN_COLUMNS, MIN_ROWS), columns - 1)
            stdscr.refresh()
            return
        title = " SOC-EMPLOYEE-SM  v%s  |  %s " % (VERSION, self.settings.upstream_url)
        stdscr.addnstr(0, 0, title.ljust(columns - 1), columns - 1, curses_attr("A_REVERSE"))
        tabs = "  ".join(("[%d] %s" % (position + 1, name) if position == self.view else " %d  %s " % (position + 1, name)) for position, name in enumerate(VIEWS))
        stdscr.addnstr(1, 0, tabs, columns - 1)
        body_rows = rows - 4
        if self.view == 0:
            self.draw_incidents(stdscr, body_rows, columns)
        elif self.view == 1:
            self.draw_events(stdscr, body_rows, columns)
        elif self.view == 2:
            self.draw_sources(stdscr, body_rows, columns)
        else:
            self.draw_settings(stdscr, body_rows, columns)
        help_line = "Tab view  j/k move  h handled  i ignore  o reopen  s filter  q quit"
        if self.view == 3:
            help_line = "Tab view  j/k move  Enter change a value  q quit"
        if self.editing:
            help_line = "Editing %s: %s_  Enter save  Esc cancel" % (self.editing, self.buffer)
        stdscr.addnstr(rows - 2, 0, help_line[: columns - 1], columns - 1, curses_attr("A_REVERSE"))
        stdscr.addnstr(rows - 1, 0, (self.message or " ")[: columns - 1], columns - 1)
        stdscr.refresh()

    def draw_incidents(self, stdscr, height, columns):
        rows, total = incident_rows(self.store, state=self.state)
        header = "Incidents (%s): %d shown, %d total" % (self.state, len(rows), total)
        stdscr.addnstr(2, 0, header, columns - 1)
        start = max(0, min(self.cursor["Incidents"] - height + 4, len(rows) - height + 3))
        for offset, row in enumerate(rows[start:start + height - 3]):
            position = 3 + offset
            marker = ">" if start + offset == self.cursor["Incidents"] else " "
            text = "%s #%-4s %-8s %-11s %-9s %s" % (
                marker,
                row["id"],
                row["severity"],
                row["technique"]["id"],
                row["ip"][:15],
                row["title"][: max(10, columns - 50)],
            )
            stdscr.addnstr(position, 0, text, columns - 1)

    def draw_events(self, stdscr, height, columns):
        rows, total = event_rows(self.store, limit=200)
        stdscr.addnstr(2, 0, "Events in the last 24 hours: %d shown, %d total" % (len(rows), total), columns - 1)
        for offset, row in enumerate(rows[: height - 3]):
            position = 3 + offset
            text = "%-19s %-8s %-24s %-15s %s" % (row["ts"], row["severity"], row["rule_id"][:24], row["ip"][:15], row["path"][: max(10, columns - 72)])
            stdscr.addnstr(position, 0, text, columns - 1)

    def draw_sources(self, stdscr, height, columns):
        stdscr.addnstr(2, 0, "What is running", columns - 1)
        for offset, row in enumerate(sources_state(self.settings)):
            stdscr.addnstr(3 + offset, 0, "%-18s %-6s %s" % (row["name"], row["state"], row["detail"])[: columns - 1], columns - 1)
        latest = self.store.latest_event_ts()
        stdscr.addnstr(3 + len(sources_state(self.settings)) + 1, 0, "Last event: %s" % (latest or "none yet"), columns - 1)

    def draw_settings(self, stdscr, height, columns):
        fields = [field for field in settings_registry.fields() if field[2] != "bool"]
        stdscr.addnstr(2, 0, "Settings, Enter to change the selected one", columns - 1)
        start = max(0, self.cursor["Settings"] - height + 4)
        for offset, field in enumerate(fields[start:start + height - 3]):
            name, label, kind, _choices, _help = field
            marker = ">" if start + offset == self.cursor["Settings"] else " "
            value = getattr(self.settings, name, "")
            if kind == "secret":
                value = setup.mask(value, name)
            stdscr.addnstr(3 + offset, 0, "%s %-34s %s" % (marker, label[:34], str(value)[: max(8, columns - 40)]), columns - 1)


def curses_attr(name):
    import curses

    return getattr(curses, name)


def curses_key_enter():
    import curses

    return curses.KEY_ENTER


def render_frame(settings, store, view=0, rows=34, columns=140, env_path=""):
    screen = Screen(settings, store, env_path)
    screen.view = view
    canvas = TextCanvas(rows, columns)
    screen.draw(canvas)
    return canvas.text()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="soc-employee-sm console", description="Terminal interface with the same data as the web console.")
    parser.add_argument("--dir", default="/opt/soc-employee-sm")
    parser.add_argument("--once", action="store_true", help="print a snapshot and exit")
    parser.add_argument("--frame", action="store_true", help="print one drawn frame at the given size and exit")
    parser.add_argument("--view", type=int, default=0, choices=(0, 1, 2, 3))
    parser.add_argument("--size", default="140x34")
    args = parser.parse_args(argv)
    try:
        settings, store = open_store(args.dir)
    except Exception as problem:
        print("Cannot open the installation at %s: %s" % (args.dir, problem), file=sys.stderr)
        return 1
    env_path = str(Path(args.dir) / ".env")
    if args.frame:
        rows, _, columns = args.size.partition("x")
        print(render_frame(settings, store, args.view, int(rows), int(columns), env_path))
        return 0
    if args.once or not sys.stdout.isatty():
        print(plain_snapshot(settings, store))
        return 0
    try:
        Screen(settings, store, env_path).run()
    except Exception as problem:
        print("The terminal interface could not start (%s). Here is a snapshot instead." % problem, file=sys.stderr)
        print(plain_snapshot(settings, store))
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
