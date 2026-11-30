import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

import heuristics
import quarantine
import scanner


class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        root.title("Virus Protector")
        root.geometry("900x500")
        self.q: "queue.Queue" = queue.Queue()
        self.path = tk.StringVar()
        self.status = tk.StringVar(value="Ready")

        top = ttk.Frame(root, padding=8)
        top.pack(fill="x")
        ttk.Entry(top, textvariable=self.path).pack(side="left", fill="x", expand=True)
        ttk.Button(top, text="Browse...", command=self.browse).pack(side="left", padx=4)
        self.scan_btn = ttk.Button(top, text="Scan", command=self.start_scan)
        self.scan_btn.pack(side="left")

        self.stop_btn = ttk.Button(
            top, text="Stop", command=self.stop_scan, state="disabled"
        )
        self.stop_btn.pack(side="left", padx=4)
        self.stop_event = threading.Event()
        self.scan_thread = None

        cols = ("file", "method", "details")
        self.tree = ttk.Treeview(
            root, columns=cols, show="headings", selectmode="extended"
        )
        for col, title, width in zip(
            cols, ("File", "Method", "Details"), (350, 90, 440)
        ):
            self.tree.heading(col, text=title)
            self.tree.column(col, width=width)
        self.tree.pack(fill="both", expand=True, padx=8)

        bottom = ttk.Frame(root, padding=8)
        bottom.pack(fill="x")
        ttk.Button(bottom, text="Quarantine selected", command=self.isolate).pack(
            side="left"
        )
        ttk.Button(bottom, text="Quarantine...", command=self.show_quarantine).pack(
            side="left", padx=4
        )
        ttk.Label(bottom, textvariable=self.status).pack(side="right")
        self.poll()

    def browse(self):
        d = filedialog.askdirectory()
        if d:
            self.path.set(d)

    def start_scan(self):
        if not self.path.get():
            messagebox.showwarning("Virus Protector", "Select a directory")
            return
        if self.scan_thread and self.scan_thread.is_alive():
            return

        self.stop_event.clear()

        self.status.set("Scanning... Files scanned: 0")

        self.scan_btn.config(state="disabled")
        self.stop_btn.config(state="normal")

        self.scan_thread = threading.Thread(
            target=self.worker, args=(self.path.get(), self.stop_event), daemon=True
        )

        self.scan_thread.start()

    def stop_scan(self):
        if self.scan_thread and self.scan_thread.is_alive():
            self.stop_event.set()
            self.stop_btn.config(state="disabled")
            self.status.set("Stopping scan...")

    def worker(self, path, stop_event):
        n = 0

        try:
            db = scanner.load_signatures()

            for p in scanner.iter_files(path):
                if stop_event.is_set():
                    break

                n += 1

                det = scanner.scan_file(p, db)
                if det:
                    self.q.put(("hit", str(p), "Signature", det.reason))
                else:
                    res = heuristics.analyze_file(p)

                    if res.score >= 30:
                        self.q.put(
                            (
                                "hit",
                                str(p),
                                "Heuristic",
                                f"{res.verdict} ({res.score}): "
                                + "; ".join(res.reasons),
                            )
                        )

                if n == 1 or n % 10 == 0:
                    self.q.put(("progress", n))

            if stop_event.is_set():
                self.q.put(("stopped", n))
            else:
                self.q.put(("done", n))

        except Exception as e:
            self.q.put(("error", str(e)))

    def _add_detection(self, path, method, details):
        path = str(path)
        for item in self.tree.get_children():
            values = self.tree.item(item, "values")

            if values[0] == path and values[1] == method:
                self.tree.item(item, values=(path, method, details))
                return

        self.tree.insert("", "end", values=(path, method, details))

    def poll(self):
        try:
            while True:
                kind, *data = self.q.get_nowait()
                if kind == "hit":
                    self._add_detection(*data)
                elif kind == "progress":
                    self.status.set(f"Files scanned: {data[0]}")
                elif kind == "done":
                    detections = len(self.tree.get_children())

                    self.status.set(
                        f"Done. Files scanned: {data[0]}, " f"detections: {detections}"
                    )

                    self.scan_btn.config(state="normal")
                    self.stop_btn.config(state="disabled")
                    self.scan_thread = None
                elif kind == "stopped":
                    detections = len(self.tree.get_children())

                    self.status.set(
                        f"Stopped. Files scanned: {data[0]}, "
                        f"detections: {detections}"
                    )

                    self.scan_btn.config(state="normal")
                    self.stop_btn.config(state="disabled")
                    self.scan_thread = None
                elif kind == "error":
                    self.status.set("Scan failed")
                    self.scan_btn.config(state="normal")
                    self.scan_thread = None
                    messagebox.showerror("Scan error", data[0])

        except queue.Empty:
            pass

        self.root.after(100, self.poll)

    def isolate(self):
        for item in self.tree.selection():
            path, method, details = self.tree.item(item, "values")
            digest = scanner.file_hash(path)
            try:
                quarantine.quarantine_file(path, f"{method}: {details}", digest)
                self.tree.delete(item)
            except OSError as e:
                messagebox.showerror("Error", f"{path}\n{e}")

    def show_quarantine(self):
        win = tk.Toplevel(self.root)
        win.title("Quarantine")
        win.geometry("700x300")

        tree = ttk.Treeview(win, columns=("id", "path", "reason"), show="headings")
        for col, title in zip(
            ("id", "path", "reason"), ("ID", "Original path", "Reason")
        ):
            tree.heading(col, text=title)
        tree.pack(fill="both", expand=True, padx=8, pady=8)

        def refresh():
            tree.delete(*tree.get_children())
            for qid, e in quarantine.list_items().items():
                tree.insert("", "end", values=(qid, e["original_path"], e["reason"]))

        def restore_selected():
            entries = quarantine.list_items()

            for item in tree.selection():
                qid = tree.item(item, "values")[0]
                entry = entries.get(qid)
                if not entry:
                    continue

                reason = entry.get("reason", "")
                try:

                    restored_path = quarantine.restore(qid)

                    if ":" in reason:
                        method, details = reason.split(":", 1)
                        method = method.strip()
                        details = details.strip()
                    else:
                        method = "Restored"
                        details = reason

                    self._add_detection(str(restored_path), method, details)

                except Exception as e:
                    messagebox.showerror(
                        "Restore error",
                        f"{entry.get('original_path', qid)}\n{e}",
                    )

            refresh()

        def delete_selected():
            for item in tree.selection():
                qid = tree.item(item, "values")[0]
                try:
                    quarantine.delete(qid)
                except Exception as e:
                    messagebox.showerror("Delete error", str(e))
            refresh()

        bar = ttk.Frame(win)
        bar.pack(fill="x", padx=8, pady=(0, 8))

        ttk.Button(bar, text="Restore", command=restore_selected).pack(side="left")

        ttk.Button(bar, text="Delete", command=delete_selected).pack(
            side="left", padx=4
        )

        refresh()


def run():
    root = tk.Tk()
    App(root)
    root.mainloop()


if __name__ == "__main__":
    run()
