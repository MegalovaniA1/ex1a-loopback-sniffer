"""经典 PCAP 文件查看器。运行方式：python viewer.py [文件名]"""

import argparse
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from packets import decode_frame, iter_pcap, matches


BG = "#eef2f4"
PAPER = "#ffffff"
INK = "#182b33"
MUTED = "#49616a"
TEAL = "#006661"
SANS = "Microsoft YaHei UI"
MONO = "Consolas"
PAGE_SIZE = 120


def endpoint(address, port):
    if port is None:
        return address or "—"
    return f"{address}:{port}"


def hexdump(frame):
    for offset in range(0, len(frame), 16):
        part = frame[offset:offset + 16]
        hexes = " ".join(f"{byte:02x}" for byte in part)
        chars = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in part)
        yield f"{offset:04x}   {hexes:<47}   {chars}"


class PacketViewer:
    def __init__(self, window):
        self.window = window
        self.records = []
        self.matches = []
        self.page = 0
        self.window.title("网络嗅探器 · 抓包查看")
        self.window.geometry("1200x730")
        self.window.minsize(840, 600)
        self.window.configure(bg=BG)
        style = ttk.Style(window)
        style.theme_use("clam")
        style.configure(".", font=(SANS, 10))
        style.configure("Treeview", font=(MONO, 11), rowheight=26, borderwidth=0,
                        background=PAPER, fieldbackground=PAPER, foreground=INK)
        style.configure("Treeview.Heading", font=(SANS, 9, "bold"), padding=(5, 7),
                        background="#e0e9ec", foreground=INK, relief="flat")
        style.map("Treeview", background=[("selected", "#c0e4df")],
                  foreground=[("selected", "#103e3b")])
        style.configure("TButton", padding=(10, 4))
        style.configure("Open.TButton", font=(SANS, 10, "bold"), padding=(13, 6))
        style.configure("TCombobox", padding=3)
        self.filename = tk.StringVar(value="尚未打开文件")
        self.protocol = tk.StringVar(value="全部")
        self.port = tk.StringVar()
        self.count = tk.StringVar(value="0 / 0 帧")
        self.page_info = tk.StringVar()
        self.selection = tk.StringVar(value="选择一帧查看字段")
        self.fields = tk.StringVar()

        header = tk.Frame(window, bg="#17383f", padx=23, pady=10)
        header.pack(fill="x")
        tk.Label(header, text="网络嗅探器", font=(SANS, 20, "bold"),
                 fg="white", bg=header["bg"]).pack(side="left")
        tk.Label(header, textvariable=self.filename, font=(SANS, 10), fg="#bcd6d7",
                 bg=header["bg"], padx=20).pack(side="left")
        ttk.Button(header, text="打开 PCAP…", style="Open.TButton",
                   command=self.choose).pack(side="right")

        body = tk.Frame(window, bg=BG, padx=18, pady=10)
        body.pack(fill="both", expand=True)
        filters = tk.Frame(body, bg=BG)
        filters.pack(fill="x", pady=(0, 9))
        self._label(filters, "协议").pack(side="left", padx=(1, 6))
        self.combo = ttk.Combobox(filters, state="readonly", width=8,
                                  textvariable=self.protocol, values=["全部"])
        self.combo.pack(side="left")
        self.combo.bind("<<ComboboxSelected>>", lambda _: self.apply_filters())
        self._label(filters, "端口").pack(side="left", padx=(17, 6))
        self.port_entry = ttk.Entry(filters, width=9, textvariable=self.port, font=(MONO, 12))
        self.port_entry.pack(side="left")
        self.port_entry.bind("<Return>", lambda _: self.apply_filters())
        self.apply_button = ttk.Button(filters, text="筛选", command=self.apply_filters)
        self.apply_button.pack(side="left", padx=(8, 4))
        self.clear_button = ttk.Button(filters, text="重置", command=self.reset)
        self.clear_button.pack(side="left")
        tk.Label(filters, textvariable=self.count, bg=BG, fg=TEAL,
                 font=(SANS, 11, "bold")).pack(side="right")

        box = tk.Frame(body, bg=PAPER)
        box.pack(fill="both", expand=True)
        columns = [("number", "序号", 50), ("time", "相对时间 / s", 106),
                   ("src", "源地址与端口", 172), ("dst", "目的地址与端口", 172),
                   ("proto", "协议", 65), ("length", "帧长 / B", 78),
                   ("info", "摘要", 255)]
        self.tree = ttk.Treeview(box, columns=[c[0] for c in columns], show="headings",
                                 selectmode="browse", height=6)
        for name, caption, width in columns:
            self.tree.heading(name, text=caption, anchor="w")
            self.tree.column(name, anchor="w", width=width, minwidth=min(width, 48),
                             stretch=name == "info")
        self.tree.tag_configure("even", background="#f5f8f9")
        scroll = ttk.Scrollbar(box, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", expand=True, fill="both")
        scroll.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", lambda _: self.show_details())

        pager = tk.Frame(body, bg=BG)
        pager.pack(fill="x", pady=4)
        self._label(pager, "按捕获顺序排列").pack(side="left")
        self.forward = ttk.Button(pager, text="下一页", command=lambda: self.change_page(1))
        self.forward.pack(side="right")
        tk.Label(pager, textvariable=self.page_info, bg=BG, fg=MUTED,
                 font=(MONO, 10)).pack(side="right", padx=8)
        self.back = ttk.Button(pager, text="上一页", command=lambda: self.change_page(-1))
        self.back.pack(side="right")

        details = tk.Frame(body, bg=PAPER)
        details.pack(fill="x")
        meta = tk.Frame(details, bg=PAPER, padx=13, pady=9, width=345, height=177)
        meta.pack(side="left", fill="y")
        meta.pack_propagate(False)
        tk.Label(meta, textvariable=self.selection, anchor="w", bg=PAPER, fg=INK,
                 font=(SANS, 12, "bold")).pack(fill="x")
        tk.Label(meta, textvariable=self.fields, anchor="nw", justify="left", bg=PAPER,
                 fg=INK, font=(SANS, 10), wraplength=320).pack(fill="both", expand=True, pady=(4, 0))
        raw = tk.Frame(details, bg="#193438", padx=12, pady=9)
        raw.pack(side="left", fill="both", expand=True)
        tk.Label(raw, text="原始字节", anchor="w", bg=raw["bg"], fg="#d2e6e1",
                 font=(SANS, 11, "bold")).pack(fill="x")
        hex_box = tk.Frame(raw, bg=raw["bg"])
        hex_box.pack(fill="both", expand=True)
        self.hex_text = tk.Text(hex_box, bg=raw["bg"], fg="#e1f3ee", font=(MONO, 10),
                                relief="flat", wrap="none", width=45, height=6, state="disabled")
        xbar = ttk.Scrollbar(hex_box, orient="horizontal", command=self.hex_text.xview)
        ybar = ttk.Scrollbar(hex_box, orient="vertical", command=self.hex_text.yview)
        self.hex_text.configure(xscrollcommand=xbar.set, yscrollcommand=ybar.set)
        hex_box.grid_columnconfigure(0, weight=1)
        hex_box.grid_rowconfigure(0, weight=1)
        self.hex_text.grid(row=0, column=0, sticky="nsew")
        ybar.grid(row=0, column=1, sticky="ns")
        xbar.grid(row=1, column=0, sticky="ew")
        self.reset()
        window.bind("<Control-o>", lambda _: self.choose())

    @staticmethod
    def _label(parent, caption):
        return tk.Label(parent, text=caption, fg=MUTED, bg=BG, font=(SANS, 10))

    def choose(self):
        path = filedialog.askopenfilename(parent=self.window, title="选择抓包文件",
                                          filetypes=[("经典 PCAP", "*.pcap *.cap"),
                                                     ("全部文件", "*")])
        if path:
            self.load(path)

    def load(self, path):
        try:
            records = [(t, raw, wire, decode_frame(raw)) for t, raw, wire in iter_pcap(path)]
        except (OSError, ValueError) as exc:
            messagebox.showerror("无法打开抓包文件", str(exc), parent=self.window)
            return
        self.records = records
        self.filename.set(Path(path).name)
        self.combo.configure(values=["全部", *sorted({item[3]["proto"] for item in records})])
        self.reset()

    def reset(self):
        self.protocol.set("全部")
        self.port.set("")
        self.apply_filters()

    def apply_filters(self):
        value = self.port.get().strip()
        if value and not (value.isascii() and value.isdigit() and len(value) <= 5
                          and 0 <= int(value) <= 65535):
            messagebox.showwarning("端口格式有误", "请输入 0 至 65535 之间的端口号。",
                                   parent=self.window)
            return
        port = int(value) if value else None
        proto = None if self.protocol.get() == "全部" else self.protocol.get()
        self.matches = [i for i, (_, _, _, p) in enumerate(self.records)
                        if matches(p, proto, port)]
        self.count.set(f"显示 {len(self.matches)} / {len(self.records)} 帧")
        self.page = 0
        self.draw_page()

    def change_page(self, step):
        self.page += step
        self.draw_page()

    def draw_page(self):
        self.tree.delete(*self.tree.get_children())
        start = self.page * PAGE_SIZE
        for row, index in enumerate(self.matches[start:start + PAGE_SIZE]):
            t, _, wire, p = self.records[index]
            values = (index + 1, f"{t - self.records[0][0]:.6f}",
                      endpoint(p["src"], p["sport"]), endpoint(p["dst"], p["dport"]),
                      p["proto"], wire, p["info"])
            self.tree.insert("", "end", iid=str(index), values=values,
                             tags=("even",) if row % 2 else ())
        pages = (len(self.matches) + PAGE_SIZE - 1) // PAGE_SIZE
        self.page_info.set(f"{self.page + 1 if pages else 0} / {pages}")
        self.back.configure(state="normal" if self.page > 0 else "disabled")
        self.forward.configure(state="normal" if self.page + 1 < pages else "disabled")
        rows = self.tree.get_children()
        if rows:
            self.tree.selection_set(rows[0])
            self.tree.focus(rows[0])
        self.show_details()

    def show_details(self):
        chosen = self.tree.selection()
        self.hex_text.configure(state="normal")
        self.hex_text.delete("1.0", "end")
        if chosen:
            index = int(chosen[0])
            _, raw, wire, p = self.records[index]
            self.selection.set(f"第 {index + 1} 帧    {p['proto']}")
            self.fields.set(f"源　　{endpoint(p['src'], p['sport'])}\n"
                            f"目的　{endpoint(p['dst'], p['dport'])}\n"
                            f"帧长 {wire} B　已捕获 {len(raw)} B\n{p['info']}")
            self.hex_text.insert("end", "\n".join(hexdump(raw)))
        else:
            self.selection.set("无选中帧")
            self.fields.set("")
        self.hex_text.configure(state="disabled")
        self.hex_text.xview_moveto(0)
        self.hex_text.yview_moveto(0)


def main():
    parser = argparse.ArgumentParser(description="在图形界面中查看经典以太网 PCAP")
    parser.add_argument("file", nargs="?", help="可选的 PCAP 文件")
    args = parser.parse_args()
    window = tk.Tk()
    viewer = PacketViewer(window)
    if args.file:
        viewer.load(args.file)
    window.mainloop()


if __name__ == "__main__":
    main()
