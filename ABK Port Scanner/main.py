import tkinter as tk
from tkinter import ttk, messagebox, filedialog, simpledialog
import os
import json
import csv
import threading
import socket
import webbrowser
import subprocess
from datetime import datetime
import platform
import xml.etree.ElementTree as ET # Für XML Export

try:
    from scanner import NetworkScanner 
except ImportError:
    print("Kritischer Fehler: scanner.py wurde nicht gefunden!")

class ABKPortScannerApp:
    def __init__(self, root):
        self.root = root
        self.root.title("ABK Advance Port Scanner - MASTER FINAL STANDARD")
        self.root.geometry("1600x850")
        self.root.minsize(1200, 750)
        
        # RESSOURCEN EINSTELLUNGEN
        self.scan_options = {
            "folders_printers": tk.BooleanVar(value=True),
            "http": tk.BooleanVar(value=True),
            "https": tk.BooleanVar(value=False),
            "ftp": tk.BooleanVar(value=True),
            "netbios": tk.BooleanVar(value=False),
            "users": tk.BooleanVar(value=False),
            "rdp": tk.BooleanVar(value=False),
            "datetime": tk.BooleanVar(value=False),
            "radmin": tk.BooleanVar(value=True),
            "radmin_port": tk.StringVar(value="4899")
        }
        
        self.lang_dict = {
            "Deutsch (German)": {
                "scan": "▶ SCANNER STARTEN", "stop": "⛔ STOPP", "ip_lbl": "Ziel IP:", "find": "Suche:",
                "det": " ANALYSE DETAILS", "stat": "Status", "name": "Name", "ip": "IP",
                "vend": "Hersteller", "mac": "MAC", "serv": "Dienste / Deep-Scan", "comm": "Kommentar"
            },
            "English (English)": {
                "scan": "▶ START SCANNER", "stop": "⛔ STOP", "ip_lbl": "Target IP:", "find": "Search:",
                "det": " ANALYSIS DETAILS", "stat": "Status", "name": "Name", "ip": "IP",
                "vend": "Manufacturer", "mac": "MAC", "serv": "Services / Deep-Scan", "comm": "Comment"
            }
        }
        
        self.all_data = [] 
        self.fav_file = "favorites.json"
        self.comment_file = "comments.json"
        self.favorites = self.load_data(self.fav_file, ["192.168.0.0/24"])
        self.comments = self.load_data(self.comment_file, {})
        
        self.view_online = tk.BooleanVar(value=True)
        self.view_offline = tk.BooleanVar(value=True)
        self.view_unknown = tk.BooleanVar(value=False)
        self.view_toolbar_misc = tk.BooleanVar(value=True)
        self.view_toolbar_ops = tk.BooleanVar(value=False)
        self.view_toolbar_radmin = tk.BooleanVar(value=False)
        self.lock_toolbars = tk.BooleanVar(value=True)
        self.show_details = tk.BooleanVar(value=True)
        self.current_lang = tk.StringVar(value="Deutsch (German)")

        self.scanner = NetworkScanner(self.process_results, self.set_status, self.set_progress)

        self.root.grid_rowconfigure(2, weight=1) 
        self.root.grid_columnconfigure(0, weight=1)

        self.setup_menu()
        self.setup_ui()
        self.setup_context_menu()
        
        self.tree.bind("<<TreeviewSelect>>", self.show_device_details)
        self.root.after(100, self.display_initial_hint)

    def load_data(self, file, default):
        if os.path.exists(file):
            try:
                with open(file, "r", encoding="utf-8") as f: return json.load(f)
            except: return default
        return default

    def setup_menu(self):
        self.menubar = tk.Menu(self.root)
        self.file_menu = tk.Menu(self.menubar, tearoff=0)
        self.file_menu.add_command(label="Aus Datei scannen...", command=self.import_from_file)
        self.file_menu.add_separator()
        self.file_menu.add_command(label="Laden der Favoriten...")
        self.file_menu.add_command(label="Speichern als...", accelerator="Ctrl+S", command=self.save_full_report)
        self.file_menu.add_separator()
        self.file_menu.add_command(label="Druckvorschau...", command=self.show_print_preview)
        self.file_menu.add_command(label="Drucken...", accelerator="Ctrl+P", command=self.print_report)
        self.file_menu.add_separator()
        self.file_menu.add_command(label="Beenden", accelerator="Ctrl+F4", command=self.root.quit)
        
        self.view_menu = tk.Menu(self.menubar, tearoff=0)
        self.view_menu.add_command(label="Alle erweitern")
        self.view_menu.add_command(label="Alle reduzieren")
        self.view_menu.add_separator()
        self.view_menu.add_checkbutton(label="Eingeschaltete anzeigen", variable=self.view_online)
        self.view_menu.add_checkbutton(label="Ausgeschaltete anzeigen", variable=self.view_offline)
        self.view_menu.add_checkbutton(label="Unbekannte anzeigen", variable=self.view_unknown)
        self.view_menu.add_separator()
        self.view_menu.add_checkbutton(label="Sonstiges-Werkzeugleiste anzeigen", variable=self.view_toolbar_misc)
        self.view_menu.add_checkbutton(label="Vorgangs-Werkzeugleiste anzeigen", variable=self.view_toolbar_ops)
        self.view_menu.add_checkbutton(label="Radmin-Werkzeugleiste anzeigen", variable=self.view_toolbar_radmin)
        self.view_menu.add_separator()
        self.view_menu.add_checkbutton(label="Werkzeugleisten sperren", variable=self.lock_toolbars)
        self.view_menu.add_separator()
        self.view_menu.add_checkbutton(label="Zeigt die Detailansicht an", variable=self.show_details, command=self.toggle_details)

        self.settings_menu = tk.Menu(self.menubar, tearoff=0)
        self.settings_menu.add_command(label="Optionen...", command=self.open_options_dialog)
        self.settings_menu.add_separator()
        self.lang_menu = tk.Menu(self.settings_menu, tearoff=0)
        for l in ["Deutsch (German)", "English (English)"]: 
            self.lang_menu.add_radiobutton(label=l, variable=self.current_lang, value=l, command=self.change_language)
        self.settings_menu.add_cascade(label="Sprache", menu=self.lang_menu)

        self.menubar.add_cascade(label="Datei", menu=self.file_menu)
        self.menubar.add_cascade(label="Nur Ansicht", menu=self.view_menu)
        self.menubar.add_cascade(label="Einstellungen", menu=self.settings_menu)
        self.menubar.add_command(label="Hilfe")
        self.root.config(menu=self.menubar)

    def setup_ui(self):
        # Toolbar oben
        self.toolbar = tk.Frame(self.root, bg="#f0f0f0", height=45, bd=1, relief=tk.RAISED)
        self.toolbar.grid(row=0, column=0, sticky="ew")
        self.toolbar.pack_propagate(False)

        # Start Button
        self.btn_scan = tk.Button(self.toolbar, text="▶ SCANNER STARTEN", command=self.on_scan_click, bg="white", fg="black", relief=tk.GROOVE, padx=15, font=("Segoe UI", 9, "bold"))
        self.btn_scan.pack(side=tk.LEFT, padx=5, pady=5)
        
        # NEU: Stopp Button
        self.btn_stop = tk.Button(self.toolbar, text="⛔ STOPP", command=self.on_stop_click, bg="white", fg="#c0392b", relief=tk.GROOVE, padx=15, font=("Segoe UI", 9, "bold"))
        self.btn_stop.pack(side=tk.LEFT, padx=5, pady=5)
        
        tk.Label(self.toolbar, text="|", fg="#ccc", bg="#f0f0f0").pack(side=tk.LEFT, padx=2)
        tk.Button(self.toolbar, text="IP", fg="#0056b3", font=("Segoe UI", 10, "bold"), bg="#f0f0f0", relief=tk.FLAT).pack(side=tk.LEFT, padx=5)
        tk.Button(self.toolbar, text="C", fg="#d35400", font=("Segoe UI", 10, "bold"), bg="#f0f0f0", relief=tk.FLAT, command=self.clear_all).pack(side=tk.LEFT, padx=5)
        tk.Button(self.toolbar, text="📊", command=self.show_statistics, bg="#f0f0f0", relief=tk.FLAT, font=("Segoe UI", 12)).pack(side=tk.LEFT, padx=5)

        # Input Bar
        self.input_bar = tk.Frame(self.root, bg="#f0f0f0", height=50, bd=1, relief=tk.SUNKEN)
        self.input_bar.grid(row=1, column=0, sticky="ew")
        self.lbl_target = tk.Label(self.input_bar, text="Ziel IP:", bg="#f0f0f0")
        self.lbl_target.pack(side=tk.LEFT, padx=(10, 2))
        self.ip_entry = tk.Entry(self.input_bar, width=20, font=("Segoe UI", 10))
        self.ip_entry.insert(0, "192.168.0.0/24"); self.ip_entry.pack(side=tk.LEFT, padx=5, pady=12)
        tk.Button(self.input_bar, text="⭐", command=self.add_fav, bg="#f0f0f0", relief=tk.FLAT).pack(side=tk.LEFT)
        self.fav_combo = ttk.Combobox(self.input_bar, values=self.favorites, width=25, state="readonly"); self.fav_combo.pack(side=tk.LEFT, padx=5)
        self.fav_combo.bind("<<ComboboxSelected>>", lambda e: (self.ip_entry.delete(0, tk.END), self.ip_entry.insert(0, self.fav_combo.get())))
        self.lbl_search = tk.Label(self.input_bar, text="Suche:", bg="#f0f0f0")
        self.lbl_search.pack(side=tk.LEFT, padx=(15, 2))
        self.search_entry = tk.Entry(self.input_bar, width=25); self.search_entry.pack(side=tk.LEFT, padx=5); self.search_entry.bind("<KeyRelease>", self.filter_list)

        self.paned = tk.PanedWindow(self.root, orient=tk.HORIZONTAL, sashwidth=4, bg="#cccccc")
        self.paned.grid(row=2, column=0, sticky="nsew", padx=2, pady=2)
        
        self.tree = ttk.Treeview(self.paned, columns=("s", "n", "i", "v", "m", "p", "k"), show="headings")
        self.update_tree_headers()
        self.paned.add(self.tree, width=1100)

        # Detail Bereich
        self.detail_container = tk.Frame(self.paned, bg="white", relief=tk.SUNKEN, bd=1)
        self.paned.add(self.detail_container, width=450)
        self.detail_header = tk.Frame(self.detail_container, bg="#e8e8e8", height=35)
        self.detail_header.pack(side=tk.TOP, fill=tk.X)
        self.lbl_det_title = tk.Label(self.detail_header, text=" ANALYSE DETAILS", bg="#e8e8e8", font=("Segoe UI", 9, "bold"))
        self.lbl_det_title.pack(side=tk.LEFT, padx=5)
        
        # Speicher Button HIER nutzt jetzt save_full_report für CSV/JSON/XML
        tk.Button(self.detail_header, text="💾", bg="#e8e8e8", relief=tk.FLAT, command=self.save_full_report).pack(side=tk.RIGHT, padx=2)
        tk.Button(self.detail_header, text="🖨️", bg="#e8e8e8", relief=tk.FLAT, command=self.print_analysis).pack(side=tk.RIGHT, padx=2)
        
        self.detail_info = tk.Text(self.detail_container, bg="white", font=("Segoe UI", 10), state=tk.DISABLED, padx=15, pady=15); self.detail_info.pack(fill=tk.BOTH, expand=True)

        self.footer = tk.Frame(self.root, bg="#f0f0f0")
        self.footer.grid(row=3, column=0, sticky="ew")
        self.progress = ttk.Progressbar(self.footer, mode='determinate'); self.progress.pack(fill=tk.X, padx=5, pady=2)
        self.status_var = tk.StringVar(value=" System bereit."); tk.Label(self.footer, textvariable=self.status_var, anchor="w").pack(fill=tk.X)

    def on_stop_click(self):
        # Hier Logik zum Abbrechen des Scans einfügen (abhängig von scanner.py)
        self.set_status("Scan-Abbruch angefordert...")
        # Beispiel: self.scanner.stop_scan() falls vorhanden

    def save_full_report(self):
        items = self.tree.get_children()
        if not items:
            messagebox.showwarning("Speichern", "Keine Scandaten zum Exportieren vorhanden.")
            return

        path = filedialog.asksaveasfilename(
            defaultextension=".csv",
            filetypes=[
                ("CSV-Datei (Trennzeichen ;)", "*.csv"),
                ("JSON-Datei", "*.json"),
                ("XML-Datei", "*.xml")
            ]
        )
        if not path: return

        header = ["Status", "Name", "IP", "Hersteller", "MAC", "Dienste", "Kommentar"]
        data = [self.tree.item(item)['values'] for item in items]

        try:
            if path.endswith(".csv"):
                with open(path, "w", newline="", encoding="utf-8") as f:
                    writer = csv.writer(f, delimiter=";")
                    writer.writerow(header)
                    writer.writerows(data)
            elif path.endswith(".json"):
                json_out = [dict(zip(header, row)) for row in data]
                with open(path, "w", encoding="utf-8") as f:
                    json.dump(json_out, f, indent=4, ensure_ascii=False)
            elif path.endswith(".xml"):
                root = ET.Element("NetworkScanReport")
                root.set("date", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
                for row in data:
                    device = ET.SubElement(root, "Device")
                    for h, v in zip(header, row):
                        tag = h.split(" ")[0].replace("/", "") 
                        field = ET.SubElement(device, tag)
                        field.text = str(v)
                tree_xml = ET.ElementTree(root)
                tree_xml.write(path, encoding="utf-8", xml_declaration=True)

            messagebox.showinfo("Erfolg", f"Bericht wurde als {os.path.basename(path)} gespeichert.")
        except Exception as e:
            messagebox.showerror("Fehler", f"Speichern fehlgeschlagen: {e}")

    def open_options_dialog(self):
        opt_win = tk.Toplevel(self.root)
        opt_win.title("Optionen")
        opt_win.geometry("600x500")
        opt_win.transient(self.root)
        opt_win.grab_set()
        main_frame = tk.Frame(opt_win, bg="white")
        main_frame.pack(fill=tk.BOTH, expand=True)
        sidebar = tk.Frame(main_frame, width=150, bg="#f0f0f0", bd=1, relief=tk.SOLID)
        sidebar.pack(side=tk.LEFT, fill=tk.Y)
        tk.Label(sidebar, text="Leistung", bg="#f0f0f0", anchor="w", padx=10, pady=5).pack(fill=tk.X)
        tk.Label(sidebar, text="Ressourcen", bg="#cce8ff", anchor="w", padx=10, pady=5).pack(fill=tk.X)
        tk.Label(sidebar, text="Sonstiges", bg="#f0f0f0", anchor="w", padx=10, pady=5).pack(fill=tk.X)
        content = tk.Frame(main_frame, bg="white", padx=20, pady=20)
        content.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        tk.Label(content, text="Scannen nach Ressourcen:", font=("Segoe UI", 9, "bold"), bg="white").pack(anchor="w", pady=(0, 10))
        tk.Checkbutton(content, text="Freigegebene Ordner und Drucker", variable=self.scan_options["folders_printers"], bg="white").pack(anchor="w")
        tk.Checkbutton(content, text="HTTP", variable=self.scan_options["http"], bg="white").pack(anchor="w")
        tk.Checkbutton(content, text="HTTPS", variable=self.scan_options["https"], bg="white").pack(anchor="w")
        tk.Checkbutton(content, text="FTP", variable=self.scan_options["ftp"], bg="white").pack(anchor="w")
        tk.Checkbutton(content, text="NetBIOS-Gruppe", variable=self.scan_options["netbios"], bg="white").pack(anchor="w")
        tk.Checkbutton(content, text="Angemeldeten Benutzernamen", variable=self.scan_options["users"], bg="white").pack(anchor="w")
        tk.Checkbutton(content, text="RDP", variable=self.scan_options["rdp"], bg="white").pack(anchor="w")
        tk.Checkbutton(content, text="Datum, Uhrzeit und Zeitzone", variable=self.scan_options["datetime"], bg="white").pack(anchor="w")
        radmin_frame = tk.LabelFrame(content, text="Radmin:", bg="white", padx=10, pady=5)
        radmin_frame.pack(fill=tk.X, pady=10)
        tk.Checkbutton(radmin_frame, text="Radmin aktivieren", variable=self.scan_options["radmin"], bg="white").grid(row=0, column=0, columnspan=2, sticky="w")
        tk.Label(radmin_frame, text="Anschluss 1", bg="white").grid(row=1, column=0, sticky="w")
        tk.Entry(radmin_frame, textvariable=self.scan_options["radmin_port"], width=10).grid(row=1, column=1, sticky="w", padx=5)
        btn_frame = tk.Frame(opt_win, pady=10)
        btn_frame.pack(side=tk.BOTTOM, fill=tk.X)
        tk.Button(btn_frame, text="Abbrechen", command=opt_win.destroy, width=10).pack(side=tk.RIGHT, padx=10)
        tk.Button(btn_frame, text="OK", command=opt_win.destroy, width=10, bg="#e1e1e1").pack(side=tk.RIGHT)

    def on_scan_click(self):
        target = self.ip_entry.get().strip()
        if not target:
            messagebox.showwarning("Eingabe", "Bitte Ziel-IP eingeben.")
            return
        self.tree.delete(*self.tree.get_children())
        self.progress["value"] = 0
        self.set_status(f"Scan initialisiert für {target}...")
        threading.Thread(target=self._execute_scan, args=(target,), daemon=True).start()

    def _execute_scan(self, target):
        try:
            self.scanner.run_scan(target)
            self.root.after(0, lambda: (self.set_status("Scan abgeschlossen."), self.progress.configure(value=100)))
        except Exception as e:
            self.root.after(0, lambda: self.set_status(f"Fehler: {e}"))

    def process_results(self, data):
        def update_ui():
            for d in data:
                ip = d.get("ip", "")
                if not ip: continue
                item_id = None
                for item in self.tree.get_children():
                    if self.tree.item(item)['values'][2] == ip:
                        item_id = item
                        break
                values = ("🖥️ Online", d.get("name", "Gerät"), ip, d.get("vendor", "N/A"), d.get("mac", "N/A"), d.get("services", ""), self.comments.get(ip, ""))
                if item_id: self.tree.item(item_id, values=values)
                else: self.tree.insert("", "end", values=values)
        self.root.after(0, update_ui)

    def set_progress(self, v): self.root.after(0, lambda: self.progress.configure(value=v))
    def set_status(self, t): self.root.after(0, lambda: self.status_var.set(f" {t}"))

    def show_device_details(self, event):
        selected = self.tree.selection()
        if not selected: return
        vals = self.tree.item(selected[0])['values']
        detail_text = (f"🔍 DEEP-SCAN ANALYSE BERICHT\n{'='*40}\nZeitpunkt:     {datetime.now().strftime('%d.%m.%Y - %H:%M:%S')}\n\n📍 Name:       {vals[1]}\n🌐 IP:         {vals[2]}\n🏗️ Hersteller: {vals[3]}\n🆔 MAC:        {vals[4]}\n\n🛠️ GEFUNDENE DIENSTE / PORTS:\n   {vals[5]}\n\n{'='*40}\nSTATUS: Das Gerät antwortet und ist aktiv.")
        self.detail_info.config(state=tk.NORMAL); self.detail_info.delete("1.0", tk.END); self.detail_info.insert(tk.END, detail_text); self.detail_info.config(state=tk.DISABLED)

    def display_initial_hint(self):
        self.detail_info.config(state=tk.NORMAL); self.detail_info.delete("1.0", tk.END); self.detail_info.insert(tk.END, "💡 HINWEIS:\n\nKlicken Sie auf ein Gerät in der Liste, um hier die Analyseergebnisse zu sehen."); self.detail_info.config(state=tk.DISABLED)

    def save_analysis_to_file(self):
        content = self.detail_info.get("1.0", tk.END).strip()
        if not content or "💡 HINWEIS" in content: return
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Textdatei", "*.txt")])
        if path:
            with open(path, "w", encoding="utf-8") as f: f.write(content)

    def print_analysis(self):
        content = self.detail_info.get("1.0", tk.END).strip()
        if not content or "💡 HINWEIS" in content: return
        with open("print_job.txt", "w", encoding="utf-8") as f: f.write(content)
        if platform.system() == "Windows": os.startfile("print_job.txt", "print")

    def change_language(self):
        lang = self.current_lang.get()
        if lang in self.lang_dict:
            d = self.lang_dict[lang]; self.btn_scan.config(text=d["scan"]); self.btn_stop.config(text=d["stop"]); self.lbl_target.config(text=d["ip_lbl"]); self.lbl_search.config(text=d["find"]); self.lbl_det_title.config(text=d["det"]); self.update_tree_headers()

    def update_tree_headers(self):
        lang = self.current_lang.get(); d = self.lang_dict.get(lang, self.lang_dict["Deutsch (German)"])
        cols = [("s", d["stat"], 80), ("n", d["name"], 150), ("i", d["ip"], 120), ("v", d["vend"], 140), ("m", d["mac"], 140), ("p", d["serv"], 350), ("k", d["comm"], 200)]
        for id, txt, w in cols: self.tree.heading(id, text=txt); self.tree.column(id, width=w)

    def setup_context_menu(self):
        self.context_menu = tk.Menu(self.root, tearoff=0)
        self.context_menu.add_command(label="Ping", command=lambda: self.run_cmd("ping -t"))
        self.context_menu.add_command(label="Tracert", command=lambda: self.run_cmd("tracert"))
        self.context_menu.add_separator()
        self.context_menu.add_command(label="HTTP", command=lambda: self.open_web("http"))
        self.context_menu.add_command(label="HTTPS", command=lambda: self.open_web("https"))
        self.context_menu.add_command(label="RDP", command=lambda: self.run_cmd("mstsc /v:"))
        self.tree.bind("<Button-3>", lambda e: (self.tree.selection_set(self.tree.identify_row(e.y)), self.context_menu.post(e.x_root, e.y_root)) if self.tree.identify_row(e.y) else None)

    def toggle_details(self):
        if self.show_details.get(): self.paned.add(self.detail_container, width=450)
        else: self.paned.forget(self.detail_container)

    def open_web(self, p):
        s = self.tree.selection()
        if s: webbrowser.open(f"{p}://{self.tree.item(s[0], 'values')[2]}")

    def clear_all(self): self.tree.delete(*self.tree.get_children())
    def show_statistics(self): pass
    def import_from_file(self): pass
    def show_print_preview(self): pass
    def print_report(self): pass

    def run_cmd(self, c):
        s = self.tree.selection()
        if s:
            ip = self.tree.item(s[0], 'values')[2]
            if "mstsc" in c: subprocess.Popen(f"{c}{ip}", shell=True)
            else: subprocess.Popen(f"start cmd /k {c} {ip}", shell=True)

    def add_fav(self):
        fav = self.ip_entry.get()
        if fav not in self.favorites:
            self.favorites.append(fav); self.fav_combo['values'] = self.favorites
            with open(self.fav_file, "w") as f: json.dump(self.favorites, f)

    def filter_list(self, e):
        query = self.search_entry.get().lower()
        for item in self.tree.get_children():
            if query in str(self.tree.item(item)['values']).lower(): self.tree.reattach(item, '', 'end')
            else: self.tree.detach(item)

if __name__ == "__main__":
    root = tk.Tk(); app = ABKPortScannerApp(root); root.mainloop()