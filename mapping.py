"""Descoberta local de dispositivos e exportação do inventário."""
import csv
import ipaddress
from pathlib import Path
from queue import Empty, Queue
import re
import shutil
import subprocess
from threading import Thread
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
import xml.etree.ElementTree as ET

COLUMNS = ("IP", "Estado", "Tipo", "Nome do dispositivo", "Fabricante", "MAC", "Descrição / ramal")
ACTIVE, UNKNOWN = "Detectado", "Sem resposta"
PHONE, POSSIBLE, OTHER, UNCLASSIFIED = "Ramal", "Possível ramal", "Outro dispositivo", "Não identificado"
PHONE_HINT = re.compile(r"yealink|fanvil|snom|grandstream|polycom|ip[-_ ]?phone|ramal|(?:^|[.\-_])sip(?:[.\-_]|$)", re.I)


def parse_network(value):
    try:
        network = ipaddress.IPv4Network(value.strip(), strict=False)
        if "/" not in value or network.num_addresses > 4096:
            raise ValueError
    except ValueError:
        raise ValueError("Informe uma rede IPv4 em CIDR entre /20 e /32, como 192.168.1.0/24.") from None
    return network


def inventory(network, document):
    detected = {}
    for host in ET.fromstring(document).findall("host"):
        status = host.find("status")
        address = host.find("address[@addrtype='ipv4']")
        if status is None or status.get("state") != "up" or address is None:
            continue
        name = host.find("hostnames/hostname")
        mac = host.find("address[@addrtype='mac']")
        hostname = name.get("name", "") if name is not None else ""
        vendor = mac.get("vendor", "") if mac is not None else ""
        kind = POSSIBLE if PHONE_HINT.search(f"{hostname} {vendor}") else UNCLASSIFIED
        ip = address.get("addr")
        detected[ip] = (ip, ACTIVE, kind, hostname, vendor, mac.get("addr", "") if mac is not None else "", "")
    return [
        detected.get(str(ip), (str(ip), UNKNOWN, UNCLASSIFIED, "", "", "", ""))
        for ip in network.hosts()
    ]


def export_csv(path, rows):
    with Path(path).open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.writer(file, delimiter=";")
        writer.writerow(COLUMNS)
        for row in rows:
            writer.writerow([
                "'" + value if value.lstrip().startswith(("=", "+", "-", "@")) or
                value.startswith(("\t", "\r", "\n")) else value
                for value in row
            ])


class MappingWindow:
    def __init__(self, parent):
        self.window = tk.Toplevel(parent)
        self.window.title("Mapeamento de rede")
        self.window.geometry("1080x650")
        self.window.minsize(850, 430)
        self.window.protocol("WM_DELETE_WINDOW", self.close)
        self.rows = []
        self.visible = []
        self.results = Queue()
        self.poll_id = None
        frame = ttk.Frame(self.window, padding=16)
        frame.pack(fill="both", expand=True)

        scan = ttk.Frame(frame)
        scan.pack(fill="x")
        ttk.Label(scan, text="Rede IPv4 (ex. 192.168.1.0/24)").pack(side="left")
        self.network = ttk.Entry(scan, width=23)
        self.network.pack(side="left", padx=8)
        self.scan_button = ttk.Button(scan, text="Mapear rede", style="Primary.TButton", command=self.start)
        self.scan_button.pack(side="left")
        self.network.bind("<Return>", lambda _: self.start())
        self.network.focus_set()
        ttk.Label(frame, text="O computador precisa ter acesso à rede. Endereços sem resposta podem estar em uso.",
                  style="Muted.TLabel").pack(anchor="w", pady=(8, 12))

        filters = ttk.Frame(frame)
        filters.pack(fill="x", pady=(0, 8))
        self.query = tk.StringVar()
        self.state = tk.StringVar(value="Todos")
        self.kind = tk.StringVar(value="Todos")
        for label, variable, options in (
            ("Buscar", self.query, ()),
            ("Estado", self.state, ("Todos", ACTIVE, UNKNOWN)),
            ("Tipo", self.kind, ("Todos", PHONE, POSSIBLE, OTHER, UNCLASSIFIED)),
        ):
            ttk.Label(filters, text=label).pack(side="left")
            if options:
                field = ttk.Combobox(filters, textvariable=variable, values=options, state="readonly", width=17)
            else:
                field = ttk.Entry(filters, textvariable=variable, width=25)
            field.pack(side="left", padx=(5, 12))
            variable.trace_add("write", lambda *_: self.refresh())

        listing = ttk.Frame(frame)
        listing.pack(fill="both", expand=True)
        self.table = ttk.Treeview(listing, columns=COLUMNS, show="headings", selectmode="browse")
        for label, width in zip(COLUMNS, (110, 105, 125, 140, 145, 125, 155)):
            self.table.heading(label, text=label, anchor="w")
            self.table.column(label, width=width, minwidth=70)
        scroll = ttk.Scrollbar(listing, command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        self.table.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.table.bind("<<TreeviewSelect>>", lambda _: self.update_actions())
        self.table.bind("<Double-1>", lambda event: self.edit() if self.table.identify_row(event.y) else None)

        footer = ttk.Frame(frame)
        footer.pack(fill="x", pady=(8, 0))
        self.status = ttk.Label(footer, text="Informe a rede para começar.")
        self.status.pack(side="left")
        self.download = ttk.Button(footer, text="Baixar CSV filtrado", command=self.save)
        self.download.pack(side="right")
        self.edit_button = ttk.Button(footer, text="Editar tipo e descrição", command=self.edit)
        self.edit_button.pack(side="right", padx=8)
        self.update_actions()

    def start(self):
        if self.poll_id is not None:
            return
        try:
            network = parse_network(self.network.get())
        except ValueError as exc:
            messagebox.showerror("Mapeamento", str(exc), parent=self.window)
            return
        nmap = shutil.which("nmap")
        if not nmap:
            messagebox.showerror("Mapeamento", "Instale o Nmap com sudo apt install nmap.", parent=self.window)
            return
        self.scan_button.state(["disabled"])
        self.status.configure(text=f"Mapeando {network}…")
        Thread(target=self.scan, args=(nmap, network), daemon=True).start()
        self.poll_id = self.window.after(100, self.poll)

    def scan(self, nmap, network):
        try:
            result = subprocess.run(
                [nmap, "-sn", "-oX", "-", str(network)],
                capture_output=True, check=True, timeout=180,
            )
            self.results.put(inventory(network, result.stdout))
        except subprocess.TimeoutExpired:
            self.results.put("O mapeamento excedeu três minutos. Tente uma faixa menor.")
        except subprocess.CalledProcessError as exc:
            self.results.put(exc.stderr.decode(errors="replace").strip() or "O Nmap retornou um erro.")
        except (OSError, ET.ParseError) as exc:
            self.results.put(str(exc))

    def poll(self):
        try:
            result = self.results.get_nowait()
        except Empty:
            self.poll_id = self.window.after(100, self.poll)
            return
        self.poll_id = None
        self.scan_button.state(["!disabled"])
        if isinstance(result, str):
            messagebox.showerror("Mapeamento", result, parent=self.window)
        else:
            self.rows = result
        self.refresh()

    def refresh(self):
        query = self.query.get().strip().casefold()
        state, kind = self.state.get(), self.kind.get()
        self.visible = [
            row for row in self.rows
            if (state == "Todos" or row[1] == state)
            and (kind == "Todos" or row[2] == kind)
            and query in " ".join(row).casefold()
        ]
        self.table.delete(*self.table.get_children())
        for row in self.visible:
            self.table.insert("", "end", iid=row[0], values=row)
        if self.poll_id is None:
            detected = sum(row[1] == ACTIVE for row in self.rows)
            self.status.configure(text=f"{len(self.visible)} de {len(self.rows)} IPs · {detected} detectados")
        self.update_actions()

    def update_actions(self):
        self.download.state(["!disabled" if self.visible else "disabled"])
        self.edit_button.state(["!disabled" if self.table.selection() else "disabled"])

    def edit(self):
        selected = self.table.selection()
        if not selected:
            return
        index = next(i for i, row in enumerate(self.rows) if row[0] == selected[0])
        row = self.rows[index]
        dialog = tk.Toplevel(self.window)
        dialog.title(f"Editar {row[0]}")
        dialog.transient(self.window)
        dialog.grab_set()
        form = ttk.Frame(dialog, padding=16)
        form.pack()
        ttk.Label(form, text="Tipo").pack(anchor="w")
        kind = tk.StringVar(value=row[2])
        ttk.Combobox(form, textvariable=kind, state="readonly",
                     values=(PHONE, POSSIBLE, OTHER, UNCLASSIFIED), width=34).pack(fill="x")
        ttk.Label(form, text="Descrição / número do ramal").pack(anchor="w", pady=(8, 0))
        description = ttk.Entry(form, width=37)
        description.insert(0, row[-1])
        description.pack(fill="x")
        description.focus_set()

        def apply():
            self.rows[index] = (*row[:2], kind.get(), *row[3:-1], description.get().strip())
            dialog.destroy()
            self.refresh()

        ttk.Button(form, text="Aplicar", command=apply).pack(anchor="e", pady=(8, 0))
        dialog.bind("<Return>", lambda _: apply())
        dialog.bind("<Escape>", lambda _: dialog.destroy())

    def save(self):
        rows = self.visible[:]
        filename = filedialog.asksaveasfilename(
            parent=self.window, defaultextension=".csv", initialfile="mapeamento-rota-ssh.csv",
            filetypes=[("Planilha CSV", "*.csv")],
        )
        if filename:
            try:
                export_csv(filename, rows)
            except OSError as exc:
                messagebox.showerror("Exportar CSV", str(exc), parent=self.window)

    def close(self):
        if self.poll_id is not None:
            self.window.after_cancel(self.poll_id)
        self.window.destroy()
