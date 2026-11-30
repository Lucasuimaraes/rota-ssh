"""Rota SSH, um gerenciador local de acessos e túneis SSH."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
from queue import Empty, Queue
import re
import shlex
import shutil
import subprocess
from tempfile import NamedTemporaryFile
import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk
from uuid import uuid4
import webbrowser

import paramiko
from mapping import MappingWindow
from tunnel import Bridge, Route

DATA = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "rota-ssh"
FIELDS = {
    "client": "Cliente", "name": "Nome do acesso", "host": "Servidor SSH",
    "sshport": "Porta SSH", "username": "Usuário SSH", "auth": "Autenticação",
    "keyfile": "Arquivo da chave privada", "target": "Destino remoto",
    "port": "Porta do serviço", "local": "Porta local (0 = automática)",
    "protocol": "Protocolo do serviço",
}
DEFAULT = dict(sshport=22, auth="Senha", port=80, local=0, protocol="HTTP")
EXAMPLE = DEFAULT | dict(client="Cliente Exemplo", name="Painel IPBX", host="192.0.2.20",
                         username="operador", keyfile="", target="198.51.100.44", local=9003)
BG, PANEL, TEXT, MUTED, TEAL = "#101820", "#1a2733", "#f0f6fa", "#aebfcf", "#006d62"


def validate(profile):
    profile = {key: str(profile.get(key, "")).strip() for key in FIELDS}
    for key in ("client", "name", "host", "username", "target"):
        if not profile[key]:
            raise ValueError(f"Preencha {FIELDS[key].lower()}.")
    for key in ("host", "target"):
        host = profile[key]
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", host):
                raise ValueError(f"Endereço inválido em {FIELDS[key].lower()}.") from None
    if not re.fullmatch(r"[a-zA-Z0-9_.-]+", profile["username"]):
        raise ValueError("Informe somente o nome do usuário SSH.")
    for key in ("sshport", "port", "local"):
        try:
            value = int(profile[key])
            if not int(key != "local") <= value <= 65535:
                raise ValueError
        except ValueError:
            raise ValueError(f"Valor inválido em {FIELDS[key].lower()}.") from None
        profile[key] = value
    if profile["auth"] not in ("Senha", "Chave", "Agente"):
        raise ValueError("Selecione a autenticação SSH.")
    if profile["auth"] == "Chave" and not Path(profile["keyfile"]).expanduser().is_file():
        raise ValueError("Selecione um arquivo de chave privada existente.")
    if profile["protocol"] not in ("HTTP", "HTTPS", "TCP"):
        raise ValueError("Selecione o protocolo do serviço.")
    return profile


def endpoint(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def ssh_args(profile, forwarding=False):
    args = ["ssh", "-o", "StrictHostKeyChecking=yes", "-p", str(profile["sshport"]),
            "-l", profile["username"]]
    if profile["auth"] == "Chave":
        args += ["-o", "IdentitiesOnly=yes", "-i", str(Path(profile["keyfile"]).expanduser())]
    elif profile["auth"] == "Senha":
        args += ["-o", "PreferredAuthentications=password,keyboard-interactive"]
    if forwarding:
        if not profile["local"]:
            raise ValueError("Defina uma porta local fixa para copiar o comando do OpenSSH.")
        rule = f"127.0.0.1:{profile['local']}:{endpoint(profile['target'], profile['port'])}"
        args += ["-o", "ExitOnForwardFailure=yes", "-L", rule]
    return args + ["--", profile["host"]]


def atomic_write(path, content):
    with NamedTemporaryFile(dir=path.parent, delete=False, mode="w", encoding="utf-8") as temp:
        temporary = Path(temp.name)
        try:
            temp.write(content)
            temp.flush()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


class App:
    def __init__(self, root):
        self.root = root
        DATA.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.file, self.trust = DATA / "acessos.json", DATA / "known_hosts"
        self.profiles = json.loads(self.file.read_text()) if self.file.exists() else {}
        self.events, self.active, self.states = Queue(), {}, {}
        root.title("Rota SSH")
        root.geometry("1040x690")
        root.minsize(800, 560)
        root.configure(bg=BG)
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.report_callback_exception = self.error
        self.style()
        self.layout()
        self.refresh()
        root.after(100, self.poll)

    def style(self):
        style = ttk.Style(self.root)
        style.theme_use("clam")
        style.configure(".", background=BG, foreground=TEXT, fieldbackground=PANEL,
                        font=("TkDefaultFont", 10))
        style.configure("TButton", padding=(10, 7), background=PANEL, bordercolor=PANEL)
        style.configure("Primary.TButton", background=TEAL, foreground="white")
        style.map("TButton", background=[("active", "#30495c")])
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL, rowheight=37,
                        foreground=TEXT, borderwidth=0)
        style.configure("Treeview.Heading", background=BG, foreground=MUTED, padding=8)
        style.map("Treeview", background=[("selected", TEAL)], foreground=[("selected", "white")])
        style.configure("Muted.TLabel", foreground=MUTED)
        style.configure("Title.TLabel", font=("TkDefaultFont", 27, "bold"))
        style.configure("Section.TLabel", font=("TkDefaultFont", 13, "bold"))
        style.configure("TEntry", insertcolor=TEXT)
        style.map("TCombobox", fieldbackground=[("readonly", PANEL)],
                  foreground=[("readonly", TEXT)])

    def layout(self):
        frame = ttk.Frame(self.root, padding=(22, 16))
        frame.pack(fill="both", expand=True)
        header = ttk.Frame(frame)
        header.pack(fill="x", pady=(0, 15))
        ttk.Label(header, text="Rota SSH", style="Title.TLabel").pack(side="left")
        ttk.Button(header, text="+ Novo acesso", style="Primary.TButton",
                   command=self.edit).pack(side="right")
        ttk.Button(header, text="Exemplo SSH", command=lambda: self.edit(seed=EXAMPLE)).pack(
            side="right", padx=8)
        ttk.Button(header, text="Mapear rede", command=self.open_mapping).pack(side="right")
        filters = ttk.Frame(frame)
        filters.pack(fill="x", pady=(0, 10))
        self.query = tk.StringVar()
        ttk.Label(filters, text="Buscar cliente, usuário ou servidor").pack(side="left")
        entry = ttk.Entry(filters, textvariable=self.query, width=30)
        entry.pack(side="left", padx=10)
        self.root.bind("<Control-f>", lambda _: entry.focus_set())
        self.query.trace_add("write", lambda *_: self.refresh())
        ttk.Button(filters, text="Importar known_hosts", command=self.import_keys).pack(side="right")
        listing = ttk.Frame(frame)
        listing.pack(fill="both", expand=True)
        self.table = ttk.Treeview(listing, columns=("client", "account", "state"),
                                  show="headings", selectmode="browse")
        for key, label, width in (("client", "Cliente / acesso", 280),
                                  ("account", "Conta SSH", 280), ("state", "Túnel", 210)):
            self.table.heading(key, text=label, anchor="w")
            self.table.column(key, width=width, minwidth=130)
        scroll = ttk.Scrollbar(listing, command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        self.table.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.table.bind("<<TreeviewSelect>>", lambda _: self.details())
        self.table.bind("<Double-1>", lambda _: self.connect())
        footer = ttk.Frame(frame, padding=(0, 13, 0, 0))
        footer.pack(fill="x")
        self.title = ttk.Label(footer, style="Section.TLabel")
        self.title.pack(anchor="w")
        self.detail = ttk.Label(footer, style="Muted.TLabel")
        self.detail.pack(anchor="w", pady=(3, 9))
        actions = ttk.Frame(footer)
        actions.pack(fill="x")
        self.buttons = {}
        for label, callback in (
            ("Conectar túnel", self.connect), ("Abrir painel", self.open_panel),
            ("Desconectar", self.disconnect), ("Terminal", self.terminal),
            ("Copiar comando", self.copy), ("Editar", self.edit_selected), ("Excluir", self.delete),
        ):
            btn = ttk.Button(actions, text=label, command=callback,
                             style="Primary.TButton" if label == "Conectar túnel" else "TButton")
            btn.pack(side="left", padx=(0, 4))
            self.buttons[label] = btn
        self.summary = ttk.Label(footer, style="Muted.TLabel")
        self.summary.pack(anchor="w", pady=(10, 0))

    def selected(self):
        return next(iter(self.table.selection()), None)

    def refresh(self, selection=None):
        selection = selection or self.selected()
        query = self.query.get().strip().casefold()
        self.table.delete(*self.table.get_children())
        for ident, profile in sorted(self.profiles.items(), key=lambda item: (
            item[1]["client"].casefold(), item[1]["name"].casefold(), item[1]["username"].casefold()
        )):
            if query not in " ".join(str(value) for value in profile.values()).casefold():
                continue
            self.table.insert("", "end", iid=ident, values=(
                f"{profile['client']}  /  {profile['name']}",
                f"{profile['username']}@{endpoint(profile['host'], profile['sshport'])}",
                self.states.get(ident, ("Desconectado", 0))[0],
            ))
        if selection and self.table.exists(selection):
            self.table.selection_set(selection)
            self.table.see(selection)
        self.details()

    def details(self):
        ident = self.selected()
        profile = self.profiles.get(ident)
        state, port = self.states.get(ident, ("Desconectado", 0))
        if profile:
            self.title.configure(text=f"{profile['client']}  /  {profile['name']}")
            local = port or profile["local"]
            route = f"127.0.0.1:{local}" if local else "Porta local automática"
            self.detail.configure(text=f"{route}  →  {endpoint(profile['target'], profile['port'])}"
                                       f"  ·  {profile['protocol']}  ·  {state}",
                                  wraplength=max(700, self.root.winfo_width()-45))
        else:
            self.title.configure(text="Selecione um acesso" if self.profiles else "Cadastre seu primeiro acesso")
            self.detail.configure(text="Use Novo acesso ou preencha os dados com Exemplo SSH.")
        for label, button in self.buttons.items():
            enabled = bool(profile)
            if label in ("Conectar túnel", "Editar", "Excluir"):
                enabled &= ident not in self.active
            elif label == "Desconectar":
                enabled &= ident in self.active and state != "Encerrando…"
            elif label == "Abrir painel":
                enabled = bool(profile and port and profile["protocol"] in ("HTTP", "HTTPS"))
            button.state(["!disabled"] if enabled else ["disabled"])
        self.summary.configure(text=f"{len(self.profiles)} acessos cadastrados  ·  "
                                    f"{sum(bool(port) for _, port in self.states.values())} túneis ativos")

    def save(self, profiles):
        atomic_write(self.file, json.dumps(profiles, ensure_ascii=False, indent=2))
        self.profiles = profiles

    def edit_selected(self):
        self.edit(self.selected())

    def edit(self, ident=None, seed=None):
        initial = self.profiles[ident] if ident else DEFAULT | (seed or {})
        win = tk.Toplevel(self.root, bg=BG)
        win.title("Editar acesso" if ident else "Novo acesso")
        win.transient(self.root)
        win.resizable(False, False)
        body = ttk.Frame(win, padding=19)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="Acesso SSH", style="Section.TLabel").grid(row=0, columnspan=2, sticky="w")
        variables = {}
        entries = {}
        for index, (key, label) in enumerate(FIELDS.items()):
            row, col = divmod(index, 2)
            ttk.Label(body, text=label).grid(row=row*2+1, column=col, padx=5, pady=(8, 2), sticky="w")
            variable = variables[key] = tk.StringVar(value=initial.get(key, ""))
            if key in ("auth", "protocol"):
                choices = ("Senha", "Chave", "Agente") if key == "auth" else ("HTTP", "HTTPS", "TCP")
                widget = ttk.Combobox(body, textvariable=variable, values=choices, state="readonly", width=28)
            elif key == "keyfile":
                widget = ttk.Frame(body)
                ttk.Entry(widget, textvariable=variable, width=21).pack(side="left", fill="x", expand=True)
                def browse():
                    path = filedialog.askopenfilename(parent=win, title="Selecionar chave privada")
                    if path:
                        variables["keyfile"].set(path)
                ttk.Button(widget, text="…", command=browse, width=3).pack(side="right", padx=(4, 0))
            else:
                widget = ttk.Entry(body, textvariable=variable, width=33)
            widget.grid(row=row*2+2, column=col, padx=5, sticky="ew")
            entries[key] = widget

        def submit():
            try:
                profile = validate({key: value.get() for key, value in variables.items()})
                key = ident or next((key for key, value in self.profiles.items() if value == profile), uuid4().hex)
                self.save(self.profiles | {key: profile})
            except (ValueError, OSError) as exc:
                messagebox.showerror("Cadastro", str(exc), parent=win)
                return
            self.query.set("")
            self.refresh(key)
            win.destroy()

        ttk.Button(body, text="Cancelar", command=win.destroy).grid(row=13, column=0, sticky="e", pady=13)
        ttk.Button(body, text="Salvar acesso", style="Primary.TButton", command=submit).grid(
            row=13, column=1, sticky="e", pady=13)
        win.bind("<Escape>", lambda _: win.destroy())
        win.grab_set()
        entries["username" if seed else "client"].focus_set()

    def delete(self):
        ident = self.selected()
        if ident in self.active or ident is None:
            return
        if messagebox.askyesno("Excluir acesso", "Excluir o acesso selecionado?", parent=self.root):
            self.save({key: value for key, value in self.profiles.items() if key != ident})
            self.states.pop(ident, None)
            self.refresh()

    def import_keys(self):
        source = filedialog.askopenfilename(parent=self.root, title="Arquivo known_hosts verificado")
        if not source:
            return
        content = Path(source).read_text()
        if not len(paramiko.HostKeys(source)):
            raise ValueError("O arquivo não contém chaves SSH compatíveis.")
        if messagebox.askyesno("Chaves SSH", "Você conferiu as chaves com o administrador? "
                               "Importar substitui o arquivo de chaves do Rota SSH.", parent=self.root):
            atomic_write(self.trust, content)

    def connect(self):
        ident = self.selected()
        if not ident or ident in self.active:
            return
        profile = self.profiles[ident] | {"id": ident}
        password = None
        if profile["auth"] in ("Senha", "Chave"):
            label = "Senha SSH" if profile["auth"] == "Senha" else "Frase da chave (opcional)"
            password = simpledialog.askstring(label, f"{profile['username']}@{profile['host']}",
                                              show="•", parent=self.root)
            if password is None:
                return
        if profile["auth"] == "Chave":
            profile["keyfile"] = str(Path(profile["keyfile"]).expanduser())
        bridge = Bridge(lambda: Route(profile, self.trust, {ident: password or None}),
                        profile["local"], (profile["target"], profile["port"]), 0,
                        lambda state, port: self.events.put((ident, state, port)))
        self.active[ident] = bridge
        self.states[ident] = ("Conectando…", 0)
        bridge.thread.start()
        self.refresh(ident)

    def disconnect(self):
        ident = self.selected()
        if ident in self.active:
            self.active[ident].stop.set()
            self.states[ident] = ("Encerrando…", 0)
            self.refresh(ident)

    def poll(self):
        changed = False
        try:
            while True:
                ident, state, port = self.events.get_nowait()
                if state == "Ativo" and self.active[ident].stop.is_set():
                    continue
                if not port:
                    self.active.pop(ident, None)
                self.states[ident] = (state, port)
                changed = True
        except Empty:
            pass
        if changed:
            self.refresh()
        self.root.after(100, self.poll)

    def open_mapping(self):
        mapping = getattr(self, "mapping", None)
        if mapping is not None and mapping.window.winfo_exists():
            mapping.window.lift()
        else:
            self.mapping = MappingWindow(self.root)

    def open_panel(self):
        ident = self.selected()
        _, port = self.states.get(ident, ("", 0))
        if port:
            scheme = self.profiles[ident]["protocol"].lower()
            if scheme in ("http", "https"):
                webbrowser.open(f"{scheme}://127.0.0.1:{port}")

    def copy(self):
        profile = self.profiles[self.selected()]
        self.root.clipboard_clear()
        self.root.clipboard_append(shlex.join(ssh_args(profile, forwarding=True)))

    def terminal(self):
        emulator = shutil.which("x-terminal-emulator")
        if not emulator:
            raise ValueError("Instale um emulador de terminal compatível com x-terminal-emulator.")
        subprocess.Popen([emulator, "-e", *ssh_args(self.profiles[self.selected()])])

    def close(self):
        for bridge in self.active.values():
            bridge.stop.set()
        self.root.destroy()

    def error(self, kind, exc, traceback):
        messagebox.showerror("Rota SSH", str(exc), parent=self.root)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    if parser.parse_args().self_test:
        assert validate(EXAMPLE)["local"] == 9003
        assert "127.0.0.1:9003:198.51.100.44:80" in ssh_args(EXAMPLE, forwarding=True)
        print("Rota SSH OK")
        return
    root = tk.Tk()
    try:
        App(root)
    except (ValueError, OSError) as exc:
        messagebox.showerror("Rota SSH", f"Falha ao abrir os cadastros.\n{exc}", parent=root)
        root.destroy()
        return
    root.mainloop()


if __name__ == "__main__":
    main()
