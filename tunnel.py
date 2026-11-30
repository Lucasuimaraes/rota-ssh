"""Encaminhamentos TCP locais. Nenhum comando remoto é executado."""
from contextlib import ExitStack, closing
from ipaddress import ip_address
from pathlib import Path
import select
import socket
import socketserver
import struct
import threading
import time
import paramiko

SERVER_TIMEOUT = 8
LOOPBACK = "127.0.0.1"

def message(exc):
    if isinstance(exc, paramiko.BadHostKeyException):
        return "A chave do servidor mudou. Confira a impressão digital com o administrador."
    if isinstance(exc, paramiko.AuthenticationException):
        return "Autenticação recusada. Confira o usuário e a credencial."
    if isinstance(exc, paramiko.SSHException) and "known_hosts" in str(exc):
        return "Chave desconhecida. Importe um known_hosts verificado."
    if isinstance(exc, OSError) and getattr(exc,"errno",None) in (98,48,10048):
        return "Porta local ocupada."
    if isinstance(exc, ConnectionError):
        return "Conexão SSH encerrada."
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "Tempo de conexão esgotado."
    return f"Falha de conexão ({type(exc).__name__})."

def connect(profile, password, trust, sock=None):
    client = paramiko.SSHClient()
    try:
        client.load_system_host_keys()
        if Path(trust).is_file():
            client.load_host_keys(str(trust))
        client.set_missing_host_key_policy(paramiko.RejectPolicy())
        auth = profile["auth"]
        client.connect(profile["host"], port=int(profile["sshport"]), username=profile["username"],
                       sock=sock, timeout=SERVER_TIMEOUT, banner_timeout=SERVER_TIMEOUT,
                       auth_timeout=SERVER_TIMEOUT, allow_agent=auth=="Agente", look_for_keys=False,
                       key_filename=profile["keyfile"] if auth=="Chave" else None,
                       password=password if auth=="Senha" else None,
                       passphrase=password if auth=="Chave" else None,
                       disabled_algorithms={} if profile.get("legacy") else {
                           "kex":["diffie-hellman-group1-sha1","diffie-hellman-group14-sha1","diffie-hellman-group-exchange-sha1"],
                           "keys":["ssh-dss","ssh-rsa"], "pubkeys":["ssh-dss","ssh-rsa"]})
        client.get_transport().set_keepalive(20)
        return client
    except BaseException:
        client.close()
        raise

class Route:
    def __init__(self, profile, trust, passwords, jump=None):
        self.profile, self.jump = profile, jump
        self.trust, self.passwords = trust, passwords
        self.stack = ExitStack()

    def __enter__(self):
        try:
            sock = None
            if self.jump:
                first = self.stack.enter_context(connect(self.jump,self.passwords.get(self.jump["id"]),self.trust))
                target = (self.profile["host"], int(self.profile["sshport"]))
                sock = self.stack.enter_context(first.get_transport().open_channel("direct-tcpip",target,(LOOPBACK,0),timeout=SERVER_TIMEOUT))
            direct = self.stack.enter_context(connect(self.profile,self.passwords.get(self.profile["id"]),self.trust,sock))
            return direct.get_transport()
        except BaseException:
            self.stack.close()
            raise

    def __exit__(self,*args):
        self.stack.close()

def read_exact(stream, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.recv(n-len(buf))
        if not chunk:
            raise EOFError
        buf.extend(chunk)
    return bytes(buf)

def socks_target(stream):
    version, length = read_exact(stream,2)
    if version != 5 or 0 not in read_exact(stream,length):
        stream.sendall(b"\x05\xff")
        raise ValueError("Método SOCKS indisponível.")
    stream.sendall(b"\x05\x00")
    version, command, reserved, kind = read_exact(stream,4)
    if (version,command,reserved)!=(5,1,0) or kind not in (1,3,4):
        socks_reply(stream,7 if command!=1 else 8)
        raise ValueError("Somente SOCKS5 CONNECT TCP.")
    if kind == 3:
        host = read_exact(stream,read_exact(stream,1)[0]).decode("idna")
    else:
        host = str(ip_address(read_exact(stream,4 if kind==1 else 16)))
    return host,struct.unpack("!H",read_exact(stream,2))[0]

def socks_reply(stream, status):
    stream.sendall(bytes([5,status,0,1])+bytes(6))

def relay(local, remote, stopped):
    readers = [local,remote]
    while readers and not stopped.is_set():
        ready,_,_ = select.select(readers,[],[],0.25)
        for stream in ready:
            other = remote if stream is local else local
            chunk = stream.recv(65536)
            if chunk:
                other.sendall(chunk)
            else:
                readers.remove(stream)
                other.shutdown(socket.SHUT_WR)

def forward(stream, transport, target, stopped):
    stream.settimeout(SERVER_TIMEOUT)
    proxy = target is None
    if proxy:
        target = socks_target(stream)
    try:
        channel = transport.open_channel("direct-tcpip",target,(LOOPBACK,0),timeout=SERVER_TIMEOUT)
    except Exception:
        if proxy:
            socks_reply(stream,5)
        raise
    with closing(channel):
        if proxy:
            socks_reply(stream,0)
        stream.settimeout(None)
        relay(stream,channel,stopped)

class LocalServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, port, transport, target, stop):
        self.active = set()
        self.lock = threading.Lock()
        server = self
        class Handler(socketserver.BaseRequestHandler):
            def handle(self):
                with server.lock:
                    if stop.is_set() or len(server.active)>=64:
                        return
                    server.active.add(self.request)
                try:
                    forward(self.request,transport,target,stop)
                except (OSError, EOFError, ValueError, paramiko.SSHException):
                    pass
                finally:
                    with server.lock:
                        server.active.discard(self.request)
        super().__init__((LOOPBACK,port),Handler)
        self.timeout = .2

    def server_close(self):
        super().server_close()
        with self.lock:
            for sock in self.active:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

class Bridge:
    """Cada instância possui seu listener e ciclo de reconexão."""
    def __init__(self, route_factory, local, target, retries, notify):
        self.factory, self.local, self.target = route_factory, int(local), target
        self.retries, self.notify = retries, notify
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.run,daemon=True)

    def run(self):
        try:
            for attempt in range(self.retries+1):
                if self.stop.is_set():
                    break
                try:
                    with self.factory() as transport:
                        if self.stop.is_set():
                            break
                        with LocalServer(self.local,transport,self.target,self.stop) as server:
                            self.local = server.server_address[1]
                            self.notify("Ativo",self.local)
                            while not self.stop.is_set() and transport.is_active():
                                server.handle_request()
                            if not self.stop.is_set():
                                raise ConnectionError("Conexão encerrada")
                    break
                except Exception as exc:
                    if self.stop.is_set():
                        break
                    if attempt == self.retries or isinstance(exc,(paramiko.AuthenticationException,paramiko.BadHostKeyException)) or "known_hosts" in str(exc):
                        self.notify(message(exc),0)
                        return
                    self.notify("Reconectando",0)
                    if self.stop.wait(min(2**attempt,8)):
                        break
            self.notify("Encerrado",0)
        finally:
            self.factory = None

def check(transport, host, port, timeout):
    """Verifica um serviço do cadastro, fechando o canal em seguida."""
    with closing(transport.open_channel("direct-tcpip",(host,int(port)),(LOOPBACK,0),timeout=timeout)):
        return "Acessível"
