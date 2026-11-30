#!/bin/sh
set -eu
cd "$(dirname "$0")"
version=$(cat VERSION)
stage=$(mktemp -d)
chmod 755 "$stage"
trap 'rm -rf "$stage"' EXIT
install -d "$stage/DEBIAN" "$stage/usr/share/rota-ssh" "$stage/usr/share/doc/rota-ssh" \
    "$stage/usr/share/applications" "$stage/usr/bin" dist
install -m 644 app.py tunnel.py mapping.py "$stage/usr/share/rota-ssh/"
install -m 644 LICENSE "$stage/usr/share/doc/rota-ssh/copyright"
install -m 644 README.md "$stage/usr/share/doc/rota-ssh/"
cat > "$stage/usr/bin/rota-ssh" <<'LAUNCHER'
#!/bin/sh
exec /usr/bin/python3 /usr/share/rota-ssh/app.py "$@"
LAUNCHER
chmod 755 "$stage/usr/bin/rota-ssh"
cat > "$stage/usr/share/applications/rota-ssh.desktop" <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=Rota SSH
Comment=Gerencie acessos SSH e encaminhamentos de portas
Exec=rota-ssh
Icon=utilities-terminal
Terminal=false
Categories=Network;RemoteAccess;
DESKTOP
cat > "$stage/DEBIAN/control" <<CONTROL
Package: rota-ssh
Version: $version
Architecture: all
Section: net
Priority: optional
Maintainer: Rota SSH
Depends: python3, python3-tk, python3-paramiko, openssh-client, x-terminal-emulator, nmap
Description: Gerenciador desktop de acessos e túneis SSH
 Cadastre clientes, abra sessões SSH e encaminhe serviços locais.
CONTROL
dpkg-deb --build --root-owner-group "$stage" "dist/rota-ssh_${version}_all.deb"
