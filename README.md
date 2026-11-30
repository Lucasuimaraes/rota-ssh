# Rota SSH

Gerenciador desktop para Linux Mint 22. Cada acesso guarda cliente, conta SSH e destino TCP. As senhas são solicitadas ao conectar. Os cadastros ficam em `~/.local/share/rota-ssh` ou no diretório definido em `XDG_DATA_HOME`.

## Primeiro acesso

1. Clique em **Exemplo SSH**, confira o usuário SSH (root ou sua conta autorizada) e salve. Use **Novo acesso** para cadastrar outros clientes.
2. Para um servidor novo, use **Importar known_hosts** com um arquivo cuja chave você conferiu com o administrador. O túnel também lê o `~/.ssh/known_hosts`.
3. Clique em **Conectar túnel** e informe a senha, se solicitada. O encaminhamento fica restrito ao computador local.
4. Clique em **Abrir painel**. No exemplo, o endereço padrão é `http://127.0.0.1:9003`. Se a porta estiver ocupada, edite o acesso e altere a porta local para 0 para obter uma livre.
5. Use **Terminal** para abrir uma sessão SSH no terminal do Mint. O terminal e o comando copiado usam o cadastro de chaves do OpenSSH. Para túnel e terminal juntos use **Copiar comando**, com uma porta local fixa, e execute o comando no terminal.

O módulo de encaminhamento reutiliza código do BridgeDesk sob GNU GPL v3.

## Mapear rede

Abra **Mapear rede**, informe a sub-rede IPv4 em CIDR (por exemplo, `192.168.1.0/24`) e clique em **Mapear rede**. A descoberta roda no computador do Rota SSH e usa as rotas disponíveis, inclusive VPN. O túnel SSH existente encaminha um serviço TCP e não fornece uma rota para toda a sub-rede.

O Nmap lista endereços detectados. Endereços sem resposta podem estar em uso. A disponibilidade de nome, MAC e fabricante depende da rede, das permissões e das respostas recebidas. Nome e fabricante podem indicar um possível telefone IP. Confirme o equipamento e seu número pelo IPBX e use **Editar tipo e descrição** para registrar o ramal.

Busque por IP, nome, fabricante, MAC ou descrição e combine os filtros de estado e tipo. **Baixar CSV filtrado** exporta os resultados exibidos com as descrições editadas. Exporte antes de fechar a janela ou iniciar outro mapeamento para guardar as edições.
