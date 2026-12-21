# CanonWiFiPull

Cliente **PTP/IP** em **Python 3.11+ puro** (zero dependências externas — apenas biblioteca padrão) para conectar via Wi-Fi à **Canon EOS Rebel T6 (EOS 1300D)** e baixar arquivos **`.CR2` (RAW)** originais para o computador, organizados automaticamente por data de captura para uso com editores como o **LightCraft**.

> Testado em hardware real: **Canon EOS Rebel T6 (Firmware `3-1.2.0`)** via Wi-Fi no Windows 10/11.

![Interface Dark Studio do CanonWiFiPull](assets/screenshot.png)

## Por que este projeto existe?
A Canon EOS Rebel T6 (1300D) não suporta o **EOS Utility** via Wi-Fi — o único modo sem fio oficial para acessar o cartão é **Conectar a smartphone**. Clientes PTP/IP genéricos costumam falhar com `WSAECONNRESET (10054)` porque a T6 exige o handshake estendido proprietário da Canon para listar e baixar arquivos.

O **CanonWiFiPull** implementa exatamente o protocolo usado pelo app oficial para transferir arquivos `.CR2` originais sem cabo USB e sem instalar drivers extras.

## Recursos
- **Zero dependências externas** (apenas stdlib: `socket`, `struct`, `threading`, `queue`, `argparse`, `pathlib`, `json`, `uuid`, `time`, `os`, `datetime`, `tkinter`, `ctypes`).
- **Transferência `.CR2` original em chunks** de até 1 MiB via `Canon_GetPartialObjectEx` (`0x912C`) com keep-alive periódico (`0x902F`).
- **Mini preview ao vivo em baixa resolução:** extrai o thumbnail JPEG embutido (EXIF/IFD1) diretamente dos primeiros 64–256 KiB durante o streaming e decodifica em memória no Windows via GDI+ (`ctypes`) — sem comandos PTP extras e sem Pillow.
- **Escrita atômica segura para editores (`LightCraft`, `Lightroom`, etc.):** grava em `<arquivo>.part`, chama `fsync()` e renomeia atomicamente para `<arquivo>.CR2` apenas após validar o tamanho completo recebido.
- **Filtro `.CR2` por padrão** (ou `--all` para incluir `.JPG`/`.MOV`).
- **Organização automática por dia da captura (`YYYY-MM-DD`):** salva em `<out>/YYYY-MM-DD/<arquivo>` (ou `<out>/sem-data/` se não houver data). Pode ser desativado com `--no-group-by-date`.
- **Deduplicação com verificação de metadados (`--skip-existing`):** antes de pular um arquivo já existente, valida o **tamanho exato**, a **assinatura binária do cabeçalho** (`II*...CR` para `.CR2`, `FF D8 FF` para `.JPG`) e a **data/hora de captura EXIF** (`DateTimeOriginal` / `DateTimeDigitized` / `DateTime`, tolerância ±120s para cobrir o tempo de escrita no SD; fallback para `mtime` ±5s quando não há EXIF). Também ajusta o `mtime` do arquivo baixado para a data da foto.
- **GUID persistente e perfil salvo no usuário:** guarda o GUID em `%APPDATA%\CanonWiFiPull\guid.json` e o perfil completo (último IP, MAC da câmera, nome, pasta e preferências) em `%APPDATA%\CanonWiFiPull\config.json` (com migração automática de `.canonwifipull_config.json` / `.canon_ptpip_guid.json` legados, ambos ignorados pelo `.gitignore`).
- **Descoberta automática de IP (SSDP + ARP + ICMP ping):** se o roteador trocar o IP da câmera, a GUI procura automaticamente em 1 clique ao falhar a conexão (ou via `--ip auto` / `--discover` / botão **Procurar (Auto)**), usando rajadas `SSDP` multicast (`ICPO-SmartPhoneEOSSystemService:1`), tabela `ARP` pelo MAC salvo e `ping` ICMP (sem abrir sockets descartáveis na porta `15740`).
- **Interface gráfica Dark Studio (`tkinter`/`ttk`):** abra com `python gui.py` ou `python main.py --gui` — painel `Avançado` colapsável, barra de título escura nativa no Windows, modal **`? Ajuda`** e aviso amigável de pareamento (`Init_Fail 0x01`) com botão **Tentar novamente**.
- **Encerramento limpo:** desativa os modos estendidos (`0x9115(0)` / `0x9114(0)`) e envia `CloseSession` (`0x1003`) mesmo com `Ctrl+C`.

## Requisitos
- **Python 3.11+** (testado no Python 3.14)
- **Canon EOS Rebel T6 / 1300D** (pode funcionar em outras Canon EOS com protocolo similar)

## Configuração na Canon EOS Rebel T6
Recomenda-se conectar a câmera à **mesma rede Wi-Fi do seu computador** (via roteador/DHCP), assim o PC continua com acesso à internet enquanto baixa as fotos:

1. Na câmera: **Menu → Ferramentas → Wi-Fi → Ativar**.
2. Acesse **Função Wi-Fi → Conectar a smartphone → Selecionar uma rede**.
3. Escolha a sua rede Wi-Fi doméstica e deixe a atribuição de IP em **Auto** (DHCP).
4. Para descobrir o IP atribuído à câmera no Windows (substitua pelo MAC se necessário):
   ```powershell
   arp -a
   ```
   *(No modo ponto de acesso direto da câmera, o IP padrão é `192.168.1.2`.)*
5. Feche o app *Canon Camera Connect* no celular antes de conectar pelo PC — a T6 aceita apenas **1 cliente Wi-Fi por vez**.

> **Nota sobre pareamento:** a T6 valida **GUID + Nome amigável** no `Init_Command_Request`. Na primeira conexão com o PC, confirme o dispositivo `CanonWiFiPull` na tela LCD da câmera (o GUID fica salvo em `.canon_ptpip_guid.json`). Se preferir reutilizar uma definição já pareada na câmera, passe `--guid <hex>` e `--name <nome_da_definicao>`.

## Como usar

### 0. Interface gráfica (recomendado no dia a dia)
Não precisa instalar nada extra (usa `tkinter` nativo do Python):

```powershell
python gui.py
```
*(Ou `python main.py --gui`.)*

Na GUI basta escolher a pasta de destino e clicar em **Baixar Fotos** (a descoberta automática entra em ação se o último IP não responder). Há também o botão **`? Ajuda`** com o passo a passo da câmera, mini preview ao vivo durante o download, painel **`▸ Avançado`** colapsável (Porta, Nome, GUID) e salvamento automático do perfil em `%APPDATA%\CanonWiFiPull\config.json`.

### 1. Diagnóstico (`--probe`)
Conecta, executa o handshake completo, exibe os pacotes em hexadecimal formatado e lista os arquivos encontrados no cartão (use `--ip auto` se não souber o IP):

```powershell
python main.py --ip auto --probe
```

### 2. Simular sem baixar (`--dry-run`)
```powershell
python main.py --ip auto --dry-run
```

### 3. Baixar apenas os novos `.CR2` (organizados por data)
```powershell
python main.py --ip auto --out C:\Fotos\CanonT6
```

### 4. Gerar executável Windows (`.exe`) opcional
Requer PyInstaller apenas em tempo de build (o app continua 100% stdlib):

```powershell
python -m pip install --upgrade pyinstaller
python -m PyInstaller --noconfirm --clean --onefile --windowed --name CanonWiFiPull --icon icon/icon.ico --add-data "icon/icon.ico;icon" gui.py
```

O executável será gerado em `dist\CanonWiFiPull.exe` com o ícone multi-size embutido.

### Exemplo reutilizando identidade já pareada
```powershell
python main.py --ip auto --guid <SEU_GUID_HEX> --name <NOME_DO_DISPOSITIVO> --out C:\Fotos\CanonT6
```

## Referência da CLI

| Flag | Padrão | Descrição |
| --- | --- | --- |
| `--gui` | off | Abre a interface gráfica (`tkinter`) |
| `--discover` | off | Procura a câmera automaticamente (SSDP / ARP / último IP) |
| `--ip` | perfil salvo (`192.168.1.2`) | Endereço IP da câmera ou `auto` para descoberta automática |
| `--port` | `15740` | Porta TCP PTP/IP |
| `--out` | `./downloads` | Pasta de destino dos arquivos |
| `--probe` | off | Diagnóstico com hexdump e listagem de arquivos |
| `--all` | off | Inclui `.JPG`/`.MOV` e demais formatos além de `.CR2` |
| `--dry-run` | off | Simula a seleção sem gravar arquivos |
| `--skip-existing` / `--no-skip-existing` | ativo | Pula arquivos existentes validando tamanho, assinatura e data EXIF/mtime |
| `--group-by-date` / `--no-group-by-date` | ativo | Separa os downloads em subpastas `YYYY-MM-DD` pelo dia da captura |
| `--guid` | `.canon_ptpip_guid.json` | Sobrescreve o GUID de 16 bytes (UUID ou 32 chars hex) |
| `--name` | `CanonWiFiPull` | Nome amigável enviado no `Init_Command_Request` |
| `--standard-ptp` | off | Usa PTP/IP padrão (`0x1007`/`0x1008`/`0x1009`) em vez do modo Canon |
| `--no-save-config` | off | Não atualiza o perfil salvo em `.canonwifipull_config.json` |
| `--verbose` | off | Logs detalhados e hexdump dos pacotes/eventos |

## Protocolo PTP/IP da Canon EOS Rebel T6 (resumo)

No modo *Conectar a smartphone*, a sequência exigida pela câmera (TCP porta `15740`, Little-Endian) é:

```text
1. Command Channel: Init_Command_Request (0x01) -> Init_Command_Ack (0x02)
2. Event Channel:   Init_Event_Request   (0x03) -> Init_Event_Ack   (0x04)
3. Command Channel:
   - OpenSession             (0x1002, tx=0, session_id=0x41)
   - Canon_SetRemoteMode     (0x9114, mode=0x15)
   - Canon_KeepAlive         (0x902F)
   - Canon_SetEventMode      (0x9115, mode=0x02)
   - Canon_GetEvent          (0x9116)
   - Canon_GetStorageIDs     (0x9101)
   - Canon_GetObjectInfoEx   (0x9109, params=[storage_id, parent, 0x00200000])
   - Canon_GetPartialObjectEx(0x912C, params=[handle, offset_lo, size, offset_hi])
   - Teardown: 0x9115(0) -> 0x9114(0) -> CloseSession (0x1003)
4. Event Channel (daemon):
   - Probe_Request (0x0D) -> Probe_Response (0x0E)
   - Event 0xC101 -> sinaliza Canon_GetEvent (0x9116)
```

## Estrutura do projeto
```text
canonconnect/
├── main.py                  # Ponto de entrada da CLI
├── gui.py                   # Ponto de entrada da interface gráfica (tkinter)
├── icon/
│   └── icon.ico             # Ícone multi-size do app / executável
├── assets/
│   └── screenshot.png       # Print da interface Dark Studio
├── canon_ptpip/
│   ├── __init__.py          # Exports públicos
│   ├── protocol.py          # Constantes PTP/IP, codecs binários e parser 0x9109
│   ├── config.py            # Perfil persistente do usuário (%APPDATA%\CanonWiFiPull)
│   ├── discovery.py         # Descoberta automática (SSDP + ARP + ICMP ping)
│   ├── preview.py           # Extração EXIF/IFD1 JPEG e decodificação GDI+ para PPM
│   ├── client.py            # CanonPtpIpClient (sockets, threads, escrita atômica, EXIF)
│   ├── cli.py               # Interface argparse e barra de progresso
│   └── gui.py               # Interface gráfica Dark Studio (tkinter/ttk)
├── tests/
│   └── test_protocol.py     # Testes unitários e de integração com servidor TCP loopback
├── .gitignore
└── README.md
```

## Testes
Execute a suíte de testes unitários e de integração loopback (não exige a câmera conectada):

```powershell
python -m unittest discover -s tests -v
```

## Solução de problemas
- **`Init_Fail (0x01 - Rejected)`:** a câmera não reconheceu a combinação `--guid` + `--name` ou está aguardando confirmação na tela LCD. Confirme no visor ou crie uma nova definição Wi-Fi na T6.
- **`Init_Fail (0x02 - Busy)`:** outra sessão está presa (ex.: app no celular em segundo plano). Feche o app e/ou desligue e religue o Wi-Fi da câmera.
- **Tempo de conexão / IP não responde:** verifique se o PC e a câmera estão na mesma rede e se o IP passado em `--ip` corresponde ao IP atual dela.

## Aviso legal
Projeto independente, sem afiliação com a Canon Inc. O protocolo foi implementado para fins de interoperabilidade pessoal e backup local das suas próprias fotos.
