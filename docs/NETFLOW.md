# NetFlow — uso de internet por máquina

Tela **💻 Uso por máquina** no dashboard (porta 8501): quem usa a internet, quanto, por
qual link e para quais destinos.

## Como funciona

```
UDM (NetFlow/IPFIX v10, ipt_NETFLOW) ──UDP 2055──▶ unifi-netflow.service (run.py netflow)
                                                     │ decodifica, corrige pela amostragem,
                                                     │ rateia por minuto, soma no banco
                                                     ▼
                       netflow_client_minute (7 d) · netflow_client_hour (180 d) · netflow_dest_hour (14 d)
```

- **Amostragem**: o UDM usa o modo `hash`, que escolhe **1 em N conexões** e exporta a
  conexão inteira. O `octetDeltaCount` vem cru; o fator N vem num registro de opções
  (`samplingPopulation`/`samplingSize`) e o serviço multiplica. Sem esse registro, o
  serviço **não conta** (não chuta o fator); o último fator visto fica em
  `collection_state.netflow_sampling` para o próximo restart.
- **Direção**: um lado RFC 1918 (a máquina) e o outro na internet. LAN↔LAN, VPN entre
  redes privadas, CGNAT e multicast ficam de fora.
- **Link**: interface de entrada (download) ou saída (upload) → nome (`eth8`) pelo registro
  de opções do UDM → `WAN`/`WAN2` pelo mapa `collection_state.wan_ifnames`, que o coletor
  principal grava a partir de `/stat/device` (`wan1.ifname`, `wan2.ifname`).
- **Tempo**: conexões longas só são exportadas quando terminam (ou por timeout). Os bytes de
  cada registro são **rateados** entre `flowStart` e `flowEnd` e **somados** ao que já está
  gravado (upsert): um registro atrasado cai no minuto certo.
- **MAC**: no download o MAC do registro é o do roteador da operadora; o da máquina vem dos
  registros de upload. O nome exibido vem da tabela `clients` (MAC, ou último IP visto).
- **Destino**: o NetFlow traz IP e porta, não domínio. A tela usa o domínio que o UDM viu
  para o mesmo IP na amostra `traffic_flows` (tela Flows), quando existe. Destinos com menos
  de `NETFLOW_DEST_MIN_BYTES` (1 MB) na hora são podados depois de fechada a hora.

## Validação (2026-12-08, contra o equipamento)

| Amostragem | Total NetFlow ÷ contador da WAN | Máquinas vistas | CPU do UDM |
|---|---|---|---|
| 1 em 512 (padrão do UDM) | 12–15% | 18 | média 22% |
| **1 em 2** (10 min de teste) | **1,14** em 9 min; 0,92–1,23 em blocos de 2 min | **62** | **média 21,5%, máx. 40,9%** |

- O UDM **recusa 1 em 1** (`400 api.err.InvalidValue`); 2 é o menor valor aceito.
- Precisão: serve para ranking e tendência, não para cobrança. A tela mostra o card
  **Conferência com a WAN** (NetFlow ÷ `wan_throughput` nas horas fechadas): perto de 100%
  = o NetFlow está vendo o tráfego todo.
- Não testado: CPU do UDM com a internet perto de 1 Gbps (o teste foi a ~30 Mbps). Por isso
  existe a proteção abaixo.

## Proteção de CPU do UDM

No coletor principal (`DataCollector._netflow_cpu_guard`, a cada ciclo): se a **CPU média do
UDM nos últimos 15 min** (≥ 10 leituras) passar de `NETFLOW_CPU_GUARD_PCT` (padrão **60%**) e
a amostragem estiver abaixo de 512, o coletor volta a amostragem para **1 em 512** e abre o
alerta `system:netflow_cpu`. Não restaura sozinho: alguém confere a causa e roda

```bash
.venv/bin/python run.py netflow-sampling 2
```

O alerta fecha no próximo ciclo em que o coletor vir a amostragem abaixo de 512 (confere a
cada 10 min). `NETFLOW_CPU_GUARD_PCT=0` desliga a proteção.

## Alertas

| Chave | Quando |
|---|---|
| `system:netflow` | serviço sem gravar há > 10 min, ou sem receber pacote do UDM há > 15 min |
| `system:netflow_cpu` | a proteção de CPU reduziu a amostragem |

## Operação

```bash
systemctl status unifi-netflow           # serviço
journalctl -u unifi-netflow -n 50        # log
.venv/bin/python run.py netflow-sampling 2     # amostragem detalhada (1 em 2)
.venv/bin/python run.py netflow-sampling 512   # padrão do UDM (carga mínima)
```

Configuração do UDM (Settings → CyberSecure → Traffic Logging → NetFlow, ou API
`/rest/setting/netflow`): ativo, servidor = este servidor, porta 2055, versão 10 (IPFIX).

Variáveis `.env` (todas opcionais): `NETFLOW_PORT` (2055), `NETFLOW_BIND` (0.0.0.0),
`NETFLOW_EXPORTERS` (padrão: o host de `UNIFI_HOST`; pacotes de outros IPs são descartados),
`NETFLOW_DEST_MIN_BYTES` (1000000), `NETFLOW_CPU_GUARD_PCT` (60).

## Rollback

```bash
systemctl disable --now unifi-netflow
.venv/bin/python run.py netflow-sampling 512
# opcional: desligar o NetFlow no UDM (Settings) — sem receptor, os pacotes só são descartados
```
As tabelas `netflow_*` podem ficar (a retenção apaga sozinha) ou ser removidas com `DROP TABLE`.
