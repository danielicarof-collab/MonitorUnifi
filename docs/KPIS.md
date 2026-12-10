# KPIs executivos

Código: `src/kpi.py` (cálculo), `ui/components/kpis.py` (página e metas), tabela `kpi_daily`.

- Uma linha por dia fechado (horário local, UTC-3) e por métrica. A tabela fica fora da retenção.
- O coletor calcula ao iniciar e a cada hora, refazendo os últimos 10 dias (idempotente).
- Amostra a partir de 01/12/2026 (`KPI_START`), lida só por semana (segunda a domingo) ou por mês, nunca somando tudo.
- Origem: UDM. Exceção: jitter, que o UDM não fornece (sonda `src/net_probe.py`).
- Sem dado suficiente, a métrica não é gravada e a tela mostra "sem dados".

| Métrica | Fórmula | Fonte | Mínimo para publicar |
|---|---|---|---|
| `avail_wan1/2` | 100 × (1 − segundos fora / 86400) | `wan_events` | coleta bem-sucedida após o fim do dia (senão o dia fica sem uptime e é refeito depois) |
| `avail_internet` | fora = WAN1 fora − (tempo no reserva com WAN2 de pé) | `wan_events` | idem |
| `down_min_*`, `incidents_*` | minutos fora; quedas iniciadas no dia (intervalo ≤60 s entre quedas = mesma queda, por link) | `wan_events` | idem |
| `unknown_wan*` | quedas sem evento de retorno: contam como incidente, sem tempo | `wan_events` | idem |
| `latency_*`, `loss_*` | média das horas | `dashboard_stats` | 12 horas |
| `gw_reboots` | reinícios do UDM (queda de `uptime_sec`); entram no tempo fora da internet | `device_stats`, `wan_status` | coleta após o dia |
| `no_failover` | quedas da WAN1 >15 s sem evento de failover | `wan_events` | idem |
| `switch_s` / `switches` | queda direta: início da queda da WAN1 → evento de failover (quedas <1 h). Meta 15 s | `wan_events` | 1 ocorrência |
| `switch_deg_s` / `switches_deg` | link degradado: idem, quando o UDM registrou perda ou latência alta na WAN1 até 2 min antes da queda. Sem meta: o tempo depende do critério de SLA do UDM (02/12: 59 s) | `wan_events` | 1 ocorrência |
| `repair_min_*` / `repairs_*` | MTTR: duração total das quedas com fim conhecido e >0 s, no dia de início | `wan_events` | 1 ocorrência |
| `jitter` | média de abs(RTT(i) − RTT(i−1)), 1 ping/s para 1.1.1.1 e 9.9.9.9 | `net_probe` | 50% do dia |
| `bw_p95_down/up_wan1/2` | p95 da taxa por minuto (WAN1 = porta 9, WAN2 = porta 10), dias úteis 08h-18h | `port_stats` | 400 amostras |
| `traffic_gb` | soma rx+tx das duas WANs / 1e9 | `dashboard_stats` | 20 horas |
| `vpn_any`, `vpn:<túnel>` | % das leituras com túnel `running` | `vpn_status` (só `vpn_connections`) | 50% do dia |
| `wifi_satisfaction` | média, APs com clientes | `ap_stats` | 50% de cobertura |
| `clients_peak`, `blocks` | máximo; contagem | `network_stats`, `firewall_blocks` | 80% de cobertura |
| `coverage` | blocos de 5 min com coleta / 288 | `network_stats` | sempre |

Agregação por período: média dos dias (%, notas), soma (minutos, quedas, GB, bloqueios), máximo (pico).

## Metas (diretoria, 03/12/2026)

| KPI | Ideal | Limite aceitável |
|---|---|---|
| Uptime | 99,99% | 99,5% |
| Latência | 30 ms | 50 ms |
| Jitter | 10 ms | 10 ms |
| Perda de pacotes | 0,1% | 0,5% |
| Uso de banda | 70% | 80% |
| MTTR | 4 h | 4 h |
| Comutação | 5 s | 15 s |

Uso de banda (`bw_pct_wan1/2`) = maior entre download e upload p95 sobre a banda contratada. Vale o cadastro
do UDM; o que faltar lá vem do `.env` (`KPI_WAN2_CONTRACT_DOWN_MBPS` etc.). Sentido sem valor fica fora da conta.
Se o contrato mudar, os últimos 10 dias são refeitos com o novo valor. O PowerPoint sai de `ui/components/board_deck.py`.

## Limitações conhecidas


- `wan_status.status` NÃO serve para disponibilidade: ficou "ok" na queda de 02/12/2026.
- Em quedas acima de 1 h o UDM trunca a duração para horas cheias; usa-se o evento de início quando existe.
- VPN só a partir de 02/12/2026: antes o status era deduzido.

Testes: `.venv/bin/python test_kpi.py`. Rollback: reverter as mudanças e reiniciar coletor e dashboard; a tabela `kpi_daily` pode ficar.
- `speedtest_results` grava como WAN o último teste do UDM, que pode ser da WAN2; por isso velocidade não é KPI.
- Início da queda = o mais cedo entre (fim − DURATION), o evento de abertura do mesmo incidente (até 3 min antes, ou 1 h se a duração vier truncada, nunca antes do fim da queda anterior) e a leitura "down" do coletor logo antes. Em 03/12 o UDM informou 21 s para uma queda da WAN2 de ~2 min.
- `NETWORK_FAILED_OVER_TO_BACKUP_WAN_TEMPORARY`: a DURATION dele não é usada (às vezes repete a da queda anterior: esse caso é descartado). Sozinho, vale do evento até o uptime do link zerar na leitura seguinte (até 10 min); sem essa prova vira queda sem duração conhecida ("Incompleto"). Não conta como o reserva ter assumido: em 10/12 o ping do hub perdeu 250-306 s nessas trocas.
- Uptime da internet fica "Incompleto" com queda da WAN1 sem duração conhecida; qualquer indicador diário com dias sem dado no período também (página e PowerPoint mostram "N de M dias").
- A Visão Geral e o PDF "Relatório Gerencial" usam os mesmos números (`get_wan_uptime_stats` lê `kpi_daily`). Antes contavam leituras "ok" de `wan_status` (99,992% em 12/2026).
- Até 10/12/2026 o coletor gravava na linha WAN os dados da WAN ativa durante quedas da Vivo (IP, latência e status da Brisanet, uptime do gateway). Corrigido; as linhas antigas ficam até a retenção e o cálculo as ignora.
- VPN é % das leituras (~70 s): quedas de túnel de menos de 1 min (ex.: 09/12) não aparecem.
- Queda >1 h iniciada por evento de failover: a comutação conta como 0 s. Margem do uptime: 1 a 2 min/mês.
- Queda sem duração conhecida, ou sem failover, impede o verde no indicador afetado ("Incompleto").
- Períodos: uptime, perda, latência = média dos dias; uso de banda = pior dia; MTTR e comutação = média por ocorrência.
