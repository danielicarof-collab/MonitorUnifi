# Relatório de auditoria — UniFi Intelligence Hub

**Data:** 2026-09-04
**Escopo:** sistema completo — dashboard principal (`ui/app.py` + `ui/components/*.py`, porta 8501) e NOC wall-display (`ui/monitor.py`, porta 8502), coletor (`src/collector.py`), banco SQLite de produção (`data/unifi_hub.db`), dependências e configuração de segurança. Ambiente: produção real, sem staging separado — toda a auditoria operou em modo diagnóstico (leitura), sem alterar código ou dado de produção.

## Veredito geral

**Precisa de atenção.** Não há nada que derrube o sistema hoje, mas há um alerta crítico ativo (`vpn:ALARES-DC`) cujo dado de suporte está obsoleto há 23 dias e será apagado por retenção em ~6 dias — reincidência do mesmo padrão de um incidente grave já registrado no histórico do projeto (WAN2 reportado "online" por 14 dias com o link morto). Some a isso 0% de cobertura de testes automatizados, e o quadro é: o sistema funciona, mas a rede de segurança que deveria avisar quando ele parar de funcionar corretamente tem um buraco confirmado.

## Metodologia

Sete especialistas rodaram em paralelo/sequência, cada um com ferramentas reais (nenhum achado é por suposição):

- **code-auditor**: leitura direta de 13.150 linhas (`src/*.py`, `ui/app.py`, `ui/components/*.py`, `ui/monitor.py`, `run.py`), `pyflakes` rodado ao vivo no venv, verificação de AST para duplicidade, grep para padrões de risco.
- **security-auditor**: `pip-audit --strict` rodado no venv real do projeto, grep por segredos versionados, `git log --all --full-history -- .env`, verificação de permissões de arquivo, checagem ponto-a-ponto do escaping de HTML em 15+ locais.
- **qa-test-auditor**: `streamlit.testing.v1.AppTest` headless nas 7 páginas do dashboard + NOC, tentativa de `pytest` (não instalado), leitura de `test_endpoints.py`, criação e execução de 2 testes novos.
- **performance-auditor**: leitura de `data/collector.log` real (5 execuções), queries reais contra o banco em modo leitura (`mode=ro`) com `EXPLAIN QUERY PLAN`, medição de tempo real das rotas do NOC.
- **database-auditor**: queries SQL reais (somente leitura) contra `data/unifi_hub.db` de produção — `sqlite_master`, `pragma_index_list/info`, contagens e agregações reais nas 19 tabelas.
- **ui-ux-auditor**: leitura de `theme.py`/`monitor.py`/componentes, cálculo de contraste de cor real das paletas usadas, contagem de `font-size` no NOC, grep por padrões de acessibilidade.
- **business-analyst-auditor**: revisão dos 6 relatórios técnicos acima, sem re-executar ferramentas, aplicando a lente de impacto real de operação/confiança no sistema.

O escopo cobriu explicitamente o NOC (porta 8502) em pé de igualdade com o dashboard principal, a pedido do usuário — não foi tratado como secundário em nenhum dos sete relatórios.

## Achados críticos e de alta severidade

### 1. [Crítico — prioridade de negócio, mesmo com severidade técnica bruta "Alto"] Alerta `vpn:ALARES-DC` ativo com dado obsoleto há 23 dias — reincidência do incidente histórico WAN2/VPN
**Evidência (database-auditor):** `vpn_status` mostra `ALARES-DC | última linha 2026-08-12 16:53:27 | 7.578 linhas` contra `VIVO-DC | última linha 2026-09-04 17:49:47 | 30.956 linhas` (escrevendo normalmente). O alerta crítico id 727 (`is_active=1`, `resolved_at` NULL, ativo desde 17/07) nunca foi reavaliado desde então. Ao mesmo tempo, `wan_status` mostra WAN2/Alares **"ok"** com dado fresco de agora (`2026-09-04 17:49:47 | WAN2 | ok | 45.0ms`) — ou seja, o link físico aparenta ter voltado, mas nada reavaliou o túnel de VPN sobre ele. Causa provável, confirmada por leitura de `src/collector.py:1661-1737` (`_collect_vpn_status`, fallback por syslog): o túnel só ganha linha nova quando aparece evento de syslog dele na janela de 200 eventos mais recentes — se ALARES-DC parou de gerar eventos (situação estável ou eventos empurrados para fora da janela por volume), o túnel simplesmente some da coleta, sem erro, sem exceção (`grep -i vpn data/collector.log | grep -iE "error|exception"` → vazio).
**Por que é prioridade real (business-analyst-auditor):** um alerta zumbi — nem confirmado ativo, nem resolvido — é pior que nenhum alerta, porque treina o operador a ignorar alertas críticos ("já tá assim há mês, deve ser bobagem"). É o mesmo padrão de dano de confiança que o incidente WAN2/VPN já causou uma vez.
**Prazo real:** `VPNStatus` tem retenção de 30 dias (`database_manager.py:2464`) — a única linha restante de ALARES-DC será apagada por volta de **2026-09-11**. Depois disso, não sobra histórico nem para investigar o que aconteceu.
**Concordância do tech-lead:** mantido no topo do relatório, concordando com a priorização do business-analyst-auditor — a severidade técnica ("Alto", porque é diagnóstico de dado obsoleto, não uma vulnerabilidade ativa) subestima o risco operacional real de um alerta crítico que ninguém pode confirmar nem descartar.

### 2. [Crítico] Cobertura de testes automatizados = 0%
**Evidência (qa-test-auditor):** `grep -rn "^def test_"` em `src/`, `ui/` e raiz → zero resultados. `pytest` não instalado no venv nem em `requirements.txt`. `test_endpoints.py` (raiz) é script manual de diagnóstico, zero `assert` no arquivo inteiro. Toda a validação de bugs críticos anteriores (WAN2/VPN, SSID NULL, alerta preso, XSS) foi manual, sem ficar registrada em código.
**Impacto de negócio (business-analyst-auditor):** o único produto deste sistema é avisar quando algo está errado; sem testes automatizados, o mecanismo de confiabilidade depende de um humano notar que o próprio mecanismo de notar falhas falhou.

### 3. [Alto] Tabelas de grande volume sem política de retenção
**Evidência (database-auditor):** `apply_data_retention()` (`database_manager.py:2456-2465`) cobre 8 tabelas, mas `traffic_flows` (2.309.274 linhas, crescendo ~20 mil linhas/dia), `dpi_traffic`, `rogue_aps` (45.666 linhas) e mais 6 tabelas (`alerts`, `agent_insights`, `threats`, `dashboard_stats`, `speedtest_results`, `wan_throughput`) não aparecem na função. Banco já em 1,1GB.

## Achados de média e baixa severidade

**[Médio — segurança] TLS sem verificação contra o UDM-Pro.** `src/api_client.py:32` desabilita o warning de `urllib3` para requisição insegura; `verify=self.verify_ssl` usado em 3 pontos, padrão `false` em `.env.example`. Credenciais (`X-API-Key` + cookie legado) trafegam sem validação de certificado na LAN interna. Risco reduzido por não estar exposto à internet, mas é invisível até acontecer um MITM local.

**[Médio — segurança] 51 CVEs conhecidas em 5 dependências transitivas.** Confirmado via `pip-audit --strict` real: `gitpython 3.1.50` (20 CVEs), `pillow 12.2.0` (15), `pip 26.1.1` (3), `python-multipart 0.0.29` (3), `starlette 1.0.1` (5). Nenhum pinado diretamente — puxados por `streamlit`/`anthropic`. Não foi confirmado se as superfícies vulneráveis são de fato exercitadas pelo app.

**[Médio — banco] 12 índices duplicados/redundantes** em 8 tabelas (4 duplicatas exatas, 8 cobertos por índice composto já existente) — overhead de escrita em tabelas gravadas a cada ciclo de 60s, sem ganho de consulta. `DROP INDEX` é de baixo risco funcional mas é DDL em produção, não aplicado nesta rodada.

**[Médio — UI/UX] NOC com fonte pequena demais para wall-display.** `ui/monitor.py`: 23 ocorrências de 9px, 14 de 8px, 8 de 10px, contra só 4 acima de 15px. Contradiz o propósito declarado do NOC (observação passiva à distância), documentado no próprio `CLAUDE.md` do projeto.

**[Médio — UI/UX] Contraste abaixo do padrão AA.** `theme.py`: `#6b7280` sobre fundo escuro ≈ 3,9:1 (mínimo AA 4,5:1); `#4b5563` (também usado no NOC via `C["text3"]`) ≈ 2,5:1.

**[Baixo — UI/UX] Idioma inconsistente na página "Visão Geral".** 5 mensagens de estado vazio em inglês (`ui/components/overview.py:132,284,323,361,404`) enquanto todo o resto do dashboard usa português nos mesmos estados.

**[Baixo — UI/UX] Erro silencioso sem log.** `ui/app.py:127-152` (status do collector no sidebar) não loga a exceção, diferente de todos os outros pontos já corrigidos na sessão anterior para o mesmo padrão de bug.

**[Baixo — performance] Escrita cliente-a-cliente sem batching** em `_sync_clients()` (`collector.py:168-180`) — ~300-500 commits individuais por ciclo. Medido: ciclo completo em 7-8s de orçamento de 60s, sem gargalo hoje; risco cresce se a base de dispositivos aumentar bastante.

**[Baixo — performance] `get_blocks_hourly()` faz bucket por hora em Python** em vez de `GROUP BY` SQL. Medido: 1.470 linhas em 2,7ms — impacto real desprezível no volume atual.

**[Baixo — performance] Banco sem `VACUUM` periódico** apesar da retenção ativa — arquivo só cresce em disco.

**[Baixo — código] ~62 linhas de código morto** — `_render_rogue_aps()` em `ui/components/infrastructure.py:506-567`, nunca chamada (sobra de redesenho anterior).

**[Baixo — código] 3 helpers do design system nunca usados** — `device_chip()`, `status_badge()`, `progress_bar()` em `theme.py:314,332,388`.

**[Baixo — código] Imports/variáveis mortas** confirmadas via `pyflakes` em 11 arquivos (lista completa no relatório do code-auditor).

**[Baixo — código] `datetime.utcnow()` deprecated, usado 85+ vezes** em 6 arquivos — mesmo padrão do incidente já corrigido com `use_container_width`.

**[Baixo — código] Comentário enganoso** em `collector.py:2133` e **3 `except:` nus** sem tipo (`monitor.py:154,164`, `overview.py:236`).

## Confirmado funcionando corretamente

- `.env` nunca commitado (`git log --all --full-history -- .env` vazio), permissão `600`, `.gitignore` cobrindo `.env`/`data/*`/`*.log`/`*.bak*` corretamente.
- Nenhum segredo hardcoded em `src/`/`ui/`/`run.py`.
- Proteção contra XSS/HTML injection (bug corrigido em sessão anterior) intacta — verificada em 15+ pontos, incluindo todos os campos de rede ao vivo no NOC.
- Bug de "HTML aparecendo como texto" no NOC (sessão anterior, linha em branco + indentação) não regrediu — `.strip()` confirmado presente nos 2 pontos originais.
- Ciclo de coleta dentro do orçamento: 7-8s medidos contra 60s disponíveis, 5 execuções reais consecutivas.
- Todas as queries do NOC (auto-refresh 30s) medidas em milissegundos, todas indexadas por timestamp — sem gargalo no caminho mais sensível do sistema.
- Integridade de `clients.mac` (UNIQUE respeitado), `ap_stats.mac`/`device_stats.device_mac` sem nenhum NULL.
- Upsert de `rogue_aps` por `bssid` funcionando como projetado (45.666 linhas é ruído de RF acumulado, não duplicação).
- Alertas `security:suspicious_burst` (ids 364/365/366) investigados e confirmados **não presos por bug** — os 3 MACs têm atividade suspeita real e contínua até agora.
- Retenção de 90 dias roda de fato para as 8 tabelas cobertas.
- VIVO-DC (WAN1) não tem o mesmo problema do ALARES-DC — 30.956 linhas escrevendo normalmente até agora.
- As 8 telas (7 páginas do dashboard + NOC) rodam sem nenhuma exceção via `AppTest` headless.
- Estados vazio/erro tratados corretamente em todas as páginas exceto o idioma do overview.
- Sem gap de alt-text (ícones são emoji, não `<img>`); rótulos de formulário presentes em todos os campos encontrados.
- Nenhum SQL montado por f-string/concatenação; nenhum argumento default mutável.

## Correções aplicadas nesta rodada

- **`test_smoke_apptest.py`** (novo arquivo) — persiste o smoke test das 8 telas (dashboard + NOC) via `AppTest` headless. Executado e passou, zero exceção.
- **`test_wan_status_regression.py`** (novo arquivo) — teste de regressão isolado para o bug histórico mais grave do projeto (WAN2/VPN reportado "online" com link morto). Executado e confirmou `status='down'` corretamente, sem regressão.

Nenhum arquivo de código de produção foi editado por nenhum auditor — todos operaram em modo diagnóstico por se tratar de produção sem ambiente de staging, conforme guarda-corpo de cada persona.

## Pendências que precisam de decisão do usuário

1. **`vpn:ALARES-DC`** — decidir, antes de ~2026-09-11 (quando a retenção apaga a última linha de histórico): investigar manualmente o estado real do túnel (chamando a API ao vivo, fora do escopo 100%-diagnóstico desta auditoria) ou resolver/reavaliar o alerta sabendo que o dado por trás dele está obsoleto.
2. **TLS desabilitado contra o UDM-Pro** — manter como risco aceito (tráfego interno de LAN) ou configurar verificação de certificado real/CA interno.
3. **51 CVEs em dependências transitivas** — decidir se faz `pip install --upgrade gitpython pillow pip python-multipart starlette` e reteste de fumaça, ou se aceita o risco por não serem superfícies diretamente exercitadas.
4. **Retenção ausente em `traffic_flows`/`dpi_traffic`/`rogue_aps`/outras 6 tabelas** — decidir política de retenção (quantos dias) e se cabe `VACUUM` periódico para recuperar espaço em disco.
5. **Fonte pequena no NOC (8-10px predominante)** — decidir se aumenta para atender ao propósito declarado de wall-display legível à distância.
6. **12 índices duplicados/redundantes** — aprovar remoção via `DROP INDEX` (baixo risco funcional, mas é alteração de schema em produção).
7. **~62 linhas de código morto e 3 helpers nunca usados** — aprovar remoção.

## Não verificado / precisa de investigação adicional

- Se ALARES-DC está de fato up ou down neste momento — só verificável chamando `_collect_vpn_status()` isolado contra a API ao vivo, fora do escopo 100%-diagnóstico do `database-auditor`.
- `traffic_flows.dst_domain` NULL em 31% das linhas das últimas 24h (15.448 de 49.516) — pode ser comportamento esperado (tráfego sem SNI/DNS resolvido) ou falha de resolução; sem evidência suficiente para classificar como bug.
- Detectores de alerta além do WAN2/VPN (evil-twin, packet loss, satisfaction, watchdog de WAN stale) continuam sem teste automatizado — só o de maior severidade histórica foi coberto nesta rodada.
- Latência real da API do UniFi dentro do ciclo de 7-8s não foi decomposta (log não tem timing por sub-etapa).
- Validação de entrada em endpoints HTTP próprios — não aplicável: o projeto é consumidor da API do UniFi, não expõe endpoint próprio recebendo input externo não confiável.
