# Decisões — UniFi Intelligence Hub

Log cronológico curto das decisões importantes tomadas no projeto e por quê. Objetivo: uma sessão futura não redescobrir do zero algo que já foi decidido.

## 2026-09-04 — Primeira auditoria completa (skill `auditoria-de-sistema`)

Time de 8 auditores técnicos + 6 agentes de apoio instalado em `.claude/agents/` (reutilizável em sessões futuras sem precisar rodar a skill inteira de novo). Auditoria cobriu código, segurança, testes, performance, banco de dados e UI/UX — dashboard (8501) e NOC (8502) em pé de igualdade, a pedido do usuário.

**Veredito geral:** Precisa de atenção (não crítico, não saudável). Relatório completo em `AUDIT_REPORT.md`.

**Achados críticos/altos (3):**
1. Alerta `vpn:ALARES-DC` ativo desde 17/07/2026 com dado de coleta obsoleto há 23 dias — reincidência do padrão do incidente histórico WAN2/VPN. Retenção vai apagar o histórico em ~2026-09-11. **Decisão pendente do usuário.**
2. 0% de cobertura de testes automatizados (pytest nem instalado). Nesta rodada, 2 testes novos foram criados (`test_smoke_apptest.py`, `test_wan_status_regression.py`) sem tocar produção — cobrem o smoke geral e o bug histórico mais grave (WAN2/VPN).
3. `traffic_flows` (2,3M linhas) e mais 8 tabelas sem política de retenção — banco já em 1,1GB.

**Pendências registradas para decisão do usuário** (ver `AUDIT_REPORT.md` para detalhe completo): estado real do `vpn:ALARES-DC`, TLS desabilitado contra o UDM-Pro, upgrade de 5 dependências com CVEs conhecidas (gitpython, pillow, pip, python-multipart, starlette), retenção para tabelas grandes, fonte pequena no NOC, remoção de 12 índices redundantes e ~62 linhas de código morto.

Nenhum código de produção foi alterado nesta auditoria (modo diagnóstico, produção sem staging).
