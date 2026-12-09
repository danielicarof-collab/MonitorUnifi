"""
Smoke test das telas Streamlit (dashboard + NOC) via streamlit.testing.v1.AppTest.

Criado durante auditoria de QA (2026-09-04): o projeto não tinha NENHUM teste
automatizado persistido (grep por "^def test_" em src/ e ui/ não encontrou
nada; test_endpoints.py na raiz é um script manual de diagnóstico contra a
API real, sem nenhum assert). Este arquivo fecha uma parte dessa lacuna:
confirma, sem precisar de browser nem de intervenção manual, que as 7 páginas
do dashboard (porta 8501) e o NOC (porta 8502) carregam sem lançar exceção.

Não requer credenciais além do que já está em .env (usa o banco de produção
só em modo leitura, igual ao próprio dashboard faz). Não escreve no banco.

Rodar com pytest se disponível (`pytest test_smoke_apptest.py`) ou direto:
    .venv/bin/python test_smoke_apptest.py
"""
from __future__ import annotations

from streamlit.testing.v1 import AppTest

APP_PATH = "ui/app.py"
NOC_PATH = "ui/monitor.py"


def _run_dashboard_page(label: str | None = None):
    at = AppTest.from_file(APP_PATH)
    at.run(timeout=30)
    assert not at.exception, f"Exceção ao carregar dashboard (inicial): {at.exception}"
    if label:
        at.sidebar.radio[0].set_value(label).run(timeout=30)
        assert not at.exception, f"Exceção na página '{label}': {at.exception}"
    return at


def test_dashboard_pages_load_without_exception():
    at = AppTest.from_file(APP_PATH)
    at.run(timeout=30)
    assert not at.exception, f"Exceção ao carregar dashboard (Visão Geral): {at.exception}"
    labels = list(at.sidebar.radio[0].options)
    assert labels, "Sidebar radio de navegação não encontrado ou sem opções"
    for label in labels:
        at.sidebar.radio[0].set_value(label).run(timeout=30)
        assert not at.exception, f"Exceção na página '{label}': {at.exception}"


def test_noc_loads_without_exception():
    at = AppTest.from_file(NOC_PATH)
    at.run(timeout=30)
    assert not at.exception, f"Exceção ao carregar o NOC: {at.exception}"


if __name__ == "__main__":
    test_dashboard_pages_load_without_exception()
    print("OK: todas as páginas do dashboard carregaram sem exceção")
    test_noc_loads_without_exception()
    print("OK: NOC carregou sem exceção")
