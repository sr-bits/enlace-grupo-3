# Enlace – Mensageiro P2P seguro

Projeto final de **Criptografia Aplicada à Cibersegurança e Resiliência** (Iscte, 2026/2027).

Dois pares em linha estabelecem uma sessão autenticada e trocam mensagens de texto
cifradas extremo a extremo, com *Forward Secrecy* entre sessões. Um nó de arranque
só ajuda a descobrir endereços: a confiança nas identidades e a proteção das mensagens
são responsabilidade de cada nó, e as mensagens vão diretamente entre pares.

> Estado: **esqueleto**. O nó de arranque e a descoberta já funcionam. O protocolo
> criptográfico, os perfis e a GUI estão por implementar (ver `TODO` em `enlace/`).

## Arquitetura

```
              ┌──────────────────────────────┐
              │  bootstrap :9000             │  só anuncia endereços (não é âncora de confiança)
              └──────────────▲───────────────┘
        registo e descoberta │
   ┌──────────┬──────────────┼──────────────┬──────────┐
 bruna :8081   henrique :8082   tomas :8083   joao :8084      ← GUI de cada nó no browser
   └──────── sessões E2E diretas entre pares (TCP :7000) ──┘
```

| Peça | Escolha |
|------|---------|
| Linguagem | Python 3.12 |
| Biblioteca criptográfica | [`cryptography`](https://cryptography.io) ≥ 44 (só primitivas) |
| Identidade | Ed25519 |
| Acordo de chaves | X25519 efémero, handshake tipo SIGMA (3 mensagens) |
| Derivação | HKDF-SHA256, etiquetas por finalidade e direção |
| Mensagens | ChaCha20-Poly1305, nonce por contador, cabeçalho como AAD |
| Perfil | Argon2id + ChaCha20-Poly1305 |
| Confiança | TOFU + número de segurança + aviso de mudança de chave |

| Pasta | Conteúdo |
|-------|----------|
| `enlace/` | código do nó, do nó de arranque e do protocolo |
| `tests/` | testes (`pytest`), incluindo os ensaios automáticos D4, D5 e D8 |
| `report/` | relatório em LaTeX (compilar `report/main.tex`) |
| `evidence/` | evidência gerada pelos ensaios (pcap, logs) — não versionada |
| `docker-compose.yml` | bootstrap + 4 nós + sniffer opcional |

## Correr com Docker

Pré-requisitos: Docker e Docker Compose.

```bash
cp .env.example .env              # BIND_ADDR=127.0.0.1 por omissão
docker compose up -d --build
docker compose ps                 # bootstrap, bruna, henrique, tomas, joao
```

Abrir no browser:

Cada elemento do Grupo 3 tem o seu nó (identidades de teste, criadas só para os ensaios):

| Nó | Elemento | GUI |
|----|----------|-----|
| bruna | Bruna Marcelino | http://localhost:8081 |
| henrique | Henrique Brites | http://localhost:8082 |
| tomas | Tomás Manarte | http://localhost:8083 |
| joao | João Paulo Oliveira | http://localhost:8084 |

Captura de tráfego para D1/D2 (grava `evidence/d1.pcap`, abrir no Wireshark):

```bash
docker compose --profile demo up -d --build
```

Parar: `docker compose down`. Apagar perfis de teste: `rm -rf profiles/`.

### Acesso remoto pela tailnet

Para o grupo usar os nós que correm numa máquina partilhada (ex.: mini PC):

1. Instalar o [Tailscale](https://tailscale.com) nessa máquina e partilhá-la com o grupo
   (consola de administração → *Machines* → *Share*). Não é preciso abrir portas no router.
2. Em `.env`, pôr `BIND_ADDR=<IP 100.x da máquina>`.
3. `docker compose up -d --build` e cada um abre `http://<nome-da-máquina>:808X`.

## Correr sem Docker (desenvolvimento)

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e '.[dev]'
pytest -q

python -m enlace.bootstrap --port 9000 &
python -m enlace.node --name bruna --bootstrap http://127.0.0.1:9000 --gui-port 8081 --data ./profiles/bruna &
python -m enlace.node --name henrique --bootstrap http://127.0.0.1:9000 --gui-port 8082 --data ./profiles/henrique &
```

## Relatório

```bash
cd report && latexmk -pdf main.tex
```

O CI do GitHub também compila o relatório e publica o PDF como artefacto de cada execução.
Base: [relatorio-base-iscte](https://github.com/sr-bits/relatorio-base-iscte).

## Ensaios D1–D8

| Ensaio | Requisito | Como reproduzir |
|--------|-----------|-----------------|
| D1 Captura de tráfego | RS1, RS5 | *por fazer* |
| D2 Forward Secrecy | RS3, RS9 | *por fazer* |
| D3 Verificação de identidade | RF4, RF7, RS2 | *por fazer* |
| D4 Replay | RS4 | *por fazer* |
| D5 Adulteração | RS1, RS5 | *por fazer* |
| D6 Mudança de identidade | RF7 | *por fazer* |
| D7 Ficheiros locais | RS6 | *por fazer* |
| D8 Estado após rejeição | RS11 | *por fazer* |

## Como trabalhamos

- Um ramo por funcionalidade (`feat/handshake`, `feat/gui`, ...) e *pull request* para `main`.
- Quem não quiser usar Docker trabalha com o modo "sem Docker" acima; a integração trata-se no PR.
- O CI corre os testes, constrói a imagem e compila o relatório em cada push.

> Protótipo académico. Uso exclusivamente educativo.
