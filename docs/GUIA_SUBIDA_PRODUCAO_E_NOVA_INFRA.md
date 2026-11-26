# Guia Mestre de Subida em Produção (`infra-claus`) e Portabilidade Multi-Instituição (Fora da UFPI)

> **Versão:** `v2.2.0` · **Atualizado em:** 26/11/2026 · **Escopo:** Todos os **44 containers**, **6 Web Apps**, **6 Mobile Apps (Android/iOS)** e **16 serviços de infraestrutura** atualmente em produção no servidor `claus` (`10.130.0.102`, `/opt/.infra-claus`).
> **Segurança:** Este guia é **100% sanitizado (0 segredos)**. Senhas reais, chaves privadas, `.env` e `clients.conf` são gerenciados exclusivamente fora do Git.

---

## Sumário
1. [Visão Geral da Topologia Atual (`10.130.0.102`)](#1-visão-geral-da-topologia-atual-101300102)
2. [Pré-requisitos do Servidor Host Linux](#2-pré-requisitos-do-servidor-host-linux)
3. [Criação das Redes Docker (Ordem Obrigatória)](#3-criação-das-redes-docker-ordem-obrigatória)
4. [Ordem Exata de Subida e Particularidades de Cada Serviço](#4-ordem-exata-de-subida-e-particularidades-de-cada-serviço)
   - [4.1 Nginx Proxy Manager (`nginx-proxy-manager`)](#41-nginx-proxy-manager-nginx-proxy-manager)
   - [4.2 OpenLDAP + LAM + phpLDAPadmin (`ldap`)](#42-openldap--lam--phpldapadmin-ldap)
   - [4.3 OpenVPN + Portal VPN UFPI (`vpnufpi`)](#43-openvpn--portal-vpn-ufpi-vpnufpi)
   - [4.4 FreeRADIUS Cold Claus, Cold Noob e Debby (`cold-claus`, `cold-noob`, `debby`)](#44-freeradius-cold-claus-cold-noob-e-debby-cold-claus-cold-noob-debby)
   - [4.5 Zabbix Server + Web + DB + Mapas & Dashboards (`zabbix`)](#45-zabbix-server--web--db--mapas--dashboards-zabbix)
   - [4.6 Observability Stack — Prometheus, Loki, Promtail, Alertmanager (`observability`)](#46-observability-stack--prometheus-loki-promtail-alertmanager-observability)
   - [4.7 Grafana com Plugin Zabbix + 9 Dashboards Provisionados (`grafana`)](#47-grafana-com-plugin-zabbix--9-dashboards-provisionados-grafana)
   - [4.8 Switch Automation (`switch-automation`)](#48-switch-automation-switch-automation)
   - [4.9 Samba4 RSAT Web (`samba-rsat`)](#49-samba4-rsat-web-samba-rsat)
   - [4.10 LDAP & RADIUS Manager (`ldap-manager`)](#410-ldap--radius-manager-ldap-manager)
   - [4.11 CEUA UFPI (`ceuaufpi`)](#411-ceua-ufpi-ceuaufpi)
   - [4.12 ConectaCAFS / Redirect (`Redirect`)](#412-conectacafs--redirect-redirect)
   - [4.13 API Gateway (`api-gateway`)](#413-api-gateway-api-gateway)
   - [4.14 Step-CA PKI Interna (`step-ca`)](#414-step-ca-pki-interna-step-ca)
   - [4.15 Oxidized NCM (`oxidized`)](#415-oxidized-ncm-oxidized)
   - [4.16 IPAM — phpIPAM + NetBox (`ipam`)](#416-ipam--phpipam--netbox-ipam)
   - [4.17 GLPI ITSM (`glpi`)](#417-glpi-itsm-glpi)
   - [4.18 Wazuh SIEM + Syslog Collector (`wazuh-syslog`)](#418-wazuh-siem--syslog-collector-wazuh-syslog)
   - [4.19 Containerlab (`containerlab`)](#419-containerlab-containerlab)
5. [Persistência Pós-Boot (`systemd`) e Roteamento Dual-Homed](#5-persistência-pós-boot-systemd-e-roteamento-dual-homed)
6. [Checklist de Validação Pós-Subida (Healthcheck Completo)](#6-checklist-de-validação-pós-subida-healthcheck-completo)
7. [Como Implantar em Outra Infraestrutura (Sem Ser UFPI / White-Label)](#7-como-implantar-em-outra-infraestrutura-sem-ser-ufpi--white-label)

---

## 1. Visão Geral da Topologia Atual (`10.130.0.102`)

```mermaid
flowchart LR
  Users["Usuários Web & Mobile (HTTPS 443)"] --> NPM["Nginx Proxy Manager\n(80/443/81 · rede proxy)"]
  NPM --> Web6["6 Web Apps Core\n(switch-automation, vpnufpi, ceuaufpi,\nconectacafs, ldap-manager, samba-rsat)"]
  NPM --> Ops["Portais Ops\n(Grafana 3000, Zabbix 8081, LAM 8083,\nphpLDAPadmin 8084, NetBox 8087, GLPI 8088,\nphpIPAM 8089, Oxidized 8888, Wazuh 5601)"]
  Web6 --> LDAP["OpenLDAP (ldap_ldap_net)\n10.130.0.102:389"]
  Web6 --> AD["Samba4 AD DC\n10.130.0.51:389/636"]
  Web6 --> GOAuth["Google OAuth 2.0\n(SuperAdmin + RBAC)"]
  L2["VLAN Institucional 10.130.0.0/22\n(macvlan-radius via enp1s0)"] --> OVPN["openvpn-server\n10.130.0.54 (UDP 1194)"]
  L2 --> Debby["radius-radius (Debby)\n10.130.3.107 (UDP 1812/1813)"]
  L2 --> Claus["freeradius-claus\n10.130.3.110 (UDP 1812/1813)"]
  L2 --> Noob["freeradius-noob\n10.130.3.111 (UDP 1812/1813)"]
  Zbx["zabbix-server\n(zabbix_zabbix_net)"] -- "SNMP via NAT/nsenter" --> OVPN
  Graf["Grafana 3000"] --> Zbx
  Graf --> Obs["Prometheus 9090 + Loki 3100"]
```

### Mapa de Portas e IPs Reais (Produção Atual)
- **Host:** `claus` · IP `10.130.0.102/22` · Interface física: `enp1s0` · Gateway: `10.130.3.250`
- **IPs dedicados na VLAN via `macvlan-radius`:**
  - `10.130.0.54` → `openvpn-server`
  - `10.130.3.107` → `radius-radius` (Debby FreeRADIUS — Captive Portal / Palo Alto)
  - `10.130.3.110` → `freeradius-claus` (Cold Claus FreeRADIUS — Primário 70 clientes)
  - `10.130.3.111` → `freeradius-noob` (Cold Noob FreeRADIUS — Secundário/HA 70 clientes)
- **Portas expostas no Host (`10.130.0.102`):**
  - `80`, `443`, `81` (`nginx-proxy-manager`)
  - `389` (`ldap`), `514/tcp+udp` (`syslog-collector`), `1194/udp` (`openvpn-server`)
  - `1514-1515`, `55000`, `5601`, `9200` (`wazuh-manager`, `wazuh-dashboard`, `wazuh-indexer`)
  - `3000` (`grafana`), `3100` (`infra-loki`), `8001` (`ceua_ufpi_web`), `8081` (`zabbix-web`)
  - `8083` (`lam`), `8084` (`phpldapadmin`), `8085` (`ldap-manager`), `8086` (`samba_admin_frontend`)
  - `8087` (`netbox-web`), `8088` (`glpi-web`), `8089` (`phpipam-web`), `8443` (`vpn-nginx`), `8444` (`infra-api-gateway`)
  - `8888` (`oxidized-ncm`), `9000` (`step-ca`), `9090` (`infra-prometheus`), `9093` (`infra-alertmanager`)
  - `10051` (`zabbix-server`), `43236` (`freeradius-claus` SSH), `43237` (`freeradius-noob` SSH)

---

## 2. Pré-requisitos do Servidor Host Linux

Testado em **Debian 12 / Ubuntu 22.04+ / 24.04 LTS** com mínimo recomendado de **16 vCPU, 32 GB RAM (mínimo 16 GB sem Wazuh), 250 GB SSD**.

```bash
# 1. Instalar Docker Engine + Docker Compose v2 + utilitários de rede
apt-get update && apt-get install -y \
  ca-certificates curl gnupg lsb-release git jq sqlite3 iproute2 iptables \
  net-tools dnsutils openssl python3

# (Instalar Docker oficial via get.docker.com ou repositório apt do Docker)
systemctl enable --now docker

# 2. Parâmetros de Kernel obrigatórios (OpenVPN + Wazuh OpenSearch + MacVLAN)
cat <<'EOF' > /etc/sysctl.d/99-infra-claus.conf
net.ipv4.ip_forward = 1
vm.max_map_count = 262144
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
EOF
sysctl --system

# 3. Garantir módulo TUN carregado para OpenVPN
modprobe tun
echo "tun" > /etc/modules-load.d/tun.conf

# 4. Restaurar o workspace em /opt/.infra-claus
mkdir -p /opt/.infra-claus
# Exemplo a partir do tarball mestre:
# tar -xzf infra-claus-master-complete-YYYY-MM-DD_HH-MM.tar.gz -C /opt/
# mv /opt/infra-claus /opt/.infra-claus
```

> **Atenção:** Se estiver restaurando a partir dos repositórios Git (sanitizados), crie o arquivo `.env` de cada serviço a partir do respectivo `.env.example` (e `docker-compose.yml` a partir do `docker-compose.example.yml`) antes de executar `docker compose up -d`.

---

## 3. Criação das Redes Docker (Ordem Obrigatória)

Antes de subir qualquer container, crie as **3 redes externas compartilhadas** (ajuste `parent=enp1s0`, `--subnet` e `--gateway` para a interface física do seu servidor):

```bash
# 1. Rede de proxy reverso (NPM <-> todos os frontends/APIs)
docker network create --driver bridge --subnet 172.18.0.0/16 proxy

# 2. Rede interna de bancos e comunicação entre backends
docker network create --driver bridge --subnet 172.19.0.0/16 internal

# 3. Rede L2 MacVLAN para IPs reais na VLAN de servidores (OpenVPN + 3 FreeRADIUS)
docker network create -d macvlan \
  --subnet=10.130.0.0/22 \
  --gateway=10.130.3.250 \
  -o parent=enp1s0 \
  macvlan-radius
```

> **Particularidade MacVLAN no Linux:** Por padrão do kernel Linux, o host (`10.130.0.102`) **não fala diretamente** com IPs MacVLAN na mesma interface `enp1s0` (embora toda a rede externa/switches fale normalmente). Se precisar testar `radtest` a partir do próprio host, execute via `docker exec freeradius-claus radtest ... 127.0.0.1 ...` ou crie uma interface `macvlan-shim` no host.

---

## 4. Ordem Exata de Subida e Particularidades de Cada Serviço

Siga **exatamente esta ordem** para que todas as dependências de rede (`ldap_ldap_net`, `zabbix_zabbix_net`, `proxy`, `internal`) e bancos existam quando os serviços dependentes subirem.

### 4.1 Nginx Proxy Manager (`nginx-proxy-manager`)
```bash
cd /opt/.infra-claus/nginx-proxy-manager
docker compose up -d
```
- **Particularidades:**
  - Todo o roteamento HTTPS e certificados ficam em `./data/database.sqlite` e `./letsencrypt/`.
  - **Restauração instantânea:** Se você preservar `./data/` e `./letsencrypt/` do backup, **todos os Proxy Hosts e certificados SSL voltam automaticamente** sem reconfigurar nada!
  - **Proxy Hosts ativos em produção hoje:**
    | Domínio (FQDN) | Scheme | Destino (`forward_host`) | Porta |
    | --- | --- | --- | --- |
    | `npm.ufpicafs.ufpi.br` | `http` | `nginx-proxy-manager` | `81` |
    | `switch-automation.ufpicafs.ufpi.br` | `http` | `switch-automation-frontend` | `80` |
    | `vpnufpi.ufpicafs.ufpi.br` | `http` | `vpn-nginx` | `80` |
    | `ceuaufpi.ufpicafs.ufpi.br` | `http` | `10.130.0.102` | `8001` |
    | `conectacafs.ufpicafs.ufpi.br` | `http` | `ufpi-redirect` | `80` |
    | `samba-rsat.ufpicafs.ufpi.br` (+ `sambarsat.`) | `http` | `samba_admin_frontend` | `80` |
    | `ldap-manager.ufpicafs.ufpi.br` | `http` | `ldap-manager` | `8080` |
    | `zabbix.ufpicafs.ufpi.br` | `http` | `zabbix-web` | `8080` |
    | `grafana.ufpicafs.ufpi.br` | `http` | `grafana` | `3000` |
    | `lam.ufpicafs.ufpi.br` | `http` | `lam` | `80` |
    | `phpldapadmin.ufpicafs.ufpi.br` | `http` | `phpldapadmin` | `80` |
  - **Dica:** Para Zabbix, também existe o helper `/opt/.infra-claus/zabbix/adicionar_no_npm.sh`.

---

### 4.2 OpenLDAP + LAM + phpLDAPadmin (`ldap`)
```bash
cd /opt/.infra-claus/ldap
docker compose up -d
```
- **Particularidades:**
  - **Cria a rede `ldap_ldap_net` (`172.20.0.0/16`)**, que é dependência direta de `cold-claus`, `cold-noob`, `ldap-manager`, `openvpn-server`, `switch-automation-backend` e `ufpi-redirect`. **Suba este stack antes deles!**
  - Volumes persistentes: `ldap_ldap_data` (base DIT `dc=ufpicafs,dc=ufpi,dc=br`) e `ldap_ldap_config`.
  - Portas: `389/636` (LDAP), `8083` (LAM), `8084` (phpLDAPadmin).
  - **Grupos críticos no DIT (`ou=GRUPOS,ou=NTI,ou=CAFS,dc=ufpicafs,dc=ufpi,dc=br`):** `NPDCAFS` (admin switches nível 15 + VLAN 4), `SUPORTE-NPD` (VLAN 216, sem admin em switches), `CAFS-Managers`, `NTI`, `Servers`.

---

### 4.3 OpenVPN + Portal VPN UFPI (`vpnufpi`)
```bash
cd /opt/.infra-claus/vpnufpi
docker compose up -d
```
- **Particularidades críticas:**
  - Sobe 4 containers: `openvpn-server` (IP `10.130.0.54` na `macvlan-radius`, UDP `1194`), `vpn-web-portal` (API FastAPI), `vpn-web-frontend` e `vpn-nginx` (porta `8443` host / `80` rede `proxy`).
  - Requer `cap_add: [NET_ADMIN]`, device `/dev/net/tun` e `net.ipv4.ip_forward = 1` no host.
  - PKI EasyRSA e perfis `.ovpn` ficam em `/opt/.infra-claus/vpnufpi/data/` e `./configs/`.
  - **Importante para o Zabbix:** O `openvpn-server` também atua como **gateway NAT/SNMP** para o `zabbix-server` alcançar as sub-redes `10.0.0.0/8` e `10.130.248.248` (veja seção 4.5 e 5).
  - Autenticação híbrida no portal: **Google OAuth** (`GOOGLE_CLIENT_ID`, `SUPERADMIN_EMAIL`) + **AD/LDAP** + **usuários locais** (com criação e troca de senha no web e mobile).

---

### 4.4 FreeRADIUS Cold Claus, Cold Noob e Debby (`cold-claus`, `cold-noob`, `debby`)
```bash
# 1. Validar permissão ESTRITA 0640 nos clients.conf (OBRIGATÓRIO!)
chmod 0640 /opt/.infra-claus/cold-claus/clients.conf
chmod 0640 /opt/.infra-claus/cold-noob/clients.conf

# 2. Build da imagem customizada (FreeRADIUS 3.2.3 + Winbind/libwbclient) se ainda não existir
cd /opt/.infra-claus/cold-claus
docker build -t cold-freeradius:latest .
docker compose up -d

# 3. Subir secundário (HA)
cd /opt/.infra-claus/cold-noob
docker compose up -d

# 4. Subir Debby (Captive Portal / Palo Alto + MariaDB + Metrics)
cd /opt/.infra-claus/debby
docker compose -f compose.yaml up -d
```
- **Particularidades críticas:**
  - **REGRA DE OURO (`0640`):** Se `clients.conf` estiver com permissão `0666` (world-writable), o FreeRADIUS **recusa iniciar e entra em loop de restart**. Sempre garanta `chmod 0640`!
  - **`cold-claus` (`10.130.3.110`, SSH `43236`) e `cold-noob` (`10.130.3.111`, SSH `43237`):**
    - Espelho de **70 clientes RADIUS** (Core/Borda/Wireless, 30 Switches CAFS/DMZ, 9 Switches CTF, 21 Servidores).
    - Conectados simultaneamente em `macvlan-radius` e `ldap_ldap_net`.
    - Política por faixa IP em `sites-enabled/default`: Faixa CTF (`10.130.108.100–150`) vs Campus (`10.130.108.11–50`, exige grupo LDAP `NPDCAFS` → retorna `HP-Privilege-Level=15`, `Cisco-AVPair=shell:priv-lvl=15`, `H3C-Exec-Privilege=Manage`, `Aruba-User-Role=network-admin`).
  - **`debby` (`10.130.3.107`):**
    - Usa `compose.yaml` com 3 containers: `radius-db` (MariaDB), `radius-radius` (FreeRADIUS) e `radius-metrics`.
    - Atende o `paloalto-captive-portal` (`10.130.3.252`) e `localhost`.
  - **Teste de validação:**
    ```bash
    docker exec freeradius-claus radtest <usuario> "<senha>" 127.0.0.1 0 "<RADIUS_SECRET>"
    docker exec freeradius-noob  radtest <usuario> "<senha>" 127.0.0.1 0 "<RADIUS_SECRET>"
    docker exec radius-radius    radtest <usuario> "<senha>" 127.0.0.1 0 "<DEBBY_SECRET>"
    ```

---

### 4.5 Zabbix Server + Web + DB + Mapas & Dashboards (`zabbix`)
```bash
cd /opt/.infra-claus/zabbix
docker compose up -d

# Aplicar roteamento SNMP dual-homed via openvpn-server (OBRIGATÓRIO após subir!)
bash /opt/.infra-claus/zabbix/init-network.sh
```
- **Particularidades críticas:**
  - Sobe 3 containers: `zabbix-db` (MariaDB, volume `zabbix_zabbix_db_data`), `zabbix-server` (`10051`, volume `zabbix_zabbix_server_data`) e `zabbix-web` (`10.130.0.102:8081->8080`, também na rede `proxy`).
  - **Roteamento SNMP (`init-network.sh`):** Conecta `openvpn-server` à rede `zabbix_zabbix_net`, ativa `iptables MASQUERADE` e `FORWARD` no OpenVPN e injeta via `nsenter` a rota `10.0.0.0/8` dentro do `zabbix-server` + rota do host para `10.130.248.248`. Sem isso, o Zabbix não consegue coletar SNMP das VLANs remotas de switches/APs!
  - **Como restaurar os Mapas, Dashboards, Hosts e Templates do Zabbix:**
    - **Opção A (Restore completo 1:1 — recomendado):** Restaure o volume Docker `zabbix_zabbix_db_data` (ou um `mysqldump` do `zabbix-db`). Isso traz **100% dos hosts, históricos, ícones customizados de mapas, triggers e dashboards** intactos.
    - **Opção B (Importação limpa via arquivos YAML já versionados em `/opt/.infra-claus/zabbix/exports/yaml/`):**
      No Zabbix Web (`https://zabbix.ufpicafs.ufpi.br`) → *Data collection / Monitoring → Import*, importe **estritamente nesta ordem**:
      1. **Templates:** `exports/yaml/templates_all.yaml`
      2. **Hosts:** `exports/yaml/hosts_all.yaml`
      3. **Mapas (8 mapas completos):** `exports/yaml/maps_all.yaml` (ou individuais em `exports/yaml/maps/`: `map_1_Local_network.yaml`, `map_2_IP.yaml`, `map_4_SWITCHES_CAFS.yaml`, `map_5_APs.yaml`, `map_6_Impressoras.yaml`, `map_7_Cappuccino.yaml`, `map_8_teste_ap.yaml`, `map_9_VOIP.yaml`)
      4. **Dashboards (5 dashboards):** `exports/yaml/dashboards_all.yaml` (`Global view`, `Zabbix server health`, `Gráficos`, `MAPAS SWITCHES`, `Zabbix server`)

---

### 4.6 Observability Stack — Prometheus, Loki, Promtail, Alertmanager (`observability`)
```bash
cd /opt/.infra-claus/observability
docker compose up -d
```
- **Particularidades:**
  - Sobe `infra-prometheus` (`9090`), `infra-loki` (`3100`), `infra-promtail` (coleta logs Docker `/var/lib/docker/containers`) e `infra-alertmanager` (`9093`).
  - Conecta-se à rede `proxy` para que o Grafana faça queries diretas em `http://infra-prometheus:9090` e `http://infra-loki:3100`.
  - **Suba antes do Grafana** para que os datasources provisionados fiquem verdes imediatamente.

---

### 4.7 Grafana com Plugin Zabbix + 9 Dashboards Provisionados (`grafana`)
```bash
cd /opt/.infra-claus/grafana
docker compose up -d
```
- **Particularidades (tudo provisionado automaticamente!):**
  - **Plugin Zabbix offline incluso:** `/opt/.infra-claus/grafana/plugins/alexanderzobnin-zabbix-app` já vem pré-instalado (não depende de download externo) e é ativado por `provisioning/plugins/zabbix.yaml`.
  - **Datasources automáticos (`provisioning/datasources/`):**
    - `zabbix.yaml`: conecta `Zabbix-Claus` (`http://10.130.0.102:8081/api_jsonrpc.php`, padrão) e `Zabbix-Origem` (`http://10.130.248.248/api_jsonrpc.php`).
    - `observability.yaml`: conecta `Prometheus-InfraClaus` (`http://infra-prometheus:9090`) e `Loki-InfraClaus` (`http://infra-loki:3100`).
  - **9 Dashboards JSON carregados automaticamente** na pasta **`UFPI CAFS - Monitoramento`** (`provisioning/dashboards/dashboards.yaml` → `/var/lib/grafana/dashboards`):
    1. `01-executive-overview.json` — Visão Executiva Geral
    2. `02-switches-network.json` — Switches e Rede Cabeada
    3. `03-wireless-aruba.json` — Wireless / Controladora Aruba
    4. `04-firewall-gateways.json` — Firewall e Gateways
    5. `05-comparative-sync.json` — Comparativo Zabbix Claus × Origem
    6. `06-voip-telefonia.json` — VoIP e Telefonia
    7. `07-impressoras-suprimentos.json` — Impressoras e Suprimentos
    8. `08-links-wan-internet.json` — Links WAN e Internet
    9. `09-observability-ztna-radius.json` — Observabilidade ZTNA, RADIUS e Web Apps
  - **Permissões de diretório:** Em servidor novo, garanta `chown -R 472:472 /opt/.infra-claus/grafana/data /opt/.infra-claus/grafana/logs`.
  - **Rede:** Conectado em `proxy` e `zabbix_zabbix_net`.

---

### 4.8 Switch Automation (`switch-automation`)
```bash
cd /opt/.infra-claus/switch-automation
docker compose up -d --build
```
- **Particularidades:**
  - Sobe `switch-automation-db` (PostgreSQL), `switch-automation-backend` (FastAPI + Netmiko + Ansible + SDN/OpenFlow + Google OAuth + Auditoria CIS) e `switch-automation-frontend` (React/Nginx na rede `proxy`).
  - O backend conecta em **`proxy`, `ldap_ldap_net` e `zabbix_zabbix_net`** (para autenticar via LDAP/AD, consultar Zabbix e gerenciar switches via SSH porta `22`/`43236`).
  - Volumes: `switch-automation_postgres_data`, `switch-automation_ansible_data`, `switch-automation_network_share`.
  - **Seed inicial (ambiente zerado):** `docker exec switch-automation-backend python backend/scripts/seed_automation_data.py` (passar `RADIUS_SHARED_SECRET` no `.env`).

---

### 4.9 Samba4 RSAT Web (`samba-rsat`)
```bash
cd /opt/.infra-claus/samba-rsat
docker compose -f compose.yaml up -d --build
```
- **Particularidades:**
  - Usa **`compose.yaml`** (não `docker-compose.yml`).
  - Sobe `samba_admin_db` (PostgreSQL), `samba_admin_backend` e `samba_admin_frontend` (porta `8086` host / `80` rede `proxy`).
  - Conecta-se ao Controlador de Domínio Samba4 AD (`10.130.0.51` / `noob.ufpicafs.ufpi.br`) via LDAP/LDAPS e SSH (`samba-tool` remoto com chaves em volume `samba-rsat_ssh_keys`).
  - Garanta que a chave SSH do container esteja autorizada no DC (`authorized_keys`) ao migrar para um novo servidor.

---

### 4.10 LDAP & RADIUS Manager (`ldap-manager`)
```bash
cd /opt/.infra-claus/ldap-manager
docker compose up -d --build
```
- **Particularidades:**
  - Container único `ldap-manager` (`8085->8080`, redes `proxy` + `ldap_ldap_net`), gerencia OpenLDAP (usuários/grupos/autoatendimento de senha), RADIUS 802.1X/CoA/VLANs e Governança OAuth.
  - Persistência local em `./data/`.

---

### 4.11 CEUA UFPI (`ceuaufpi`)
```bash
cd /opt/.infra-claus/ceuaufpi
docker compose up -d --build
```
- **Particularidades:**
  - Sobe `ceua_ufpi_db` (PostgreSQL na rede `ceuaufpi_ceua_internal`, volume `ceuaufpi_postgres_data`) e `ceua_ufpi_web` (`8001->8000`, também conectado à rede `proxy`).
  - Suporta auto-cadastro de pesquisadores, submissão e edição de protocolos, upload de anexos PDF, pareceres e Google OAuth + LDAP/Local.
  - **Atenção:** Faça backup também da pasta de anexos PDF enviados pelos pesquisadores dentro do volume/diretório de uploads.

---

### 4.12 ConectaCAFS / Redirect (`Redirect`)
```bash
cd /opt/.infra-claus/Redirect
docker compose up -d --build
```
- **Particularidades:**
  - Container `ufpi-redirect` (porta interna `80`, redes `proxy` + `ldap_ldap_net`).
  - Portal institucional enxuto de acesso Wi-Fi CAFS (`conectacafs.ufpicafs.ufpi.br`) e redirecionamento para autenticação Wi-Fi (`login.ufpicafs.ufpi.br:6082`).

---

### 4.13 API Gateway (`api-gateway`)
```bash
cd /opt/.infra-claus/api-gateway
docker compose up -d
```
- **Particularidades:**
  - Container `infra-api-gateway` (`8444->8080`, rede `proxy`).
  - Gateway centralizado com rate-limiting, headers de segurança e roteamento unificado para as APIs internas e telemetria.

---

### 4.14 Step-CA PKI Interna (`step-ca`)
```bash
cd /opt/.infra-claus/step-ca
docker compose -f compose.yaml up -d
```
- **Particularidades:**
  - Container `step-ca` (`9000->9000`, `user: 1000:1000`, redes `proxy` + `internal`).
  - Exige o arquivo `/opt/.infra-claus/step-ca/step/password.txt` (fora do Git, permissão `0600`, dono `1000:1000`) com a senha da chave da CA intermediária.
  - Em ambiente novo zerado, inicialize com `step ca init` ou copie `step/{certs,config,secrets,db}` preservando `chown -R 1000:1000 step/`.

---

### 4.15 Oxidized NCM (`oxidized`)
```bash
cd /opt/.infra-claus/oxidized
docker compose up -d
```
- **Particularidades:**
  - Container `oxidized-ncm` (`8888->8888`, redes `proxy` + `internal`), faz backup automático versionado (Git) das configurações de switches/roteadores.
  - **Permissão obrigatória:** O container roda com UID/GID `30000:30000` → em servidor novo rode `chown -R 30000:30000 /opt/.infra-claus/oxidized`.
  - Crie `config` a partir de `config.example` e `router.db` (fora do Git) com a lista `hostname:model:username:password`.

---

### 4.16 IPAM — phpIPAM + NetBox (`ipam`)
```bash
cd /opt/.infra-claus/ipam
docker compose up -d
```
- **Particularidades:**
  - Sobe **dois sistemas IPAM/DCIM integrados**:
    - **phpIPAM:** `phpipam-db` (MariaDB em `./data/phpipam_mariadb`) + `phpipam-web` (`8089->80`).
    - **NetBox:** `netbox-postgres` + `netbox-redis` + `netbox-web` (`8087->8080`).
  - Ambos conectados em `proxy` e `internal`.

---

### 4.17 GLPI ITSM (`glpi`)
```bash
cd /opt/.infra-claus/glpi
docker compose up -d
```
- **Particularidades:**
  - Sobe `glpi-db` (MariaDB em `./data/mariadb`) e `glpi-web` (`8088->80`, `TZ=America/Sao_Paulo`, `GLPI_LANG=pt_BR`).

---

### 4.18 Wazuh SIEM + Syslog Collector (`wazuh-syslog`)
```bash
cd /opt/.infra-claus/wazuh-syslog
# Somente na 1ª instalação (ambiente zerado) para gerar certificados TLS do Indexer:
# docker compose -f generate-indexer-certs.yml run --rm generator
docker compose up -d
```
- **Particularidades críticas:**
  - Sobe `syslog-collector` (`514/udp+tcp`, logs salvos em `./data/logs`), `wazuh-indexer` (`9200`), `wazuh-manager` (`1514-1515`, `55000`, regras customizadas de switches em `rules/switch_rules.xml`) e `wazuh-dashboard` (`5601`).
  - **Exige `vm.max_map_count=262144`** no host Linux (sem isso o `wazuh-indexer` não sobe!).
  - Requer ao menos **4 GB de RAM livre** dedicados ao conjunto Indexer + Manager + Dashboard.

---

### 4.19 Containerlab (`containerlab`)
```bash
cd /opt/.infra-claus/containerlab
# Construir imagem base de laboratório de rede (se necessário)
docker build -f images/Dockerfile.ufpi-netnode -t ufpi-netnode:latest images/
# Operar topologias com o utilitário incluído
./scripts/clab-ctl status
```
- **Particularidades:**
  - Inclui 5 topologias didáticas/homologação em `topologies/` (`01-l2-switching`, `02-spine-leaf`, `03-ufpi-cafs`, `04-do-cli-ao-codigo`, `05-bgp-wan-failover`) + containers auxiliares (`floriano-debian-net-docs`, `floriano-nft-lab` na rede `compose_floriano_lab`).

---

## 5. Persistência Pós-Boot (`systemd`) e Roteamento Dual-Homed

Para que as rotas SNMP do Zabbix via OpenVPN sobrevivam a qualquer reboot do servidor, crie a unit systemd exatamente como está em produção no `10.130.0.102`:

```bash
cat <<'EOF' > /etc/systemd/system/infra-claus-network.service
[Unit]
Description=Infra Claus Post-Boot Network Routes and OpenVPN Integration
After=docker.service
Requires=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStartPre=/bin/sleep 10
ExecStart=/bin/bash /opt/.infra-claus/zabbix/init-network.sh

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now infra-claus-network.service
```

---

## 6. Checklist de Validação Pós-Subida (Healthcheck Completo)

```bash
# 1. Conferir se todos os containers estão Up (zero Restarting)
docker ps -a --format "table {{.Names}}\t{{.Status}}" | sort

# 2. Conferir os 4 IPs MacVLAN na VLAN
docker network inspect macvlan-radius --format '{{range .Containers}}{{.Name}} => {{.IPv4Address}}{{"\n"}}{{end}}'

# 3. Validar permissões 0640 dos FreeRADIUS
stat -c "%a %n" /opt/.infra-claus/cold-claus/clients.conf /opt/.infra-claus/cold-noob/clients.conf

# 4. Testar endpoints HTTP/HTTPS principais
for url in \
  http://127.0.0.1:81 \
  http://127.0.0.1:3000/api/health \
  http://127.0.0.1:8081 \
  http://127.0.0.1:8001/health \
  http://127.0.0.1:8085/health \
  http://127.0.0.1:8086 \
  http://127.0.0.1:8444/health; do
  printf "%-38s => " "$url"
  curl -sk -o /dev/null -w "%{http_code}\n" "$url"
done

# 5. Rodar validador E2E da suíte
python3 /opt/.infra-claus/scripts/e2e_validate_production.py
```

---

## 7. Como Implantar em Outra Infraestrutura (Sem Ser UFPI / White-Label)

Toda a arquitetura do `infra-claus` (Web, Mobile e Infra) foi modernizada para ser **100% portável** para qualquer universidade, empresa, órgão público ou provedor. Abaixo está o roteiro completo para rebrandear e subir em outro domínio (ex.: `suaempresa.com.br` na rede `192.168.10.0/24`):

### Passo 1 — Planejamento de Parâmetros (Tabela de Substituição)

| Parâmetro Atual (UFPI CAFS) | O que substituir na Nova Infraestrutura | Onde alterar |
| --- | --- | --- |
| Domínio base `ufpicafs.ufpi.br` | Ex.: `infra.suaempresa.com.br` | DNS interno/público, Nginx Proxy Manager, `.env` dos 6 Web Apps, `app.config.js` dos 6 Mobile Apps |
| IP Host `10.130.0.102` + interface `enp1s0` | IP do novo servidor + interface real (`ip -br link`) | Criação da rede `macvlan-radius`, `zabbix/docker-compose.yml`, `grafana/provisioning/datasources/zabbix.yaml` |
| Sub-rede MacVLAN `10.130.0.0/22` (gw `10.130.3.250`) | Sub-rede da nova VLAN de servidores + 4 IPs livres | `docker network create -d macvlan`, `vpnufpi`, `cold-claus`, `cold-noob`, `debby` |
| Base DN `dc=ufpicafs,dc=ufpi,dc=br` | Ex.: `dc=suaempresa,dc=com,dc=br` | `ldap/.env`, `ldap-manager/.env`, `vpnufpi/.env`, `switch-automation/.env`, `samba-rsat/.env`, `cold-claus`/`cold-noob` (`mods-enabled/ldap`) |
| Samba4 AD DC `10.130.0.51` | IP do seu Active Directory / Samba4 DC | `samba-rsat/.env`, `vpnufpi/.env`, `switch-automation/.env` |
| Google OAuth (`GOOGLE_CLIENT_ID` + `ALLOWED_DOMAINS`) | Novo projeto no Google Cloud Console + seu domínio (ex.: `suaempresa.com.br`) | `.env` dos 5 Web Apps + `app.config.js` dos 5 Mobile Apps |
| SuperAdmin `joaquimborges@ufpi.edu.br` | E-mail Google do novo administrador master | Variável `SUPERADMIN_EMAIL` nos `.env` (via `shared/infra_core/google_oauth_engine.py`) |
| Pacote Android / iOS `br.ufpi.cafs.*` | Ex.: `br.com.suaempresa.*` | `mobile/*/app.config.js` (`android.package` e `ios.bundleIdentifier`), `android/app/build.gradle` (`applicationId`), nova keystore (`upload.keystore`) |

### Passo 2 — Ajustes na Infraestrutura & Serviços
1. **DNS:** Aponte todos os subdomínios (`npm.`, `zabbix.`, `grafana.`, `switch-automation.`, `vpn.`, `ldap-manager.`, `samba-rsat.`, `ceua.`, `wifi.`) para o IP do novo servidor.
2. **MacVLAN & OpenVPN:**
   - Recrie `macvlan-radius` com a interface física (`parent=eth0` ou `ens192` etc.), `--subnet` e `--gateway` locais.
   - Em `vpnufpi/.env`, ajuste `OPENVPN_PUBLIC_IP`, `OPENVPN_POOL`, `OPENVPN_ROUTE` e gere uma **nova PKI EasyRSA** (nunca reutilize certificados VPN da UFPI!).
3. **FreeRADIUS (`cold-claus`, `cold-noob`, `debby`):**
   - Copie `clients.conf.example` → `clients.conf`, cadastre os switches/APs/firewall da nova rede com **novos segredos fortes** (`openssl rand -hex 16`) e aplique `chmod 0640 clients.conf`.
   - Ajuste as faixas de IP e nomes de grupos LDAP em `sites-enabled/default` (ou remova a regra específica de CTF se não se aplicar).
4. **Zabbix & Grafana:**
   - Suba o Zabbix limpo (sem importar `hosts_all.yaml`/`maps_all.yaml` da UFPI, ou importe **apenas** `templates_all.yaml` para aproveitar todos os templates de switches HP/Aruba/Comware/Cisco/APs/Impressoras!).
   - Em `grafana/provisioning/datasources/zabbix.yaml`, troque a URL `http://10.130.0.102:8081/api_jsonrpc.php` pelo IP do novo Zabbix e remova o datasource `Zabbix-Origem` se não houver Zabbix legado. Os **9 dashboards JSON** funcionarão automaticamente com seus novos hosts!
   - Em `zabbix/init-network.sh`, ajuste ou desabilite a rota `10.130.248.248` caso o novo servidor já tenha acesso direto L3 aos switches sem passar pelo OpenVPN.
5. **Step-CA, Oxidized, IPAM, GLPI, Wazuh:**
   - Inicialize `step-ca` com nova raiz (`step ca init --name="SuaEmpresa CA"`).
   - Popule `oxidized/router.db` com os novos switches.
   - Suba `ipam`, `glpi` e `wazuh-syslog` com volumes limpos e gere novos certificados do Wazuh (`generate-indexer-certs.yml`).

### Passo 3 — Ajustes nos 6 Web Apps (Google OAuth + RBAC)
Em cada um dos 6 Web Apps (`switch-automation`, `vpnufpi`, `ceuaufpi`, `Redirect`, `ldap-manager`, `samba-rsat`):
1. Copie `.env.example` → `.env`.
2. Gere novas chaves (`API_SECRET_KEY`, `JWT_SECRET_KEY`, `ENCRYPTION_KEY`) com `openssl rand -hex 32`.
3. Configure no Google Cloud Console (APIs & Services → Credentials):
   - **Web OAuth Client ID** com as novas URIs de redirecionamento `https://<app>.suaempresa.com.br/auth/google/callback`.
   - Atualize `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `OAUTH_ALLOWED_DOMAINS=suaempresa.com.br` e `SUPERADMIN_EMAIL=admin@suaempresa.com.br` nos `.env`.
4. No **ConectaCAFS (`Redirect`)**, edite a página principal (`public/` e `app/`) para apontar para o portal captive/Wi-Fi da nova instituição e trocar a logomarca.

### Passo 4 — Rebranding & Novo Build dos 6 Apps Mobile (Android + iOS)
1. **Substituir brasão/ícone:** Salve a nova logo quadrada (1024×1024 PNG) e execute `scripts/generate_mobile_brand_assets.py` apontando para o novo arquivo — ele gera automaticamente todos os `mipmap-*`, `assets/` e assets de Play Store.
2. **Trocar IDs e URLs:** Em cada `mobile/<app>/app.config.js`:
   - Atualize `name`, `slug`, `scheme`, `android.package`, `ios.bundleIdentifier`, `extra.apiBaseUrl` e `extra.googleWebClientId` / `googleAndroidClientId` / `googleIosClientId`.
   - Atualize `applicationId` em `android/app/build.gradle` para coincidir com `android.package`.
3. **Gerar nova Keystore exclusiva da nova organização** (nunca reutilize a keystore da UFPI!):
   ```bash
   keytool -genkeypair -v -storetype PKCS12 \
     -keystore mobile-releases/upload.keystore \
     -alias upload -keyalg RSA -keysize 2048 -validity 10000 \
     -dname "CN=SuaEmpresa TIC, OU=TI, O=SuaEmpresa, L=Cidade, ST=UF, C=BR"
   chmod 600 mobile-releases/upload.keystore
   ```
   Atualize `mobile-releases/signing.env` (`chmod 600`) e rode:
   ```bash
   # Build completo dos 6 APKs + 6 AABs Android assinados e verificados
   ./scripts/build_all_mobile_releases.sh

   # Build iOS (iPhone / App Store) via Expo EAS
   cd mobile/<app> && eas build --platform ios --profile production
   ```
