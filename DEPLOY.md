# Guia de Execução e Implantação

Este documento explica três formas de executar a aplicação:
- Usando o script automatizado (`scripts/install_and_deploy.sh`)
- Usando Docker/Docker Compose manualmente (sem o script)
- Sem Docker (instalação do zero no sistema, com Nginx)

## 1) Usando o script automatizado

Pré-requisitos: acesso root/sudo.

- Com fontes locais (pasta atual já contém o projeto):
```bash
cd /home/joaquim/Downloads/Redirect
sudo -E scripts/install_and_deploy.sh --source local --port 80
```

- Clonando do GitHub e implantando (branch main):
```bash
cd /home/joaquim/Downloads/Redirect
sudo -E scripts/install_and_deploy.sh --source github --branch main --port 80
```

Opções:
- `--source local|github`: usar o diretório atual ou clonar do repositório `https://github.com/joaquimborgesufpi/redirect`
- `--branch <nome>`: branch/tag ao clonar (padrão: `main`)
- `--port <n>`: porta desejada no host (o script tenta fallback se estiver ocupada)

Ao final, acesse no navegador: `http://SEU_IP:PORTA/`

Dicas:
- Para descobrir seu IP: `ip route get 1.1.1.1 | awk '/src/ {for(i=1;i<=NF;i++) if ($i=="src") print $(i+1)}' | head -n1`
- Para liberar a porta 80, pare serviços web existentes (nginx/apache/httpd/traefik/caddy)

## 2) Docker/Compose manual (sem script)

### 2.1) Docker Compose

- Gerar `.env` com IP/porta:
```bash
cd /home/joaquim/Downloads/Redirect
HOST_IP=$(ip route get 1.1.1.1 | awk '/src/ {for(i=1;i<=NF;i++) if ($i=="src") print $(i+1)}' | head -n1)
echo "BIND_IP=${HOST_IP}
BIND_PORT=80" > .env
```

- Construir imagem e subir stack:
```bash
sudo docker compose build
sudo docker compose up -d
```

- Verificar:
```bash
sudo docker ps
curl -I http://${HOST_IP}:80/
```

- Derrubar:
```bash
sudo docker compose down -v --remove-orphans
```

### 2.2) Docker puro (sem Compose)

- Build usando o Dockerfile em `docker/`:
```bash
cd /home/joaquim/Downloads/Redirect
sudo docker build -f docker/Dockerfile -t ufpi/redirect:latest .
```

- Executar mapeando porta/host:
```bash
HOST_IP=$(ip route get 1.1.1.1 | awk '/src/ {for(i=1;i<=NF;i++) if ($i=="src") print $(i+1)}' | head -n1)
sudo docker run -d --name ufpi-redirect \
  -p ${HOST_IP}:80:80 \
  ufpi/redirect:latest
```

- Testar:
```bash
curl -I http://${HOST_IP}:80/
```

- Parar/remover:
```bash
sudo docker rm -f ufpi-redirect
```

## 3) Sem Docker (instalação do zero)

Exemplo com Nginx servindo a pasta `public/`.

### 3.1) Instalar Nginx
- Debian/Ubuntu:
```bash
sudo apt update && sudo apt install -y nginx
```
- Rocky/AlmaLinux:
```bash
sudo dnf install -y nginx
```

### 3.2) Copiar os arquivos do site
```bash
sudo mkdir -p /var/www/redirect
cd /home/joaquim/Downloads/Redirect
sudo cp -r public/* /var/www/redirect/
```

### 3.3) Configurar um host no Nginx
Crie o arquivo (ajuste domínio/IP conforme necessário):
```bash
sudo tee /etc/nginx/conf.d/redirect.conf >/dev/null <<'NGX'
server {
    listen 80;
    server_name _;

    root /var/www/redirect;
    index index.html;

    location / {
        try_files $uri /index.html;
    }
}
NGX
```

Teste e aplique:
```bash
sudo nginx -t
sudo systemctl enable --now nginx
sudo systemctl reload nginx
```

### 3.4) Testar
```bash
curl -I http://127.0.0.1/
```

## Personalização
- Altere o destino do redirecionamento em `public/assets/js/app.js` na constante `TARGET_URL`.
- Mude a porta/host no Docker via `.env` (`BIND_IP`, `BIND_PORT`).

## Solução de problemas
- Porta 80 ocupada: pare `nginx`, `apache2`/`httpd`, `caddy`, `traefik` ou containers que escutem em 80.
- Logs do container: `sudo docker logs -f ufpi-redirect`
- Saúde do container: `sudo docker inspect --format='{{json .State.Health.Status}}' ufpi-redirect`
