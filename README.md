# Conectar UFPI – Landing Page de Redirecionamento

Página estática que redireciona para o portal captive. Deploy via Docker Compose.

## Estrutura do projeto

```
public/
  index.html
  assets/
    css/styles.css
    js/app.js

docker/
  Dockerfile

nginx/
  nginx.conf

scripts/
  install_and_deploy.sh

docker-compose.yml
README.md
```

## Deploy automático (local ou GitHub)

- Usando fontes locais (na pasta atual):
```
sudo scripts/install_and_deploy.sh
```

- Clonando do GitHub e implantando (branch main):
```
sudo scripts/install_and_deploy.sh --source github --branch main
```

Variáveis opcionais: `HOST_IP` e `BIND_PORT`.

Exemplo:
```
HOST_IP=10.0.0.10 BIND_PORT=8080 sudo -E scripts/install_and_deploy.sh --source github --branch main
```

Acesse: `http://HOST_IP:BIND_PORT/`

## Personalização

- Altere o destino em `public/assets/js/app.js` na constante `TARGET_URL`.
- Ajuste estilos em `public/assets/css/styles.css`.

## Remoção

```
docker compose down
```
