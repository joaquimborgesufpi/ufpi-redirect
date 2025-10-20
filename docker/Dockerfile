# syntax=docker/dockerfile:1
FROM nginx:1.27-alpine

# Remover configuração padrão
RUN rm -rf /etc/nginx/conf.d/*

# Copiar Nginx conf (a partir do contexto do build) e site
COPY nginx/nginx.conf /etc/nginx/nginx.conf
COPY public/ /usr/share/nginx/html/

# Permissões de leitura
RUN chmod -R a+r /usr/share/nginx/html

EXPOSE 80

HEALTHCHECK --interval=30s --timeout=3s --retries=3 CMD wget -qO- http://127.0.0.1/ || exit 1
