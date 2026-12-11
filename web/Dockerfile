FROM nginx/nginx-unprivileged:1.31.11-alpine3.24
USER root
RUN apk upgrade --no-cache
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY index.html app.js style.css /usr/share/nginx/html/

USER 101:101 

EXPOSE 8080