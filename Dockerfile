FROM node:24-bookworm-slim
WORKDIR /opt/console
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund && mkdir /data && chown node:node /data
COPY app ./app
COPY scripts ./scripts
COPY LICENSE .
ENV VC_DATA_DIR=/data VC_CONTAINER=1
USER node
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s CMD node -e "fetch('http://127.0.0.1:8090/api/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node","app/main.js"]
