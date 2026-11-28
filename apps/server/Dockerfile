FROM node:22-alpine
WORKDIR /app
COPY package.json ./
COPY src ./src
ENV PORT=8443
ENV DATA_FILE=/data/vault_sync.json
EXPOSE 8443
CMD ["node", "src/server.mjs"]
