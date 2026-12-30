# Stage 1: build React + Vite frontend
FROM node:22-alpine AS builder
WORKDIR /app

COPY package.json bun.lock* package-lock.json* ./
RUN npm install --no-audit --no-fund

COPY tsconfig.json vite.config.ts index.html metadata.json ./
COPY src ./src
COPY public ./public
COPY server.ts ./server.ts

RUN npm run build

# Stage 2: lean production runtime using Node 22 native TypeScript execution
FROM node:22-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production \
    PORT=3000 \
    OPLOT_DATA_DIR=/data

COPY package.json bun.lock* package-lock.json* ./
RUN npm install --omit=dev --no-audit --no-fund

COPY --from=builder /app/dist ./dist
COPY server.ts ./server.ts
COPY src/data ./src/data
COPY src/utils ./src/utils

RUN mkdir -p /data /data/media && chown -R node:node /data /app

USER node
EXPOSE 3000
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.PORT||3000)+'/health').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "server.ts"]
