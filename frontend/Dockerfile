# Multi-stage production build for React + Vite + Caddy
FROM node:20-alpine AS builder

WORKDIR /app

# Accept build-time API URL argument
ARG VITE_API_URL
ENV VITE_API_URL=$VITE_API_URL

# Copy package manifests and install dependencies
COPY package.json package-lock.json ./
RUN npm ci

# Copy source code and build production assets
COPY . .
RUN npm run build

# Stage 2: Serve static production assets with Caddy
FROM caddy:2-alpine

COPY --from=builder /app/dist /srv
COPY Caddyfile /etc/caddy/Caddyfile

EXPOSE 80

CMD ["caddy", "run", "--config", "/etc/caddy/Caddyfile", "--adapter", "caddyfile"]
