# syntax=docker/dockerfile:1
FROM node:22-alpine AS build
WORKDIR /app
# Pin pnpm explicitly. Using corepack without a pinned version lets it pick a
# default pnpm that can disagree with this repo's lockfile (lockfileVersion 9.0),
# which makes `pnpm install --frozen-lockfile` fail during the image build.
RUN npm install -g pnpm@10.28.0
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY . .
RUN pnpm build

FROM nginx:1.27-alpine AS runtime
COPY nginx.conf /etc/nginx/conf.d/default.conf
# Decides, when the container starts, how the server listens: plain HTTP on
# 80, or TLS on 443 where a certificate is mounted (web-listen.sh). The base
# image runs what is in /docker-entrypoint.d before nginx.
COPY --chmod=0755 web-listen.sh /docker-entrypoint.d/40-riftscope-listen.sh
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80 443
