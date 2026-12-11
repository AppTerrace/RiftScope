# syntax=docker/dockerfile:1
# Each image is named by tag and by digest, as in deploy/Dockerfile.web.
FROM node:22-alpine@sha256:2dcba0c1231f6aeb65339ab6c76a46f4c1e5f697de5a48243abdcbf50edbc498 AS build
WORKDIR /app
# Pin pnpm explicitly. Using corepack without a pinned version lets it pick a
# default pnpm that can disagree with this repo's lockfile (lockfileVersion 9.0),
# which makes `pnpm install --frozen-lockfile` fail during the image build.
RUN npm install -g pnpm@10.28.0
COPY package.json pnpm-lock.yaml ./
RUN pnpm install --frozen-lockfile
COPY . .
RUN pnpm build

FROM nginx:1.30-alpine@sha256:f0727776f9401cbf050049551a438f4a5343b007220b14c9432af54a0bb9a849 AS runtime
# nginx's stable line. Alpine publishes a security fix sooner than this image
# is rebuilt with it, so its packages are brought up to date here. Alpine keeps
# no dated snapshot of its archive: unlike the API image's Debian packages,
# these are the ones of the day of the build.
RUN apk upgrade --no-cache
COPY nginx.conf /etc/nginx/conf.d/default.conf
# Decides, when the container starts, how the server listens: plain HTTP on
# 80, or TLS on 443 where a certificate is mounted (web-listen.sh). The base
# image runs what is in /docker-entrypoint.d before nginx.
COPY --chmod=0755 web-listen.sh /docker-entrypoint.d/40-riftscope-listen.sh
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80 443
