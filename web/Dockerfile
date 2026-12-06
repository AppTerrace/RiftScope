# syntax=docker/dockerfile:1
FROM node:25-alpine AS build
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
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 80
