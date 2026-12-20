# Build the SPA, then serve the static assets with nginx.
FROM node:24-alpine AS build
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm install
COPY . .
# The hub base URL is baked in at build time.
# Empty default = same-origin (relative /api calls), which the prod reverse
# proxy expects; override only if the hub lives on a different origin.
ARG VITE_HUB_URL=""
ENV VITE_HUB_URL=$VITE_HUB_URL
RUN npm run build

# The unprivileged image runs as UID 101, listens on 8080 and keeps its
# temporary files in /tmp.
FROM nginxinc/nginx-unprivileged:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY security-headers.conf /etc/nginx/snippets/security-headers.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
