# Same immutable Node base validated at G0. Dependencies are installed on Linux.
# better-sqlite3 uses its lock-verified Linux N-API binary; checked below, not built from source.
FROM node:24-bookworm-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54 AS build
WORKDIR /app
COPY package.json package-lock.json .npmrc ./
RUN npm ci --ignore-scripts --cache /tmp/npm-cache && rm -rf /tmp/npm-cache
COPY apps/server/ apps/server/
COPY packages/ packages/
COPY tools/build-container.mjs tools/container-health.ts tools/container-native-check.mjs tools/admin.ts tools/recovery.ts tools/
RUN node tools/container-native-check.mjs > native-build.json
RUN node tools/build-container.mjs && npm prune --omit=dev --ignore-scripts
RUN node --input-type=module -e 'import Database from "better-sqlite3"; const db=new Database(":memory:"); if(db.pragma("integrity_check",{simple:true})!=="ok") process.exit(1); db.close();'

FROM node:24-bookworm-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54 AS runtime
WORKDIR /app
RUN groupadd -g 10001 sft && useradd -u 10001 -g 10001 --no-create-home sft && mkdir -p /data /security /backups /run/secrets/sft /run/app && chown 10001:10001 /data /security /backups /run/secrets/sft /run/app && chmod 700 /data /security /backups /run/secrets/sft /run/app
COPY --from=build /app/package.json /app/package-lock.json ./
COPY --from=build /app/node_modules/ ./node_modules/
COPY --from=build /app/dist/ ./dist/
COPY --from=build /app/native-build.json ./native-build.json
COPY deploy/server.container.json ./deploy/server.container.json
COPY tools/container-initialize.mjs tools/container-isolation.mjs ./tools/
USER 10001:10001
ENV NODE_ENV=production
EXPOSE 7443
CMD ["node", "dist/server/main.js", "--config", "/app/deploy/server.container.json"]
