# The cell key broker (apps/key-broker/src/broker.ts). Build context is apps/key-broker:
#   docker build -f apps/key-broker/Dockerfile apps/key-broker
# Amazon Linux 2023, because AWS ships the NitroTPM attestation tool for it (aws-nitro-tpm-tools), as the spike used.
FROM node:22.12.0-slim AS node
# pnpm from the registry, not corepack: Node 22.12's bundled corepack predates npm's current signing keys and refuses
# every pnpm it fetches ("Cannot find matching keyid", the first cell release, 29 Nov 2026).
RUN npm install -g pnpm@8.15.1
FROM public.ecr.aws/amazonlinux/amazonlinux:2023
RUN dnf install -y aws-nitro-tpm-tools openssl && dnf clean all
COPY --from=node /usr/local/bin/node /usr/local/bin/node
WORKDIR /app
COPY --from=node /usr/local/lib/node_modules/pnpm /usr/local/lib/node_modules/pnpm
RUN ln -s /usr/local/lib/node_modules/pnpm/bin/pnpm.cjs /usr/local/bin/pnpm
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile --prod --ignore-scripts
COPY tsconfig.json ./
COPY src ./src
ENV NODE_ENV=production BROKER_SOCKET=/run/diolog-key-broker/broker.sock
CMD ["node", "--import", "tsx", "src/main.ts"]
