# Proof service for zkpassport-starknet. Build from this directory:
#   docker build -t zkpassport-starknet-prover .
FROM --platform=linux/amd64 node:22-bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# bb must be the version zkPassport's circuits are packaged for (bb_version in the manifest),
# and noir-execute the matching Noir release.
ARG BB_VERSION=6.0.0
ARG NOIR_VERSION=1.0.0
RUN curl -fsSL "https://github.com/AztecProtocol/aztec-packages/releases/download/v${BB_VERSION}/barretenberg-amd64-linux.tar.gz" -o /tmp/bb.tar.gz \
    && tar -xzf /tmp/bb.tar.gz -C /usr/local/bin bb \
    && curl -fsSL "https://github.com/noir-lang/noir/releases/download/v${NOIR_VERSION}/noir-x86_64-unknown-linux-gnu.tar.gz" -o /tmp/noir.tar.gz \
    && mkdir /tmp/noir && tar -xzf /tmp/noir.tar.gz -C /tmp/noir \
    && mv /tmp/noir/noir-execute /usr/local/bin/noir-execute \
    && rm -rf /tmp/bb.tar.gz /tmp/noir.tar.gz /tmp/noir \
    && bb --version && noir-execute --version

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev
COPY tsconfig.json ./
COPY src ./src
COPY vk ./vk

USER node
ENV PORT=8080 BB_BIN=bb NOIR_EXECUTE_BIN=noir-execute
EXPOSE 8080
CMD ["node", "--import", "tsx", "src/server.ts"]
