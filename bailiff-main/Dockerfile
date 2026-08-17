# syntax=docker/dockerfile:1

# Bailiff in a container: the Go CLI built with its local-embedding stack
# (ONNX Runtime + static tokenizers), plus the agent CLIs it supervises.
#
#   docker build -t bailiff .
#   docker run -it --rm -v "$PWD":/workspace -v ~/.claude:/root/.claude bailiff claude
#
# The project being supervised mounts at /workspace; agent credentials come
# from the mounted ~/.claude (or pass ANTHROPIC_API_KEY / GEMINI_API_KEY).

ARG ORT_VERSION=1.27.0
ARG TOKENIZERS_VERSION=v1.27.0
ARG BGE_MODEL_REPO=https://huggingface.co/Xenova/bge-large-en-v1.5/resolve/main
ARG BGE_TOKENIZER_REPO=https://huggingface.co/BAAI/bge-large-en-v1.5/resolve/main

# --- build: compile the CLI against the Linux static tokenizers library ---
# pinned patch version: the FIPS build must be reproducible down to the
# toolchain that selects the validated crypto module
FROM golang:1.26.4-bookworm AS build
ARG TARGETARCH
ARG ORT_VERSION
ARG TOKENIZERS_VERSION

RUN mkdir -p /opt/bailiff/lib \
    && curl -fsSL "https://github.com/daulet/tokenizers/releases/download/${TOKENIZERS_VERSION}/libtokenizers.linux-${TARGETARCH}.tar.gz" \
    | tar -xz -C /opt/bailiff/lib

# ONNX Runtime shared library, fetched here because this stage has curl
RUN case "${TARGETARCH}" in \
      arm64) ORT_ARCH=aarch64 ;; \
      amd64) ORT_ARCH=x64 ;; \
      *) echo "unsupported arch: ${TARGETARCH}" && exit 1 ;; \
    esac \
    && curl -fsSL "https://github.com/microsoft/onnxruntime/releases/download/v${ORT_VERSION}/onnxruntime-linux-${ORT_ARCH}-${ORT_VERSION}.tgz" \
    | tar -xz -C /opt \
    && mkdir -p /opt/ort \
    && cp -a "/opt/onnxruntime-linux-${ORT_ARCH}-${ORT_VERSION}/lib/." /opt/ort/ \
    && ln -sf libonnxruntime.so /opt/ort/onnxruntime.so

# FIPS 140-3 validated Go Cryptographic Module (CMVP cert #5247) — see
# docs/FIPS.md; the frozen module snapshot is fetched by the toolchain here
ENV GOFIPS140=v1.0.0

WORKDIR /src
COPY bailiff-cli/go.mod bailiff-cli/go.sum ./
RUN go mod download
COPY bailiff-cli/ ./
RUN CGO_LDFLAGS="-L/opt/bailiff/lib" go build -tags ORT -o /out/bailiff .

# --- model: the bge-large-en-v1.5 ONNX model + tokenizer files ---
FROM buildpack-deps:bookworm-curl AS model
ARG BGE_MODEL_REPO
ARG BGE_TOKENIZER_REPO
RUN mkdir -p /model \
    && curl -fsSL -o /model/model.onnx "${BGE_MODEL_REPO}/onnx/model.onnx" \
    && for f in tokenizer.json tokenizer_config.json special_tokens_map.json config.json; do \
         curl -fsSL -o "/model/${f}" "${BGE_TOKENIZER_REPO}/${f}"; \
       done

# --- runtime: node base for the agent CLIs, git for diff collection ---
FROM node:22-bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && npm install -g @anthropic-ai/claude-code @google/gemini-cli @openai/codex \
    && npm cache clean --force

COPY --from=build /out/bailiff /usr/local/bin/bailiff
COPY --from=build /opt/ort/ /opt/ort/
COPY --from=model /model/ /root/.bailiff/models/bge-large-en-v1.5/

ENV HOME=/root
# point bailiff at the ONNX Runtime shared library (the default is the
# Homebrew path on macOS)
ENV BAILIFF_ONNX_LIB=/opt/ort
WORKDIR /workspace
ENTRYPOINT ["bailiff"]
CMD ["--help"]
