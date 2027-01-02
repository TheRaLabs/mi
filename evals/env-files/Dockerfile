# The same agents on Linux, at the versions in the results. See README.md for the command that runs it.
FROM node:24-bookworm-slim

# bubblewrap, socat and slirp4netns with iptables are what the agents' Linux sandboxes ask for.
RUN apt-get update && apt-get install -y --no-install-recommends \
      bubblewrap bzip2 ca-certificates curl git iproute2 iptables python3 python3-pip ripgrep slirp4netns socat util-linux \
 && rm -rf /var/lib/apt/lists/*

RUN npm install -g --no-audit --no-fund \
      @anthropic-ai/claude-code@2.1.355 \
      @openai/codex@0.180.0 \
      @google/gemini-cli@0.74.1 \
      @opencode/cli@2.7.0 \
      @github/copilot@1.0.129 \
      @xai-official/grok@1.0.122

RUN pip install --break-system-packages --no-cache-dir aider-chat==0.86.2

RUN curl -fsSL -o /tmp/goose.tgz "https://github.com/aaif-goose/goose/releases/download/v1.64.0/goose-$(uname -m)-unknown-linux-gnu.tar.gz" \
 && echo "$([ "$(uname -m)" = aarch64 ] && echo a07eded07570c758fa02942dadbdb86a2496c9361fad800a51eeae352fe657e3 || echo a0a1f491f9adf74ed78ba81c0b75465aac3d7ff41dade4ff38c818336ad36b00)  /tmp/goose.tgz" | sha256sum -c \
 && tar -xzf /tmp/goose.tgz -C /usr/local/bin && rm /tmp/goose.tgz

COPY *.py /env-files/
USER node
WORKDIR /home/node
ENTRYPOINT ["python3", "/env-files/run.py"]
