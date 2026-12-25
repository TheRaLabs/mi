# For MCP directories that start a server in a container to list its tools (such as Glama).
# Not how to use mi: a container can't open the dialogs or reach your OS keychain, and this
# image holds no model, so run_task answers that mi isn't set up. See README.md to install it.
#
#   docker build -t mi . && docker run --rm -i mi
FROM python:3.13-slim

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --create-home mi

USER mi
CMD ["mi", "mcp"]
