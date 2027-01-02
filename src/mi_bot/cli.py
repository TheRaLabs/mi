"""mi: let an AI agent use your keys without seeing them. Add a key with `mi secrets add`, and connect
your agent with a line of `mi mcp-config`. Only `mi run`, `mi ask` and the tool run_task need `mi init`,
which downloads a model of about 3 GB."""

from __future__ import annotations

import argparse
import contextlib
import errno
import json
import os
import re
import shlex
import shutil
import signal
import sys
import tomllib
from pathlib import Path

from mi_bot import (
    __version__,
    api_presets,
    auth,
    config,
    exchange,
    faults,
    hardware,
    installer,
    keyring,
    kube,
    records,
    registry,
)
from mi_bot.paths import ensure_private_dir, get_paths
from mi_bot.secrets.stores import build_stores

STORE_EXAMPLES = {
    "op": 'ref = "op://Personal/GitHub/token"',
    "bw": 'ref = "bw://GitHub/password"',
    "kpxc": 'ref = "kpxc://Web/GitHub#Password"   # plus [stores.keepassxc] database = "..."',
    "keychain": 'ref = "keychain://github/alice"',
    "pass": 'ref = "pass://web/github"',
    "dotenv": 'ref = "dotenv:///home/me/app/.env#API_TOKEN"',
}


def err(msg: str) -> None:
    print(msg, file=sys.stderr)


def progress(label: str):
    state = {"last": -1}

    def report(done: int, total: int) -> None:
        if not sys.stderr.isatty() or not total:
            return
        pct = int(done * 100 / total)
        if pct != state["last"]:
            state["last"] = pct
            sys.stderr.write(f"\r  {label}: {pct:3d}% of {total / 1e6:,.0f} MB")
            if done >= total:
                sys.stderr.write("\n")
            sys.stderr.flush()

    return report


def load_config() -> config.Config:
    try:
        return config.load()
    except config.ConfigError as exc:
        err(f"mi: config error: {exc}")
        raise SystemExit(2) from None


def config_problem(exc: config.ConfigError) -> str:
    """What is wrong with the config, for a mi that an agent's program started: that keeps what mi
    writes to stderr, and the text may quote the file, with a key in the wrong place."""
    return str(exc) if sys.stderr.isatty() else f"{exc.said}. `{mi_shell()} doctor` shows all of it"


def _config_for_a_server() -> config.Config:
    """For `mi mcp` and `mi serve`. An agent that starts mi doesn't see why it ended, only that it
    has no tools. So a config that can't be used doesn't end it: mi has nothing of the file's
    then, and each call says what is wrong until the file is right (Service.sync)."""
    try:
        return config.load()
    except config.ConfigError as exc:
        err(f"mi: config error: {config_problem(exc)}")
        err("mi: started all the same. Every call answers config_error until the file is right, and "
            "then mi works, with no restart")  # fmt: skip
        return config.unusable(get_paths().config_file)


def mi_command() -> tuple[str, list[str]]:
    exe = shutil.which("mi")
    if exe and "/uv/archive" not in exe and "\\uv\\cache" not in exe:
        return exe, ["mcp"]
    return "uvx", ["mi-subagent", "mcp"]


def mi_shell() -> str:
    """How to run mi in a shell here: `mi`, or `uvx mi-subagent`, which installs no `mi`."""
    command, args = mi_command()
    return "mi" if command != "uvx" else f"uvx {args[0]}"


def stdio_lines(name: str, command: str, args: list[str]) -> list[str]:
    """How to tell each agent of an MCP server that mi is, over stdio: mi's own, or one that it stands
    in for (`mi attach`)."""
    stdio = {"command": command, "args": args}
    joined = " ".join([command, *args])
    return [
        f"  Claude Code:   claude mcp add --scope user {name} -- {joined}",
        f"  Codex CLI:     codex mcp add {name} -- {joined}",
        # `codex mcp add` has no flag for this, and without it Codex can start with no tools of it
        f"    then, so Codex waits for {name} to start, add this line under [mcp_servers.{name}]",
        "    in ~/.codex/config.toml:",
        "      required = true",
        "  Claude Desktop / Cursor (claude_desktop_config.json / ~/.cursor/mcp.json):",
        "    " + json.dumps({"mcpServers": {name: stdio}}),
        "  VS Code (.vscode/mcp.json):",
        "    " + json.dumps({"servers": {name: {"type": "stdio", **stdio}}}),
    ]


def mcp_snippets(port: int) -> str:
    command, args = mi_command()
    mi = mi_shell()
    return "\n".join(
        [
            "Connect an agent (stdio is recommended; it needs no token):",
            "",
            *stdio_lines("mi", command, args),
            "",
            f"Over local HTTP instead (run `{mi} serve`, listens on 127.0.0.1:{port}):",
            f'  claude mcp add --transport http mi http://127.0.0.1:{port}/mcp --header "Authorization: Bearer $({mi} token)"',
            "",
            "ChatGPT connects only to remote MCP servers; mi deliberately never listens beyond this machine.",
        ]
    )


# ----------------------------------------------------------------------------- commands


def cmd_init(args) -> int:
    paths = get_paths()
    if not args.force:
        load_config()  # one that is there stays, so it has to be right before 3 GB are downloaded
    reg = registry.load()
    hw = hardware.detect()
    print(f"mi {__version__}: setting up on this machine")
    print(
        f"  hardware: {hw.os}/{hw.arch}, {hw.ram_gib:.1f} GiB RAM, {hw.cpu_count} CPUs, accelerator: {hw.accel}"
    )
    try:
        tier = hardware.pick_tier(hw, args.tier)
    except ValueError as exc:
        err(f"mi: {exc}")
        return 2
    sources = args.sources
    model = None
    if args.backend == "ollama":
        # Ollama models are its own tags, pulled by the user; mi downloads nothing here.
        from mi_bot.runtime.ollama import OllamaRefused, check_model_name

        if not args.model:
            err("mi: with --backend ollama, name the model by its Ollama tag, e.g. "
                "--model qwen3.5:2b (pull it first: ollama pull qwen3.5:2b)")  # fmt: skip
            return 2
        try:
            check_model_name(args.model)
        except OllamaRefused as exc:
            err(f"mi: {exc}")
            return 2
        print(f"  Ollama model: {args.model} (mi runs a private `ollama serve` with cloud off)")
    elif args.model:
        model = reg.model(args.model)
        if model.source_trust == "community":
            if sources == "official":
                err(f"mi: {model.id} is a community build; it needs --sources official+community")
                return 2
            sources = "official+community"  # asked for by name: allowed, and recorded in config
    else:
        official = reg.default_model(tier, "official")
        best = reg.default_model(tier, "official+community")
        if sources is None and best.id != official.id and not args.yes:
            print(
                f"\n  The preferred tier-{tier} model is {best.display} ({best.size / 1e9:.1f} GB),"
            )
            print(f"  but no official org publishes it as GGUF: it comes from {best.source_org},")
            print("  a community quantizer, pinned by commit and sha256.")
            print(
                f"  The official-only alternative is {official.display} ({official.size / 1e9:.1f} GB)."
            )
            answer = input(f"  Use the community build of {best.display}? [y/N] ").strip().lower()
            sources = "official+community" if answer in ("y", "yes") else "official"
        sources = sources or "official"
        model = reg.default_model(tier, sources)
    if model is not None:
        print(f"  tier {tier} model: {model.display} {model.quant}, {model.size / 1e9:.2f} GB, "
              f"{model.license}, from {model.source_org} ({model.source_trust})")  # fmt: skip
    if model is not None and model.license_conditions:
        print(
            f"  note: {model.display} has license conditions ({model.license}); read them before use"
        )
    if model is not None:  # the llama.cpp backend
        key = hardware.llama_asset_key(hw, args.accel)
        asset = reg.assets[key]
        print(
            f"  llama.cpp {reg.llama_release} ({reg.llama_build}, {key}): downloading and verifying"
        )
        server = installer.install_llama(
            paths, asset, reg.llama_build, progress=progress("llama.cpp")
        )
        print(f"  ✓ llama.cpp verified: {server}")
        good, line = server_line(str(server))
        if not good:
            print(f"  ! {line}")
        source = Path(args.import_model).expanduser() if args.import_model else None
        print(f"  model: {'importing' if source else 'downloading'} and verifying sha256")
        path = installer.install_model(paths, model, source=source, progress=progress(model.id))
        print(f"  ✓ model verified: {path}")
        manifest = installer.read_manifest(paths)
        manifest["default_model"] = model.id
        installer.write_manifest(paths, manifest)
    cfg_file = paths.config_file
    with keyring.config_lock(cfg_file):  # every config writer takes it: an add may be running
        if cfg_file.exists() and not args.force:
            print(f"  config kept: {cfg_file} (use --force to rewrite it)")
        else:
            ensure_private_dir(cfg_file.parent)
            text = config.render_template(
                backend=args.backend, model=model.id if model is not None else args.model,
                model_sources=sources or "official", ctx=model.ctx_default if model else 4096,
            )  # fmt: skip
            keyring.replace_text(cfg_file, text)
            print(f"  ✓ config written: {cfg_file}")
    auth.load_token(paths, create=True)
    stores = [
        s
        for s, store in build_stores({}).items()
        if not _store_problem(store) and s not in ("kpxc", "dotenv")
    ]
    if shutil.which("keepassxc-cli"):
        stores.append("kpxc")
    print(
        "  secret stores found: "
        + (", ".join(stores) or "none (a private .env file works without one: dotenv://)")
    )
    print("\nAdd a secret (the model only ever sees its name and description), for example:")
    kept = "--keychain keychain://mi/github --store"  # what asks for the key, where it can
    if "keychain" not in stores:
        from mi_bot.asking import in_a_file

        command, ref = in_a_file("github")
        print(f"  {command}")
        kept = shell_line(["--dotenv", ref])
    print(f"  {mi_shell()} secrets add github {kept} \\")
    print('      --url https://api.github.com/ --description "GitHub token"')
    print(
        "  references: "
        + "; ".join(STORE_EXAMPLES[s].split("   #")[0].strip() for s in STORE_EXAMPLES)
    )
    print("\n" + mcp_snippets(load_config().server.port))
    if mi_shell() != "mi":
        print(
            f"\nuvx installs no `mi` command. Where the docs say `mi`, run `{mi_shell()}`, or get "
            "the short name\nwith `uv tool install mi-subagent`."
        )
    return 0


def cmd_run(args) -> int:
    from mi_bot.service import Service

    cfg = load_config()
    context = json.loads(args.context) if args.context else None
    if args.command == "ask":  # plain language about local files: paths are relative to here
        context = dict(context or {})
        context.setdefault("cwd", os.getcwd())
    # a person at the CLI: every env-file operation, with its own y/N (release-blockers B1)
    service = Service(cfg, caller="person", confirm_write=_confirm_write(args.yes),
                      prompt_value=_prompt_value, prompt_command=_prompt_command)  # fmt: skip
    try:
        result = service.run_task(
            {
                "task": args.task,
                "context": context,
                "secrets": args.secret or None,
                "max_steps": args.max_steps,
            }  # fmt: skip
        )
    finally:
        service.close()
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return {"ok": 0, "error": 1, "needs_user": 3}[result["status"]]


def _confirm_write(yes: bool):
    """How `mi run`/`mi ask` approve a write the local model chose: --yes, or y/N on a
    terminal (asked on stderr: stdout carries the result). No terminal: no one to ask."""
    if yes:
        return lambda plan: True

    def ask(plan: dict) -> bool | None:
        if not sys.stdin.isatty():
            return None
        where = f"{plan['from']} -> {plan['to']}" if plan.get("from") else plan["to"]
        replaces = f" (replaces the existing {plan['key']})" if plan.get("overwrites") else ""
        sys.stderr.write(f"mi: {plan['op']} {plan['key']}: {where}{replaces}? [y/N] ")
        sys.stderr.flush()
        return sys.stdin.readline().strip().lower() in ("y", "yes")

    return ask


def _prompt_value(key: str, file: str) -> str | None:
    """A value for `set`: typed twice at a hidden terminal prompt, else in an OS dialog."""
    from mi_bot import confirm
    from mi_bot.envfiles import OpError

    if not sys.stdin.isatty():
        return confirm.os_envfile_prompt(key, file)
    try:
        return _typed_twice(f"Value for {key} in {file} (not shown): ")
    except EOFError:  # Ctrl-D: the person left
        raise confirm.PromptCancelled() from None
    except confirm.PromptsDiffer:
        raise OpError(
            "prompts_differ", "the two values typed differ; nothing was written"
        ) from None
    except confirm.PromptCut as exc:
        raise OpError("more_than_one_line", f"{exc}. Nothing was written") from None


def _typed_twice(prompt: str) -> str:
    """A value typed twice at a hidden prompt. What mi took is said: nobody saw it."""
    from mi_bot import confirm, hidden

    first = hidden.ask(prompt)
    if hidden.ask("Again: ") != first:
        raise confirm.PromptsDiffer()
    if first:  # left empty on purpose, to skip one (`mi envfile fill`)
        err(f"mi: took {len(first)} characters{_look_again(first)}")
    return first


# characters that macOS's `security` keeps of what is typed at its own prompt (getpass(3)), which asked before 0.5.0
SECURITY_KEPT = 128


def _look_again(value: str) -> str:
    """What may be wrong with a value that nobody saw, after its length, or ""."""
    if value != value.strip():
        return ". It begins or ends with a space, and mi keeps that: if it isn't part of it, store it again"
    return ""


def _prompt_command(label: str, text: str, brief: str = "") -> str | None:
    """A command's typed value (push-one-secret P6): on a terminal, the value dialog's text
    on stderr (stdout carries the result) and the value typed twice at a hidden prompt;
    else the OS dialog."""
    from mi_bot import confirm

    if not sys.stdin.isatty():
        return confirm.os_command_prompt(label, text, brief)
    sys.stderr.write(text + "\n")
    sys.stderr.flush()
    try:
        return _typed_twice(f"Value for {label} (not shown): ")
    except EOFError:  # Ctrl-D: the person left, which no retry should ask again
        raise confirm.PromptCancelled() from None


def cmd_envfile(args) -> int:
    from mi_bot import confirm, envfiles

    cfg = load_config()
    if args.action == "keys":
        op, mapped = "keys", {"from": args.file}
    elif args.action == "compare":
        op, mapped = "compare", {"from": args.a, "to": args.b}
    elif args.action == "fill":
        op = "fill"
        mapped = {"from": args.file, "example": args.example, "defaults": args.defaults}
    else:
        spec = args.source if args.action in ("cp", "mv") else args.target
        file, sep, key = spec.rpartition("#")
        if not sep or not file or not key:
            err(f"mi: {spec!r}: give FILE#KEY, for example .env#API_KEY")
            return 2
        op = {"cp": "copy", "mv": "move", "set": "set"}[args.action]
        mapped = {"from": file, "key": key, "overwrite": args.overwrite}
        if args.action in ("cp", "mv"):
            mapped["to"] = args.dest
    result = envfiles.run_op(op, mapped, cwd=os.getcwd(), config=cfg, prompt_value=_prompt_value,
                             os_confirm=confirm.os_confirm, history=_history())  # fmt: skip
    if result["data"].get("error") == "key_exists":
        result["summary"] += (
            f". To replace it: {mi_shell()} {shell_line([*args.argv, '--overwrite'])}"
        )
    print(json.dumps(result, indent=2, ensure_ascii=False))
    written = result["data"].get("to") or result["data"].get("file")
    if (
        result["status"] == "ok"
        and op != "keys"
        and written
        and (line := _open_to_others(Path(written)))
    ):
        err(
            f"mi: note: {line}"
        )  # its mode is the user's to change: a server may read it as another user
    return {"ok": 0, "error": 1, "needs_user": 3}[result["status"]]


def cmd_mcp(args) -> int:
    from mi_bot.mcp import stdio
    from mi_bot.service import Service

    stdio.serve(Service(_config_for_a_server()), sys.stdin.buffer, sys.stdout.buffer)
    return 0


def cmd_serve(args) -> int:
    from mi_bot.mcp.http import make_server
    from mi_bot.service import Service

    cfg, paths, names = _config_for_a_server(), get_paths(), args.allow_host or []
    try:
        auth.load_token(paths, create=True)
    except auth.TokenError as exc:
        err(f"mi: {exc}")
        return 2
    except OSError as exc:
        err(f"mi: the token of this server can't be kept in {paths.state_dir} ({faults.why(exc)}). Make "
            "that folder one you can write in, or set MI_HOME to one")  # fmt: skip
        return 1
    port = args.port or cfg.server.port
    if cfg.stamp == config.UNREAD and not args.port:
        port = config.port_of(paths.config_file) or port  # it can't change without a restart
    service = Service(cfg)
    try:
        server = make_server(service, lambda: auth.load_token(paths), port, cfg.server.host, names)
    except OSError as exc:
        taken = exc.errno == errno.EADDRINUSE or (
            exc.errno == errno.EACCES and port >= 1024
        )  # Windows
        other = port + 1 if 1024 <= port < 65535 else 8765
        err(f"mi: can't listen on port {port}"
            + (": another `mi serve` or another program has it" if taken else f" ({faults.why(exc)})")
            + f". Take another one, and put it in your agent's address for mi too:\n  {mi_shell()} serve "
            f"--port {other}")  # fmt: skip
        service.close()
        return 1
    service.log.event("server_start", status="ok")
    err(f"mi: serving MCP at http://127.0.0.1:{port}/mcp and REST at /v1 (Ctrl-C to stop)")
    if names:
        err(f"mi: also as {', '.join(names)}, for clients only (`{mi_shell()} clients list`)")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        service.close()
    return 0


def server_line(binary: str) -> tuple[bool, str]:
    """Whether the installed llama-server runs, and the line that says so."""
    from mi_bot.runtime.llamacpp import server_problem, with_fix

    problem = server_problem(binary)
    if problem is None:
        return True, "llama-server starts"
    return False, f"llama-server cannot start: {with_fix(problem)}"


def _store_problem(store) -> str:
    """Why a secret store can't be used, or "". The keychain can say more than "not found"."""
    if not store.available():
        if store.scheme == "kpxc" and store.binary:
            return "no database is set ([stores.keepassxc] database)"
        return "not found"
    return store.problem() if store.scheme == "keychain" else ""


# What each store's own tool is called, for one who has to install it
_STORE_TOOLS = {"op": "1Password's command-line tool, op", "bw": "Bitwarden's command-line tool, bw",
                "kpxc": "keepassxc-cli", "pass": "pass"}  # fmt: skip


def _wrong_with(cfg, problems: dict[str, str]) -> list[str]:
    """What keeps a configured key or command from working, a line each. `problems`: of each store.
    Nothing is read or run here: a store may have to be unlocked, and a file holds values."""
    from mi_bot.attaching_site import refused_there
    from mi_bot.envfiles import entry_path
    from mi_bot.secrets.stores import parse_dotenv_ref

    found = []
    kept = [("secrets", n, s.ref) for n, s in sorted(cfg.secrets.items())]
    kept += [("databases", n, d.ref) for n, d in sorted(cfg.databases.items())]
    for section, name, ref in kept:
        scheme = ref.partition("://")[0]
        if scheme == "dotenv":
            file, key = parse_dotenv_ref(ref)
            if problem := _file_problem(file):
                found.append(f"[{section}.{name}] is kept in {file} as {key}, and {problem}")
        elif problem := problems.get(scheme, ""):
            tool = _STORE_TOOLS.get(scheme, f"the program of [stores.command.{scheme}]")
            needs = (
                f"{tool}, which isn't found here"
                if problem == "not found"
                else f"{scheme}://: {problem}"
            )
            found.append(f"[{section}.{name}] needs {needs}")
    for name, entry in sorted(cfg.envfiles.items()):
        if problem := _file_problem(entry_path(entry)):
            found.append(f"[envfiles.{name}] is {entry.path}, and {problem}")
    for name, command in sorted(cfg.commands.items()):
        if command.ssh and (problem := _ssh_problem(command.ssh)):
            found.append(f"[commands.{name}] runs on {command.ssh.server}, and {problem}")
    runs = [("commands", n, c.path) for n, c in sorted(cfg.commands.items()) if not c.ssh]
    runs += [("mcp_servers", n, s.path) for n, s in sorted(cfg.mcp_servers.items()) if s.path]
    for section, name, path in runs:
        if not os.path.isfile(path):
            found.append(f"[{section}.{name}] runs {path}, and there is no such program")
        elif not os.access(path, os.X_OK):
            found.append(f"[{section}.{name}] runs {path}, which isn't a program you can run")
    for name, server in sorted(cfg.mcp_servers.items()):
        if server.url and (problem := refused_there(cfg, server.secret, server.url)):
            found.append(
                f"[mcp_servers.{name}] is at {server.url.partition('?')[0]}, and {problem}"
            )
    return found


def _file_problem(file: Path) -> str:
    if not os.path.exists(file):
        return "there is no such file"
    if not os.path.isfile(file):
        return "that isn't a file"
    return "" if os.access(file, os.R_OK) else "you can't read it"


def _open_files(cfg) -> list[str]:
    """The config, and the files keys are kept in, that other users of the machine may read or
    change by their mode, a line each with what closes it."""
    from mi_bot.envfiles import entry_path
    from mi_bot.secrets.stores import parse_dotenv_ref

    files = [cfg.path, *(entry_path(e) for e in cfg.envfiles.values())]
    files += [parse_dotenv_ref(x.ref)[0] for x in (*cfg.secrets.values(), *cfg.databases.values())
              if x.ref.startswith("dotenv://")]  # fmt: skip
    return [line for file in dict.fromkeys(files) if (line := _open_to_others(file))]


def _open_to_others(file: Path) -> str:
    try:
        mode = file.stat().st_mode & 0o777 if os.name == "posix" else 0
    except OSError:  # said elsewhere
        return ""
    may = " and ".join(what for what, bits in (("read", 0o044), ("change", 0o022)) if mode & bits)
    return (
        f"others may {may} {file} (mode {mode:o}): chmod 600 {shlex.quote(str(file))}"
        if may
        else ""
    )


def cmd_doctor(args) -> int:
    from mi_bot import clients, lockcli, login
    from mi_bot.runtime import sandbox
    from mi_bot.uses import Uses

    paths = get_paths()
    hw = hardware.detect()
    ok = True
    print(f"mi {__version__}")
    print(f"hardware     {json.dumps(hw.to_dict())}")
    print(f"tier         {hardware.pick_tier(hw)} (auto)")
    try:
        cfg = config.load()
        there = "found" if paths.config_file.exists() else "no such file yet, so mi's defaults"
        print(f"config       {paths.config_file} ({there})")
    except config.ConfigError as exc:
        print(f"config       ERROR: {exc}")
        print(
            "             mi uses no key until this is fixed. The checks that need the config are left out"
        )
        return 1
    manifest = installer.read_manifest(paths)
    llama = manifest.get("llama") or {}
    print(f"llama.cpp    {llama.get('build', 'not installed')} {llama.get('asset', '')}")
    binary = cfg.runtime.llama_server or llama.get("server")  # what build_runtime starts
    if binary and cfg.runtime.backend == "llamacpp":
        good, line = server_line(binary)
        ok &= good
        print(line)
    for model_id, good in installer.verify_installed(paths) if args.verify else []:
        ok &= good
        print(f"model        {model_id}: sha256 {'ok' if good else 'MISMATCH'}")
    if not args.verify:
        print(
            f"models       {', '.join(manifest.get('models', {})) or 'none'} (--verify to re-hash)"
        )
    print(f"backend      {cfg.runtime.backend}, exposure {cfg.security.exposure_mode}")
    print(f"containment  {json.dumps(sandbox.describe())}")
    stores = build_stores(cfg.stores)
    problems = {scheme: _store_problem(store) for scheme, store in sorted(stores.items())}
    for scheme, problem in problems.items():
        print(f"store        {scheme}: {problem or 'available'}")
    none = "none in [secrets]" if cfg.envfiles else "none configured"
    print(f"secrets      {', '.join(sorted(cfg.secrets)) or none}")
    if cfg.envfiles:
        print(
            f"env files    {', '.join(sorted(cfg.envfiles))} (`{mi_shell()} secrets list` shows their keys)"
        )
    if cfg.databases:
        print(
            f"databases    {', '.join(sorted(cfg.databases))} (`{mi_shell()} databases check NAME`)"
        )
    if cfg.mail:
        print(f"mail         {', '.join(sorted(cfg.mail))} (`{mi_shell()} mail check NAME`)")
    for name, command in sorted(cfg.commands.items()):
        if command.ssh:
            print(f"server       {name}: {command.ssh.server}, with {command.ssh.secret}")
    for name, server in sorted(cfg.mcp_servers.items()):
        print(f"mcp server   {name}: {server.url.partition('?')[0] or server.path}")
    for line in _wrong_with(cfg, problems):
        print(f"wrong        {line}")
        ok = False
    for line in _open_files(cfg):
        print(f"warning      {line}")
    for name, program in _limited_in_programs(cfg):
        print(f"warning      {name} is limited to some methods, but {program} gets it "
              "too, and mi can't limit what a program does with it")  # fmt: skip
    for name, spec in sorted(cfg.secrets.items()):
        if login.missing(stores, spec):
            print(
                f"sign-in      nobody has signed in for {name} yet: `{mi_shell()} secrets login {name}`"
            )
    for line in _pins(cfg):
        print(f"certificate  {line}")
    recorded = Uses(paths.state_dir, "you", cfg.security.record_uses, cfg)
    for line in lockcli.for_doctor(recorded.locks):
        print(f"locked       {line}")
    if problem := recorded.problem():  # mi sends no key while it can't write this (U5)
        print(
            f"use record   can't be written in {paths.state_dir} ({problem}), so no key can be used"
        )
        ok = False
    else:
        print(f"use record   {recorded.detail}")
    try:
        with keyring.config_lock(paths.config_file, wait=False):
            pass
    except faults.Told as exc:
        print(f"locks        {exc}. Until then no key can be added, changed or removed here")
        ok = False
    except keyring.Busy:  # by another mi, so it works
        pass
    if note := _not_replaced(cfg):
        print(f"note         {note}")
    try:
        for client in clients.load(paths.clients_file).values():
            print(f"client       {_client_line(cfg, client)}")
    except clients.ClientsError as exc:
        print(f"clients      {exc}. Until then no client's token works")
        ok = False
    try:
        auth.load_token(paths)
        print("http token   ok")
    except auth.TokenError as exc:
        print(f"http token   {exc}")
    return 0 if ok else 1


def _ssh_problem(spec) -> str:
    """Why no command can run on a server from here, or "". Nothing is asked of the server."""
    from mi_bot.tools import ssh
    from mi_bot.tools.base import ToolError

    try:
        [ssh.program(name) for name in ssh.needs(spec)]
    except ToolError as exc:
        return str(exc)
    return ssh.supported()


def _not_replaced(cfg) -> str:
    """The keys whose value is old, as far as mi knows. For the user to judge, so no failure."""
    try:
        old = records.not_replaced(cfg, _history().read())
    except OSError as exc:
        return f"mi can't say which keys are old: the history can't be read ({faults.why(exc)})"
    if not old:
        return ""
    return (f"stored over {records.OLD.days} days ago and not replaced since: "
            + ", ".join(f"{name} ({time[:10]})" for name, time in old)
            + f". Get a new one where it was issued, then `{mi_shell()} secrets rotate NAME`, or "
            f"`{mi_shell()} envfile set --overwrite FILE#KEY`")  # fmt: skip


def _limited(cfg, name: str) -> bool:
    """Whether a secret, or ENTRY.KEY, is limited to some methods."""
    entry, _, key = name.partition(".")
    return (cfg.envfiles[entry].key_spec(key) if key else cfg.secrets[name]).limited


def _limited_in_programs(cfg) -> list[tuple[str, str]]:
    """(secret, what gets it) for each secret limited to some methods that a command or an MCP
    server is handed."""
    found = [(name, f"the MCP server {server}") for server, spec in sorted(cfg.mcp_servers.items())
             for name in spec.takes if not spec.url and _limited(cfg, name)]  # fmt: skip
    for command, spec in sorted(cfg.commands.items()):
        command = f"the command {command}"
        for name in sorted(spec.values):
            if _limited(cfg, name):
                found.append((name, command))
        if spec.env_file is not None:
            entry = cfg.envfiles[spec.env_file.file]
            # every key it is handed; with none named, those with settings of their own, and
            # one that stands for the rest
            keys = spec.env_file.keys or [*entry.keys, "ANY"]
            if any(entry.key_spec(key).limited for key in keys):
                found.append((entry.name, command))
    return found


def cmd_secrets(args) -> int:
    from mi_bot import login

    paths = get_paths()
    cfg = load_config()
    if args.action == "list":
        if not (cfg.secrets or cfg.envfiles):
            print(
                f"no key is configured. To add one: {mi_shell()} secrets add NAME --url https://ITS-API/"
            )
        for name, spec in sorted(cfg.secrets.items()):
            print(
                f"{name:20} {spec.scheme + '://':12} {', '.join(spec.inject):12} {', '.join(spec.allow_urls)}"
            )
            if spec.auth != "bearer":
                after = f", after {spec.auth_prefix!r}" if spec.auth_prefix else ""
                print(f"{'':20} auth: {spec.auth}{after}")
            if spec.exchange:
                print(f"{'':20} swapped for a token at {spec.exchange.url}")
        from mi_bot import envfiles
        from mi_bot.secrets.base import SecretError
        from mi_bot.tools.changes import when_asked

        for name, entry in sorted(cfg.envfiles.items()):
            # each key is the secret NAME.KEY; names read now (structure only), never values
            try:
                keys = "keys: " + (", ".join(envfiles.entry_keys(cfg, name)) or "none")
            except SecretError as exc:
                keys = f"unreadable, {getattr(exc, 'code', 'env_file_unreadable')}: {exc}"
            print(
                f"{name:20} {'env file':12} {', '.join(entry.inject):12} "
                f"{', '.join(entry.allow_urls)}  ({entry.path}; {keys})"
            )
            details = [entry.description] if entry.description else []
            for key, own in sorted(entry.keys.items()):
                settings = ", ".join(
                    f"{field}={(' and ' if field == 'allow_urls' else ' ').join(v) if isinstance(v, tuple) else v}"
                    for field, v in own.items()
                )
                details.append(f"{key}: {settings}")
            if entry.public_keys:
                details.append("public: " + ", ".join(entry.public_keys))
            asks = when_asked(cfg, entry.confirm, entry.all_urls)
            details.append(f"confirm: {({True: 'yes', False: 'no'}).get(asks, asks)}")
            for detail in details:
                print(f"{'':20} {detail}")
        return 0
    if args.action == "test" and args.url:
        return _check_secret(cfg, args.name, args.url)
    if args.action == "rotate":
        return _rotate(cfg, args.name, args.from_file)
    if args.action == "login":
        return _login(cfg, args)
    if args.action == "remove":
        return _remove(cfg, args)
    if args.action == "test":
        stores = build_stores(cfg.stores)
        spec = cfg.secrets.get(args.name)
        if spec is None:
            return _test_env_key(cfg, args.name)
        if login.missing(stores, spec):
            err(
                f"mi: nobody has signed in for {args.name} yet: `{mi_shell()} secrets login {args.name}`"
            )
            return 1
        try:
            value = stores[spec.scheme].fetch(spec.ref)
            print(
                f"{args.name}: fetched {len(value)} characters from {spec.scheme}:// (value not shown)"
            )
            if (
                sys.platform == "darwin"
                and spec.scheme == "keychain"
                and len(value) == SECURITY_KEPT
            ):
                print(f"If your key is longer than {SECURITY_KEPT} characters, it was cut: before 0.5.0, mi let macOS "
                      f"ask for it, which keeps no more. To store it again: {mi_shell()} secrets rotate {args.name}")  # fmt: skip
            unsendable = _unsendable(spec, value.reveal())
            value.wipe()
            if unsendable:
                err(f"mi: {args.name}: {unsendable}")
                return 1
            if spec.exchange:
                from mi_bot import checking
                from mi_bot.service import Service

                checking.swap(Service(cfg, caller="person"), args.name)
                print(f"{args.name}: swapped it for a token at {spec.exchange.url} (not shown)")
            return 0
        except Exception as exc:  # noqa: BLE001 - report the class and safe message only
            err(f"mi: {args.name}: {faults.why(exc)}")
            return 1
    # add
    if problem := cant_name(cfg, args.name, "secrets"):
        err(f"mi: not added: {problem}")
        return 2
    preset = None
    if args.git or args.git_user:
        if said := _for_git(args):
            err(f"mi: {said}")
            return 2
    if args.api:
        try:
            preset = api_presets.fill(args)
        except api_presets.PresetError as exc:
            err(f"mi: {exc}")
            return 2
    try:
        swap, text = exchange.from_args(args)
    except exchange.UsageError as exc:
        err(f"mi: {exc}")
        return 2
    flags = ("op", "bw", "kpxc", "keychain", "pass_", "dotenv", "ref")
    flag = next((s for s in flags if getattr(args, s, None)), "")
    if not flag:
        err(f"mi: {_where_to_keep(args, cfg, swap)}")
        return 2
    ref = getattr(args, flag)
    if flag != "ref" and "://" not in ref:
        err(f"mi: not added: {_with_scheme(flag.strip('_'), ref)}")
        return 2
    lines = [f"\n[secrets.{args.name}]", f"ref = {keyring.toml(ref)}"]
    if args.description:
        lines.append(f"description = {keyring.toml(args.description)}")
    if args.url:
        lines.append(f"allow_urls = {keyring.toml(args.url)}")
    lines.append(f"inject = {keyring.toml(args.inject or ['auth'])}")
    if args.auth:
        lines.append(f"auth = {keyring.toml(args.auth)}")
    if args.git:
        lines.append(f"basic_user = {keyring.toml(args.git_user)}")
    if args.auth_prefix:
        lines.append(f"auth_prefix = {keyring.toml(args.auth_prefix)}")
    if args.confirm or args.confirm_changes:
        lines.append(f"confirm = {'true' if args.confirm else keyring.toml('changes')}")
    if args.git:
        lines.append("confirm = false  # mi can't show you what is in a push")
    for limit in ("max_changes", "max_uses"):
        if said := getattr(args, limit):
            lines.append(f"{limit} = {keyring.toml(said)}")
    if args.scripts:
        lines.append("scripts = true")
    if args.hidden:
        lines.append("model_visible = false")
    if swap:
        lines += [f"\n[secrets.{args.name}.exchange]"]
        lines += [f"{key} = {keyring.toml(value)}" for key, value in swap.items()]
    block = "\n".join(lines) + "\n"
    cfg_file = paths.config_file
    if args.replace and not (args.store or text):
        err(
            "mi: --replace goes with --store or --from-file: it replaces the keychain item they write"
        )
        return 2
    if args.store or text:
        code = _add_stored(args, ref, block, cfg, text)
        if code == 0:
            _say_how_sent(args, preset, block)
            _say_how_to_push(args)
            _say_no_place(args, cfg_file)
            _say_refused_here(args, cfg, cfg_file)
            _say_unpinned(cfg, _servers(args))
            _say_swapped(args, text)
        return code
    try:
        with keyring.config_lock(cfg_file):  # every writer takes it, or --store's could interleave
            problem = keyring.not_addable(cfg_file, block)
            if problem:
                err(f"mi: not added: {problem}")
                return 2
            keyring.append(cfg_file, block)
    except keyring.Busy:
        err(f"mi: not added: {cfg_file} is locked by another mi")
        return 1
    except OSError as exc:
        err(f"mi: not added: {faults.unwritten(cfg_file, exc)}")
        return 1
    print(f"added secret {args.name!r} to {cfg_file}")
    _say_how_sent(args, preset, block)
    _say_how_to_push(args)
    _say_no_place(args, cfg_file)
    _say_refused_here(args, cfg, cfg_file)
    _say_unpinned(cfg, _servers(args))
    _say_swapped(args)
    if ref.startswith("dotenv://"):  # any other store may have to be unlocked to look
        _warn_if_empty(ref)
    return 0


def cant_name(cfg, name: str, section: str) -> str:
    """Why nothing in [section] can be added under this name, or "". Said before TOML would, which
    speaks of a line that the user never saw."""
    if not config.NAME_RE.fullmatch(name):
        like = re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")[:32]
        such = f", such as {like}" if config.NAME_RE.fullmatch(like) else ""
        return f"{name!r} can't be a name: {config.NAMES}{such}"
    mi = mi_shell()
    if name in cfg.secrets:
        if section != "secrets":
            return f"the name {name} is taken by a secret in your config: give another one"
        from mi_bot.asking import renew_with

        return (f"there is a secret {name} already. For a new value: {renew_with(cfg, name, person=True)}. "
                f"To set it up another way, `{mi} secrets remove {name}` first, or give another name")  # fmt: skip
    if name in cfg.envfiles:
        return f"the name {name} is taken by an env file in your config: give another one"
    if name in cfg.databases:
        if section != "databases":
            return f"the name {name} is taken by a database in your config: give another one"
        return (f"there is a database {name} already: `{mi} databases remove {name}` first, or give "
                "another name")  # fmt: skip
    if name in cfg.mail:
        return f"the name {name} is taken by a mailbox in your config: give another one"
    return ""


def shell_line(words: list[str]) -> str:
    """A command as it can be pasted into a shell here."""
    import subprocess

    return subprocess.list2cmdline(words) if os.name == "nt" else shlex.join(words)


def _with_scheme(scheme: str, place: str) -> str:
    """For a place that lacks what every reference starts with, such as --dotenv ~/.env#KEY. Of it, only a file that
    is there is repeated, and a name that is in it: anything else may be the key itself, in the wrong place."""
    from mi_bot.envfiles import key_names_in

    said = f"--{scheme} takes a reference, and that starts with {scheme}://"
    file, mark, key = place.rpartition("#")
    file = os.path.abspath(os.path.expanduser(file if mark else place))
    if scheme != "dotenv" or not os.path.isfile(file):
        example = STORE_EXAMPLES[scheme].split('"')[1]
        return f"{said}, such as {example}"
    ref = f"dotenv://{file}#{key if mark and key in key_names_in(Path(file)) else 'KEY'}"
    return f"{said}. Give it as:\n  {shell_line(['--dotenv', ref])}"


def _where_to_keep(args, cfg, swap: dict) -> str:
    """What to say to somebody who named no place for the key. Most people have no password manager
    with a command, so first the command for the keychain, or for a file where there is none."""
    from mi_bot.asking import in_a_file

    if swap.get("type") in (exchange.GITHUB, exchange.GOOGLE):
        return ("give --from-file FILE to keep the key in the keychain, or the secret's reference, e.g. "
                "--op op://Vault/Item/field")  # fmt: skip
    said, words = "say where the key is kept", [w for w in args.argv if w != "--store"]
    if _store_problem(build_stores(cfg.stores)["keychain"]):
        command, ref = in_a_file(args.name)
        said += (". There is no keychain here that mi can use, so to keep it in a private file, run these two "
                 f"(the first one asks you for the key):\n  {command}\n")  # fmt: skip
        words += ["--dotenv", ref]
    else:
        said += ". To keep it in your keychain, run this, and it asks you for the key:\n"
        words += ["--keychain", f"keychain://mi/{args.name}", "--store"]
    return (f"{said}  {mi_shell()} {shell_line(words)}\n"
            "If it is in a password manager, give its place there in the same way, such as "
            "--op op://Vault/Item/field, --bw bw://ITEM/password or --pass pass://PATH")  # fmt: skip


def _say_how_sent(args, preset, block: str) -> None:
    """What --api wrote, since the user didn't, and what a key in the URL means."""
    if preset is not None:
        print(f"{block}\nHow it is sent is from {preset.docs}")
        if preset.also:
            print(preset.also)
    if (args.auth or "").startswith("query:"):
        print("This key goes in the URL, which sites often keep in their logs. If the API takes it in "
              "a header too, use that: --auth header:NAME")  # fmt: skip


def _for_git(args) -> str:
    """`--git`: what of the entry it fills in. Or what is wrong with that."""
    from mi_bot import gitting

    if not args.git:
        return "--git-user goes with --git"
    if args.confirm or args.confirm_changes:
        return ("--git can't go with --confirm or --confirm-changes: a push is packed, so mi couldn't show you what you say yes to. "
                "What may be pushed is for the server to say, such as with a rule for the branch")  # fmt: skip
    if args.api or args.auth or args.url or args.inject or args.auth_prefix:
        return "--git says where the key goes and how: leave out --url, --api, --auth, --auth-prefix and --inject"
    try:
        args.url = [gitting.address(each) for each in args.git]
    except gitting.NotARepository as exc:
        return str(exc)
    users = {gitting.user(each) for each in args.url}
    if len(users) > 1 and not args.git_user:
        return "these servers want different user names with a token: add one key for each"
    args.git_user = args.git_user or users.pop()
    args.auth, args.scripts = "basic", True
    return ""


def _say_how_to_push(args) -> None:
    if args.git:
        print(
            f"In the repository, for you or an agent:\n  {mi_shell()} with {args.name} -- git push"
        )


def _say_no_place(args, cfg_file: Path) -> None:
    """A key without --url is saved all the same, since a command may be what it is for."""
    if not args.url:
        print(f"mi may send it to no site yet. If it is for one, add this line under [secrets.{args.name}] in "
              f'{cfg_file}, with its address:\n  allow_urls = ["https://api.example.com/"]')  # fmt: skip
        from mi_bot.tools import ssh

        if args.store and not ssh.supported():
            print("If it is a server's password, for SSH, this is next:\n"
                  f"  {mi_shell()} commands add-ssh NAME USER@HOST --password {args.name} --reads --ask-other")  # fmt: skip


def _say_refused_here(args, cfg, cfg_file: Path) -> None:
    """mi asks before each change that the config doesn't name (changes.asking). Where no dialog can be shown that
    is a no, and the first to find out would be an agent."""
    from mi_bot import confirm
    from mi_bot.tools.changes import when_asked

    silent = not (
        args.confirm or args.confirm_changes or args.git
    )  # else naming a method would change nothing
    if silent and when_asked(cfg, None, args.url or ()) == "changes" and not confirm.can_ask():
        open_to_all = [url for url in args.url if config.split_entry(url)[0] is None]
        print("mi asks you before an agent changes something with this key, and no dialog can be shown here. So it "
              "refuses each POST, PUT, PATCH and DELETE. To allow one without a question, name it in allow_urls "
              f"under [secrets.{args.name}] in {cfg_file}, such as:\n  \"POST {open_to_all[0]}\"")  # fmt: skip


def _servers(args) -> list[str]:
    return [*(args.url or ()), *([args.token_url] if args.token_url else ())]


def _say_swapped(args, text: str = "") -> None:
    if args.github_app or args.google_scope or args.token_url:
        print(f"See whether it gives mi a token: {mi_shell()} secrets test {args.name}")
    if kube.is_one_line(text):
        print(
            f"Now let an agent read that cluster with it:\n  {mi_shell()} commands add kubectl {args.name}"
        )
    elif args.from_file and not (args.github_app or args.google_scope):
        print(f"Now name it in a command for a server:\n  {mi_shell()} commands add-ssh NAME USER@HOST --key {args.name}")  # fmt: skip
    if args.from_file:
        # one's own kubeconfig is needed where it is, as a key file isn't
        made = "If you made it for this, now delete" if kube.is_one_line(text) else "Now delete"
        print(
            f"{made} {args.from_file}: whatever runs as you, an agent too, can read the key there"
        )


def _say_unpinned(cfg, urls) -> None:
    """A key for a server at home usually needs its certificate pinned too."""
    from mi_bot.certs import unpinned

    for server in unpinned(cfg, urls or ()):
        print(f"{server} looks like a server on your own network. If it has a certificate of its own, "
              f"or mi can't reach it yet, run:\n  {mi_shell()} certs add {shlex.quote(f'https://{server}')}")  # fmt: skip


def _warn_if_empty(ref: str) -> None:
    """Say so when a dotenv:// reference has no value behind it yet: it is saved all the same,
    since the file may come later, but a task would be the first to notice."""
    from mi_bot.envfiles import set_command
    from mi_bot.secrets.base import SecretError, SecretNotFound
    from mi_bot.secrets.stores import DotenvStore, parse_dotenv_ref

    try:
        DotenvStore().fetch(ref).wipe()
    except SecretNotFound as exc:
        err(f"mi: warning: there is no key there yet: {exc}")
        try:
            path, key = parse_dotenv_ref(ref)
        except SecretError:
            return  # the reference itself is wrong, and the warning says how
        err(f"To put it there, run:\n  {set_command(mi_shell(), path, key)}")
    except SecretError as exc:
        err(f"mi: warning: the key can't be read: {exc}")


def _file_instead(name: str, text: str = "") -> str:
    """What to do with no keychain, for `secrets add --store`."""
    from mi_bot.asking import in_a_file

    if text:
        return ("\nmi can also read the key from its file: see \"An API that wants a short-lived token\" at\n"
                "https://github.com/TheRaLabs/mi/blob/main/docs/configuration.md")  # fmt: skip
    command, ref = in_a_file(name)
    return (f"\nTo keep it in a private file instead, run:\n  {command}\nthen this command again, "
            f"with this in place of --keychain and --store:\n  --dotenv {shlex.quote(ref)}")  # fmt: skip


def _test_env_key(cfg, name: str) -> int:
    """`mi secrets test ENTRY.KEY`: read one key of an env file, as a call would."""
    from mi_bot import envfiles
    from mi_bot.secrets.base import SecretError

    entry, _, key = name.partition(".")
    if entry not in cfg.envfiles:
        err(f"mi: no secret named {name!r}: `{mi_shell()} secrets list` shows them")
        return 2
    if not key:
        err(
            f"mi: {name} is an env file: name one key, {name}.KEY. `{mi_shell()} secrets list` shows them"
        )
        return 2
    spec = cfg.envfiles[entry]
    try:
        envfiles.check_alone(cfg, entry)
        value = envfiles.read_env_file(envfiles.entry_path(spec)).value(key)
    except SecretError as exc:
        err(f"mi: {name}: {spec.path}: {exc}")
        return 1
    if not value:
        err(f"mi: {name}: {spec.path} has no {'value for ' if value is not None else ''}{key}")
        return 1
    print(f"{name}: read {len(value)} characters from {spec.path} (value not shown)")
    if unsendable := _unsendable(spec.key_spec(key), value):
        err(f"mi: {name}: {unsendable}")
        return 1
    return 0


def _unsendable(spec, value: str) -> str:
    """Why no request can carry a key that reads well, or "". Not of one that goes somewhere else:
    into a body, to a command, or to a token server, whose own checks say so."""
    from mi_bot.tools.web import carries

    if spec.exchange or not spec.allow_urls or spec.inject != ("auth",) or carries(spec, value):
        return ""
    return ("mi can read it, and no request can carry it: it holds a line break, or a letter beyond Latin "
            "ones, such as a curly quote. Store it again")  # fmt: skip


def _check_secret(cfg, name: str, url: str) -> int:
    """`mi secrets test NAME --url URL`: whether the site still accepts it (K2)."""
    from mi_bot.service import Service

    result = Service(cfg, caller="person").check_secret({"name": name, "url": url})
    if result["status"] != "ok":
        err(f"mi: {result['summary']}")
        return 2  # couldn't ask: not the same as rejected
    print(result["summary"])
    return {"accepted": 0, "rejected": 1, "unclear": 3}[result["data"]["verdict"]]


def _login(cfg, args) -> int:
    """`mi secrets login NAME` (next-asks L2): sign in with a browser, for an API that gives no key."""
    from mi_bot import login

    try:
        print(login.run(cfg, args))
    except login.LoginError as exc:
        err(f"mi: {exc}")
        return exc.code
    return 0


def _rotate(cfg, name: str, file: str | None = None) -> int:
    """`mi secrets rotate NAME`: a new value for a keychain secret, typed at the terminal as for
    `add --store`. The config stays as it is, so where it may go does too."""
    from mi_bot.asking import renew_with
    from mi_bot.secrets.base import SecretError

    spec = cfg.secrets.get(name)
    if spec is None:
        err(f"mi: no secret named {name!r}")
        return 2
    if spec.exchange and spec.exchange.signed_in:
        err(
            f"mi: {name} is a sign-in with a browser, and nothing to type: {renew_with(cfg, name, person=True)}"
        )
        return 2
    item = keyring.split_item(spec.ref)
    if item is None:
        err(
            f"mi: {name} isn't one keychain item, so mi only reads it: {renew_with(cfg, name, person=True)}"
        )
        return 2
    of_file = cfg.key_file(name) or (bool(file) and spec.exchange is None)
    if of_file != bool(file):
        err(f"mi: {name} is a key file: give the new one with --from-file FILE" if of_file else
            f"mi: {name} isn't a key file, so mi asks for its value: leave out --from-file")  # fmt: skip
        return 2
    try:
        text = exchange.text_of(spec.exchange.type if spec.exchange else "", file) if file else ""
    except exchange.UsageError as exc:
        err(f"mi: {exc}. Nothing changed")
        return 2
    if not text and not sys.stdin.isatty():
        err("mi: rotate asks for the value at a terminal; run it in one. Nothing changed")
        return 2
    store = build_stores(cfg.stores)["keychain"]
    if not store.available():
        err("mi: no keychain tool found (security or secret-tool); nothing changed")
        return 2
    if shared := keyring.sharers(cfg, spec.ref, name):
        print(f"{', '.join(shared)} in your config reads the same item, so it changes too")
    try:
        with keyring.item_lock(spec.ref):
            mark, unread = _kept(store, spec.ref)
            if failed := _keychain_store(store, name, spec.ref, *item, replace=True, text=text):
                err(f"mi: {failed}")
                return 1
            try:
                value = _read_back(store, spec.ref, text)
            except (SecretError, OSError):  # it was written all the same
                _history().add("replaced", name, spec.ref, outcome="verify_failed")
                raise
    except keyring.Busy:
        err(f"mi: another mi is storing {spec.ref} now; nothing changed")
        return 1
    except (SecretError, OSError) as exc:
        err(f"mi: the new value couldn't be read back ({faults.why(exc)})")
        return 1
    odd = _look_again(value.reveal())
    print(f"{name}: stored {len(value)} characters at {spec.ref} (value not shown){odd}")
    history = _history()
    new = history.fingerprint(value.reveal())
    value.wipe()
    places = _places(history, name, mark, new)
    history.add("replaced", name, spec.ref, fingerprint=new)
    _say_where(places, unread,
               "earlier values also went here, and stay there until you update them:")  # fmt: skip
    if file:
        print(f"now delete {file}: whatever runs as you, an agent too, can read the key there")
    if spec.allow_urls:
        print(f"check it: {mi_shell()} secrets test {name} --url <a URL that needs the key>")
    return 0


def _kept(store, ref: str) -> tuple[str | None, bool]:
    """The fingerprint of the value kept at `ref` now, so `mi history` can say where else it
    went though mi didn't store it itself; and whether there is one that couldn't be read."""
    from mi_bot.secrets.base import SecretError, SecretNotFound

    if store is None:
        return None, True
    try:
        value = store.fetch(ref)
    except SecretNotFound:
        return None, False
    except (SecretError, OSError):
        return None, True
    mark = _history().fingerprint(value.reveal())
    value.wipe()
    return mark, False


def _places(history, *marks) -> list[str] | None:
    """Where else a secret's values went; None if the history can't be read. What the
    command was for is done by then, so that is said and no more."""
    try:
        return history.places(*marks)
    except OSError:
        return None


def _say_where(places: list[str] | None, unread: bool, heading: str) -> None:
    if places is None:
        print("mi couldn't read its history, so it can't say where else the value went")
        return
    if places:
        print(heading)
    for place in places:
        print(f"  {_plain(place)}")
    if unread:
        print("mi couldn't read the value that was there, so it may have gone to other places in "
              "`mi history`")  # fmt: skip


def _history():
    from mi_bot.history import History

    return History(get_paths().state_dir, "you")


def _remove(cfg, args) -> int:
    """`mi secrets remove NAME [--delete-value]` (K3.4): take the secret out of the config,
    and its value out of the keychain when asked, then say where else the value went."""
    from mi_bot import login, signins
    from mi_bot.secrets.base import SecretError
    from mi_bot.secrets.stores import parse_dotenv_ref

    name, cfg_file = args.name, get_paths().config_file
    spec = cfg.secrets.get(name)
    if spec is None:
        err(f"mi: no secret named {name!r}")
        return 2
    used = sorted(n for n, c in cfg.commands.items() if name in c.values)
    if used:
        err(f"mi: not removed: {name} is used by the command{'s' * (len(used) > 1)} "
            f"{', '.join(used)}; remove that first")  # fmt: skip
        return 1
    if mailboxes := sorted(n for n, m in cfg.mail.items() if m.secret == name):
        err(f"mi: not removed: the mailbox {', '.join(mailboxes)} signs in with it; "
            f"`{mi_shell()} mail remove {mailboxes[0]}` first")  # fmt: skip
        return 1
    if servers := sorted(n for n, s in cfg.mcp_servers.items() if name in s.takes):
        err(f"mi: not removed: {name} is used by the MCP server{'s' * (len(servers) > 1)} "
            f"{', '.join(servers)}; remove that first")  # fmt: skip
        return 1
    if apps := sorted(
        n for n, s in cfg.secrets.items() if s.exchange and s.exchange.client_secret == name
    ):
        err(
            f"mi: not removed: {', '.join(apps)} needs it to get a token (client_secret); remove that first"
        )
        return 1
    item, shared = keyring.split_item(spec.ref), keyring.sharers(cfg, spec.ref, name)
    stores = build_stores(cfg.stores)
    if args.delete_value:  # everything that could refuse it, before anything changes
        if item is None:
            err(f"mi: not removed: {spec.scheme}:// isn't one keychain item, so mi can't delete "
                "its value; leave out --delete-value")  # fmt: skip
            return 2
        if shared:
            err(f"mi: not removed: {', '.join(shared)} in your config reads the same keychain "
                "item; leave out --delete-value to keep it")  # fmt: skip
            return 1
        if not stores["keychain"].available():
            err("mi: no keychain tool found (security or secret-tool); nothing removed")
            return 1
        if not args.yes and not _yes(f"mi: delete the value at {spec.ref}? It can't be undone"):
            err("mi: nothing removed (--yes answers without a terminal)")
            return 1

    def changed(now) -> str:  # the config may have been edited while the question was open
        same = now.secrets.get(name) == spec and (
            not args.delete_value or not keyring.sharers(now, spec.ref, name))  # fmt: skip
        return "" if same else "the config changed meanwhile; run this again"

    code = 0
    try:
        with keyring.item_lock(spec.ref) if args.delete_value else contextlib.nullcontext():
            mark, unread = _kept(stores.get(spec.scheme), spec.ref)
            if problem := _cut(cfg_file, "secrets", name, changed):
                err(f"mi: not removed: {problem}")
                return 1
            print(f"removed {name} from {cfg_file}; a running mi stops using it at the next call")
            if args.delete_value:
                try:
                    found = keyring.delete(stores["keychain"], *item)
                    print(f"deleted {spec.ref}" if found else f"{spec.ref} was not in the keychain")
                except (SecretError, OSError) as exc:
                    err(f"mi: the value is still at {spec.ref} ({faults.why(exc)})")
                    code = 1
                else:
                    try:
                        signins.forget(spec.ref)
                    except OSError as exc:
                        err(
                            f"mi: its note of the sign-in is still there ({faults.why(exc)}). It has no value in it"
                        )
    except keyring.Busy:
        err(f"mi: another mi is using {spec.ref} now; nothing removed")
        return 1
    if item is not None and not args.delete_value:
        print(f"its value is still at {spec.ref}")
    if spec.exchange and spec.exchange.signed_in:
        print(login.withdraw(spec.exchange))
    history = _history()
    places = _places(history, name, mark)
    if spec.scheme == "dotenv":
        file, key = parse_dotenv_ref(spec.ref)
        print(f"its value is still in {file}, as {key}")
        # that is where it is kept, and not one more place it went to
        places = places and [place for place in places if not config.same_file(place, file)]
    _say_where(places, unread, "mi sent or wrote its values here too, and "
               "can't take them back; to be safe, revoke the key where it was issued:")  # fmt: skip
    history.add("removed", name, spec.ref if args.delete_value and not code else str(cfg_file))
    return code


def _cut(cfg_file: Path, section: str, name: str, refused=lambda now: "") -> str:
    """Cut one block out of the config: why it couldn't be, or "". `refused` looks at the
    config as it is under the lock, and what is left must still be a config mi can use."""
    try:
        with keyring.config_lock(cfg_file):
            text = config.text_of(cfg_file)
            left = keyring.without_block(text, section, name)
            if problem := refused(config.load(cfg_file)):
                return problem
            config.parse(tomllib.loads(left))  # something may have come to need the entry
            keyring.replace_text(cfg_file, left)
    except config.ConfigError as exc:
        return f"mi couldn't use what would be left: {exc}"
    except keyring.CantRemove as exc:
        return str(exc)
    except UnicodeError:
        return f"{cfg_file} isn't UTF-8 text"
    except keyring.Busy:
        return f"{cfg_file} is locked by another mi"
    except OSError as exc:
        return faults.unwritten(cfg_file, exc)
    return ""


_TARGET_HELP = {
    "railway": "the service; give it again for each one an agent may choose",
    "github": "OWNER/REPO (default: this folder's); again for each one an agent may choose",
    "vercel": "production (default), preview or development; again for each",
    "cloudflare": "the Worker; give it again for each one an agent may choose",
}
_FLAG_HELP = {
    "project": "the project: its ID on Railway (default: the one this folder is linked to), or "
    "its name on Vercel",
    "environment": "the environment (Railway: production by default)",
    "scope": "the Vercel team",
}


def cmd_commands(args) -> int:
    """`mi commands add|list|remove` (K4): commands that put a key on a hosted service. And
    `mi commands run`: one run of any configured command, with no model (next-asks C1)."""
    from mi_bot import presets

    cfg, cfg_file = load_config(), get_paths().config_file
    if args.action == "run":
        return _run_command(cfg, args.name, args.args)
    if args.action == "add-ssh":
        from mi_bot import sshcli

        return sshcli.add(args)
    if args.action == "list":
        for name, spec in sorted(cfg.commands.items()):
            if spec.ssh:
                print(f"{name:32} ssh {spec.ssh.server}  (signs in with {spec.ssh.secret})")
                continue
            takes = f"{spec.stdin_prompt}, typed each run" if spec.stdin_prompt else spec.stdin
            print(f"{name:32} {' '.join([spec.path, *spec.args_prefix])}"
                  + (f"  (value: {takes})" if takes else ""))  # fmt: skip
        return 0
    if args.action == "remove":
        if args.name not in cfg.commands:
            err(f"mi: no command named {args.name!r}")
            return 2
        if problem := _cut(cfg_file, "commands", args.name):
            err(f"mi: not removed: {problem}")
            return 1
        print(f"removed {args.name} from {cfg_file}")
        return 0
    try:
        if args.service == "sudo":
            name, block = presets.sudo_block(args.program, args.allow, args.name or "")
        elif args.service == "kubectl":
            name, block = kube.block(args.secret, args.namespace, args.allow_line, args.name or "")
        else:
            options = {
                k: getattr(args, k, None) for k in ("project", "environment", "scope", "deploy")
            }
            name, block = presets.block(args.service, args.key, args.targets or [], options,
                                        source=args.source or "", name=args.name or "")  # fmt: skip
    except (presets.PresetError, kube.KubeError) as exc:
        err(f"mi: {exc}")
        return 2
    try:
        with keyring.config_lock(cfg_file):
            if problem := keyring.not_addable(cfg_file, block):
                err(f"mi: not added: {problem}" + ("" if name not in cfg.commands else
                    f"\n{name} is there already: `mi commands remove {name}`, or give --name"))  # fmt: skip
                return 2
            if args.dry_run:
                print(block.strip())
                return 0
            try:
                keyring.append(cfg_file, block)
            except OSError as exc:
                err(f"mi: {faults.unwritten(cfg_file, exc)}")
                return 1
    except keyring.Busy:
        err(f"mi: {cfg_file} is locked by another mi; nothing added")
        return 1
    print(f"added the command {name} to {cfg_file}:\n{block}")
    if args.service == "sudo":
        print("now ask your agent. Each run opens a dialog with the exact command, where you type your password")  # fmt: skip
        return 0
    if args.service == "kubectl":
        print(f"See what the cluster lets that account do, since that is the real limit:\n"
              f"  {mi_shell()} commands run {name} auth can-i --list" + "".join(
                  f" -n {n}" for n in args.namespace[:1]))  # fmt: skip
        return 0
    preset = presets.PRESETS[args.service]
    print(f'now ask your agent, or run: {mi_shell()} run "set {args.key} on {preset.label} with '
          f'{name}"\n' + ("a dialog asks you for the value" if not args.source else
                         "a dialog shows the command before it runs")
          + (f"; {preset.note}" if preset.note else ""))  # fmt: skip
    return 0


def cmd_certs(args) -> int:
    """`mi certs add|list|remove` (next-asks T3): servers with a certificate of their own."""
    from mi_bot import certs
    from mi_bot.policy import PolicyError, server_of, split_url

    cfg, cfg_file = load_config(), get_paths().config_file
    if args.action == "list":
        for line in _pins(cfg):
            print(line)
        return 0
    url = args.server if "://" in args.server else f"https://{args.server}"
    # a pin is for a host and a port, whatever is spoken there
    url, postgres = re.subn(r"^postgres(?:ql)?://([^/?#]*).*", r"https://\1", url, flags=re.S)
    url, mail = re.subn(r"^imaps://([^/?#]*).*", r"https://\1", url, flags=re.S)
    if (postgres or mail) and not re.search(r":[0-9]+$", url):
        url += ":5432" if postgres else ":993"
    try:
        server, secure = server_of(url), split_url(url).scheme == "https"
    except (PolicyError, ValueError):  # ValueError: "https://[x/"
        server = secure = ""
    if not secure:
        err("mi: give the server's https address, such as https://pve.lan:8006, or a database's: "
            "postgres://HOST:5432, or a mail server's: imaps://HOST:993, without the user and the password")  # fmt: skip
        return 2
    if args.action == "add":
        return _pin(cfg, cfg_file, url, server, postgres=bool(postgres), mail=bool(mail))
    if server not in cfg.tools.certs:
        err(f"mi: no certificate is pinned for {server}")
        return 2
    if problem := _edit(cfg_file, cfg, lambda text: certs.without_pin(text, server)):
        err(f"mi: not removed: {problem}")
        return 1
    print(f"removed the certificate of {server} from {cfg_file}; mi checks that server as any other"
          " now. What it may reach on a private network ([tools] allow_private_hosts) is as it was")  # fmt: skip
    return 0


def _pins(cfg) -> list[str]:
    """[tools.certs], a line each, with a note on one no key needs."""
    from mi_bot.certs import named_servers

    named = named_servers(cfg)
    or_not = "; a database may be there" if cfg.databases else ""  # mi would have to read its URL
    return [f"{server}  {pin}" + ("" if server in named else f"  (no key's allow_urls names it{or_not})")
            for server, pin in sorted(cfg.tools.certs.items())]  # fmt: skip


def _pin(
    cfg, cfg_file: Path, url: str, server: str, *, postgres: bool = False, mail: bool = False
) -> int:
    """Show the certificate a server has now, and pin it after a yes at the terminal. All of it
    goes where the question goes, stderr: the question must not come before what it is about."""
    from mi_bot import certs, net
    from mi_bot.policy import PolicyError, ip_blocked
    from mi_bot.postgres import PgError

    try:
        der, ip, private = certs.ask(cfg, url, postgres=postgres, mail=mail)
    except PgError as exc:
        err(f"mi: no certificate from {server}: {exc}; nothing changed")
        return 1
    except (OSError, UnicodeError, PolicyError) as exc:
        err(f"mi: no certificate from {server} ({faults.why(exc)}); nothing changed")
        return 1
    pin, old = net.fingerprint(der), cfg.tools.certs.get(server)
    err(f"{server} (at {ip}) shows this certificate:\n{certs.shown(der)}")
    if old == pin and not private:
        print("it is the one pinned already; nothing changed")
        return 0
    err("Compare the fingerprint with the server's own before you say yes. On the server, run:\n"
        "  openssl x509 -noout -fingerprint -sha256 -in ITS_CERTIFICATE_FILE")  # fmt: skip
    if old and old != pin:
        err(f"Another one is pinned now, and this would replace it:\n  {old}")
    if not ip_blocked(ip):
        err("This address is on the internet. " + (
            "Its provider can say which certificate its servers have." if postgres else
            "A public site's certificate passes mi's usual check, so if this one doesn't, something "
            "may be in between."))  # fmt: skip
    if not sys.stdin.isatty():
        err("mi: only a person at a terminal can pin a certificate; nothing changed")
        return 2
    also = (f", and add {private} to allow_private_hosts, so that mi may reach it on your private "
            "network (any port)") if private else ""  # fmt: skip
    if not _yes(f"mi: accept this certificate, and no other, from {server}{also}?"):
        err("mi: nothing changed")
        return 1
    if problem := _edit(cfg_file, cfg, lambda text: certs.with_pin(text, server, pin, private)):
        err(f"mi: not added: {problem}")
        return 1
    print(f"pinned the certificate of {server} in {cfg_file}")
    return 0


def _edit(cfg_file: Path, cfg, change) -> str:
    """Change the config's text: why it couldn't be, or "". Not when [tools] has changed since
    `cfg` was read, which is what the user was asked about."""
    from mi_bot.certs import CantEdit

    try:
        with keyring.config_lock(cfg_file):
            if config.load(cfg_file).tools != cfg.tools:
                return "the config changed meanwhile; run this again"
            new = change(config.text_of(cfg_file))
            config.parse(tomllib.loads(new))
            ensure_private_dir(cfg_file.parent)
            keyring.replace_text(cfg_file, new)
    except (config.ConfigError, CantEdit) as exc:
        return str(exc)
    except keyring.Busy:
        return f"{cfg_file} is locked by another mi"
    except OSError as exc:
        return faults.unwritten(cfg_file, exc)
    return ""


def _run_command(cfg, name: str, given: list[str]) -> int:
    from mi_bot.service import Service

    service = Service(cfg, caller="person", prompt_command=_prompt_command)
    try:
        result = service.call_command({"command": name, "args": given})
    finally:
        service.close()
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return {"ok": 0, "error": 1, "needs_user": 3}[result["status"]]


_STORE_FLAGS = {
    "vault": {
        "address": "the server's URL (default: VAULT_ADDR)",
        "namespace": "default: VAULT_NAMESPACE",
    },
    "doppler": {"project": "the Doppler project", "config": "its config, such as prd"},
    "infisical": {
        "project-id": "the project's ID, from its settings",
        "env": "the environment, such as prod",
        "domain": "a server other than app.infisical.com (default: INFISICAL_DOMAIN)",
    },
    "aws": {
        "region": "default: AWS_REGION, else the profile's",
        "profile": "default: AWS_PROFILE, else the default one",
    },
    "gcloud": {"project": "default: the one gcloud is set to when mi runs it"},
    "gopass": {},
}


def cmd_stores(args) -> int:
    """`mi stores add TOOL` (next-asks S5): a store mi reads with the tool's own command."""
    from mi_bot import store_presets

    load_config()  # a broken config is said to be broken, not blamed on the new block
    cfg_file, name = get_paths().config_file, args.name or args.tool
    try:
        flags = [flag.replace("-", "_") for flag in _STORE_FLAGS[args.tool]]
        options = {flag: getattr(args, f"{args.tool}_{flag}") for flag in flags}
        block = store_presets.block(args.tool, name, options)
    except store_presets.PresetError as exc:
        err(f"mi: {exc}")
        return 2
    try:
        with keyring.config_lock(cfg_file):
            if problem := keyring.not_addable(cfg_file, block):
                err(f"mi: not added: {problem}")
                return 2
            if args.dry_run:
                print(block.strip())
                return 0
            keyring.append(cfg_file, block)
    except keyring.Busy:
        err(f"mi: {cfg_file} is locked by another mi; nothing added")
        return 1
    except OSError as exc:
        err(f"mi: {faults.unwritten(cfg_file, exc)}")
        return 1
    preset = store_presets.STORES[args.tool]
    ref = shlex.quote(f"{name}://{preset.example}")
    print(f"added the store {name} to {cfg_file}:\n{block}")
    if not preset.proven:
        print(f"mi hasn't been run against {preset.label} itself yet: this block was written from "
              f"{args.tool}'s documentation, so do the check below before you rely on it.\n")  # fmt: skip
    print("Add a key it holds, then check that mi can read it (the value isn't shown):\n"
          f"  {mi_shell()} secrets add myapp --ref {ref} --url https://api.example.com/\n"
          f"  {mi_shell()} secrets test myapp")  # fmt: skip
    return 0


def _yes(question: str) -> bool:
    if not sys.stdin.isatty():
        return False
    sys.stderr.write(f"{question} [y/N] ")
    sys.stderr.flush()
    return sys.stdin.readline().strip().lower() in ("y", "yes")


def _plain(text: str) -> str:
    """Text a model or a file name chose, for the terminal: no control characters."""
    return "".join(c if c.isprintable() else "?" for c in text)


def _count(text: str) -> int:
    if not text.isdigit() or int(text) < 1:
        raise argparse.ArgumentTypeError("give a number from 1")
    return int(text)


def cmd_history(args) -> int:
    """`mi history`: what mi stored, wrote or handed over, and where, oldest first (K3)."""
    from mi_bot.history import DONE

    if args.keys:
        return _keys(args)
    if args.uses is not None:
        return _uses(args)
    try:
        found = _history().read()
    except OSError as exc:
        err(f"mi: the history can't be read ({faults.why(exc)})")
        return 1
    entries = _wanted(args, found, "line(s)")
    if args.json:
        return _json(args, entries)
    if not entries:
        print("no line matches" if found else
              "nothing yet: mi has stored no value and written none anywhere")  # fmt: skip
    for e in entries:
        keys = [f"{k}={mark}" if mark else k for k, mark in (e.get("keys") or {}).items()]
        key = e["key"] + (f" ({', '.join(keys)})" if keys else "")
        came = f" from {e['from']}" if e.get("from") else ""
        ended = "" if e.get("outcome") in DONE else f"  [{e.get('outcome')}]"
        when = _minute(e["time"])
        print(_plain(f"{when}  {e.get('by', ''):5}  {e['what']:8}  {e.get('fingerprint') or '-':8}  "
                     f"{key}: {e['where']}{came}{ended}{_program(e)}"))  # fmt: skip
    return 0


def _wanted(args, entries: list, what: str) -> list:
    """The entries --since and --client ask for, the newest -n of them: 50, or with --since all,
    since a log tool that asks for an hour must not lose some of it."""
    entries = records.chosen(entries, args.since, args.client)
    shown = args.n or (len(entries) if args.since else 50)
    if (older := len(entries) - shown) > 0:  # said, or a key's older places look like none
        err(f"mi: {older} older {what} aren't shown; -n {len(entries)} shows them all")
        entries = entries[older:]
    return entries


def _json(args, entries: list) -> int:
    """One list, or with --jsonl an object per line, which a log tool can take as it comes."""
    if args.json == "list":
        print(json.dumps(entries, indent=2))
    else:
        for e in entries:
            print(json.dumps(e))
    return 0


def _program(entry: dict) -> str:
    """The program that asked, by its own word, so it comes last: it can't pass for mi's."""
    return f"  ({entry['client']})" if entry.get("client") else ""


def _uses(args) -> int:
    """`mi history --uses [KEY]`: what each key was used for, oldest first (direct-calls U8)."""
    from mi_bot.uses import Uses

    detail = load_config().security.record_uses
    try:
        found = Uses(get_paths().state_dir, "you", detail).read(args.uses)
    except OSError as exc:
        err(f"mi: the record of uses can't be read ({faults.why(exc)})")
        return 1
    if detail == "off":
        err('mi: record_uses = "off" in the config, so nothing new is recorded')
    entries = _wanted(args, found, "use(s)")
    if args.json:
        return _json(args, entries)
    if not entries:
        print("no use matches" if found else
              f"nothing yet: no use of {args.uses or 'a key'} is recorded")  # fmt: skip
    for e in entries:
        after = ", ".join(e.get("in_play", []))
        keys = ", ".join(e["keys"]) or "no key" + (f", after {after}" if after else "")
        did = " ".join(x for x in (e.get("method"), e["where"]) if x)
        if values := e.get("values"):  # a query's: how long they are is all that is kept
            did += f"  ({len(values)} value(s) for it, of {', '.join(map(str, values))} characters)"
        did = did.replace("\n", "\\n")  # SQL over several lines
        did += "  (exchange: for a token)" if e.get("tool") == "exchange" else ""
        ended = {"started": "no ending recorded"}.get(e.get("outcome"), e.get("outcome"))
        when = _minute(e["time"])
        print(_plain(f"{when}  {e.get('by', ''):5}  {keys}: {did}  [{ended}]{_program(e)}"))
    return 0


def _keys(args) -> int:
    """`mi history --keys`: each configured key, and what mi knows of its value and its uses."""
    from mi_bot.scrub import REDACTED
    from mi_bot.uses import Uses

    if args.since or args.client or args.n:
        err("mi: --keys looks at the whole record: leave out --since, --client and -n")
        return 2
    cfg = load_config()
    detail = cfg.security.record_uses
    try:
        uses = Uses(get_paths().state_dir, "you", detail).read()
        rows = records.by_key(cfg, _history().read(), uses)
    except OSError as exc:
        err(f"mi: the records can't be read ({faults.why(exc)})")
        return 1
    note = err if args.json else print
    if uses:
        note(f"The record of uses goes back to {_minute(uses[0]['time'])}: an earlier use isn't "
             "counted here.")  # fmt: skip
    else:
        note("No use of a key is recorded yet.")
    if detail == "off":
        note('record_uses = "off" in the config: a use since then isn\'t counted either.')
    if detail == "site":
        note('record_uses = "site" in the config: the record leaves out paths and arguments, but '
             "each use is counted.")  # fmt: skip
    if any(REDACTED in key for use in uses for key in use["keys"]):
        note("Some uses can't be counted: the key's name held a value, so the record hides it.")
    if args.json:
        return _json(args, rows)
    if not rows:
        print("no key is configured")
    for row in rows:
        stored = f"stored {str(row['stored'])[:10] if row['stored'] else 'not known'}"
        if row["last_used"]:
            by, more = row["clients"][:5], len(row["clients"]) - 5
            by += [f"{more} more"] if more > 0 else []  # any program can give a new name each time
            did = (f"last used {_minute(row['last_used'])}, {row['uses_30_days']} in 30 days, by "
                   + ", ".join(by))  # fmt: skip
        elif detail == "off":
            did = "no use recorded"
        elif "." in row["key"]:  # a command may have had it, with the rest of its file
            did = "never used on its own"
        else:
            did = "never used"
        print(_plain(f"{row['key']:20}  {stored:17}  {did}"))
    if uses and detail != "off" and not all(row["last_used"] for row in rows):
        print("A key that is never used is one to remove, or to narrow in the config.")
    return 0


def _minute(time: str) -> str:
    return str(time)[:16].replace("T", " ")


def _add_stored(args, ref: str, block: str, cfg, text: str = "") -> int:
    """`mi secrets add NAME --keychain REF --store` (push-one-secret P12): the value is
    stored in the same step that registers it. In this order, stopping at the first
    refusal: check everything, refuse to replace an item, store, read it back, register.
    argv never carries the value. `text`: what --from-file read, so nobody is asked."""

    cfg_file = get_paths().config_file
    if not ref.startswith("keychain://"):
        err("mi: --store works with a keychain:// reference only; nothing stored")
        return 2
    service, _, account = ref.removeprefix("keychain://").partition("/")
    if not service or not account:  # one item, never whichever a service lists first
        err("mi: --store needs keychain://SERVICE/ACCOUNT, such as keychain://mi/railway")
        return 2
    if not text and not sys.stdin.isatty():
        err("mi: --store asks for the value at a terminal; run it in one. Nothing stored")
        return 2
    problem = keyring.not_addable(cfg_file, block)
    if problem:
        err(f"mi: not added, and nothing stored: {problem}")
        return 2
    store = build_stores(cfg.stores)["keychain"]
    if not store.available():
        err("mi: no keychain tool found (security or secret-tool); nothing stored"
            + _file_instead(args.name, text))  # fmt: skip
        return 2
    try:
        with keyring.item_lock(
            ref
        ):  # from the existence check to the read-back: one setup at a time
            return _store_and_register(args, ref, block, store, service, account, cfg_file, text)
    except keyring.Busy:
        err(f"mi: another `mi secrets add --store` is already storing {ref}; nothing stored")
        return 1


def _store_and_register(args, ref, block, store, service, account, cfg_file, text="") -> int:
    """P12's steps 2 to 5, under the item's lock."""
    from mi_bot.secrets.base import SecretError

    try:
        exists = keyring.has(store, service, account)
    except (SecretError, OSError) as exc:  # unknown is not "absent": it could replace one
        problem = store.problem()
        err(f"mi: couldn't check whether {ref} exists ({problem or faults.why(exc)}); "
            "nothing stored" + (_file_instead(args.name, text) if problem else ""))  # fmt: skip
        return 1
    if exists and not args.replace:
        err(f"mi: {ref} already exists and was left as it is; add --replace to change it")
        return 1
    failed = _keychain_store(
        store, args.name, ref, service, account, replace=args.replace, text=text
    )
    if failed:
        err(f"mi: {failed}; nothing was added to the config")
        return 1
    try:
        value = _read_back(store, ref, text)
    except Exception as exc:  # noqa: BLE001 - the class and safe message only, as `test` does
        err(f"mi: the value was stored at {ref} but couldn't be read back "
            f"({faults.why(exc)}); nothing was added to the config")  # fmt: skip
        _history().add("replaced" if exists else "saved", args.name, ref, outcome="verify_failed")
        return 1
    odd = _look_again(value.reveal())
    print(f"{args.name}: stored {len(value)} characters at {ref} (value not shown){odd}")
    history = _history()
    history.add("replaced" if exists else "saved", args.name, ref,
                fingerprint=history.fingerprint(value.reveal()))  # fmt: skip
    value.wipe()
    # the file as it is now, not as it was before the prompt: an edit made meanwhile stays,
    # and the block is appended after it. Checked and appended under the config's lock, so
    # another setup of the same name, for another item, can't pass the check in between
    try:
        with keyring.config_lock(cfg_file):
            problem = keyring.not_addable(cfg_file, block)
            if not problem:
                keyring.append(cfg_file, block)
    except keyring.Busy:
        problem = f"{cfg_file} is locked by another mi"
    except OSError as exc:
        problem = faults.unwritten(cfg_file, exc)
    if problem:
        err(f"mi: the value is stored at {ref}, but the secret was not added to the config: "
            f"{problem}\nAdd this block to {cfg_file} by hand:\n{block}")  # fmt: skip
        return 1
    print(f"added secret {args.name!r} to {cfg_file}")
    return 0


def _read_back(store, ref: str, text: str):
    """What the keychain has there now, which has to be `text` where mi knows what went in."""
    from mi_bot.secrets.base import SecretError

    value = store.fetch(ref)
    if text and value.reveal() != text:
        raise SecretError("the keychain gave back something other than what was stored")
    return value


def _keychain_store(
    store, name: str, ref: str, service: str, account: str, *, replace: bool, text: str = ""
) -> str:
    """Store the value the operator types: why it failed, or "". mi asks twice, and `secret-tool`
    itself on Linux. An item another program creates while the prompt is open is left alone
    without --replace: `security` refuses to add one that exists, and Windows looks again
    before writing. (libsecret's `secret-tool store` replaces it; the lock covers only mi's own setups.)
    `text` is a key mi read from a file: nobody is asked, and mi hands it to the tool itself."""
    import subprocess

    from mi_bot.secrets.base import SecretError

    if text:
        try:
            keyring.put(store, service, account, text, label=f"mi: {name}", replace=replace,
                        long=kube.is_one_line(text))  # fmt: skip
        except (SecretError, OSError) as exc:
            return f"the key wasn't stored: {exc}"
        return ""
    meanwhile = f"{ref} was created meanwhile and was left as it is; add --replace to change it"

    if store.platform in ("darwin", "win32"):  # macOS's own prompt cuts a key after 128 characters
        from mi_bot import confirm, hidden
        from mi_bot.secrets import wincred

        try:
            first = hidden.ask(f"Value for {name} (not shown): ")
            again = hidden.ask("Again: ")
        except EOFError:
            return "cancelled, so nothing was stored"
        except confirm.PromptCut as exc:
            return f"{exc}. Nothing was stored"
        if again != first:
            return "the two values typed differ, so nothing was stored"
        if not first:
            return "no value was typed, so nothing was stored"
        if store.platform == "darwin":
            try:
                keyring.put(store, service, account, first, label=f"mi: {name}", replace=replace,
                            long=True)  # fmt: skip
            except keyring.ItemExists:
                return meanwhile
            except (SecretError, OSError) as exc:
                return f"the value wasn't stored: {exc}"
            return ""
        if not replace and wincred.read(f"{service}/{account}") is not None:
            return meanwhile
        wincred.write(f"{service}/{account}", first)
        return ""
    # secret-tool reads the value from the terminal, with echo off
    err("mi: secret-tool asks for it now. It takes one line and drops the rest without a word")
    argv = [store.binary, "store", f"--label=mi: {name}", "service", service, "account", account]
    code = subprocess.run(argv, check=False).returncode  # the operator's terminal throughout
    return (
        f"{Path(store.binary).name} exited {code}, so the value may not be stored" if code else ""
    )


def cmd_models(args) -> int:
    reg = registry.load()
    paths = get_paths()
    installed = installer.read_manifest(paths).get("models", {})
    if args.action == "list":
        for m in reg.models.values():
            flags = [m.source_trust]
            if m.license_conditions:
                flags.append("license-conditions")
            if m.experimental:
                flags.append("experimental")
            mark = "*" if m.id in installed else " "
            print(
                f"{mark} {m.id:20} {m.quant:7} {m.size / 1e9:5.2f} GB  {m.license:20} {m.source_org:20} {','.join(flags)}"
            )
        for tier, cands in sorted(reg.tiers.items()):
            print(f"tier {tier}: " + " > ".join(cands))
        return 0
    if args.action == "verify":
        results = installer.verify_installed(paths)
        for model_id, good in results:
            print(f"{model_id}: {'ok' if good else 'SHA256 MISMATCH'}")
        return 0 if all(g for _, g in results) else 1
    model = reg.model(args.id)
    source = Path(args.import_path).expanduser() if args.import_path else None
    path = installer.install_model(paths, model, source=source, progress=progress(model.id))
    print(f"installed {model.id}: {path}")
    return 0


def cmd_token(args) -> int:
    try:
        print(auth.load_token(get_paths()))
    except auth.TokenError as exc:
        err(f"mi: {exc}")
        return 2
    return 0


def cmd_clients(args) -> int:
    """`mi clients add|set|list|remove` (validated-gaps R2.1, R2.7)."""
    from mi_bot import clients

    cfg, file = load_config(), get_paths().clients_file
    try:
        if args.action == "list":
            for client in clients.load(file).values():
                print(_client_line(cfg, client))
            return 0
        with keyring.config_lock(file):
            return _change_client(cfg, file, args)
    except clients.ClientsError as exc:
        err(f"mi: {exc}")
    except keyring.Busy:
        err(f"mi: another mi is changing {file} now; try again")
    except OSError as exc:
        err(f"mi: {faults.unwritten(file, exc)}")
    return 1


def _change_client(cfg, file: Path, args) -> int:
    from mi_bot import clients

    kept, name, first = clients.load(file), args.name, not file.exists()
    if args.action == "add":
        if not clients.nameable(name):
            err("mi: a client's name is up to 32 small letters, digits, _ and -, and not one mi "
                f"uses in its records ({' or '.join(clients.TAKEN)})")  # fmt: skip
            return 2
        if name in kept:
            err(f"mi: there is a client {name} already; `{mi_shell()} clients set {name}` changes "
                "what it may use")  # fmt: skip
            return 2
    elif name not in kept:
        err(f"mi: no client named {name!r}")
        return 2
    if args.action == "remove":
        del kept[name]
        clients.save(file, kept)
        print(f"removed {name}; its token no longer works")
        return 0
    wanted, hosts = (tuple(dict.fromkeys(x or ())) for x in (args.secret, args.private_host))
    if problem := clients.problem(cfg, wanted, hosts):
        err(f"mi: {problem}")
        return 2
    token, digest = clients.new_token() if args.action == "add" else ("", kept[name].token)
    kept[name] = clients.Client(name, digest, wanted, hosts)
    # before there is a client: a container that was tried without one may have the main token
    if first and auth.replace_token(get_paths()):
        mi = mi_shell()
        err("This is your first client, so mi's main token was replaced: it opens everything, and "
            "an agent in a container may have been given it. An agent on this machine that connects "
            f"to `{mi} serve` needs the new one, which `{mi} token` prints (`{mi} mcp-config` has "
            "the command). One that starts mi by itself needs nothing.\n")  # fmt: skip
    clients.save(file, kept)
    err(f"{name} may use: {_client_line(cfg, kept[name]).removeprefix(name).strip()}")
    for host in clients.out_of_reach(cfg, kept[name]):
        err(f"note: a key of it goes to {host}, on your private network, which this client may not "
            f"reach. `clients set` with --private-host {host} lets it, on any port")  # fmt: skip
    if token:
        _say_token(token, cfg.server.port)
    return 0


def _say_token(token: str, port: int) -> None:
    """All but the token goes to stderr, so that a script gets the token and nothing else."""
    mi = mi_shell()
    err("its token, which mi doesn't keep and can't show again:")
    print(token, flush=True)
    err("In a container on this Mac or PC (Docker Desktop):\n"
        f"  claude mcp add --transport http mi http://host.docker.internal:{port}/mcp "
        '--header "Authorization: Bearer THE_TOKEN"\n'
        f"and here:\n  {mi} serve --allow-host host.docker.internal\n"
        "On Linux, and for a VM: "
        "https://github.com/TheRaLabs/mi/blob/main/docs/agent-in-a-container.md")  # fmt: skip


def _client_line(cfg, client) -> str:
    names = [
        n + ("" if n.partition(".")[0] in {*cfg.secrets, *cfg.envfiles} else " (not in the config)")
        for n in client.secrets
    ]
    hosts = f"  (private hosts: {', '.join(client.private_hosts)})" if client.private_hosts else ""
    return f"{client.name:20} {', '.join(names)}{hosts}"


def _port(text: str) -> int:
    if not text.isdecimal() or not 1 <= int(text) <= 65535:
        raise argparse.ArgumentTypeError(f"{text!r}: a port is a number from 1 to 65535")
    return int(text)


def _host_name(text: str) -> str:
    """For `mi serve --allow-host`."""
    if not re.fullmatch(r"[a-z0-9]([a-z0-9._-]*[a-z0-9])?", text.lower()):
        raise argparse.ArgumentTypeError(
            f"{text!r}: give a name such as host.docker.internal, without a port"
        )
    return text.lower()


def cmd_config(args) -> int:
    paths = get_paths()
    if args.action == "path":
        print(paths.config_file)
        return 0
    if args.action == "template":  # the commented examples `mi init` writes
        sys.stdout.write(config.render_template())
        return 0
    cfg = load_config()
    print(f"# {cfg.path}")
    print(
        config.text_of(paths.config_file)
        if paths.config_file.exists()
        else "# (no config file; defaults)"
    )
    for name, command in sorted(cfg.commands.items()):  # what each program is handed (P14)
        parts = ["your HOME"] if command.real_home else []  # every login under it
        parts += [f"env {var}={secret}" for var, secret in command.env.items()]
        if command.stdin:
            parts.append(f"stdin {command.stdin}")
        elif command.stdin_prompt:
            parts.append(f"stdin typed for {command.stdin_prompt}")
        if command.env_file is not None:
            parts.append(f"env_file {command.env_file.file} ({command.env_file.via})")
        if command.ssh:
            parts.append(f"to sign in to {command.ssh.server}, {command.ssh.secret}")
        if parts:
            print(
                f"# {name} gets: {'; '.join(parts)}; confirm {'yes' if command.confirm else 'no'}"
            )
    for name, server in sorted(cfg.mcp_servers.items()):
        parts = ["your HOME"] if server.real_home else []
        parts += [f"env {var}={secret}" for var, secret in server.env.items()]
        parts += [server.secret] if server.url else []
        if parts:
            print(f"# the MCP server {name} gets: {'; '.join(parts)}")
    return 0


def cmd_mcp_config(args) -> int:
    print(mcp_snippets(load_config().server.port))
    return 0


def cmd_uninstall(args) -> int:
    from mi_bot import hookcli

    paths = get_paths()
    if hookcli.is_on():
        print(f"Claude Code still runs mi after each command: `{mi_shell()} hook off` before you remove "
              "the package, or it will say each time that its hook failed")  # fmt: skip
    targets = [paths.data_dir, paths.state_dir] + ([paths.config_dir] if args.purge else [])
    for target in targets:
        if target.exists():
            shutil.rmtree(target)
            print(f"removed {target}")
    if sys.platform == "win32":
        from mi_bot.secrets import wincred

        wincred.delete(auth.WIN_TARGET)
    print(
        "done; remove the package itself with `pipx uninstall mi-subagent` or `uv tool uninstall mi-subagent`"
    )
    return 0


def cmd_eval(args) -> int:
    from mi_bot.evals.runner import main as eval_main

    return eval_main(args)


# ----------------------------------------------------------------------------- parser


def _shard(value: str) -> tuple[int, int]:
    """`I/N` for `mi eval --shard`: the Ith of N slices of the suite, counted from 1."""
    try:
        index, count = (int(part) for part in value.split("/"))
    except ValueError:
        raise argparse.ArgumentTypeError(f"{value!r} is not I/N, such as 2/5") from None
    if not 1 <= index <= count:
        raise argparse.ArgumentTypeError(f"{value!r}: I must be from 1 to N")
    return index, count


def build_parser() -> argparse.ArgumentParser:
    # they read this module
    from mi_bot import dbcli, hookcli, lockcli, login, mailcli, scancli, serverscli, sshcli, withcli

    p = argparse.ArgumentParser(prog="mi", description=__doc__)
    p.add_argument("--version", action="version", version=f"mi {__version__}")
    p.add_argument("--config", help="config file (default: per-OS config dir; env MI_CONFIG)")
    sub = p.add_subparsers(dest="command", required=True)

    s = sub.add_parser(
        "init", help="detect hardware, install a model, write config, print MCP setup"
    )
    s.add_argument(
        "--yes", "-y", action="store_true", help="no questions; official sources unless --sources"
    )
    s.add_argument("--tier", type=int, choices=[1, 2, 3])
    s.add_argument("--model", help="registry model id (see `mi models list`)")
    s.add_argument("--sources", choices=["official", "official+community"])
    s.add_argument("--backend", choices=["llamacpp", "ollama"], default="llamacpp")
    s.add_argument("--accel", choices=["auto", "cpu", "vulkan", "cuda"], default="auto")
    s.add_argument(
        "--import-model", metavar="PATH", help="use an already-downloaded GGUF (sha256-checked)"
    )
    s.add_argument("--force", action="store_true", help="rewrite an existing config file")
    s.set_defaults(func=cmd_init)

    for name, help_text in (
        ("run", "run one task and print the result contract"),
        ("ask", "run one plain-language request (like run, with paths relative to here)"),
    ):
        s = sub.add_parser(name, help=help_text)
        s.add_argument("task")
        s.add_argument("--context", help="JSON object of non-secret context")
        s.add_argument("--secret", action="append", help="limit the task to this secret")
        s.add_argument("--max-steps", type=int)
        s.add_argument("--yes", "-y", action="store_true", help="allow env-file writes unasked")
        s.set_defaults(func=cmd_run)

    s = sub.add_parser(
        "envfile", help="keys, compare, cp, mv or set in .env files (values never shown)"
    )
    es = s.add_subparsers(dest="action", required=True)
    e = es.add_parser("keys", help="list the key names in an env file")
    e.add_argument("file")
    e = es.add_parser("compare", help="same/differs/only_in_a/only_in_b per key")
    e.add_argument("a")
    e.add_argument("b")
    for verb, what in (("cp", "copy"), ("mv", "move")):
        e = es.add_parser(verb, help=f"{what} FILE#KEY to another env file or folder")
        e.add_argument("source", metavar="FILE#KEY")
        e.add_argument("dest", metavar="DEST")
        e.add_argument("--overwrite", action="store_true", help="replace KEY if DEST has it")
    e = es.add_parser("set", help="set FILE#KEY to a value typed at a hidden prompt")
    e.add_argument("target", metavar="FILE#KEY")
    e.add_argument("--overwrite", action="store_true", help="replace KEY if the file has it")
    e = es.add_parser("fill", help="ask for each value an example file names and FILE lacks")
    e.add_argument("file", metavar="FILE")
    e.add_argument("--example", required=True, metavar="FILE", help="such as .env.example")
    e.add_argument(
        "--defaults", action="store_true", help="use the example's own values where it has them"
    )
    s.set_defaults(func=cmd_envfile)

    sub.add_parser("mcp", help="MCP server over stdio").set_defaults(func=cmd_mcp)
    s = sub.add_parser("serve", help="MCP (Streamable HTTP) and REST server on 127.0.0.1")
    s.add_argument("--port", type=_port)
    s.add_argument("--allow-host", action="append", type=_host_name, metavar="NAME",
                   help="answer to this name too, such as host.docker.internal, for clients only "
                   "(`mi clients add`); mi still listens on 127.0.0.1 only")  # fmt: skip
    s.set_defaults(func=cmd_serve)

    s = sub.add_parser("clients", help="agents in a container or a VM: a token each, for the keys "
                       "you list")  # fmt: skip
    cl = s.add_subparsers(dest="action", required=True)
    cl.add_parser("list")
    for verb, what in (("add", "let one in, and print its token once"),
                       ("set", "change what it may use; its token stays")):  # fmt: skip
        a = cl.add_parser(verb, help=what)
        a.add_argument("name")
        a.add_argument("--secret", action="append", required=True, metavar="NAME",
                       help="a key it may use (again for each): a secret, an env file for all its "
                       "keys, or ENTRY.KEY")  # fmt: skip
        a.add_argument("--private-host", action="append", metavar="HOST",
                       help="a host of allow_private_hosts it may reach, on any port")  # fmt: skip
    cl.add_parser("remove", help="its token stops working at once").add_argument("name")
    s.set_defaults(func=cmd_clients)

    s = sub.add_parser("doctor", help="check the installation")
    s.add_argument("--verify", action="store_true", help="re-hash installed models")
    s.set_defaults(func=cmd_doctor)

    s = sub.add_parser("secrets", help="list, test, add or sign in to configured secrets")
    ss = s.add_subparsers(dest="action", required=True)
    ss.add_parser("list")
    t = ss.add_parser("test", help="fetch a secret once to check the store works (value not shown)")
    t.add_argument("name")
    t.add_argument(
        "--url", help="ask this URL whether it accepts the secret: one GET with it, one without"
    )
    r = ss.add_parser("rotate", help="replace a keychain secret's value; where it may go stays")
    r.add_argument("name")
    r.add_argument("--from-file", metavar="FILE", help="the new key file of a GitHub App, a Google "
                   "service account or an SSH key")  # fmt: skip
    n = ss.add_parser("login", help="sign in with a browser, for an API that gives no key (Google Calendar, "
                      "Microsoft Graph, Jira), or sign in again")  # fmt: skip
    n.add_argument("name")
    n.add_argument("--no-browser", action="store_true", help="only print the address")
    n = n.add_argument_group("the first time, to add it to the config")
    n.add_argument(
        "--provider", choices=list(login.PROVIDERS), help="fill in where to sign in there"
    )
    n.add_argument("--auth-url", metavar="URL", help="where to sign in, for any other service")
    n.add_argument("--token-url", metavar="URL", help="and where it gives tokens")
    n.add_argument("--client-id", metavar="ID", help="of the app you made at the service")
    n.add_argument("--client-secret", metavar="NAME", help="the secret in mi's config that is the app's, if it "
                   "has one: its name, never the secret itself")  # fmt: skip
    n.add_argument(
        "--scope", action="append", metavar="SCOPE", help="what mi may do there (repeatable)"
    )
    n.add_argument("--url", action="append", help="the API that takes the token, as for `add`")
    n.add_argument("--mail", action="store_true",
                   help="in place of --url: it is for a mailbox (`mi mail add NAME --sign-in`), and no API gets the token")  # fmt: skip
    n.add_argument(
        "--tenant",
        metavar="ID",
        help="with --provider microsoft: your organization's (default: common)",
    )
    n.add_argument("--redirect-port", type=int, metavar="PORT", help="for a service that wants the whole address "
                   "the browser comes back to, http://127.0.0.1:PORT/callback, beforehand")  # fmt: skip
    n.add_argument("--description")
    n.add_argument("--replace", action="store_true", help="replace a keychain item that exists")
    d = ss.add_parser("remove", help="take a secret out of the config, and show where it went")
    d.add_argument("name")
    d.add_argument("--delete-value", action="store_true", help="delete its keychain item too")
    d.add_argument("--yes", action="store_true", help="don't ask before deleting the value")
    a = ss.add_parser("add", help="append a [secrets.NAME] block to the config")
    a.add_argument("name")
    g = a.add_mutually_exclusive_group()
    g.add_argument("--op", metavar="op://...")
    g.add_argument("--bw", metavar="bw://...")
    g.add_argument("--kpxc", metavar="kpxc://...")
    g.add_argument("--keychain", metavar="keychain://...")
    g.add_argument("--pass", dest="pass_", metavar="pass://...")
    g.add_argument("--dotenv", metavar="dotenv:///path/.env#KEY")
    g.add_argument("--ref", metavar="STORE://...", help="any of these, or a store you added")
    a.add_argument(
        "--url",
        action="append",
        help="allowed URL prefix (repeatable; https); 'GET https://...' lets the key only read "
        "there, and 'GRAPHQL-READ https://...' only query a GraphQL API at that very address",
    )
    a.add_argument("--git", action="append", metavar="URL",
                   help="a token for git: to clone from and push to this repository only, such as "
                   "https://github.com/OWNER/REPO (repeatable)")  # fmt: skip
    a.add_argument("--git-user", metavar="NAME",
                   help="with --git, for a server that wants your user name with a token")  # fmt: skip
    a.add_argument("--inject", action="append", choices=["auth", "form", "body"])
    a.add_argument(
        "--auth",
        help="bearer (default), basic, header:NAME such as header:X-Api-Key, or query:NAME "
        "for an API that takes the key only in the URL",
    )
    a.add_argument("--auth-prefix", metavar="TEXT",
                   help="text the API wants before the key in that header, such as 'Token '")  # fmt: skip
    a.add_argument("--api", choices=list(api_presets.APIS), metavar="API",
                   help="fill in the URL and how the key is sent for an API mi knows: "
                   + ", ".join(api_presets.APIS))  # fmt: skip
    a.add_argument("--github-app", metavar="APP_ID",
                   help="the key is a GitHub App's: mi swaps it for a token that lasts an hour")  # fmt: skip
    a.add_argument("--installation", metavar="ID", help="with --github-app: where it is installed")
    a.add_argument("--google-scope", action="append", metavar="SCOPE",
                   help="the key is a Google service account's: mi gets a token with this scope "
                   "(repeatable)")  # fmt: skip
    a.add_argument("--token-url", metavar="URL", help="the value is an OAuth client's secret: mi gets a "
                   "token here (client credentials)")  # fmt: skip
    a.add_argument("--client-id", metavar="ID", help="with --token-url")
    a.add_argument("--scope", metavar="TEXT", help="with --token-url, if the API wants one")
    a.add_argument("--from-file", metavar="FILE", help="store this file in the keychain: a private key "
                   "for SSH or a kubeconfig, or with --github-app or --google-scope theirs")  # fmt: skip
    a.add_argument("--description")
    asks = a.add_mutually_exclusive_group()
    asks.add_argument("--confirm", action="store_true", help="ask before each task that uses it")
    asks.add_argument("--confirm-changes", action="store_true",
                      help="ask only before a request that isn't a GET or HEAD")  # fmt: skip
    for limit, what in (
        ("--max-changes", "a request that isn't a GET or HEAD"),
        ("--max-uses", "any request"),
    ):
        a.add_argument(limit, action="append", metavar="N/day",
                       help=f"how often it may be used at most for {what}: 20/day, or 5/hour (give it twice for both)")  # fmt: skip
    a.add_argument("--scripts", action="store_true",
                   help="a script may use it through `mi with`, and never has it")  # fmt: skip
    a.add_argument("--hidden", action="store_true",
                   help="never show the value to the local model, not even in direct mode")  # fmt: skip
    a.add_argument("--store", action="store_true",
                   help="store the value in the keychain first: you type it at a hidden prompt")  # fmt: skip
    a.add_argument("--replace", action="store_true",
                   help="with --store: replace a keychain item that exists")  # fmt: skip
    s.set_defaults(func=cmd_secrets)

    s = sub.add_parser("commands", help="run a configured command, or set up one that puts a key "
                       "on a hosted service")  # fmt: skip
    cs = s.add_subparsers(dest="action", required=True)
    cs.add_parser("list")
    r = cs.add_parser("run", help="run one with these arguments, with no model, and print the "
                      "result contract")  # fmt: skip
    r.add_argument("name")
    r.add_argument("args", nargs=argparse.REMAINDER, metavar="ARGS",
                   help="all that follows the name goes to the command, but for a first --")  # fmt: skip
    sshcli.add_parser(cs)
    d = cs.add_parser("remove", help="take a command out of the config")
    d.add_argument("name")
    a = cs.add_parser("add", help="add a command for one key: railway, github, vercel, cloudflare. Or sudo, "
                      "for one program as root, or kubectl, to read a cluster")  # fmt: skip
    services = a.add_subparsers(dest="service", required=True)
    one = services.add_parser("sudo", help="run one program as root here, with your password typed each time")  # fmt: skip
    one.add_argument("--program", required=True, metavar="PATH", help="its absolute path")
    one.add_argument("--allow", action="append", default=[], metavar="PATTERN",
                     help="what it may be run with: a pattern for all the arguments together, such as "
                     "'install (nginx|curl)' (repeatable)")  # fmt: skip
    one.add_argument("--name", help="what to call the command (default: sudo_PROGRAM)")
    one.add_argument("--dry-run", action="store_true", help="print the block, change nothing")
    one = services.add_parser(
        "kubectl", help="let an agent read a Kubernetes cluster, and change nothing"
    )
    one.add_argument("secret", metavar="SECRET", help="the secret that is the kubeconfig "
                     "(`mi secrets add NAME --from-file FILE` keeps one)")  # fmt: skip
    one.add_argument("--namespace", action="append", default=[], metavar="NAME",
                     help="only this one (repeatable). Every line that reads from a namespace then has to say which")  # fmt: skip
    one.add_argument("--allow-line", action="append", default=[], metavar="PATTERN",
                     help="another line that needs no question, as a pattern for all of it (repeatable)")  # fmt: skip
    one.add_argument("--name", help="what to call the command (default: kubectl)")
    one.add_argument("--dry-run", action="store_true", help="print the block, change nothing")
    for service, flags in {
        "railway": ("service", "project", "environment", "deploy"),
        "github": ("repo", "environment"),
        "vercel": ("target", "project", "scope"),
        "cloudflare": ("worker", "environment"),
    }.items():
        one = services.add_parser(service)
        one.add_argument("key", help="the variable to set, such as OPENAI_API_KEY")
        one.add_argument(f"--{flags[0]}", dest="targets", action="append", metavar="NAME",
                       help=_TARGET_HELP[service])  # fmt: skip
        for flag in flags[1:]:
            if flag == "deploy":
                one.add_argument("--deploy", action="store_true", help="deploy after each change")
            else:
                one.add_argument(f"--{flag}", help=_FLAG_HELP[flag])
        one.add_argument("--from", dest="source", metavar="SECRET",
                       help="take the value from this secret, or ENTRY.KEY of an env file; "
                       "otherwise you type it each run")  # fmt: skip
        one.add_argument("--name", help="what to call the command")
        one.add_argument("--dry-run", action="store_true", help="print the block, change nothing")
    s.set_defaults(func=cmd_commands)

    s = sub.add_parser("certs", help="accept a home server's own certificate, by its fingerprint")
    ps = s.add_subparsers(dest="action", required=True)
    ps.add_parser("list")
    for verb, what in (
        ("add", "show a server's certificate, and pin it once you say yes (at a terminal)"),
        ("remove", "forget a server's certificate"),
    ):
        ps.add_parser(verb, help=what).add_argument(
            "server", metavar="https://HOST:PORT", help="or postgres://HOST:PORT for a database, imaps://HOST:993 for a mailbox")  # fmt: skip
    s.set_defaults(func=cmd_certs)

    s = sub.add_parser("stores", help="read secrets from another store, with its own command")
    st = s.add_subparsers(dest="action", required=True)
    a = st.add_parser("add", help="add a store: " + ", ".join(_STORE_FLAGS))
    tools = a.add_subparsers(dest="tool", required=True)
    for tool, flags in _STORE_FLAGS.items():
        one = tools.add_parser(tool)
        for flag, text in flags.items():
            # its own dest: --config is mi's own option too, and would name mi's config file
            dest = f"{tool}_{flag.replace('-', '_')}"
            one.add_argument(f"--{flag}", dest=dest, metavar=flag.upper(), help=text)
        one.add_argument("--name", help=f"what references start with (default: {tool})")
        one.add_argument("--dry-run", action="store_true", help="print the block, change nothing")
    s.set_defaults(func=cmd_stores)

    dbcli.add_parser(sub)
    mailcli.add_parser(sub)
    scancli.add_parser(sub)
    hookcli.add_parser(sub)
    serverscli.add_parser(sub)
    withcli.add_parser(sub)
    lockcli.add_parser(sub)

    s = sub.add_parser("history", help="what mi stored or handed over, when and where")
    s.add_argument("-n", type=_count,
                   help="how many lines, the newest (default 50, or all with --since)")  # fmt: skip
    s.add_argument("--json", action="store_const", const="list", help="one JSON list")
    s.add_argument("--jsonl", action="store_const", const="lines", dest="json",
                   help="one JSON object per line, for a log tool")  # fmt: skip
    s.add_argument("--since", type=records.since, metavar="TIME", help="90m, 2h, 7d or 2026-12-01")
    s.add_argument("--client", metavar="TEXT", help="only what a program with TEXT in its name did")
    one = s.add_mutually_exclusive_group()
    one.add_argument("--uses", nargs="?", const="", metavar="KEY",
                     help="instead, each request and command a key was used for")  # fmt: skip
    one.add_argument("--keys", action="store_true",
                     help="instead, each key: when it was stored, last used, and by which program")  # fmt: skip
    s.set_defaults(func=cmd_history)

    s = sub.add_parser("models", help="list, install or verify models")
    ms = s.add_subparsers(dest="action", required=True)
    ms.add_parser("list")
    ms.add_parser("verify")
    i = ms.add_parser("install")
    i.add_argument("id")
    i.add_argument("--import", dest="import_path", metavar="PATH")
    s.set_defaults(func=cmd_models)

    s = sub.add_parser("eval", help="run the eval suite against a model")
    s.add_argument("--model", help="registry model id (default: installed default)")
    s.add_argument("--model-path", help="GGUF to evaluate (default: the installed file)")
    s.add_argument("--llama-server", help="llama-server binary (default: installed)")
    s.add_argument("--tasks", help="task file (default: the built-in suite)")
    s.add_argument("--category", action="append")
    s.add_argument(
        "--smoke", action="store_true", help="only the smoke set (what CI runs on a pull request)"
    )
    s.add_argument(
        "--shard",
        type=_shard,
        metavar="I/N",
        help="only every Nth task from the Ith, so N parallel runs cover the suite (CI)",
    )
    s.add_argument("--out", help="result JSON file or directory")
    s.add_argument("--cpu", action="store_true", help="CPU only (as on tier-1 hardware)")
    s.set_defaults(func=cmd_eval)

    sub.add_parser("token", help="print the local HTTP bearer token").set_defaults(func=cmd_token)
    sub.add_parser("mcp-config", help="print MCP client snippets").set_defaults(func=cmd_mcp_config)
    s = sub.add_parser("config", help="show the config path, contents or commented template")
    s.add_argument("action", choices=["path", "show", "template"])
    s.set_defaults(func=cmd_config)
    s = sub.add_parser("uninstall", help="remove models, binaries and state")
    s.add_argument("--purge", action="store_true", help="also remove the config")
    s.set_defaults(func=cmd_uninstall)
    return p


_READERS = {"secrets": ("list", "test", "rotate", "remove"), "commands": ("list", "run", "remove"),
            "databases": ("list", "check", "query", "remove"), "certs": ("list", "remove"),
            "servers": ("list", "check", "remove"),
            "clients": ("add", "set", "list"), "config": ("show",), "mail": ("list", "check", "read", "remove")}  # fmt: skip


def _only_reads(args) -> bool:
    """Whether the command is about what the config has, so that a file named with a typo is a
    mistake. The others may be about to write it."""
    if args.command in _READERS:
        return args.action in _READERS[args.command]
    return args.command in (
        "run",
        "ask",
        "envfile",
        "doctor",
        "history",
        "mcp-config",
        "attach",
        "with",
    )


def _exit_on_signal(signum, frame):
    raise SystemExit(128 + signum)  # runs `finally` blocks, so the model runtime is stopped


def main(argv: list[str] | None = None) -> int:
    from mi_bot import withcli

    argv = list(sys.argv[1:] if argv is None else argv)
    own, lent = withcli.split(argv)
    args = build_parser().parse_args(own)
    args.argv, args.lent = argv, lent  # argv: to say how to run it again
    for name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), _exit_on_signal)
    if args.config:
        os.environ["MI_CONFIG"] = args.config
    named = os.environ.get("MI_CONFIG")
    if named and _only_reads(args) and not os.path.lexists(get_paths().config_file):
        err(
            f"mi: there is no config file {named}, which {'--config' if args.config else 'MI_CONFIG'} names"
        )
        return 2
    try:
        return args.func(args)
    except installer.InstallError as exc:
        err(f"mi: install failed: {exc}")
        return 1
    except OSError as exc:  # a full or read-only disk, a folder that is somebody else's
        file = f"{exc.filename}: " if isinstance(exc.filename, str) else ""
        shut = exc.errno in (errno.EACCES, errno.EPERM, errno.EROFS)
        do = (
            f". mi keeps its files in {get_paths().state_dir.parent}, or where MI_HOME says"
            if shut
            else ""
        )
        err(f"mi: {file}{faults.why(exc)}{do}")
        return 1
    except KeyboardInterrupt:
        return 130
