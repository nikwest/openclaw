# Evaluation: Command Execution Safety — OpenClaw vs RootAsRole

This document evaluates OpenClaw's existing command execution governance and compares it with [RootAsRole](https://github.com/LeChatP/RootAsRole), a Linux RBAC-based privilege delegation tool. The goal is to identify gaps in OpenClaw's current approach and determine which RootAsRole concepts could strengthen command safety for both local and remote execution.

## Requirements

The desired command safety model should support:

1. **Explicit deny rules** — block specific commands (with arguments), not just whitelist
2. **Argument-level matching** — regex patterns to control what arguments a command can receive
3. **Interactive approval** — allow or deny a command at runtime before execution
4. **Full execution context control** — govern the entire execution environment, not just binary names
5. **Local + remote parity** — same governance model whether executing on the gateway host or a remote node

---

## Part 1: OpenClaw's Current Command Governance

OpenClaw already has a multi-layered command execution governance system. This section documents each layer.

### 1.1 Security Levels (`ExecSecurity`)

Three modes control the baseline execution policy:

| Level | Behavior |
|-------|----------|
| `deny` | All command execution blocked unconditionally |
| `allowlist` | Only commands matching the allowlist (or safe bins) are permitted |
| `full` | All commands allowed without any checks |

Default: `deny`. Configured per-agent or globally in `~/.openclaw/exec-approvals.json`.

**Source:** `src/infra/exec-approvals.ts:11`

### 1.2 Interactive Approval (`ExecAsk`)

Three modes control when the user is prompted to approve a command:

| Mode | Behavior |
|------|----------|
| `off` | Never prompt — rely solely on the security level |
| `on-miss` | Prompt when a command doesn't match the allowlist (default) |
| `always` | Prompt before every command execution |

Approval decisions:
- `allow-once` — execute this time only
- `allow-always` — execute and persist the executable to the allowlist
- `deny` — block execution (also the timeout fallback)

Communication happens via a Unix socket at `~/.openclaw/exec-approvals.sock` with token authentication. Timeout: 120 seconds.

**Source:** `src/infra/exec-approvals.ts:12, 497-529`, `src/agents/bash-tools.exec-approval-request.ts`

### 1.3 Allowlist Evaluation

The allowlist is a list of executable path patterns. Each entry is matched against the resolved path of the command being executed.

```json
{
  "agents": {
    "my-agent": {
      "security": "allowlist",
      "allowlist": [
        { "pattern": "/usr/bin/git", "id": "..." },
        { "pattern": "/usr/local/bin/node", "id": "..." }
      ]
    }
  }
}
```

Key behaviors:
- Patterns are matched against the resolved absolute path of the executable
- Wildcard agent `"*"` entries are merged with agent-specific entries
- Shell command chains (`&&`, `||`, `;`) are split and each segment evaluated independently
- Shell wrappers (`sh -c`, `bash -c`, `zsh -c`) are unwrapped to evaluate the inner command
- Dispatch wrappers (`pnpm`, `bunx`) are unwrapped to find the actual executable

**Limitation:** Patterns match the executable path only — there is no way to constrain the arguments.

**Source:** `src/infra/exec-approvals-allowlist.ts:248-291, 447-551`

### 1.4 Safe Bin Profiles

A secondary auto-allow mechanism for a small set of read-only utilities. These are permitted without explicit allowlist entries, provided they:
1. Are in the safe bins list (default: `jq`, `cut`, `uniq`, `head`, `tail`, `tr`, `wc`)
2. Resolve to a trusted system directory (`/bin`, `/usr/bin`, `/usr/local/bin`, etc.)
3. Pass a per-bin argument validation profile

Each profile constrains:
- `minPositional` / `maxPositional` — positional argument count
- `allowedValueFlags` — flags that may take values (e.g., `--arg`, `--argjson` for jq)
- `deniedFlags` — flags explicitly blocked (e.g., `-f`, `--rawfile` for jq to prevent file loading)

**This is the only existing argument-level validation mechanism** — but it covers only 7 binaries with hardcoded profiles. It cannot be extended by configuration.

**Source:** `src/infra/exec-safe-bin-policy-profiles.ts`, `src/infra/exec-safe-bin-trust.ts`, `src/infra/exec-approvals-allowlist.ts:50-95`

### 1.5 Command Resolution

Before policy evaluation, commands are analyzed:
1. **PATH resolution** — raw command token resolved to absolute filesystem path
2. **Wrapper chain detection** — detects and unwraps shell multiplexers and dispatch wrappers
3. **Effective argv** — the actual command after unwrapping

A `CommandResolution` object carries:
- `rawExecutable` — original command token
- `resolvedPath` — absolute path on disk
- `executableName` — basename of resolved path
- `effectiveArgv` — post-unwrapping argument vector
- `wrapperChain` — detected wrapper executables
- `policyBlocked` — set if wrapper resolution was blocked

**Source:** `src/infra/exec-command-resolution.ts`, `src/infra/exec-wrapper-resolution.ts`

### 1.6 Obfuscation Detection

14 regex patterns detect encoded/obfuscated commands that could bypass allowlist checks:
- Base64/hex decode piped to shell
- `eval` with encoded input
- Process substitution from remote content (`curl | sh`)
- Shell heredoc execution
- Bash octal/hex escape sequences
- Python/Perl/Ruby with encoded execution
- Variable expansion chains

Trusted sources (Homebrew, rustup, Docker, pnpm, bun) are exempt from the `curl | sh` pattern when only one URL is present.

When obfuscation is detected, interactive approval is required even if the allowlist is satisfied.

**Source:** `src/infra/exec-obfuscation-detect.ts`

### 1.7 Tool-Level Policies

Above the exec layer, OpenClaw has tool-level allow/deny lists that gate which tools an agent can invoke at all:

```json
{
  "tools": {
    "allow": ["system_run", "read_file"],
    "deny": ["whatsapp_login", "cron"],
    "profile": "coding"
  }
}
```

Profiles: `minimal`, `coding`, `messaging`, `full`. Owner-only tools (`whatsapp_login`, `cron`, `gateway`) are restricted to the gateway owner.

**Source:** `src/agents/tool-policy.ts`, `src/agents/tool-policy-shared.ts`

### 1.8 Sandbox Isolation

Docker-based sandbox with configurable modes:

| Mode | Behavior |
|------|----------|
| `off` | No sandbox — executes directly on host (default) |
| `non-main` | Sub-agents sandboxed, main agent on host |
| `all` | All agents in Docker sandbox |

Sandbox containers support:
- `readOnlyRoot` — read-only filesystem
- `capDrop` — Linux capability drops
- `seccompProfile` — seccomp restrictions
- `apparmorProfile` — AppArmor profile
- `user` — container UID:GID override

**Source:** `src/config/types.sandbox.ts`

### 1.9 Plugin Hooks

Plugins can register `before_tool_call` and `after_tool_call` hooks:
- `before_tool_call` can block execution (return `{ blocked: true, reason: "..." }`) or modify the tool input
- `after_tool_call` can audit or post-process results

This is the primary extension point for custom governance logic.

**Source:** `src/plugins/hooks.ts`, `src/agents/pi-tools.before-tool-call.ts`

### 1.10 Policy Decision Flow

The core decision function in `evaluateSystemRunPolicy()`:

```
1. If security === "deny" → BLOCK (reason: security=deny)
2. If requiresAsk(ask, security, analysisOk, allowlistSatisfied) AND not approved → BLOCK (reason: approval-required)
3. If security === "allowlist" AND (!analysisOk OR !allowlistSatisfied) AND not approved → BLOCK (reason: allowlist-miss)
4. Otherwise → ALLOW
```

**Source:** `src/node-host/exec-policy.ts:52-134`

### 1.11 Remote Node Execution

Remote nodes follow the same governance model:
- Node allowlists are fetched from the gateway
- Same `ExecSecurity` / `ExecAsk` policies apply
- Approval requests are routed through the gateway
- Safe bins are evaluated locally on the node (may diverge from gateway)

**Source:** `src/agents/bash-tools.exec-host-node.ts`

---

## Part 2: RootAsRole Architecture

[RootAsRole](https://github.com/LeChatP/RootAsRole) is a Rust-based Linux privilege delegation tool that replaces `sudo`/`doas`/`su` with an RBAC model. It grants fine-grained Linux capabilities instead of full root access.

### 2.1 Core Components

| Component | Purpose |
|-----------|---------|
| `dosr` | Execute commands with role-based privileges (replaces `sudo`) |
| `chsr` | Configure roles, tasks, and policies (replaces `visudo`) |
| `capable` | eBPF-based tool that detects which Linux capabilities a program needs |
| `gensr` | Generates Ansible playbooks from RootAsRole policies |

### 2.2 RBAC Data Model

The configuration lives at `/etc/security/rootasrole.json` (protected by `chattr +i`). Current version: 3.3.0.

```
Policy (version, storage, options, roles[])
├── Storage: { method: "json"|"cbor", settings: { path, immutable } }
├── Options (global — inherited by roles and tasks unless overridden)
│   ├── timeout: { type: "ppid"|"tty"|"uid", duration: "HH:MM:SS" }
│   ├── path: { default: "delete"|"keep-safe"|"inherit", add: string[] }
│   ├── env: { default: "delete"|"keep"|"inherit", keep, check, delete, set }
│   ├── authentication: "perform" | "skip"
│   ├── bounding: "strict" | "ignore" | "inherit"
│   └── umask: octal
└── Roles[]
    ├── name: string
    ├── actors: [{ type: "user"|"group", name: string }]
    ├── parents: string[]              (role hierarchy — inherit parent permissions)
    ├── ssd: string[]                  (static separation of duties — conflicting roles)
    └── Tasks[]
        ├── name: string
        ├── purpose: string
        ├── cred:
        │   ├── setuid: string | string[] | { fallback, default, add, sub }
        │   ├── setgid: string | string[] | { fallback, default, add, sub }
        │   └── capabilities: Cap[] | { default: "all"|"none", add: Cap[], sub: Cap[] }
        ├── commands: "all" | CommandSpec[]
        │   └── CommandSpec: "<binary-glob> <args-regex>"
        │       ├── binary: glob pattern (e.g., "/usr/bin/*")
        │       ├── args: PCRE2 regex (e.g., "^--verbose$")
        │       └── optional: { hash_type, hash } for integrity verification
        └── options: (task-level overrides — same structure as global)
```

Options follow a three-tier inheritance: task > role > global (most specific wins).

**Default configuration** creates one role (`r_root`) with two tasks:

```json
{
  "name": "t_root",
  "purpose": "access to every commands",
  "cred": {
    "setuid": { "fallback": "root", "default": "all" },
    "setgid": { "fallback": "root", "default": "all" },
    "capabilities": { "default": "all", "sub": ["CAP_LINUX_IMMUTABLE"] }
  },
  "commands": "all"
}
```

```json
{
  "name": "t_chsr",
  "purpose": "Configure RootAsRole",
  "cred": {
    "setuid": "root",
    "setgid": "root",
    "capabilities": ["CAP_LINUX_IMMUTABLE"]
  },
  "commands": ["/usr/bin/chsr ^.*$"]
}
```

This separation ensures that `t_root` can do everything except modify the policy, and `t_chsr` can only modify the policy.

### 2.3 Command Matching

RootAsRole uses a two-part matching system. Each command specification is a single string combining the binary path and argument pattern:

```
"<binary-glob> <args-regex-or-literal>"
```

**Part 1: Binary path** — glob patterns against the executable path
- `/usr/bin/systemctl` — exact binary
- `/usr/bin/*` — any binary in `/usr/bin`

**Part 2: Arguments** — either PCRE2 regex or literal string
- If the argument portion starts with `^` and ends with `$`, it is treated as a PCRE2 regex
- Otherwise, it is treated as a literal space-separated argument list

**PCRE2 regex rules:**
- Must begin with `^` and end with `$` to anchor the entire argument string
- `^.*$` — match any arguments (unrestricted)
- `^-l( -a)?$` — match `-l` or `-l -a`, but NOT `-a -l` (order matters)
- `^restart apache2$` — match only `restart apache2`
- More constrained patterns (e.g., `^reg.*ex$`) take precedence over `^.*$`

**Examples:**

```
"/usr/bin/ls -al"                         → literal: only "ls -al" exactly
"/usr/bin/cat ^.*$"                       → regex: cat with any arguments
"/usr/bin/systemctl ^restart apache2$"    → regex: only "systemctl restart apache2"
"/usr/bin/chsr ^.*$"                      → regex: chsr with any arguments
```

**Matching precision hierarchy** (when multiple rules match):
1. Exact path + literal arguments (most specific)
2. Exact path + regex arguments
3. Glob path + literal arguments
4. Glob path + regex arguments
5. `"all"` (least specific)

**Binary integrity verification** (optional):

```json
{
  "command": "/usr/bin/cat superfile",
  "hash_type": "sha256",
  "hash": "3b77deacba25588..."
}
```

Supported hash algorithms: SHA-224, SHA-256, SHA-384, SHA-512.

### 2.3.1 The `chsr` Configuration CLI

`chsr` provides a structured command hierarchy for managing policy (analogous to `ip` command style):

```bash
# Role management
chsr role r_webadmin add                    # create role
chsr role r_webadmin grant -u alice         # grant to user
chsr role r_webadmin grant -g developers    # grant to group

# Task management
chsr role r_webadmin task t_restart add     # create task

# Command allow/deny within a task
chsr role r_webadmin task t_restart command setpolicy deny-all
chsr role r_webadmin task t_restart command whitelist add "/usr/bin/systemctl ^restart apache2$"
chsr role r_webadmin task t_restart command blacklist add "/usr/bin/rm"

# Capabilities per task
chsr role r_webadmin task t_restart credentials caps setpolicy deny-all
chsr role r_webadmin task t_restart credentials caps whitelist add CAP_NET_BIND_SERVICE

# Options at any level (global, role, or task)
chsr options env setpolicy delete-all
chsr role r_webadmin task t_restart options authentication skip
```

### 2.3.2 The `dosr` Execution Command

`dosr` ("Do Switch Role") executes commands with role-based privileges:

```bash
dosr [OPTIONS] [COMMAND]...
  -r, --role <ROLE>          # select role
  -t, --task <TASK>          # select task (requires --role)
  -u, --user <USER>          # execute as specific user
  -g, --group <GROUP>        # execute as specific group(s)
  -E, --preserve-env         # retain environment variables
  -i, --info                 # display execution context (dry run)
```

Examples:

```bash
dosr ls                                                  # auto-match role/task
dosr -r r_admin -t t_restart systemctl restart apache2   # explicit role+task
dosr -u www-data /usr/sbin/apache2ctl graceful           # run as www-data
dosr -E make install                                     # preserve env
```

### 2.4 Linux Capabilities

Instead of granting full root, RootAsRole assigns specific Linux kernel capabilities per task:

```json
{
  "capabilities": {
    "default": "all",
    "sub": ["CAP_LINUX_IMMUTABLE"]
  }
}
```

Three specification modes:
- **Allow-all minus exclusions:** `{ "default": "all", "sub": ["CAP_LINUX_IMMUTABLE"] }`
- **Deny-all plus additions:** `{ "default": "none", "add": ["CAP_NET_BIND_SERVICE"] }`
- **Explicit list:** `["CAP_LINUX_IMMUTABLE"]`

The `bounding` option controls capability escalation:
- `strict` (default): Capabilities not granted are dropped from the bounding set — child processes cannot acquire them
- `ignore`: Bounding set unmodified (less secure, needed for edge cases)

At execution time, `dosr`:
1. Matches the command against configured roles/tasks
2. Authenticates the user (via PAM, if required)
3. Sets process uid/gid per the task's credential spec
4. Injects only the specified capabilities into the process
5. With `bounding: strict`, drops all other capabilities from the bounding set
6. The command runs with precisely the capabilities it needs

### 2.4.1 The `capable` Tool (eBPF-Based Capability Detection)

`capable` uses eBPF to detect which Linux capabilities a program actually requires:

```bash
$ capable -j apt install nginx
["CAP_DAC_OVERRIDE", "CAP_DAC_READ_SEARCH", "CAP_NET_BIND_SERVICE", "CAP_SYS_CHROOT"]
```

How it works:
1. Hooks into the kernel's capability verification via eBPF
2. Creates an unprivileged namespace for the target program
3. Monitors all capability checks the kernel performs
4. Reports the set of requested capabilities

**Caveats:** Many programs request `CAP_DAC_OVERRIDE` / `CAP_DAC_READ_SEARCH` even when not strictly needed. Different capabilities can provide overlapping kernel features. The tool is described as "not quite ready for daily production use" and lives in a separate repository.

### 2.5 Policy Immutability

RootAsRole protects its configuration with Linux filesystem immutability:

1. The config file `/etc/security/rootasrole.json` is marked `chattr +i`
2. A file with the `i` attribute cannot be modified, deleted, or renamed
3. Only a process with `CAP_LINUX_IMMUTABLE` can clear this attribute
4. `CAP_LINUX_IMMUTABLE` is stripped from the general admin role — only the `chsr` task has it
5. `chsr` requires PAM authentication before modifying the policy

This creates a strong separation: even a user with all other root capabilities cannot tamper with the access control policy.

### 2.6 Performance

RootAsRole benchmarks show:
- 77% faster than sudo for single-rule evaluation
- 40% better scaling as rules increase
- ~4000 RootAsRole rules match the overhead of 1 sudo rule

This is relevant for OpenClaw where command evaluation happens on every exec tool call.

### 2.7 Comparison with sudo/doas

| Feature | RootAsRole | sudo | doas |
|---------|-----------|------|------|
| Access control model | RBAC (roles, hierarchy, SoD) | ACL (user rules) | ACL (simplified) |
| Capabilities support | Per-task granular | No | No |
| Role hierarchy | Yes (parent roles with inheritance) | No | No |
| Separation of duties | SSD supported (DSD planned) | No | No |
| Argument matching | PCRE2 regex | Limited glob | No |
| Binary integrity | SHA-224/256/384/512 hashes | SHA digest (1.9.15+) | No |
| Policy format | JSON/CBOR (structured) | Custom sudoers syntax | Custom doas.conf |
| Policy self-protection | chattr +i + CAP_LINUX_IMMUTABLE | visudo locking | File permissions |
| Environment control | Per-task keep/delete/check/set | `-E`, env_keep | keepenv, setenv |
| Performance | ~77% faster than sudo, scales well | Baseline | Similar to sudo |
| Memory safety | Rust | C (or Rust via sudo-rs) | C |
| Centralized policy | Planned (not yet) | LDAP-based | No |
| Platform | Linux only (kernel >= 4.3) | Unix-wide | Unix-wide |

### 2.8 Limitations

- **Linux-only** — requires kernel >= 4.3 with specific capability features
- **No centralized policy** — each host has its own local config (planned feature)
- **No distribution packages** — must be built from source (Rust >= 1.83.0)
- **Small community** — primarily academic origin (~1,129 commits, 19 releases)
- **`capable` tool not production-ready** — eBPF capability detection is experimental
- **No Dynamic Separation of Duties** — only static SoD currently supported

---

## Part 3: Gap Analysis

### Requirements Matrix

| # | Requirement | OpenClaw Today | RootAsRole | Gap |
|---|-------------|---------------|------------|-----|
| 1 | **Explicit deny rules** | No. Only allowlist + deny-all + full. Cannot say "allow all EXCEPT rm -rf" | Yes. Per-task `command blacklist add` + `command whitelist add`. Task default can be `deny-all` or `allow-all`. Capabilities also use add/sub (whitelist/blacklist). | OpenClaw has no deny list for specific commands with arguments. The only "deny" is global (`security=deny`) which blocks everything. |
| 2 | **Argument-level matching** | Only for 7 safe-bin profiles with hardcoded flag validation. Allowlist entries match executable path only. | Full PCRE2 regex matching for arguments on every command rule. | OpenClaw cannot constrain what arguments an allowed executable receives. A user who can run `git` can run `git push --force` — no way to block specific flags. |
| 3 | **Interactive approval** | Socket-based ask with allow-once / allow-always / deny. Configurable per-agent. Timeout with configurable fallback. | PAM-based authentication per execution. No persistent "allow-always" equivalent. | OpenClaw's interactive approval is **more flexible** for the AI agent use case. RootAsRole's PAM model is designed for human operators. |
| 4 | **Execution context control** | Allowlist + safe bins + obfuscation detection + shell wrapper unwrapping. Sandbox with Docker caps/seccomp/apparmor. | Linux capabilities per task, environment variable control (keep/delete/set/check), user/group switching, umask. | OpenClaw lacks per-command capability control, environment variable governance, and user/group switching for host execution. Sandbox covers some of this via Docker. |
| 5 | **Local + remote parity** | Same governance for gateway host and remote nodes. Node allowlists synced via gateway. | Local only (Linux host). No remote execution model. | OpenClaw is **ahead** here. RootAsRole would need to be installed separately on each host. |

### Detailed Gap Breakdown

#### Gap A: No Deny List

**Current state:** OpenClaw's exec governance is binary — either a command matches the allowlist (allowed), or it doesn't (blocked/prompted). There is no way to explicitly block a specific command while allowing others.

**Use case:** "Allow `git` but deny `git push --force`". "Allow `npm` but deny `npm publish`". "Allow `rm` but deny `rm -rf /`".

**RootAsRole approach:** RootAsRole actually supports both whitelist and blacklist within tasks. Via `chsr`, you can `command whitelist add` and `command blacklist add` for each task. The default task policy can be set to `deny-all` (then whitelist specific commands) or `allow-all` (then blacklist specific commands). Capabilities are also governed with add/sub (whitelist/blacklist) semantics.

**Recommendation:** OpenClaw should add an explicit deny list with higher precedence than the allowlist. This is more intuitive than the RootAsRole approach for the AI agent use case.

#### Gap B: No General Argument Matching

**Current state:** The allowlist matches executable paths only. The safe-bin system validates arguments for 7 hardcoded binaries. There is no general mechanism to say "allow `/usr/bin/git` only when arguments match `^(?!.*--force).*$`".

**RootAsRole approach:** Every command rule includes a PCRE2 regex for arguments. The regex is matched against the full argument string.

**Recommendation:** Extend `ExecAllowlistEntry` and the new deny list entries with an optional `args` field containing a regex pattern. When present, both the executable path AND the argument pattern must match.

#### Gap C: No Structured Audit Trail

**Current state:** Allowlist entries track `lastUsedAt` and `lastUsedCommand` for basic usage auditing. There is no structured log of policy decisions (especially denials and their reasons).

**RootAsRole approach:** Relies on system logging (syslog/journald) for audit. Nothing exceptional here.

**Recommendation:** Add structured JSON audit logging for all exec policy decisions, including the command, resolved path, arguments, security level, decision, reason, and agent. This enables post-hoc security review.

#### Gap D: No Per-Command Environment Control

**Current state:** Commands execute with the calling process environment. The sandbox can provide a clean environment via Docker, but host execution inherits everything.

**RootAsRole approach:** Per-task environment policies: default keep/delete, specific variable add/check/delete/set.

**Recommendation:** Lower priority. Environment control is most critical for production deployments. The sandbox already provides this for the Docker case.

#### Gap E: Limited Policy Protection

**Current state:** `exec-approvals.json` is written with mode `0600` (owner read/write only). No further immutability protection. Any process running as the user can modify the policy.

**RootAsRole approach:** `chattr +i` with `CAP_LINUX_IMMUTABLE` separation ensures even root-equivalent processes cannot modify the policy without explicit capability escalation.

**Recommendation:** Optional feature for production deployments. Could be a `openclaw exec-policy lock/unlock` CLI command on Linux.

---

## Part 4: Integration Recommendations

### Architecture Principle

RootAsRole is a standalone Linux tool replacing `sudo`. Its core innovation is using RBAC + Linux capabilities for privilege delegation. OpenClaw's use case is different — it governs an AI agent's command execution, not human privilege escalation.

The right approach is **not** to embed RootAsRole into OpenClaw, but to adopt its best concepts:

1. **Argument-aware command matching** (PCRE2 regex) — applicable
2. **Explicit deny rules** (deny-before-allow precedence) — applicable
3. **Structured policy format** (roles → tasks → commands) — partially applicable (OpenClaw already has per-agent config)
4. **Policy immutability** — applicable for production
5. **Linux capabilities per command** — not applicable (OpenClaw doesn't run commands as root; sandbox already handles capability control via Docker)
6. **PAM authentication** — not applicable (OpenClaw's socket-based approval is better for AI agents)
7. **eBPF capability detection** — not applicable (too Linux-specific, OpenClaw is cross-platform)

### Alternative: Use RootAsRole as an External Enforcement Layer

Since the user noted that "if it is built as a CLI, local and remote are pretty much the same" — one integration path is to use RootAsRole as an **external enforcement layer** that OpenClaw delegates to:

```
OpenClaw exec tool call
  → OpenClaw internal policy (allowlist, ask, etc.)
    → If allowed: execute via `dosr` instead of direct shell
      → RootAsRole enforces capabilities + argument matching
        → Command runs with least-privilege capabilities
```

**Pros:**
- No need to reimplement PCRE2 argument matching or capability control
- RootAsRole handles policy immutability and PAM authentication
- Same `dosr` binary works on gateway host and remote nodes
- Battle-tested Rust implementation

**Cons:**
- Linux-only (OpenClaw also runs on macOS/Windows)
- Requires RootAsRole installation and configuration on every host
- Two policy systems to maintain (OpenClaw allowlist + RootAsRole roles)
- Adds latency for every command (though RootAsRole is fast)
- Coupling to an external tool's release cycle

**Verdict:** Viable for Linux-only deployments as an opt-in enforcement backend, but not suitable as OpenClaw's primary governance mechanism due to cross-platform requirements.

### Recommended Integration Path: Native Enhancement

Extend OpenClaw's existing governance with concepts borrowed from RootAsRole, implemented natively in TypeScript.

#### Priority 1: Deny List with Argument Matching (High Value, Moderate Effort)

Add a `denylist` field alongside the existing `allowlist` in `ExecApprovalsAgent`:

```typescript
type ExecDenylistEntry = {
  id?: string;
  pattern: string;        // executable path pattern (same as allowlist)
  args?: string;          // PCRE2-compatible regex for arguments (optional)
  reason?: string;        // human-readable explanation of why this is denied
};
```

Configuration example:

```json
{
  "agents": {
    "*": {
      "security": "allowlist",
      "denylist": [
        {
          "pattern": "/usr/bin/git",
          "args": "push\\s+--force",
          "reason": "Force-pushing is prohibited"
        },
        {
          "pattern": "/usr/bin/rm",
          "args": "-rf\\s+/($|\\s)",
          "reason": "Recursive deletion of root filesystem is prohibited"
        },
        {
          "pattern": "/usr/bin/npm",
          "args": "publish",
          "reason": "Publishing requires manual approval"
        }
      ],
      "allowlist": [
        { "pattern": "/usr/bin/git" },
        { "pattern": "/usr/bin/rm" },
        { "pattern": "/usr/bin/npm" }
      ]
    }
  }
}
```

**Evaluation order:** Deny list is checked FIRST. If a command matches any deny entry (both path AND args if specified), it is blocked regardless of allowlist. This follows the principle of "deny takes precedence."

**Files to modify:**
- `src/infra/exec-approvals.ts` — add `ExecDenylistEntry` type, add `denylist` to `ExecApprovalsAgent`
- `src/infra/exec-approvals-allowlist.ts` — add `evaluateExecDenylist()` function
- `src/node-host/exec-policy.ts` — add denylist check before allowlist in `evaluateSystemRunPolicy()`
- `src/gateway/exec-approval-manager.ts` — pass denylist context to approval UI

#### Priority 2: Argument-Aware Allowlist (High Value, Moderate Effort)

Extend `ExecAllowlistEntry` with optional argument matching:

```typescript
type ExecAllowlistEntry = {
  id?: string;
  pattern: string;        // executable path pattern
  args?: string;          // regex pattern for arguments (optional, new)
  lastUsedAt?: number;
  lastUsedCommand?: string;
  lastResolvedPath?: string;
};
```

When `args` is present, the entry matches only if both the executable path matches AND the command arguments match the regex.

Configuration example:

```json
{
  "allowlist": [
    { "pattern": "/usr/bin/git", "args": "^(status|log|diff|branch|checkout)\\b" },
    { "pattern": "/usr/bin/docker", "args": "^(ps|images|logs)\\b" },
    { "pattern": "/usr/bin/systemctl", "args": "^(status|is-active|list-units)\\b" }
  ]
}
```

This restricts git to read-only operations, docker to inspection commands, and systemctl to status queries.

**Files to modify:**
- `src/infra/exec-approvals.ts` — extend `ExecAllowlistEntry` type
- `src/infra/exec-approvals-allowlist.ts` — update `matchAllowlist()` and `evaluateSegments()` to check args
- `src/infra/exec-approvals-analysis.ts` — extract argument string from parsed commands

#### Priority 3: Structured Audit Logging (Medium Value, Low Effort)

Add structured JSON logging for every exec policy decision:

```typescript
type ExecPolicyAuditEntry = {
  timestamp: string;
  agentId: string;
  command: string;
  args: string;
  resolvedPath: string | null;
  host: "gateway" | "node";
  security: ExecSecurity;
  decision: "allowed" | "denied";
  reason: string;           // "allowlist-match" | "denylist-match" | "safe-bin" | "approval" | "security=deny" | ...
  denyReason?: string;      // from denylist entry reason field
  matchedEntry?: string;    // pattern that matched
  obfuscationDetected?: boolean;
};
```

Log to `~/.openclaw/exec-audit.jsonl` (append-only, rotatable).

**Files to modify:**
- `src/node-host/exec-policy.ts` — emit audit entries from `evaluateSystemRunPolicy()`
- `src/agents/bash-tools.exec-host-gateway.ts` — wire audit emission
- `src/infra/exec-audit.ts` — new file for audit types and log writer

#### Priority 4: Policy Lock (Low-Medium Value, Low Effort)

On Linux, optionally make `exec-approvals.json` immutable after writes:

```bash
openclaw exec-policy lock    # chattr +i ~/.openclaw/exec-approvals.json
openclaw exec-policy unlock  # chattr -i ~/.openclaw/exec-approvals.json
```

This prevents any process (including a compromised agent) from modifying the policy file. Requires root or `CAP_LINUX_IMMUTABLE`.

**Files to modify:**
- `src/infra/exec-approvals.ts` — add lock/unlock functions
- `src/commands/` — add `exec-policy` CLI command

#### Priority 5: External RootAsRole Backend (Low Value for Most Users, High Effort)

For advanced Linux deployments, add an optional execution backend that routes commands through `dosr`:

```json
{
  "tools": {
    "exec": {
      "backend": "rootasrole",
      "rootasrole": {
        "binary": "/usr/bin/dosr",
        "role": "openclaw-agent",
        "task": "default"
      }
    }
  }
}
```

This is a niche feature for security-hardened environments. Most users would use the native deny/allow list.

---

## Part 5: Summary

### What OpenClaw Does Well (Keep)

- **Interactive approval flow** — socket-based ask with allow-once/always/deny is well-suited for AI agents
- **Shell analysis** — command chain splitting, wrapper unwrapping, obfuscation detection are sophisticated
- **Remote parity** — same governance for gateway and node execution
- **Safe bin profiles** — argument validation for common utilities
- **Sandbox isolation** — Docker-based with Linux capability/seccomp/apparmor support

### What to Add (from RootAsRole concepts)

| Priority | Feature | RootAsRole Inspiration | Effort |
|----------|---------|----------------------|--------|
| P1 | Deny list with argument regex | PCRE2 argument matching + positive-only rules | Moderate |
| P2 | Argument-aware allowlist entries | PCRE2 argument matching in command rules | Moderate |
| P3 | Structured audit logging | Standard security practice | Low |
| P4 | Policy immutability (Linux) | `chattr +i` with `CAP_LINUX_IMMUTABLE` | Low |
| P5 | External RootAsRole backend | Direct integration as execution backend | High |

### What NOT to Add

| Concept | Reason |
|---------|--------|
| Linux capabilities per command | OpenClaw doesn't run commands as root; sandbox handles this |
| PAM authentication | Socket-based approval is better for AI agents |
| eBPF capability detection | Linux-specific; OpenClaw is cross-platform |
| RBAC role hierarchy | Per-agent config with wildcard merge is sufficient for now |
| CBOR policy format | JSON is fine for OpenClaw's configuration size |

### Key Files Reference

| File | Current Purpose | Changes Needed |
|------|----------------|----------------|
| `src/infra/exec-approvals.ts` | Allowlist types, storage, socket communication | Add denylist types, extend allowlist entry with args |
| `src/infra/exec-approvals-allowlist.ts` | Allowlist evaluation, safe bins, pattern matching | Add denylist evaluation, argument matching |
| `src/node-host/exec-policy.ts` | Core policy decision function | Add denylist check, audit emission |
| `src/agents/bash-tools.exec-host-gateway.ts` | Gateway execution path | Wire denylist + audit |
| `src/agents/bash-tools.exec-host-node.ts` | Node execution path | Wire denylist + audit |
| `src/infra/exec-obfuscation-detect.ts` | Obfuscation detection | No changes needed |
| `src/infra/exec-safe-bin-policy-profiles.ts` | Safe bin argument profiles | No changes (deny list is a superset) |
