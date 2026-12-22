// Trishul guard for OpenCode — installed by `trishul init opencode`.
//
// After every file edit the agent makes (write / edit / multiedit / patch), the
// touched file is scanned locally by `trishul hook codex`. Only issues the edit
// INTRODUCED are reported; a new high/critical one is appended to the tool
// result so the model sees it and fixes it in the same turn. Before every bash
// command, dangerous execution paths (pipe-to-shell, secret exfiltration,
// rm -rf outside the workspace) are flagged, and blocked when
// `agent_hook.bash_guard: block` is set in .trishul.yml.
//
// Hermetic: files are only read, never executed; nothing leaves the machine.
// If the trishul binary is missing the plugin stays silent.
import { spawnSync } from "node:child_process"

export const TrishulGuard = async ({ directory, worktree }) => {
  const cwd = directory || worktree || process.cwd()

  const run = (payload) => {
    const r = spawnSync(process.env.TRISHUL_BIN || "trishul", ["hook", "codex"], {
      input: JSON.stringify({ cwd, ...payload }),
      encoding: "utf8",
      timeout: 60_000,
    })
    if (r.error) return { code: 0, stderr: "" }
    return { code: r.status ?? 0, stderr: (r.stderr || "").trim() }
  }

  const pick = (o, ...keys) => {
    for (const k of keys) if (o && o[k] !== undefined) return o[k]
    return undefined
  }

  // Map an OpenCode edit tool call onto the hook's event vocabulary.
  const editEvent = (tool, a = {}) => {
    const file = pick(a, "filePath", "file_path", "path")
    switch (tool) {
      case "write":
        return { tool_name: "Write", tool_input: { file_path: file, content: a.content } }
      case "edit":
        return {
          tool_name: "Edit",
          tool_input: {
            file_path: file,
            old_string: pick(a, "oldString", "old_string"),
            new_string: pick(a, "newString", "new_string"),
            replace_all: pick(a, "replaceAll", "replace_all") === true,
          },
        }
      case "multiedit":
        return {
          tool_name: "MultiEdit",
          tool_input: {
            file_path: file,
            edits: (a.edits || []).map((e) => ({
              old_string: pick(e, "oldString", "old_string"),
              new_string: pick(e, "newString", "new_string"),
              replace_all: pick(e, "replaceAll", "replace_all") === true,
            })),
          },
        }
      case "patch":
      case "apply_patch":
        return { tool_name: "apply_patch", tool_input: { command: pick(a, "patchText", "patch", "input", "command") } }
      default:
        return null
    }
  }

  return {
    "tool.execute.before": async (input, output) => {
      if (input.tool !== "bash") return
      const command = pick(output.args, "command")
      if (!command) return
      const r = run({
        session_id: input.sessionID,
        hook_event_name: "PreToolUse",
        tool_name: "Bash",
        tool_input: { command },
      })
      if (r.code === 2) throw new Error(r.stderr || "Trishul blocked this command.")
    },

    "tool.execute.after": async (input, output) => {
      const ev = editEvent(input.tool, input.args)
      if (!ev) return
      const r = run({ session_id: input.sessionID, hook_event_name: "PostToolUse", ...ev })
      if (r.stderr) output.output = `${output.output ?? ""}\n\n${r.stderr}`
    },
  }
}
