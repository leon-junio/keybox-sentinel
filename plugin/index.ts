import { tool } from "@opencode-ai/plugin"
import type { Plugin } from "@opencode-ai/plugin"
import { spawn } from "node:child_process"
import { dirname, resolve } from "node:path"
import { fileURLToPath } from "node:url"

const HERE = dirname(fileURLToPath(import.meta.url))
const SCRIPTS = resolve(HERE, "..", "scripts")
const PYTHON = process.env.PYTHON || "python3"

type RunResult = { code: number; output: string }

function run(cmd: string[], cwd: string): Promise<RunResult> {
  return new Promise((resolvePromise) => {
    let output = ""
    let child
    try {
      child = spawn(cmd[0], cmd.slice(1), { cwd })
    } catch (err) {
      resolvePromise({ code: 127, output: String(err) })
      return
    }
    child.stdout.on("data", (d) => (output += d.toString()))
    child.stderr.on("data", (d) => (output += d.toString()))
    child.on("error", (err) => resolvePromise({ code: 127, output: output + String(err) }))
    child.on("close", (code) => resolvePromise({ code: code ?? 1, output }))
  })
}

export const KeyboxSentinelPlugin: Plugin = async () => {
  return {
    tool: {
      keybox_verify: tool({
        description:
          "Validate Android keybox.xml files against Google's live attestation roots and revocation list. " +
          "Checks chain, trusted root kind (hardware/RKP/software), every certificate serial in CRL, validity, private-key match.",
        args: {
          files: tool.schema.array(tool.schema.string()).describe("absolute or project-relative keybox.xml paths"),
        },
        async execute(args, ctx) {
          const cmd = [PYTHON, resolve(SCRIPTS, "keybox_verify.py"), "--json", ...args.files]
          const r = await run(cmd, ctx.directory)
          return { output: r.output, metadata: { exit_code: r.code } }
        },
      }),
      keybox_fetch: tool({
        description:
          "Fetch and normalize public Android keybox catalogs (evoker/lonix/lengkey/rawbin) or download one keybox URL. " +
          "Returns candidate entries; verify files with keybox_verify before use.",
        args: {
          sources: tool.schema.string().optional().describe("comma list, default evoker,lonix,lengkey"),
          klass: tool.schema.string().optional().describe("any|rkp|hardware|software|pqc|unknown"),
          limit: tool.schema.number().optional().describe("max entries"),
          download: tool.schema.string().optional().describe("download this URL instead of listing"),
          dest: tool.schema.string().optional().describe("destination file for --download"),
          expectSha256: tool.schema.string().optional().describe("expected sha256 for --download"),
        },
        async execute(args, ctx) {
          const cmd = [PYTHON, resolve(SCRIPTS, "keybox_fetch.py")]
          if (args.download) {
            cmd.push("--download", args.download)
            if (args.dest) cmd.push("--dest", args.dest)
            if (args.expectSha256) cmd.push("--expect-sha256", args.expectSha256)
          } else {
            if (args.sources) cmd.push("--sources", args.sources)
            if (args.klass) cmd.push("--class", args.klass)
            if (args.limit) cmd.push("--limit", String(args.limit))
          }
          const r = await run(cmd, ctx.directory)
          return { output: r.output, metadata: { exit_code: r.code } }
        },
      }),
      keybox_select: tool({
        description:
          "Verify, filter, dedupe by leaf serial/sha256, rank by expiry, and zip passing keybox.xml files with a MANIFEST.txt.",
        args: {
          files: tool.schema.array(tool.schema.string()).describe("keybox.xml paths"),
          out: tool.schema.string().describe("output zip path"),
          count: tool.schema.number().optional().describe("max files (default 10)"),
          klass: tool.schema.string().optional().describe("any|rkp|hardware|software|pqc|unknown"),
          requireRsa: tool.schema.boolean().optional().describe("only keyboxes that include an RSA chain"),
        },
        async execute(args, ctx) {
          const cmd = [PYTHON, resolve(SCRIPTS, "keybox_select.py"), "--out", args.out]
          if (args.count) cmd.push("--count", String(args.count))
          if (args.klass) cmd.push("--class", args.klass)
          if (args.requireRsa) cmd.push("--require-rsa")
          cmd.push(...args.files)
          const r = await run(cmd, ctx.directory)
          return { output: r.output, metadata: { exit_code: r.code } }
        },
      }),
    },
  }
}
