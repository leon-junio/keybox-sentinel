import { tool } from "@opencode-ai/plugin"
import type { PluginModule } from "@opencode-ai/plugin"
import { Plugin } from "@opencode/plugin"
import { Schema } from "effect"
import { spawn } from "node:child_process"
import { dirname, resolve } from "node:path"
import { fileURLToPath } from "node:url"

const HERE = dirname(fileURLToPath(import.meta.url))
const SCRIPTS = resolve(HERE, "..", "scripts")
const PYTHON = process.env.PYTHON || "python3"

const VERIFY_DESCRIPTION =
  "Validate Android keybox.xml files against Google's live attestation roots and revocation list. " +
  "Checks chain, trusted root kind (hardware/RKP/software), every certificate serial in CRL, validity, private-key match."
const FETCH_DESCRIPTION =
  "Fetch and normalize public Android keybox catalogs (evoker/lonix/lengkey/rawbin) or download one keybox URL. " +
  "Returns candidate entries; verify files with keybox_verify before use."
const SELECT_DESCRIPTION =
  "Verify, filter, dedupe by leaf serial/sha256, rank by expiry, and zip passing keybox.xml files with a MANIFEST.txt."
const CLASS_DESCRIPTION = "any|rkp|hardware|software|pqc|unknown"

type RunResult = { code: number; output: string }

type VerifyArgs = { readonly files: readonly string[] }

type FetchArgs = {
  readonly sources?: string
  readonly klass?: string
  readonly limit?: number
  readonly download?: string
  readonly dest?: string
  readonly expectSha256?: string
}

type SelectArgs = {
  readonly files: readonly string[]
  readonly out: string
  readonly count?: number
  readonly klass?: string
  readonly requireRsa?: boolean
}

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

function verifyCommand(args: VerifyArgs): string[] {
  return [PYTHON, resolve(SCRIPTS, "keybox_verify.py"), "--json", ...args.files]
}

function fetchCommand(args: FetchArgs): string[] {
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
  return cmd
}

function selectCommand(args: SelectArgs): string[] {
  const cmd = [PYTHON, resolve(SCRIPTS, "keybox_select.py"), "--out", args.out]
  if (args.count) cmd.push("--count", String(args.count))
  if (args.klass) cmd.push("--class", args.klass)
  if (args.requireRsa) cmd.push("--require-rsa")
  cmd.push(...args.files)
  return cmd
}

const server: PluginModule["server"] = async () => ({
  tool: {
    keybox_verify: tool({
      description: VERIFY_DESCRIPTION,
      args: {
        files: tool.schema.array(tool.schema.string()).describe("absolute or project-relative keybox.xml paths"),
      },
      async execute(args, ctx) {
        const r = await run(verifyCommand(args), ctx.directory)
        return { output: r.output, metadata: { exit_code: r.code } }
      },
    }),
    keybox_fetch: tool({
      description: FETCH_DESCRIPTION,
      args: {
        sources: tool.schema.string().optional().describe("comma list, default evoker,lonix,lengkey"),
        klass: tool.schema.string().optional().describe(CLASS_DESCRIPTION),
        limit: tool.schema.number().optional().describe("max entries"),
        download: tool.schema.string().optional().describe("download this URL instead of listing"),
        dest: tool.schema.string().optional().describe("destination file for --download"),
        expectSha256: tool.schema.string().optional().describe("expected sha256 for --download"),
      },
      async execute(args, ctx) {
        const r = await run(fetchCommand(args), ctx.directory)
        return { output: r.output, metadata: { exit_code: r.code } }
      },
    }),
    keybox_select: tool({
      description: SELECT_DESCRIPTION,
      args: {
        files: tool.schema.array(tool.schema.string()).describe("keybox.xml paths"),
        out: tool.schema.string().describe("output zip path"),
        count: tool.schema.number().optional().describe("max files (default 10)"),
        klass: tool.schema.string().optional().describe(CLASS_DESCRIPTION),
        requireRsa: tool.schema.boolean().optional().describe("only keyboxes that include an RSA chain"),
      },
      async execute(args, ctx) {
        const r = await run(selectCommand(args), ctx.directory)
        return { output: r.output, metadata: { exit_code: r.code } }
      },
    }),
  },
})

const described = <S extends Schema.Top>(schema: S, description: string) => schema.annotate({ description })

const v2 = Plugin.define({
  id: "keybox-sentinel",
  async setup(ctx) {
    const cwd = ctx.location.directory
    await ctx.tool.transform((editor) => {
      editor.add({
        name: "keybox_verify",
        description: VERIFY_DESCRIPTION,
        input: Schema.Struct({
          files: described(Schema.Array(Schema.String), "absolute or project-relative keybox.xml paths"),
        }),
        async execute(input) {
          const r = await run(verifyCommand(input), cwd)
          return { content: r.output, metadata: { exit_code: r.code } }
        },
      })
      editor.add({
        name: "keybox_fetch",
        description: FETCH_DESCRIPTION,
        input: Schema.Struct({
          sources: Schema.optionalKey(described(Schema.String, "comma list, default evoker,lonix,lengkey")),
          klass: Schema.optionalKey(described(Schema.String, CLASS_DESCRIPTION)),
          limit: Schema.optionalKey(described(Schema.Int, "max entries")),
          download: Schema.optionalKey(described(Schema.String, "download this URL instead of listing")),
          dest: Schema.optionalKey(described(Schema.String, "destination file for --download")),
          expectSha256: Schema.optionalKey(described(Schema.String, "expected sha256 for --download")),
        }),
        async execute(input) {
          const r = await run(fetchCommand(input), cwd)
          return { content: r.output, metadata: { exit_code: r.code } }
        },
      })
      editor.add({
        name: "keybox_select",
        description: SELECT_DESCRIPTION,
        input: Schema.Struct({
          files: described(Schema.Array(Schema.String), "keybox.xml paths"),
          out: described(Schema.String, "output zip path"),
          count: Schema.optionalKey(described(Schema.Int, "max files (default 10)")),
          klass: Schema.optionalKey(described(Schema.String, CLASS_DESCRIPTION)),
          requireRsa: Schema.optionalKey(described(Schema.Boolean, "only keyboxes that include an RSA chain")),
        }),
        async execute(input) {
          const r = await run(selectCommand(input), cwd)
          return { content: r.output, metadata: { exit_code: r.code } }
        },
      })
    })
  },
})

export default { ...v2, server } satisfies PluginModule & Plugin.Plugin
