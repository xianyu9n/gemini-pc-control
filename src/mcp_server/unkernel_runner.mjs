/**
 * Minimal Node 24+ runner for Gemini PC Control's `run_linux_sandbox` tool.
 *
 * Security invariants (hard-locked, cannot be overridden by caller payload):
 * - No network backend (`net` is never attached).
 * - Host workspace mount is strictly `readOnly: true` at `/work`.
 * - Ephemeral in-memory execution (no persistent data disk).
 */

import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

const RESULT_PREFIX = "__UNKERNEL_RESULT__:";

function emitResult(payload) {
  process.stdout.write(`${RESULT_PREFIX}${JSON.stringify(payload)}\n`);
}

async function main() {
  const rawPayload = process.argv[2];
  if (!rawPayload) {
    emitResult({ ok: false, error: "Missing JSON payload argument" });
    process.exit(2);
  }

  let cfg;
  try {
    cfg = JSON.parse(rawPayload);
  } catch (err) {
    emitResult({ ok: false, error: `Invalid JSON payload: ${err.message}` });
    process.exit(2);
  }

  const packageDir = String(cfg.package_dir || "");
  const command = String(cfg.command || "");
  const distro = cfg.distro === "alpine" ? "alpine" : "none";
  const workspaceRoot = cfg.workspace_root ? String(cfg.workspace_root) : null;
  const mountRoot = cfg.mount_root ? String(cfg.mount_root) : null;
  const memoryMiB = Math.max(64, Math.min(Number(cfg.memory_mib) || 128, 512));
  const timeoutSec = Math.max(1, Math.min(Number(cfg.timeout_sec) || 20, 60));

  if (!packageDir) {
    emitResult({ ok: false, error: "package_dir is required" });
    process.exit(2);
  }
  if (workspaceRoot && !mountRoot) {
    emitResult({ ok: false, error: "mount_root is required when workspace_root is set" });
    process.exit(2);
  }

  const entryUrl = pathToFileURL(path.join(packageDir, "dist", "node.mjs")).href;
  const { createKernel, fetchDistro, nodeFs } = await import(entryUrl);

  const kernelOpts = { memoryMiB };
  if (distro === "alpine") {
    kernelOpts.distro = await fetchDistro("alpine");
  }

  let vm = null;
  try {
    vm = await createKernel(kernelOpts);
    if (mountRoot) {
      const st = fs.lstatSync(mountRoot);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(`Invalid mount_root (must be a real directory): ${mountRoot}`);
      }
      await vm.mount("/work", nodeFs(mountRoot), { readOnly: true });
    }
    const execOpts = { timeout: timeoutSec * 1000 };
    if (mountRoot) {
      execOpts.cwd = "/work";
    }
    const res = await vm.exec("sh", ["-c", command], execOpts);
    emitResult({
      ok: res.exitCode === 0 && !res.signal,
      exit_code: res.exitCode,
      signal: res.signal ?? null,
      stdout: typeof res.stdout === "string" ? res.stdout : "",
      stderr: typeof res.stderr === "string" ? res.stderr : "",
    });
  } catch (err) {
    emitResult({
      ok: false,
      exit_code: null,
      signal: null,
      stdout: "",
      stderr: "",
      error: err && err.message ? String(err.message) : String(err),
    });
  } finally {
    if (vm) {
      try {
        await vm.stop();
      } catch {
        // Best-effort cleanup on exit
      }
    }
  }
  process.exit(0);
}

main().catch((err) => {
  emitResult({
    ok: false,
    exit_code: null,
    signal: null,
    stdout: "",
    stderr: "",
    error: err && err.message ? String(err.message) : String(err),
  });
  process.exit(1);
});
