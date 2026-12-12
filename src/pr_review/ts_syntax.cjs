"use strict";

// Invoked only with operator-controlled Node and TypeScript module paths.
// No tsconfig, package scripts, plugins, imports, or project build hooks are loaded.
const fs = require("node:fs");
const path = require("node:path");

function finish(ok, output) {
  const maximum = 48000;
  const bounded = output.length > maximum
    ? output.slice(0, maximum) + "\n[diagnostics truncated]"
    : output;
  process.stdout.write(JSON.stringify({ ok, output: bounded }) + "\n");
  process.exitCode = ok ? 0 : 1;
}

try {
  if (process.argv.length !== 4) {
    throw new Error("Expected absolute TypeScript module and source paths");
  }
  const modulePath = process.argv[2];
  const sourcePath = process.argv[3];
  if (!path.isAbsolute(modulePath) || !path.isAbsolute(sourcePath)) {
    throw new Error("Parser module and source paths must be absolute");
  }
  const extension = path.extname(sourcePath);
  if (extension !== ".ts" && extension !== ".tsx") {
    throw new Error("Unsupported TypeScript source extension");
  }
  const sourceStat = fs.lstatSync(sourcePath);
  if (!sourceStat.isFile() || sourceStat.isSymbolicLink()) {
    throw new Error("Source must be a regular non-symlink file");
  }
  const ts = require(modulePath);
  if (typeof ts.createSourceFile !== "function" || !ts.ScriptTarget || !ts.ScriptKind) {
    throw new Error("Configured module does not expose the TypeScript compiler API");
  }
  const text = new TextDecoder("utf-8", { fatal: true }).decode(fs.readFileSync(sourcePath));
  const source = ts.createSourceFile(
    sourcePath, text, ts.ScriptTarget.Latest, true,
    extension === ".tsx" ? ts.ScriptKind.TSX : ts.ScriptKind.TS
  );
  if (!Array.isArray(source.parseDiagnostics)) {
    throw new Error("TypeScript parser did not return parse diagnostics");
  }
  const diagnostics = source.parseDiagnostics;
  const messages = diagnostics.slice(0, 100).map((diagnostic) => {
    const position = source.getLineAndCharacterOfPosition(diagnostic.start || 0);
    const message = ts.flattenDiagnosticMessageText(diagnostic.messageText, "\n");
    return `${position.line + 1}:${position.character + 1} TS${diagnostic.code}: ${message}`;
  });
  if (diagnostics.length > messages.length) {
    messages.push("[additional diagnostics omitted]");
  }
  finish(diagnostics.length === 0, messages.join("\n") || "TypeScript syntax accepted");
} catch (error) {
  finish(false, "TypeScript syntax parser failed: " +
    (error instanceof Error ? error.message : "unknown failure"));
}
