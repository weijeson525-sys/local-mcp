import { existsSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { appendLog, boundExistingLog } from "./bounded-log.js";

const SENSITIVE_KEY = /(secret|token|password|passwd|credential|authorization|cookie|api[-_]?key|private[-_]?key|access[-_]?key|session[-_]?key|control[-_]?pin|^pin$|^key$|(^|_)auth($|_))/i;
const CONTENT_KEY = /^(content|old_string|new_string|patch|body|data|text|base64|image)$/i;

function redactInlineSecrets(text) {
  if (/(?:^|[/\\])(?:\.env(?:\.[^/\\]*)?|session\.env|secret-key\.txt|\.mcp-(?:audit|artifacts|logs))(?:[/\\]|$)/i.test(text)) {
    return "[private path redacted]";
  }
  return text
    .replace(/((?:secret[-_]?key|access[-_]?token|api[-_]?key|password|passwd|token)\s*[=:]\s*)[^\s&"']+/gi, "$1[redacted]")
    .replace(/(\b[a-z][a-z0-9+.-]*:\/\/)[^\/\s@"']+@/gi, "$1[redacted]@")
    .replace(/\bBearer\s+[A-Za-z0-9._~+/=-]+/g, "Bearer [redacted]")
    .replace(/\bsk-[A-Za-z0-9_-]{16,}\b/g, "[redacted]");
}

// Audit must show WHAT was executed (command/path) without ever persisting
// secrets or file contents. Defense-in-depth only: callers must still avoid
// putting secrets in arguments.
export function sanitizeAuditArgs(value, depth = 0) {
  if (value === null || value === undefined) return value;
  if (typeof value === "string") {
    const clean = redactInlineSecrets(value);
    return clean.length > 500 ? clean.slice(0, 500) + `…[truncated ${clean.length - 500} chars]` : clean;
  }
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) {
    if (depth >= 4) return "[nested array omitted]";
    return value.slice(0, 20).map((item) => sanitizeAuditArgs(item, depth + 1));
  }
  if (typeof value === "object") {
    if (depth >= 4) return "[nested object omitted]";
    const out = {};
    for (const [key, item] of Object.entries(value).slice(0, 40)) {
      if (SENSITIVE_KEY.test(key)) out[key] = "[redacted]";
      else if (CONTENT_KEY.test(key)) out[key] = `[omitted ${typeof item === "string" ? item.length : 0} chars]`;
      else out[key] = sanitizeAuditArgs(item, depth + 1);
    }
    return out;
  }
  return String(value).slice(0, 200);
}

function auditFields({ time, tool, ok, authKind, durationMs, caller, args, error }) {
  return {
    time, tool, ok, authKind, durationMs,
    ...(caller ? { caller } : {}),
    ...(args !== undefined ? { args: sanitizeAuditArgs(args) } : {}),
    ...(error ? { error: sanitizeAuditArgs(String(error)).slice(0, 300) } : {}),
  };
}

export function createAuditLogger({ auditDir, maxMemoryEvents = 200 }) {
  const actionsFile = path.join(auditDir, "actions.jsonl");
  const memoryEvents = [];
  const sseClients = new Set();

  mkdirSync(auditDir, { recursive: true });
  boundExistingLog(actionsFile);

  if (existsSync(actionsFile) || existsSync(actionsFile + ".1")) {
    try {
      const lines = [actionsFile + ".1", actionsFile]
        .filter((file) => existsSync(file))
        .flatMap((file) => readFileSync(file, "utf8").trim().split(/\r?\n/).filter(Boolean));
      for (const line of lines.slice(-maxMemoryEvents)) {
        try {
          memoryEvents.push(auditFields(JSON.parse(line)));
        } catch {}
      }
    } catch {}
  }

  function pushToMemory(record) {
    memoryEvents.push(record);
    if (memoryEvents.length > maxMemoryEvents) {
      memoryEvents.splice(0, memoryEvents.length - maxMemoryEvents);
    }
    if (sseClients.size > 0) {
      const payload = `data: ${JSON.stringify(record)}\n\n`;
      for (const res of sseClients) {
        try {
          res.write(payload);
        } catch {
          sseClients.delete(res);
        }
      }
    }
  }

  async function record(entry) {
    const safeEntry = auditFields({
      time: new Date().toISOString(),
      ...entry,
    });
    try {
      appendLog(actionsFile, `${JSON.stringify(safeEntry)}\n`, { wholeRecord: true });
    } catch {}
    pushToMemory(safeEntry);
  }

  function addSseClient(res) {
    sseClients.add(res);
  }

  function removeSseClient(res) {
    sseClients.delete(res);
  }

  function recent(limit = 100) {
    return memoryEvents.slice(-Math.max(1, limit));
  }

  return {
    record,
    addSseClient,
    removeSseClient,
    recent,
  };
}
