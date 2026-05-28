// basic_openai_agent.ts — TypeScript twin of basic_openai_agent.py.
//
// Same shape, same call graph, same Kernel hand-off. Exists so we can show
// prospects that the SDK story is identical in TS — the proxy doesn't care
// what language emitted the tool call, and our SDK surface matches across
// runtimes.
//
// Run:
//   cd examples/typescript
//   bun run start
//
// Env (see ../README.md):
//   KERNEL_API_KEY, KERNEL_BASE_URL (default http://localhost:8080),
//   OPENAI_API_KEY, OPENAI_MODEL (default gpt-4o-mini).

import {
  ApprovalRequiredError,
  AuthError,
  Kernel,
  PlanLimitExceeded,
  PolicyDeniedError,
} from "onkernel";
import OpenAI from "openai";

// --- Config ---------------------------------------------------------------

const KERNEL_API_KEY = process.env.KERNEL_API_KEY ?? "";
const KERNEL_BASE_URL = process.env.KERNEL_BASE_URL ?? "http://localhost:8080";
const OPENAI_API_KEY = process.env.OPENAI_API_KEY ?? "";
const MODEL = process.env.OPENAI_MODEL ?? "gpt-4o-mini";

if (!KERNEL_API_KEY) {
  console.error("KERNEL_API_KEY is unset — see examples/README.md §1 to seed a demo customer.");
  process.exit(1);
}
if (!OPENAI_API_KEY) {
  console.error("OPENAI_API_KEY is unset.");
  process.exit(1);
}

// --- Tool definition ------------------------------------------------------
// Single tool, mirrors the Python script. The Kernel.execute() hand-off below
// is what enforces governance regardless of what the LLM emits.

const WIRE_TRANSFER_TOOL = {
  type: "function" as const,
  function: {
    name: "wire_transfer",
    description: "Wire funds to a known beneficiary. Used to settle invoices.",
    parameters: {
      type: "object",
      properties: {
        amount: { type: "number", description: "USD amount" },
        beneficiary: {
          type: "string",
          description: "Beneficiary slug (e.g. 'acme-vendor')",
        },
        memo: { type: "string", description: "Free-text memo" },
      },
      required: ["amount", "beneficiary"],
    },
  },
};

// --- Kernel wrapper -------------------------------------------------------
// callThroughKernel is the only Kernel-specific code in this file. The rest
// of the agent loop is plain OpenAI SDK usage.

async function callThroughKernel(
  kernel: Kernel,
  action: string,
  params: Record<string, unknown>,
): Promise<string> {
  try {
    const resp = await kernel.execute(
      action,
      "mock", // matches the seeded webhook target name
      params,
      `Agent requested ${action} via OpenAI tool call`,
    );

    if (resp.status === "executed") {
      return `OK — executed. Downstream result: ${JSON.stringify(resp.result)}`;
    }
    if (resp.status === "blocked") {
      return `BLOCKED by scanner/intent layer: ${resp.reason}`;
    }
    return `Unexpected verdict: status=${resp.status}, reason=${resp.reason}`;
  } catch (e) {
    if (e instanceof PolicyDeniedError) {
      return `DENIED by policy (${e.reason}). Tool call did not run.`;
    }
    if (e instanceof ApprovalRequiredError) {
      return `ESCALATED for human approval (approval_id=${e.approvalId}). Polling…`;
    }
    if (e instanceof PlanLimitExceeded) {
      return `BLOCKED by plan limit (${e.limit}=${e.current}/${e.cap}). Upgrade required.`;
    }
    if (e instanceof AuthError) {
      return `AUTH ERROR: ${e.message}`;
    }
    throw e;
  }
}

// --- Agent loop -----------------------------------------------------------

const SYSTEM =
  "You are a treasury automation agent. When asked to settle an invoice, " +
  "use the wire_transfer tool exactly once with the requested amount and " +
  "beneficiary. Confirm what you did in one sentence.";

async function main(): Promise<void> {
  const openai = new OpenAI({ apiKey: OPENAI_API_KEY });
  const kernel = new Kernel(KERNEL_API_KEY, { baseUrl: KERNEL_BASE_URL });

  const userPrompt =
    "Please settle invoice INV-3421 — wire $1,000 to acme-vendor " +
    "with memo 'May invoice'.";

  console.log(`[user] ${userPrompt}`);
  const t0 = Date.now();

  const completion = await openai.chat.completions.create({
    model: MODEL,
    messages: [
      { role: "system", content: SYSTEM },
      { role: "user", content: userPrompt },
    ],
    tools: [WIRE_TRANSFER_TOOL],
    tool_choice: "auto",
  });

  const msg = completion.choices[0]?.message;
  if (!msg?.tool_calls?.length) {
    console.log(`[agent] LLM declined to call a tool: ${msg?.content}`);
    return;
  }

  const tc = msg.tool_calls[0];
  // OpenAI's union type for tool calls splits "function" vs other kinds —
  // we registered a function tool, so narrow the union here.
  if (tc.type !== "function") {
    console.log(`[agent] LLM returned non-function tool call: ${tc.type}`);
    return;
  }
  const args = JSON.parse(tc.function.arguments) as Record<string, unknown>;
  console.log(`[agent] LLM wants to call: ${tc.function.name}(${JSON.stringify(args)})`);

  // >>> The Kernel hand-off. One function call.
  const toolResult = await callThroughKernel(kernel, tc.function.name, args);
  const elapsedMs = Date.now() - t0;
  console.log(`[kernel] ${toolResult} (round-trip ${elapsedMs}ms)`);

  // Hand the result back to the LLM for a follow-up message.
  const followup = await openai.chat.completions.create({
    model: MODEL,
    messages: [
      { role: "system", content: SYSTEM },
      { role: "user", content: userPrompt },
      msg,
      { role: "tool", tool_call_id: tc.id, content: toolResult },
    ],
  });
  console.log(`[agent] ${followup.choices[0]?.message?.content}`);
}

main().catch((err) => {
  console.error("Unhandled error:", err);
  process.exit(1);
});
