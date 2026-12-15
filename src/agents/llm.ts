import type { AppConfig } from "../config.js";

export interface ToolCall {
  id: string;
  name: string;
  args: Record<string, unknown>;
}

export interface ToolSpec {
  type: "function";
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
  };
}

export interface LlmTurn {
  text: string;
  toolCalls: ToolCall[];
  usage: { prompt: number; completion: number };
  finishReason?: string;
  reasoning?: string;
}

export interface LlmClient {
  readonly label: string;
  chat(messages: unknown[], tools: ToolSpec[], signal?: AbortSignal): Promise<LlmTurn>;
}

interface Endpoint {
  label: string;
  baseUrl: string;
  apiKey: string;
  model: string;
  headers: Record<string, string>;
}

interface ProviderRow {
  slot: "openrouter" | "openai" | "anthropic";
  key: string | undefined;
  base: string;
  headers: Record<string, string>;
}

/**
 * Every supported provider speaks the OpenAI chat-completions shape, so one
 * request builder covers all of them. Anthropic's OpenAI compatibility layer
 * lives at /v1 on api.anthropic.com.
 */
export function resolveEndpoint(cfg: AppConfig, model: string, provider?: string): Endpoint | null {
  if (cfg.llmBaseUrl && cfg.llmApiKey && (!provider || provider === "compatible")) {
    return {
      label: `compat:${model}`,
      baseUrl: cfg.llmBaseUrl.replace(/\/+$/, ""),
      apiKey: cfg.llmApiKey,
      model,
      headers: {},
    };
  }

  const rows: ProviderRow[] = [
    {
      slot: "openrouter",
      key: cfg.openrouterApiKey,
      base: "https://openrouter.ai/api/v1",
      headers: { "HTTP-Referer": "https://github.com/forkbomb", "X-Title": "FORKBOMB" },
    },
    {
      slot: "anthropic",
      key: cfg.anthropicApiKey,
      base: "https://api.anthropic.com/v1",
      headers: { "anthropic-version": "2023-06-01" },
    },
    {
      slot: "openai",
      key: cfg.openaiApiKey,
      base: "https://api.openai.com/v1",
      headers: {},
    },
  ];

  for (const row of rows) {
    if (provider && row.slot !== provider) continue;
    if (!row.key) continue;
    return {
      label: `${row.slot}:${model}`,
      baseUrl: row.base,
      apiKey: row.key,
      model,
      headers: row.headers,
    };
  }
  return null;
}

export function createLlm(endpoint: Endpoint): LlmClient {
  const url = `${endpoint.baseUrl}/chat/completions`;

  return {
    label: endpoint.label,
    async chat(messages, tools, signal) {
      const maxTokens = Number(process.env.LLM_MAX_TOKENS ?? 16384);
      const payload: Record<string, unknown> = {
        model: endpoint.model,
        messages,
        temperature: 0.4,
        max_tokens: Number.isFinite(maxTokens) && maxTokens > 0 ? maxTokens : 16384,
      };
      if (tools.length > 0) {
        payload.tools = tools;
        payload.tool_choice = "auto";
      }

      const doFetch = async (): Promise<Response> => {
        const timeout = AbortSignal.timeout(180_000);
        const combined = signal ? AbortSignal.any([timeout, signal]) : timeout;
        return fetch(url, {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${endpoint.apiKey}`,
            ...endpoint.headers,
          },
          body: JSON.stringify(payload),
          signal: combined,
        });
      };

      let res = await doFetch();
      const backoffs = [1000, 3000, 6000];
      for (const delay of backoffs) {
        if ((res.status !== 429 && res.status < 500) || signal?.aborted) break;
        await new Promise((r) => setTimeout(r, delay));
        if (signal?.aborted) break;
        res = await doFetch();
      }
      if (!res.ok) {
        throw new Error(`${endpoint.label} HTTP ${res.status}: ${(await res.text()).slice(0, 300)}`);
      }

      const json = (await res.json()) as {
        choices?: Array<{
          finish_reason?: string | null;
          message?: {
            content?: string | null;
            reasoning_content?: string | null;
            tool_calls?: Array<{ id: string; function: { name: string; arguments: string } }>;
          };
        }>;
        usage?: { prompt_tokens?: number; completion_tokens?: number };
      };

      const choice = json.choices?.[0];
      const message = choice?.message;
      const toolCalls: ToolCall[] = (message?.tool_calls ?? []).map((call) => {
        try {
          return {
            id: call.id,
            name: call.function.name,
            args: JSON.parse(call.function.arguments || "{}") as Record<string, unknown>,
          };
        } catch {
          return { id: call.id, name: call.function.name, args: { _unparsed: call.function.arguments } };
        }
      });

      return {
        text: (message?.content ?? "").trim(),
        toolCalls,
        usage: { prompt: json.usage?.prompt_tokens ?? 0, completion: json.usage?.completion_tokens ?? 0 },
        finishReason: choice?.finish_reason ?? undefined,
        reasoning: (message?.reasoning_content ?? "").trim() || undefined,
      };
    },
  };
}
