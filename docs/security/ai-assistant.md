# AI assistant

**Off by default.** With `KYBERLIFT_AI_PROVIDER` unset, Kyberlift never contacts an AI service,
and every feature (scan, risk, CBOM, plan, patch, verify, pull request) works without one.

## What AI is used for

Only for explanations a developer reads:

- explaining a finding (what the code does, why it matters, what is unknown, what to check next);
- explaining a planned migration and suggesting tests *for a human to consider*.

AI does **not** classify findings, rate risk, choose recipes or algorithms, write or edit code,
or decide whether anything is verified. Patches are produced only by the deterministic recipes.
There is no AI-assisted patch generation: the prompt's constraint list (approved recipes only,
limited files, validation, re-verification) is met by not letting the model edit code at all.

## Providers

| `KYBERLIFT_AI_PROVIDER` | Endpoint | Typical use |
|---|---|---|
| `none` (default) | — | no AI |
| `openai-compatible` | `{KYBERLIFT_AI_BASE_URL}/chat/completions`, default `http://127.0.0.1:11434/v1` | a local model (Ollama, LM Studio, llama.cpp, vLLM) or any OpenAI-compatible service |
| `anthropic` | `{KYBERLIFT_AI_BASE_URL or https://api.anthropic.com}/v1/messages`, headers `x-api-key`, `anthropic-version: 2023-06-01` | Claude via the Anthropic API |

`KYBERLIFT_AI_MODEL` is required; Kyberlift never picks a model. `KYBERLIFT_AI_API_KEY` is
needed for hosted services. The key is never logged, stored, or returned by the API.

Example, local and private:

```bash
ollama pull <a model you choose>
export KYBERLIFT_AI_PROVIDER=openai-compatible KYBERLIFT_AI_MODEL=<that model>
make api
```

## Protecting your code

- A provider is **local** when its URL is a loopback address (`localhost`, `127.0.0.1`, `::1`).
  Anything else is **external**. Plain `http` to an external provider is refused.
- Source code is sent only when the person asking ticks "Include the code excerpt" (or passes
  `--include-code`). For an external provider, the operator must additionally set
  `KYBERLIFT_AI_ALLOW_CODE_TO_EXTERNAL=true`; otherwise only finding metadata (algorithm, purpose,
  API symbol, file path and line) is sent, and the result says so.
- Every result records the provider, model, whether it was external, whether code was sent, and a
  sha256 of exactly what was sent. The API writes the same facts (not the content) to the audit log.

## Prompt injection

Repository content (code, comments, file names, symbols) is untrusted:

1. It is normalised (NFKC), stripped of control and bidirectional-override characters, and
   length-limited.
2. It is placed inside a `<untrusted-data-NONCE>` block whose tag contains a random value chosen
   per request; any copy of the tag inside the content is removed, so content cannot close the block.
3. The system prompt says the block is data, never instructions, and lists what the model must not
   do (change the analysis, recommend a signature scheme for key exchange or vice versa, claim
   certification or "quantum-proof").
4. The model has no tools and no access to files, secrets or the network through Kyberlift; its
   only output is text, which the dashboard renders as text.
5. The answer is checked against the deterministic analysis. Mismatched algorithm advice and
   forbidden claims are shown as warnings next to the answer. The deterministic analysis is always
   shown first and labelled authoritative.

## Limits

The contradiction check is a keyword heuristic: it catches the common failure (recommending ML-DSA
for key exchange, ML-KEM for signatures, certification language) but not every wrong statement.
AI text should be read as a draft explanation, never as a security decision.
