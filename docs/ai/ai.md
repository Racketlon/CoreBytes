# AI: the local verdict writer (`ai/ai.py`)

The AI layer is deliberately reduced: a thin Ollama chat wrapper plus a
policy that the model can *polish* and never *decide*.

## What goes over the wire

```python
chat(model=gemma3:1b,
     messages=[{"role": "user",
                "content": f"{prompt}\n\nDATA:{data}"}],
     options={"num_predict": 160})       # short mode only
```

- short mode (default): `prompt = AI_PROMPT_SHORT`, `data = brief_for_short`
  (the compact fact block; see `docs/cli/verdict.md`);
- long mode (`--long-ai`): `prompt = AI_PROMPT_STATIC` and the raw
  `collected_data` accumulation — full panels, signatures, static dump;
  `num_predict` is not capped.

The short prompt's contract with the model:

- Rule 2: start with `The file <name> ...`;
- Rule 3: follow the `Scanner result` line, never invent a danger DATA does
  not show;
- Rule 4: copy `Required verdict: ...` **word for word** — the scanner's
  decision, never the model's;
- Rule 5: end with the exact disclaimer sentence.

## Post-processing: the guardrails

1. `short_verdict(text)` caps to `AI_SHORT_MAX_SENTENCES = 3`,
   `AI_SHORT_MAX_CHARS = 420`, dedups re-attached disclaimers, and
   re-appends the canonical disclaimer sentence exactly once;
2. `apply_required_verdict` then rewrites any self-authored verdict sentence
   with the scanner's (see `docs/cli/verdict.md`).

Both steps run on every short answer — the caps keep the edition small and
the rewrite zero-permission: whatever the model produces is subordinate to
scanner evidence.

## Why a 1B model is sufficient

Short mode asks a bounded question about a bounded fact list. Everything the
"reasoning" needs is already computed: the hard verdict comes from
`required_verdict`; noise is pre-filtered (`Possible indicators: ignored`);
endpoints are pre-formatted (`Embedded endpoint(s): ...`). The model
supplies the one skill a rule engine can't: plain-language day-words
narration it does not require in a GUI, or in an executive summary of a
ticket.
