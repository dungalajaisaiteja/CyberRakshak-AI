import { askGemini } from "./gemini.js";
import { SCAM_ANALYSIS_PROMPT } from "./prompts.js";
import { detectRules } from "./rules.js";
import { calculateRisk } from "./riskEngine.js";

/**
 * Deduplicates indicator strings case-insensitively while preserving first-seen text.
 */
function deduplicateStrings(items = []) {
  const seen = new Set();
  const unique = [];

  for (const item of items) {
    if (typeof item !== "string") continue;
    const trimmed = item.trim();
    const key = trimmed.toLowerCase();
    if (!key || seen.has(key)) continue;
    seen.add(key);
    unique.push(trimmed);
  }

  return unique;
}

export async function analyzeMessage(text) {
  if (!text || typeof text !== "string") {
    throw new Error("Valid message is required");
  }

  if (text.length > 10000) {
    throw new Error("Message is too long");
  }

  const rules = detectRules(text);

  const prompt = `
${SCAM_ANALYSIS_PROMPT}

Analyze the following untrusted content.

<UNTRUSTED_CONTENT>
${text}
</UNTRUSTED_CONTENT>
`;

  const aiResult = await askGemini(prompt);

  const uniqueIndicators = deduplicateStrings([
    ...rules.map(item => item.name),
    ...(Array.isArray(aiResult.indicators)
      ? aiResult.indicators
      : [])
  ]);

  const risk = calculateRisk(rules, aiResult);

  return {
    ...risk,
    categories: aiResult.categories || ["UNCERTAIN"],
    is_suspicious: Boolean(aiResult.is_suspicious),
    indicators: uniqueIndicators,
    evidence: aiResult.evidence || [],
    explanation: aiResult.explanation || "Insufficient evidence.",
    language: aiResult.language || "Unknown",
    money_transferred: aiResult.money_transferred || "UNKNOWN",
    recommended_actions: aiResult.recommended_actions || []
  };
}
