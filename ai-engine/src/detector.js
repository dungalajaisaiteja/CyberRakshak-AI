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

const VERIFIED_SOURCES = [
  {
    name: "National Cyber Crime Reporting Portal",
    url: "https://cybercrime.gov.in",
    helpline: "1930"
  }
];

function buildFallbackResponse(rules) {
  const risk = calculateRisk(rules, null);
  const indicators = deduplicateStrings(rules.map(item => item.name));
  const isSuspicious = indicators.length > 0;

  return {
    ...risk,
    categories: ["UNCERTAIN"],
    is_suspicious: isSuspicious,
    indicators,
    evidence: [],
    explanation: isSuspicious
      ? "AI analysis is temporarily unavailable; risk was estimated from rule-based checks only."
      : "AI analysis is temporarily unavailable and no rule-based red flags were found. Please retry shortly.",
    language: "Unknown",
    money_transferred: "UNKNOWN",
    recommended_actions: isSuspicious
      ? [
          "Do not click links, share OTP/PIN details, or transfer money until verified.",
          "Retry analysis shortly for a full AI assessment."
        ]
      : [
          "Retry analysis shortly for a full AI assessment."
        ],
    verified_sources: isSuspicious ? VERIFIED_SOURCES : []
  };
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

  let aiResult;
  try {
    aiResult = await askGemini(prompt);
  } catch (error) {
    console.warn("Gemini unavailable, using rules-only fallback:", error.message);
    return buildFallbackResponse(rules);
  }

  const uniqueIndicators = deduplicateStrings([
    ...rules.map(item => item.name),
    ...(Array.isArray(aiResult.indicators)
      ? aiResult.indicators
      : [])
  ]);

  const risk = calculateRisk(rules, aiResult);

  const isSuspicious = Boolean(aiResult.is_suspicious);

  return {
    ...risk,
    categories: aiResult.categories || ["UNCERTAIN"],
    is_suspicious: isSuspicious,
    indicators: uniqueIndicators,
    evidence: aiResult.evidence || [],
    explanation: aiResult.explanation || "Insufficient evidence.",
    language: aiResult.language || "Unknown",
    money_transferred: aiResult.money_transferred || "UNKNOWN",
    recommended_actions: aiResult.recommended_actions || [],
    verified_sources: isSuspicious ? VERIFIED_SOURCES : []
  };
}
