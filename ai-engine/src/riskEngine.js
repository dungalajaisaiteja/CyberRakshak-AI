const HIGH_RISK_FLOORS = {
  DIGITAL_ARREST: 70,
  PHISHING: 45,
  FINANCIAL_FRAUD: 45,
  GOVERNMENT_IMPERSONATION: 45
};

const GENERIC_SUSPICIOUS_FLOOR = 35;

/**
 * Deduplicates rule indicators by lowercase name so a rule is never counted twice.
 */
function deduplicateRules(indicators = []) {
  const seen = new Set();
  const unique = [];

  for (const item of indicators) {
    if (!item || typeof item !== "object") continue;
    const key = String(item.name || "").trim().toLowerCase();
    if (!key || seen.has(key)) continue;
    seen.add(key);
    unique.push(item);
  }

  return unique;
}

/**
 * Maps a numeric score (0-100) to LOW, MEDIUM, or HIGH.
 */
function getRiskLevel(score) {
  if (score >= 70) return "HIGH";
  if (score >= 30) return "MEDIUM";
  return "LOW";
}

/**
 * Combines rule-based indicator weights with Gemini's AI verdict.
 * Avoids double-counting duplicate indicators and guarantees suspicious
 * phishing, digital arrest, and financial fraud verdicts never stay LOW.
 */
export function calculateRisk(indicators = [], aiResult = null) {
  const uniqueRules = deduplicateRules(indicators);

  const ruleScore = uniqueRules.reduce(
    (sum, item) => sum + (Number(item.weight) || 0),
    0
  );

  let score = ruleScore;

  if (aiResult && Boolean(aiResult.is_suspicious)) {
    const categories = Array.isArray(aiResult.categories)
      ? aiResult.categories.map(cat => String(cat).trim().toUpperCase())
      : [];

    // Use the single highest category floor (never stack duplicate category bonuses).
    let aiFloor = GENERIC_SUSPICIOUS_FLOOR;
    let highRiskCategoryCount = 0;

    for (const category of categories) {
      if (category in HIGH_RISK_FLOORS) {
        highRiskCategoryCount += 1;
        aiFloor = Math.max(aiFloor, HIGH_RISK_FLOORS[category]);
      }
    }

    score = Math.max(score, aiFloor);

    // Small capped corroboration bonus when AI detects multiple high-risk
    // categories alongside at least one deterministic rule match.
    if (highRiskCategoryCount >= 2 && uniqueRules.length > 0) {
      score += Math.min(15, (highRiskCategoryCount - 1) * 5);
    }
  }

  const clampedScore = Math.max(0, Math.min(100, Math.round(score)));
  const level = getRiskLevel(clampedScore);

  return {
    risk_score: clampedScore,
    risk_level: level
  };
}
