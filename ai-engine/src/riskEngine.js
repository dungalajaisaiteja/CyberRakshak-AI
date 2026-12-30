export function calculateRisk(indicators) {
  const total = indicators.reduce(
    (sum, item) => sum + item.weight,
    0
  );

  const score = Math.min(total, 100);

  let level = "LOW";

  if (score >= 70) {
    level = "HIGH";
  } else if (score >= 30) {
    level = "MEDIUM";
  }

  return {
    risk_score: score,
    risk_level: level
  };
}
