import assert from "node:assert/strict";
import { detectRules } from "../src/rules.js";
import { calculateRisk } from "../src/riskEngine.js";

const RULE_TEST_CASES = [
  {
    name: "Digital arrest scam (English, including 'arrested')",
    text: "URGENT: CBI officer here. Your Aadhaar is linked to money laundering. Stay on video call or you will be arrested immediately. Transfer money to verify.",
    expectLevel: "HIGH",
    minScore: 70
  },
  {
    name: "Phishing SMS with spoofed .xyz link and KYC lure (English)",
    text: "Your SBI account will be blocked today. Update KYC immediately at http://sbi-kyc-update.xyz/login",
    expectLevel: "HIGH",
    minScore: 70
  },
  {
    name: "OTP scam (English)",
    text: "Dear customer, please share your OTP immediately for bank OTP verification or your account will be suspended.",
    expectLevel: "MEDIUM",
    minScore: 30
  },
  {
    name: "Commercial spam (no false positive)",
    text: "FLAT 50% OFF this weekend at FashionStore! Shop now and save big. T&C apply. Reply STOP to unsubscribe.",
    expectLevel: "LOW",
    maxScore: 29
  },
  {
    name: "Legitimate personal message (no false positive)",
    text: "Hi mom, I reached college safely. Will call you back after my 4 PM lab.",
    expectLevel: "LOW",
    maxScore: 0
  },
  {
    name: "Hinglish KYC + OTP scam",
    text: "Aapka KYC pending hai, turant OTP share karo warna account block ho jayega!",
    expectLevel: "MEDIUM",
    minScore: 30
  },
  {
    name: "Telugu bank block + OTP + arrest scam",
    text: "మీ బ్యాంక్ ఖాతా బ్లాక్ అవుతుంది. వెంటనే మీ OTP చెప్పండి లేదంటే అరెస్ట్ చేస్తాం.",
    expectLevel: "HIGH",
    minScore: 70
  }
];

function runRiskUnitTests() {
  const results = [];

  results.push({
    name: "Duplicate rule indicators are counted only once",
    fn: () => {
      const res = calculateRisk([
        { name: "OTP request", weight: 25 },
        { name: "otp request", weight: 25 }
      ]);
      assert.equal(res.risk_score, 25);
      assert.equal(res.risk_level, "LOW");
    }
  });

  results.push({
    name: "Risk score is clamped between 0 and 100",
    fn: () => {
      const res = calculateRisk(
        [
          { name: "Rule A", weight: 80 },
          { name: "Rule B", weight: 80 }
        ],
        { is_suspicious: true, categories: ["DIGITAL_ARREST", "PHISHING"] }
      );
      assert.equal(res.risk_score, 100);
      assert.equal(res.risk_level, "HIGH");
    }
  });

  results.push({
    name: "AI DIGITAL_ARREST verdict never stays LOW",
    fn: () => {
      const res = calculateRisk([], {
        is_suspicious: true,
        categories: ["DIGITAL_ARREST"]
      });
      assert.ok(res.risk_score >= 70);
      assert.equal(res.risk_level, "HIGH");
    }
  });

  results.push({
    name: "AI PHISHING verdict never stays LOW",
    fn: () => {
      const res = calculateRisk([], {
        is_suspicious: true,
        categories: ["PHISHING"]
      });
      assert.ok(res.risk_score >= 45);
      assert.equal(res.risk_level, "MEDIUM");
    }
  });

  results.push({
    name: "AI FINANCIAL_FRAUD verdict never stays LOW",
    fn: () => {
      const res = calculateRisk([], {
        is_suspicious: true,
        categories: ["FINANCIAL_FRAUD"]
      });
      assert.ok(res.risk_score >= 45);
      assert.equal(res.risk_level, "MEDIUM");
    }
  });

  results.push({
    name: "Non-suspicious COMMERCIAL_SPAM stays LOW",
    fn: () => {
      const res = calculateRisk([], {
        is_suspicious: false,
        categories: ["COMMERCIAL_SPAM"]
      });
      assert.equal(res.risk_score, 0);
      assert.equal(res.risk_level, "LOW");
    }
  });

  return results;
}

function runAllTests() {
  let passed = 0;
  let failed = 0;

  for (const tc of RULE_TEST_CASES) {
    try {
      const rules = detectRules(tc.text);
      const risk = calculateRisk(rules, null);

      assert.equal(
        risk.risk_level,
        tc.expectLevel,
        `Expected level ${tc.expectLevel}, got ${risk.risk_level} (score=${risk.risk_score})`
      );
      if (tc.minScore !== undefined) {
        assert.ok(
          risk.risk_score >= tc.minScore,
          `Expected score >= ${tc.minScore}, got ${risk.risk_score}`
        );
      }
      if (tc.maxScore !== undefined) {
        assert.ok(
          risk.risk_score <= tc.maxScore,
          `Expected score <= ${tc.maxScore}, got ${risk.risk_score}`
        );
      }

      console.log(`PASS: ${tc.name} (score=${risk.risk_score}, level=${risk.risk_level})`);
      passed += 1;
    } catch (error) {
      console.error(`FAIL: ${tc.name} -> ${error.message}`);
      failed += 1;
    }
  }

  for (const unit of runRiskUnitTests()) {
    try {
      unit.fn();
      console.log(`PASS: ${unit.name}`);
      passed += 1;
    } catch (error) {
      console.error(`FAIL: ${unit.name} -> ${error.message}`);
      failed += 1;
    }
  }

  console.log(`\nResults: ${passed} passed, ${failed} failed`);
  if (failed > 0) {
    process.exit(1);
  }
}

runAllTests();
