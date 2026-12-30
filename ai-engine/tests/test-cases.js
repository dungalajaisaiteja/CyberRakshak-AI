const assert = require('node:assert/strict');
const { analyzeThreat } = require('../src/detector');

const TEST_CASES = [
  {
    name: 'KYC phishing SMS with spoofed domain and urgency',
    input: {
      channel: 'sms',
      text: 'URGENT: Your SBI account will be blocked within 24 hours! Update your KYC immediately at http://sbi-online-kyc.xyz/verify',
      useAI: false,
    },
    expect: {
      verdict: 'MALICIOUS',
      minScore: 65,
      category: 'PHISHING',
    },
  },
  {
    name: 'UPI lottery scam with OTP request and shortened URL',
    input: {
      channel: 'whatsapp',
      text: 'Congratulations! You won a lottery of Rs 50,000. Share your OTP and click https://bit.ly/claim-now to claim your reward.',
      useAI: false,
    },
    expect: {
      verdict: 'MALICIOUS',
      minScore: 65,
      category: 'CREDENTIAL_HARVESTING',
    },
  },
  {
    name: 'Raw IP malicious URL',
    input: {
      channel: 'web',
      url: 'http://192.168.1.100:8080/login',
      useAI: false,
    },
    expect: {
      verdict: 'SUSPICIOUS',
      minScore: 40,
      category: 'MALICIOUS_URL',
    },
  },
  {
    name: 'Remote access app social engineering scam',
    input: {
      channel: 'sms',
      text: 'Final notice: Install AnyDesk immediately for bank verification or your account will be suspended.',
      useAI: false,
    },
    expect: {
      verdict: 'SUSPICIOUS',
      minScore: 40,
      category: 'SOCIAL_ENGINEERING',
    },
  },
  {
    name: 'Benign personal message',
    input: {
      channel: 'whatsapp',
      text: 'Hey! Are we still meeting for lunch at 1 PM today?',
      useAI: false,
    },
    expect: {
      verdict: 'SAFE',
      maxScore: 19,
      category: 'SAFE',
    },
  },
  {
    name: 'Legitimate transactional alert without phishing signals',
    input: {
      channel: 'sms',
      text: 'Your order #48291 has been shipped and will arrive tomorrow by 6 PM.',
      useAI: false,
    },
    expect: {
      verdict: 'SAFE',
      maxScore: 19,
      category: 'SAFE',
    },
  },
];

async function runTests() {
  let passed = 0;
  let failed = 0;

  for (const tc of TEST_CASES) {
    try {
      const result = await analyzeThreat(tc.input);
      const { riskScore, verdict, category } = result.assessment;

      assert.equal(verdict, tc.expect.verdict, `Expected verdict ${tc.expect.verdict}, got ${verdict}`);
      if (tc.expect.minScore !== undefined) {
        assert.ok(riskScore >= tc.expect.minScore, `Expected score >= ${tc.expect.minScore}, got ${riskScore}`);
      }
      if (tc.expect.maxScore !== undefined) {
        assert.ok(riskScore <= tc.expect.maxScore, `Expected score <= ${tc.expect.maxScore}, got ${riskScore}`);
      }
      assert.equal(category, tc.expect.category, `Expected category ${tc.expect.category}, got ${category}`);

      console.log(`PASS: ${tc.name} (score=${riskScore}, level=${result.assessment.riskLevel}, category=${category})`);
      passed++;
    } catch (err) {
      console.error(`FAIL: ${tc.name} -> ${err.message}`);
      failed++;
    }
  }

  // Validation error test
  try {
    await analyzeThreat({ text: '   ', url: '' });
    console.error('FAIL: Empty input validation should throw');
    failed++;
  } catch (err) {
    if (err.statusCode === 400) {
      console.log('PASS: Empty input validation throws 400');
      passed++;
    } else {
      console.error(`FAIL: Expected 400 error, got ${err.message}`);
      failed++;
    }
  }

  console.log(`\nResults: ${passed} passed, ${failed} failed`);
  if (failed > 0) {
    process.exit(1);
  }
}

runTests();
