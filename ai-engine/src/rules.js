const patterns = [
  // Authority & Digital Arrest indicators
  {
    name: "Government impersonation",
    regex: /\b(cbi|ed|police|customs|rbi|cyber\s*cell|aadhaar|income\s*tax)\b|పోలీస్|అధికారి|ఆధార్/i,
    weight: 15
  },
  {
    name: "Arrest threat",
    regex: /\b(arrest(?:ed|ing)?|jail|custody|detention|warrant)\b|అరెస్ట్|జైలు/i,
    weight: 25
  },
  {
    name: "Video call coercion",
    regex: /\b(video\s*call|skype\s*call|do\s*not\s*disconnect|stay\s*on\s*(?:the\s*)?call)\b/i,
    weight: 15
  },

  // Financial, OTP & Credential Theft indicators
  {
    name: "Urgent payment demand",
    regex: /\b(transfer\s*money|send\s*money|pay\s*immediately|paise\s*bhejo|transfer\s*karo|fine\s*pay)\b|డబ్బు\s*పంప/i,
    weight: 25
  },
  {
    name: "OTP request",
    regex: /\b(share\s*(?:your\s*)?otp|send\s*otp|tell\s*(?:me\s*)?(?:your\s*)?otp|otp\s*verification|otp\s*share\s*karo|otp\s*batao|otp\s*bhejo)\b|otp\s*చెప్ప|ఓటీపీ\s*చెప్ప/i,
    weight: 25
  },
  {
    name: "Sensitive credential request",
    regex: /\b(share\s*(?:your\s*)?(?:upi\s*pin|pin|cvv|password)|enter\s*(?:your\s*)?(?:upi\s*pin|cvv|card\s*number))\b/i,
    weight: 30
  },

  // KYC, Account Block & Phishing indicators
  {
    name: "KYC or account-block lure",
    regex: /\b(kyc\s*(?:update|pending|expired|verify|suspended)|re-?kyc|update\s*(?:your\s*)?(?:pan|aadhaar|kyc)|account\s*(?:will\s*be\s*)?(?:blocked|suspended|frozen|deactivated)|account\s*block\s*ho\s*jayega|khata\s*band)\b|ఖాతా\s*బ్లాక్|బ్యాంక్\s*ఖాతా/i,
    weight: 25
  },
  {
    name: "Suspicious link",
    regex: /https?:\/\/(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?|https?:\/\/[^\s]*\.(?:xyz|top|click|tk|ml|ga|cf|gq|buzz|loan|work|vip)(?:\/|\b)|https?:\/\/(?:bit\.ly|tinyurl\.com|cutt\.ly|rb\.gy|is\.gd|shorturl\.at)\//i,
    weight: 25
  },
  {
    name: "Insecure HTTP link with account keyword",
    test: text =>
      /http:\/\/[^\s]+/i.test(text) &&
      /\b(login|verify|kyc|bank|upi|password|otp|account|pay|update)\b/i.test(text),
    weight: 20
  },
  {
    name: "Remote access app request",
    regex: /\b(anydesk|teamviewer|quicksupport|rustdesk)\b/i,
    weight: 30
  },

  // Urgency & Pressure indicators
  {
    name: "Threatening urgency",
    regex: /\b(immediately|urgent|within\s*(?:10|15|30)\s*minutes|within\s*24\s*hours|today\s*only|final\s*notice|last\s*warning|turant|abhi)\b|వెంటనే|తక్షణమే/i,
    weight: 10
  }
];

export function detectRules(text) {
  if (!text || typeof text !== "string") {
    return [];
  }

  const indicators = [];

  for (const item of patterns) {
    const matched = typeof item.test === "function"
      ? item.test(text)
      : item.regex.test(text);

    if (matched) {
      indicators.push({
        name: item.name,
        weight: item.weight
      });
    }
  }

  return indicators;
}
