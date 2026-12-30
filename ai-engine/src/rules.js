const patterns = [
  {
    name: "Government impersonation",
    regex: /\b(cbi|police|customs|rbi|aadhaar)\b/i,
    weight: 15
  },
  {
    name: "Arrest threat",
    regex: /\b(arrest|jail|custody|detention)\b/i,
    weight: 25
  },
  {
    name: "Urgent payment demand",
    regex: /\b(transfer money|send money|pay immediately)\b/i,
    weight: 25
  },
  {
    name: "OTP request",
    regex: /\b(share your otp|send otp|otp verification)\b/i,
    weight: 25
  },
  {
    name: "Video call coercion",
    regex: /\b(video call|do not disconnect|stay on call)\b/i,
    weight: 15
  },
  {
    name: "Threatening urgency",
    regex: /\b(immediately|urgent|within 10 minutes|today only)\b/i,
    weight: 10
  }
];

export function detectRules(text) {
  const indicators = [];

  for (const item of patterns) {
    if (item.regex.test(text)) {
      indicators.push({
        name: item.name,
        weight: item.weight
      });
    }
  }

  return indicators;
}
