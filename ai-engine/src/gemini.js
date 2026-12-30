import "dotenv/config";
import { GoogleGenAI } from "@google/genai";

if (!process.env.GEMINI_API_KEY) {
  throw new Error("Gemini API key is missing");
}

if (!process.env.GEMINI_MODEL) {
  throw new Error("Gemini model is missing");
}

const DEFAULT_TIMEOUT_MS = 15000;
const RETRY_DELAY_MS = 1000;
const MAX_ATTEMPTS = 2;

export const ai = new GoogleGenAI({
  apiKey: process.env.GEMINI_API_KEY
});

function sleep(ms) {
  return new Promise(resolve => setTimeout(resolve, ms));
}

function isRetryableError(error) {
  const status = error?.status ?? error?.code;
  if (status === 429 || status === 503 || status === 504) {
    return true;
  }
  const message = String(error?.message || "");
  return /UNAVAILABLE|RESOURCE_EXHAUSTED|high demand|timeout|timed out|ECONNRESET|ETIMEDOUT/i.test(
    message
  );
}

function withTimeout(promise, timeoutMs) {
  let timer;
  const timeoutPromise = new Promise((_, reject) => {
    timer = setTimeout(() => {
      reject(new Error(`Gemini request timed out after ${timeoutMs}ms`));
    }, timeoutMs);
  });

  return Promise.race([promise, timeoutPromise]).finally(() => {
    clearTimeout(timer);
  });
}

function parseJsonObject(rawText) {
  let parsed;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new Error("Gemini returned invalid JSON");
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Gemini returned an unexpected JSON format");
  }

  return parsed;
}

export async function askGemini(prompt) {
  let lastError;

  for (let attempt = 1; attempt <= MAX_ATTEMPTS; attempt += 1) {
    try {
      const response = await withTimeout(
        ai.models.generateContent({
          model: process.env.GEMINI_MODEL,
          contents: prompt,
          config: {
            temperature: 0.1,
            responseMimeType: "application/json"
          }
        }),
        DEFAULT_TIMEOUT_MS
      );

      if (!response?.text) {
        throw new Error("Gemini returned an empty response");
      }

      return parseJsonObject(response.text);
    } catch (error) {
      lastError = error;

      if (attempt < MAX_ATTEMPTS && isRetryableError(error)) {
        await sleep(RETRY_DELAY_MS);
        continue;
      }

      break;
    }
  }

  throw lastError;
}
